import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const chatOrigin = "https://chatgpt.com";
const cardOrigin = "https://mcp-endpoint-0123456789abcdef0123456789abcdef.web-sandbox.oaiusercontent.com";
const otherHost = "https://fixture.invalid";
const cardUrl = cardOrigin + "/client-card.html";
const bootstrapUrl = cardOrigin + "/bootstrap.html";
const approved = "Test approval verified. No email was sent.";
const chromePath = process.env.CHROME
    || (process.platform === "darwin"
        ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        : "google-chrome");

class DevTools {
    #commands = new Map();
    #listeners = new Map();
    #nextCommand = 0;
    #unfinished = "";
    #error;

    constructor(chrome) {
        this.chrome = chrome;
        chrome.on("error", error => this.#fail(error));
        chrome.on("exit", () => this.#fail(new Error("Chrome stopped")));
        chrome.stdio[3].on("error", error => this.#fail(error));
        const responses = chrome.stdio[4];
        responses.setEncoding("utf8");
        responses.on("data", chunk => {
            const packets = (this.#unfinished + chunk).split("\0");
            this.#unfinished = packets.pop();
            for (const packet of packets) this.#receive(JSON.parse(packet));
        });
    }

    async send(method, params = {}, sessionId) {
        this.check();
        const id = ++this.#nextCommand;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.#commands.delete(id);
                reject(new Error("Chrome did not answer " + method));
            }, 8_000);
            this.#commands.set(id, {
                resolve: result => { clearTimeout(timer); resolve(result); },
                reject: error => { clearTimeout(timer); reject(error); },
                method
            });
            this.chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
        });
    }

    listen(method, handler) {
        this.#listeners.set(method, handler);
    }

    check() {
        if (this.#error) throw this.#error;
    }

    #receive(message) {
        const command = this.#commands.get(message.id);
        if (command) {
            this.#commands.delete(message.id);
            if (message.error) {
                command.reject(new Error(command.method + ": " + message.error.message));
            } else {
                command.resolve(message.result);
            }
        }
        const listener = this.#listeners.get(message.method);
        if (listener) {
            Promise.resolve().then(() => listener(message.params, message.sessionId))
                .catch(error => this.#fail(error));
        }
    }

    #fail(error) {
        this.#error ??= error;
        for (const command of this.#commands.values()) command.reject(error);
        this.#commands.clear();
    }
}

function mountHost(cardUrl, allow, opaqueHost) {
    const frame = document.createElement("iframe");
    frame.title = "Offline passkey rehearsal";
    frame.style = "display:block; border:0; width:100%; height:100vh";
    frame.sandbox = "allow-scripts allow-same-origin";
    frame.allow = allow;
    const cardTargetOrigin = opaqueHost ? "*" : new URL(cardUrl).origin;
    window.bridgeMessages = [];
    window.addEventListener("message", event => {
        if (event.source !== frame.contentWindow) return;
        window.bridgeMessages.push(event.data);
        if (event.data?.method !== "ui/initialize") return;
        event.source.postMessage({
            jsonrpc: "2.0",
            id: event.data.id,
            result: {
                protocolVersion: "2026-01-26",
                hostInfo: { name: "Offline fixture", version: "1.0.0" },
                hostCapabilities: {}
            }
        }, cardTargetOrigin);
    });
    window.sendToCard = message => frame.contentWindow.postMessage(message, cardTargetOrigin);
    document.body.append(frame);
    frame.src = cardUrl;
}

// Observe the native operations. Hold a real browser response only in the cancellation test.
function observeCredentials() {
    const operations = [];
    const clicks = [];
    const release = [];
    let holdResponse = false;
    const clock = Date.now.bind(Date);
    let elapsed = 0;
    window.passkeyFixture = {
        operations,
        clicks,
        hold() { holdResponse = true; },
        release() { for (const resume of release.splice(0)) resume(); },
        expire() { elapsed = 301_000; }
    };
    Date.now = () => clock() + elapsed;
    const monotonicClock = performance.now.bind(performance);
    Object.defineProperty(performance, "now", { value: () => monotonicClock() + elapsed });
    document.addEventListener("click", event => {
        clicks.push({ id: event.target.closest("button")?.id, trusted: event.isTrusted });
    }, { capture: true });
    function base64url(bytes) {
        return btoa(String.fromCharCode(...new Uint8Array(bytes)))
            .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    for (const method of ["create", "get"]) {
        const native = navigator.credentials[method].bind(navigator.credentials);
        Object.defineProperty(navigator.credentials, method, {
            async value(options) {
                const publicKey = options?.publicKey;
                const operation = {
                    method,
                    challenge: publicKey && base64url(publicKey.challenge),
                    credentialIds: publicKey?.allowCredentials?.map(item => base64url(item.id)),
                    algorithms: publicKey?.pubKeyCredParams?.map(item => item.alg),
                    userVerification: publicKey?.userVerification ?? publicKey?.authenticatorSelection?.userVerification
                };
                operations.push(operation);
                try {
                    const credential = await native(options);
                    operation.clientData = JSON.parse(new TextDecoder().decode(credential.response.clientDataJSON));
                    operation.credentialId = base64url(credential.rawId);
                    if (method === "get") {
                        operation.flags = new Uint8Array(credential.response.authenticatorData)[32];
                    }
                    operation.native = "response";
                    if (method === "get" && holdResponse) {
                        holdResponse = false;
                        await new Promise(resolve => release.push(resolve));
                    }
                    return credential;
                } catch (error) {
                    operation.native = error.name;
                    throw error;
                } finally {
                    operation.returned = true;
                }
            }
        });
    }
}

class OfflineCard {
    #frames = new Map();
    #unexpectedRequests = [];
    #hostDocument;
    #initialLayout;

    constructor(devtools, cardHtml) {
        this.devtools = devtools;
        this.cardHtml = cardHtml;
        devtools.listen("Target.attachedToTarget", info => this.#attachFrame(info));
        devtools.listen("Target.detachedFromTarget", info => this.#frames.delete(info.sessionId));
        devtools.listen("Fetch.requestPaused", (info, session) => this.#fulfill(info, session));
    }

    async load({ host = chatOrigin, allowsCredentials = true, opaqueHost = false } = {}) {
        let allowedOrigins = cardOrigin;
        if (opaqueHost) allowedOrigins = "*";
        if (!allowsCredentials) allowedOrigins = "'none'";
        const allow = ["create", "get"].map(operation => {
            return "publickey-credentials-" + operation + " " + allowedOrigins;
        }).join("; ");
        this.#hostDocument = {
            url: host + "/passkey-fixture.html",
            opaque: opaqueHost,
            body: "<!doctype html><meta charset=utf-8><title>Offline passkey rehearsal</title>"
                + "<body style='margin:0'><script>(" + mountHost + ")("
                + JSON.stringify(bootstrapUrl) + ", " + JSON.stringify(allow)
                + ", " + JSON.stringify(opaqueHost) + ")</script>"
        };
        if (this.target) {
            await this.devtools.send("Target.closeTarget", { targetId: this.target });
            this.#frames.clear();
        }
        this.target = (await this.devtools.send("Target.createTarget", { url: "about:blank" })).targetId;
        this.hostSession = (await this.devtools.send(
            "Target.attachToTarget", { targetId: this.target, flatten: true }
        )).sessionId;
        await this.devtools.send("Fetch.enable", {}, this.hostSession);
        await this.devtools.send("Target.setAutoAttach", {
            autoAttach: true, waitForDebuggerOnStart: true, flatten: true
        }, this.hostSession);
        await this.devtools.send("Page.navigate", { url: this.#hostDocument.url }, this.hostSession);
        this.frame = await this.until("cross-origin iframe target", () =>
            [...this.#frames.values()].find(frame => frame.authenticator));
        await this.until("frame bootstrap document", () =>
            this.evaluate("location.href === " + JSON.stringify(bootstrapUrl)));
        // Navigating the attached target guarantees that its observer runs before the card.
        await this.evaluate("location.replace(" + JSON.stringify(cardUrl) + ")");
        await this.until("expected frame and bridge handshake", async () => {
            const state = await this.evaluate("location.href === " + JSON.stringify(cardUrl)
                + " && Boolean(window.passkeyFixture)");
            return state && (await this.messages()).some(message =>
                message?.method === "ui/notifications/initialized");
        });
        await this.settle();
        this.#initialLayout = { width: await this.evaluate("innerWidth"), count: (await this.messages()).length };
    }

    async #attachFrame({ sessionId, targetInfo }) {
        if (targetInfo.type !== "iframe") return;
        const frame = { session: sessionId };
        this.#frames.set(sessionId, frame);
        await this.devtools.send("Fetch.enable", {}, sessionId);
        await this.devtools.send("Page.enable", {}, sessionId);
        await this.devtools.send("Runtime.enable", {}, sessionId);
        await this.devtools.send("Page.addScriptToEvaluateOnNewDocument", {
            source: "(" + observeCredentials + ")()", runImmediately: true
        }, sessionId);
        await this.devtools.send("WebAuthn.enable", {}, sessionId);
        const { authenticatorId } = await this.devtools.send("WebAuthn.addVirtualAuthenticator", {
            options: {
                protocol: "ctap2",
                transport: "usb",
                hasResidentKey: true,
                hasUserVerification: true,
                isUserVerified: true,
                automaticPresenceSimulation: true
            }
        }, sessionId);
        await this.devtools.send("Runtime.runIfWaitingForDebugger", {}, sessionId);
        frame.authenticator = authenticatorId;
    }

    async #fulfill({ requestId, request, resourceType }, session) {
        let html;
        if (resourceType === "Document" && request.method === "GET") {
            if (request.url === this.#hostDocument.url) html = this.#hostDocument.body;
            if (request.url === bootstrapUrl) html = "<!doctype html><title>Offline iframe bootstrap</title>";
            if (request.url === cardUrl) html = this.cardHtml;
        }
        if (request.method === "GET" && request.url === new URL("/favicon.ico", this.#hostDocument.url).href) {
            await this.devtools.send("Fetch.fulfillRequest", { requestId, responseCode: 204 }, session);
        } else if (html === undefined) {
            this.#unexpectedRequests.push(resourceType);
            await this.devtools.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }, session);
        } else {
            const responseHeaders = [{ name: "Content-Type", value: "text/html; charset=utf-8" }];
            if (request.url === this.#hostDocument.url && this.#hostDocument.opaque) {
                responseHeaders.push({ name: "Content-Security-Policy", value: "sandbox allow-scripts" });
            }
            await this.devtools.send("Fetch.fulfillRequest", {
                requestId,
                responseCode: 200,
                responseHeaders,
                body: Buffer.from(html).toString("base64")
            }, session);
        }
    }

    async evaluate(expression, session = this.frame.session) {
        const { result, exceptionDetails } = await this.devtools.send("Runtime.evaluate", {
            expression, returnByValue: true, awaitPromise: true
        }, session);
        assert.ok(!exceptionDetails, "fixture browser evaluation failed");
        return result.value;
    }

    async click(id) {
        const point = await this.evaluate(`(() => {
            const button = document.getElementById(${JSON.stringify(id)});
            if (!button || button.disabled || !button.getClientRects().length) return null;
            button.scrollIntoView({ block: "nearest", inline: "nearest" });
            const { x, y, width, height } = button.getBoundingClientRect();
            return { x: x + width / 2, y: y + height / 2 };
        })()`);
        assert.ok(point, id + " has no clickable control");
        for (const type of ["mousePressed", "mouseReleased"]) {
            await this.devtools.send("Input.dispatchMouseEvent", {
                type, ...point, button: "left", clickCount: 1
            }, this.hostSession);
        }
        await this.#waitForActivation(id);
    }

    async activateByKeyboard(id) {
        for (let tab = 0; tab < 8; tab += 1) {
            if (await this.evaluate("document.activeElement?.id") === id) break;
            await this.#pressKey("Tab", "Tab", 9);
        }
        assert.equal(await this.evaluate("document.activeElement?.id"), id, "Tab did not reach " + id);
        assert.equal(await this.evaluate('document.activeElement.matches(":focus-visible")'), true);
        await this.#pressKey(" ", "Space", 32);
        await this.#waitForActivation(id);
    }

    async #pressKey(key, code, windowsVirtualKeyCode) {
        for (const type of ["rawKeyDown", "keyUp"]) {
            await this.devtools.send("Input.dispatchKeyEvent", {
                type, key, code, windowsVirtualKeyCode
            }, this.hostSession);
        }
    }

    async #waitForActivation(id) {
        await this.until("trusted click on " + id, () =>
            this.evaluate(`window.passkeyFixture.clicks.at(-1)?.id === ${JSON.stringify(id)}
                && window.passkeyFixture.clicks.at(-1).trusted`));
    }

    async until(label, observed) {
        const expires = Date.now() + 8_000;
        while (Date.now() < expires) {
            this.devtools.check();
            const result = await observed();
            if (result) return result;
            await delay(25);
        }
        assert.fail("Timed out waiting for " + label);
    }

    async overrideAssertion({ isBogusSignature = false, isBadUV = false } = {}) {
        await this.devtools.send("WebAuthn.setResponseOverrideBits", {
            authenticatorId: this.frame.authenticator, isBogusSignature, isBadUV
        }, this.frame.session);
    }

    async operations() {
        return this.evaluate("window.passkeyFixture.operations");
    }

    async status() {
        return this.evaluate("document.querySelector('#rehearsal-status')?.textContent.trim() ?? ''");
    }

    async messages() {
        return this.evaluate("window.bridgeMessages ?? []", this.hostSession);
    }

    async settle() {
        // Let the card and parent process queued messages and UI updates before inspecting side effects.
        await this.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
        await this.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))",
            this.hostSession);
    }

    async assertNoDecisionMessage(label) {
        await this.settle();
        assert.equal(await this.evaluate("innerWidth"), this.#initialLayout.width, "fixture width changed");
        assert.equal((await this.messages()).length, this.#initialLayout.count,
            label + " sent a new message to the parent");
    }

    async assertPassiveBridge() {
        const messages = await this.messages();
        assert.equal(messages.filter(message => message?.method === "ui/initialize").length, 1);
        assert.equal(messages.filter(message => message?.method === "ui/notifications/initialized").length, 1);
        for (const message of messages) {
            assert.equal(message?.jsonrpc, "2.0");
            switch (message?.method) {
                case "ui/initialize":
                    assert.deepEqual(Object.keys(message).sort(), ["id", "jsonrpc", "method", "params"]);
                    assert.deepEqual(Object.keys(message.params).sort(),
                        ["appCapabilities", "appInfo", "protocolVersion"]);
                    assert.deepEqual(Object.keys(message.params.appInfo).sort(), ["name", "version"]);
                    assert.deepEqual(message.params.appCapabilities, {});
                    assert.equal(message.params.protocolVersion, "2026-01-26");
                    for (const value of Object.values(message.params.appInfo)) {
                        assert.match(value, /^[\w ./-]{1,80}$/);
                        assert.doesNotMatch(value, /robin|sam@|sailboat|marina/i);
                    }
                    break;
                case "ui/notifications/initialized":
                    assert.deepEqual(Object.keys(message).sort(), Object.hasOwn(message, "params")
                        ? ["jsonrpc", "method", "params"]
                        : ["jsonrpc", "method"]);
                    if (Object.hasOwn(message, "params")) assert.deepEqual(message.params, {});
                    break;
                case "ui/notifications/size-changed": {
                    assert.deepEqual(Object.keys(message).sort(), ["jsonrpc", "method", "params"]);
                    const sizes = Object.entries(message.params);
                    assert.ok(sizes.length > 0 && sizes.every(([key, value]) =>
                        ["width", "height"].includes(key) && Number.isFinite(value) && value >= 0));
                    break;
                }
                default:
                    assert.fail("Unexpected payload sent through the host bridge");
            }
        }
        assert.deepEqual(this.#unexpectedRequests, [], "unexpected browser resource requests");
    }
}

async function canSeeControl(card, id) {
    return card.evaluate(`(() => {
        const button = document.getElementById(${JSON.stringify(id)});
        return Boolean(button?.getClientRects().length && getComputedStyle(button).visibility === "visible");
    })()`);
}

async function checkFictionalReview(card) {
    const contents = await card.evaluate("document.body.innerText");
    for (const line of [
        "robin@example.invalid",
        "sam@example.invalid",
        "Saturday at the marina",
        "Meet me by the blue sailboat at ten."
    ]) assert.equal(contents.split(line).length, 2, "the card must show one copy of each email field");

    await checkControl(card, "register-test", "Create test passkey");
    assert.equal(await card.evaluate(`(() => {
        const button = document.querySelector("#approve-test");
        return Boolean(button?.getClientRects().length) && !button.disabled;
    })()`), false, "approval must be unavailable before registration");
}

async function checkControl(card, id, label) {
    assert.equal(await canSeeControl(card, id), true, id + " is hidden");
    assert.equal(await card.evaluate(`document.getElementById(${JSON.stringify(id)}).innerText.trim()`), label);
}

async function register(card, { keyboard = false } = {}) {
    if (keyboard) {
        await card.activateByKeyboard("register-test");
    } else {
        await card.click("register-test");
    }
    await card.until("creation completed and approval became available", () =>
        card.evaluate(`window.passkeyFixture.operations[0]?.returned
            && document.querySelector("#approve-test")?.disabled === false`));
    await checkControl(card, "approve-test", "Approve test email");
    await checkControl(card, "end-test", "End test");
    const [creation, ...otherOperations] = await card.operations();
    assert.deepEqual(otherOperations, [], "registration started another ceremony");
    assert.equal(creation.method, "create");
    assert.equal(creation.native, "response");
    assert.equal(creation.clientData.type, "webauthn.create");
    assert.equal(creation.clientData.origin, cardOrigin);
    assert.equal(creation.clientData.crossOrigin, true);
    assert.equal(creation.clientData.topOrigin, chatOrigin);
    assert.equal(creation.clientData.challenge, creation.challenge);
    assert.ok(creation.algorithms.includes(-7), "ES256 must be offered");
    assert.ok(creation.credentialId);
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage("Passkey creation");
    return creation;
}

function checkAssertion(assertion, creation, { includesUV = true } = {}) {
    assert.equal(assertion.method, "get");
    assert.equal(assertion.native, "response");
    assert.deepEqual(assertion.credentialIds, [creation.credentialId]);
    assert.equal(assertion.credentialId, creation.credentialId);
    assert.equal(assertion.userVerification, "required");
    assert.equal(assertion.clientData.type, "webauthn.get");
    assert.equal(assertion.clientData.origin, cardOrigin);
    assert.equal(assertion.clientData.crossOrigin, true);
    assert.equal(assertion.clientData.topOrigin, chatOrigin);
    assert.equal(assertion.clientData.challenge, assertion.challenge);
    assert.notEqual(assertion.challenge, creation.challenge);
    assert.equal(assertion.flags & 0b001, 0b001, "native assertion must report user presence");
    assert.equal(Boolean(assertion.flags & 0b100), includesUV, "unexpected native user-verification flag");
}

async function capture(card, name) {
    const directory = process.env.PASSKEY_REHEARSAL_SCREENSHOTS;
    if (!directory) return;
    const { data } = await card.devtools.send("Page.captureScreenshot", { format: "png" }, card.hostSession);
    await writeFile(join(directory, name + ".png"), Buffer.from(data, "base64"), { flag: "wx" });
}

async function approvalWithBadSignatureControl(card) {
    await card.load();
    await checkFictionalReview(card);
    assert.deepEqual(await card.operations(), [], "loading requested credentials");
    assert.notEqual(await card.status(), approved);
    await capture(card, "passkey-review");

    const [initialize] = await card.messages();
    assert.equal(initialize.method, "ui/initialize");
    await card.evaluate(`(() => {
        window.sendToCard({ jsonrpc: "2.0", method: "ui/notifications/approval",
            params: { approved: true, sender: "intruder@example.invalid" } });
        window.sendToCard({ jsonrpc: "2.0", id: ${JSON.stringify(initialize.id)},
            result: { approved: true, passkeyVerified: true } });
    })()`, card.hostSession);
    await card.evaluate(`document.getElementById("register-test").click();
        document.getElementById("approve-test")?.click()`);
    await card.settle();
    assert.deepEqual(await card.operations(), [], "host messages or scripted clicks requested credentials");
    assert.notEqual(await card.status(), approved);
    assert.equal((await card.evaluate("document.body.innerText")).includes("intruder@example.invalid"), false);
    await card.assertNoDecisionMessage("Forged decisions and scripted clicks");
    await card.assertPassiveBridge();

    const creation = await register(card, { keyboard: true });
    await capture(card, "passkey-created");
    await card.overrideAssertion({ isBogusSignature: true });
    await card.click("approve-test");
    await card.until("native response and visible signature refusal", async () => {
        const state = await card.evaluate(`window.passkeyFixture.operations[1]?.returned
            && document.querySelector("#approve-test")?.disabled === false`);
        return state && Boolean(await card.status());
    });
    const rejected = (await card.operations())[1];
    checkAssertion(rejected, creation);
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage("Invalid-signature refusal");
    await card.evaluate('document.getElementById("approve-test").click()');
    await card.settle();
    assert.equal((await card.operations()).length, 2, "scripted retry requested credentials");
    await card.assertNoDecisionMessage("Scripted retry");

    await card.overrideAssertion({ isBadUV: true });
    await card.click("approve-test");
    await card.until("native response and refusal of missing user verification", () =>
        card.evaluate(`window.passkeyFixture.operations[2]?.returned
            && document.querySelector("#approve-test")?.disabled === false`));
    checkAssertion((await card.operations())[2], creation, { includesUV: false });
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage("Missing-verification refusal");

    await card.overrideAssertion();
    await card.click("approve-test");
    await card.until("successful verified approval", async () => await card.status() === approved);
    const operations = await card.operations();
    assert.equal(operations.length, 4);
    checkAssertion(operations[3], creation);
    assert.equal(new Set(operations.map(operation => operation.challenge)).size, operations.length,
        "each ceremony must use a fresh challenge");
    for (const id of ["register-test", "approve-test", "end-test"]) {
        assert.equal(await canSeeControl(card, id), false, "approval must close the rehearsal controls");
    }
    await card.assertNoDecisionMessage("Verified approval");
    await card.assertPassiveBridge();
    await capture(card, "passkey-verified");
    console.log("PASS keyboard registration, forged decisions, scripted actions, invalid signature, missing UV, and verified approval");
}

async function endingRejectsPendingAssertion(card) {
    await card.load();
    const creation = await register(card);
    await card.evaluate("window.passkeyFixture.hold()");
    await card.click("approve-test");
    await card.until("native assertion is waiting to return", () =>
        card.evaluate('window.passkeyFixture.operations[1]?.native === "response"'));
    const assertion = (await card.operations())[1];
    checkAssertion(assertion, creation);
    assert.equal(assertion.returned, undefined, "fixture already returned the assertion to the card");
    await card.assertNoDecisionMessage("Pending approval");

    await card.click("end-test");
    await card.until("ended status", async () => (await card.status()).startsWith("Test ended."));
    await card.assertNoDecisionMessage("End test");
    await card.evaluate("window.passkeyFixture.release()");
    await card.until("stale assertion returned", () =>
        card.evaluate("window.passkeyFixture.operations[1]?.returned"));
    await card.settle();
    assert.match(await card.status(), /^Test ended\./);
    await card.assertNoDecisionMessage("Late assertion");
    await card.assertPassiveBridge();
    console.log("PASS End test deactivates a pending approval, including a valid late assertion");
}

async function changedReviewCannotApprove(card) {
    await card.load();
    await register(card);
    const previousStatus = await card.status();
    const substituted = await card.evaluate(`(() => {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (!node.parentElement.getClientRects().length) continue;
            if (!node.textContent.includes("Saturday at the marina")) continue;
            node.textContent = node.textContent.replace("Saturday at the marina", "Sunday at the pier");
            return true;
        }
        return false;
    })()`);
    assert.equal(substituted, true, "fixture could not change the displayed subject");
    assert.match(await card.evaluate("document.body.innerText"), /Sunday at the pier/);
    if (await card.evaluate('document.querySelector("#approve-test")?.disabled === false')) {
        await card.click("approve-test");
    }
    await card.until("changed review refusal", async () => {
        const status = await card.status();
        return Boolean(status && status !== previousStatus);
    });
    await card.settle();
    assert.notEqual(await card.status(), approved, "the modified message was approved");
    await card.assertNoDecisionMessage("Changed-review refusal");
    await card.assertPassiveBridge();
    console.log("PASS a displayed subject changed after registration cannot be approved");
}

async function expiredReviewCannotApprove(card) {
    await card.load();
    await register(card);
    await card.evaluate("window.passkeyFixture.expire()");
    await card.click("approve-test");
    await card.until("expired status", async () => (await card.status()).startsWith("Test expired."));
    assert.equal((await card.operations()).length, 1, "expired review requested a new credential operation");
    await card.assertNoDecisionMessage("Expired-review refusal");
    await card.assertPassiveBridge();
    console.log("PASS five-minute expiry refuses approval before a credential request");
}

async function unavailableReviewStaysPassive(card, options, label) {
    await card.load(options);
    if (options.opaqueHost) {
        const environment = await card.evaluate(`(() => {
            const policy = document.permissionsPolicy ?? document.featurePolicy;
            return {
                ancestorOrigins: Array.from(location.ancestorOrigins ?? []),
                urlOrigin: location.origin,
                effectiveOrigin: window.origin,
                secure: isSecureContext,
                hasAPI: typeof PublicKeyCredential === "function",
                canCreate: policy?.allowsFeature("publickey-credentials-create"),
                canGet: policy?.allowsFeature("publickey-credentials-get")
            };
        })()`);
        assert.deepEqual(environment, {
            ancestorOrigins: ["null"],
            urlOrigin: cardOrigin,
            effectiveOrigin: "null",
            secure: true,
            hasAPI: true,
            canCreate: true,
            canGet: true
        }, "the fixture must provide affirmative native policy with an opaque ancestor");
    }
    for (const id of ["register-test", "approve-test", "end-test"]) {
        assert.equal(await canSeeControl(card, id), false, label + " exposed rehearsal controls");
    }
    await card.evaluate(`document.getElementById("register-test")?.click();
        document.getElementById("approve-test")?.click()`);
    await card.settle();
    assert.deepEqual(await card.operations(), [], label + " requested credentials");
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage(label);
    await card.assertPassiveBridge();
    console.log("PASS " + label + " stays passive");
}

function startChrome(profile) {
    return spawn(chromePath, [
        "--headless=new",
        "--remote-debugging-pipe",
        "--user-data-dir=" + profile,
        "--window-size=900,900",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--site-per-process",
        // DevTools fulfills the two fixture documents. The proxy denies nonintercepted traffic.
        "--proxy-server=http://127.0.0.1:9",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND",
        "about:blank"
    ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
}

async function main() {
    const html = await readFile("rust/mcp/src/discovery/client_capabilities.html", "utf8");
    const profile = await mkdtemp(join(tmpdir(), "ponsonby-passkey-"));
    const chrome = startChrome(profile);
    const finished = once(chrome, "close").catch(() => []);
    const devtools = new DevTools(chrome);
    try {
        const card = new OfflineCard(devtools, html);
        await approvalWithBadSignatureControl(card);
        await endingRejectsPendingAssertion(card);
        await changedReviewCannotApprove(card);
        await expiredReviewCannotApprove(card);
        await unavailableReviewStaysPassive(card, { allowsCredentials: false }, "Denied credential policy");
        await unavailableReviewStaysPassive(card, { host: otherHost }, "Wrong embedding host");
        await unavailableReviewStaysPassive(card, { opaqueHost: true }, "Opaque embedding host");
    } finally {
        await devtools.send("Browser.close").catch(() => {});
        const shutdownDeadline = new AbortController();
        try {
            await Promise.race([
                finished,
                delay(3_000, null, { signal: shutdownDeadline.signal }).then(() => chrome.kill("SIGKILL"))
            ]);
        } finally {
            shutdownDeadline.abort();
        }
        await finished;
        await rm(profile, { recursive: true, force: true });
    }
}

await main();
