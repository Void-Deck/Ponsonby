// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { withOfflineChrome } from "./devtools.mjs";
import { withRelatedOriginFixture } from "./webauthn_related_origin_fixture.mjs";

const chatOrigin = "https://chatgpt.com";
const skybridgeOrigin = "https://skybridge.oaistatic.com";
let cardOrigin;
const issuer = "https://issuer.example.test";
const standaloneUrl = issuer + "/authorize?view=passkey-test";
const otherHost = "https://fixture.invalid";

const approved = "Test approval verified. No email was sent.";
const unverifiedHost = /Ponsonby can[’']t verify the enclosing site as ChatGPT\. Use the browser test\./i;
const rawBrowserError = "Fictional browser error detail";
function mountHost(cardUrl, allow, opaqueHost, frameWidth) {
    const frame = document.createElement("iframe");
    frame.title = "Offline passkey rehearsal";
    frame.style = "display:block; border:0; width:100%; height:100vh";
    if (frameWidth) frame.style.width = frameWidth + "px";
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

// Keep the browser's enforcement and credential generation even when delivery is held.
function observeCredentials({ missingApi, policyInspection, controlledTimers } = {}) {
    const operations = [];
    const clicks = [];
    const release = [];
    let websiteEdits = 0;
    let heldMethod;
    let clientContextOverride;
    let verificationError;
    const wallClock = Date.now.bind(Date);
    const startWallTime = wallClock();
    let elapsed = 0;
    window.passkeyFixture = {
        operations,
        clicks,
        get websiteEdits() { return websiteEdits; },
        hold(method = "get") { heldMethod = method; },
        overrideVerificationContext(context, omitted) { clientContextOverride = { context, omitted }; },
        refuseVerification(name, message) { verificationError = new DOMException(message, name); },
        release() { for (const resume of release.splice(0)) resume(); },
        expire() { elapsed = 301_000; },
        advanceClock(milliseconds) { elapsed += milliseconds; }
    };
    Date.now = () => (controlledTimers ? startWallTime : wallClock()) + elapsed;
    const monotonicClock = performance.now.bind(performance);
    const startMonotonicTime = monotonicClock();
    Object.defineProperty(performance, "now", {
        value: () => (controlledTimers ? startMonotonicTime : monotonicClock()) + elapsed
    });
    if (controlledTimers) {
        const timers = new Map();
        let nextTimerId = 0;
        const schedule = (handler, delay, args, repeats) => {
            if (typeof handler !== "function") throw new TypeError("Expected a timer callback");
            const period = Math.max(Number(delay) || 0, 1);
            const id = ++nextTimerId;
            timers.set(id, { deadline: performance.now() + period, period, handler, args, repeats });
            return id;
        };
        window.setTimeout = (handler, delay, ...args) => schedule(handler, delay, args, false);
        window.setInterval = (handler, delay, ...args) => schedule(handler, delay, args, true);
        window.clearTimeout = window.clearInterval = id => { timers.delete(id); };
        window.passkeyFixture.advanceTimers = async milliseconds => {
            const target = performance.now() + milliseconds;
            for (let step = 0; step < 10_000; step += 1) {
                const next = [...timers].sort((a, b) => a[1].deadline - b[1].deadline)[0];
                if (!next || next[1].deadline > target) {
                    elapsed += Math.max(0, target - performance.now());
                    return;
                }
                const [id, timer] = next;
                elapsed += Math.max(0, timer.deadline - performance.now());
                if (timer.repeats) timer.deadline += timer.period;
                else timers.delete(id);
                timer.handler.apply(window, timer.args);
                await Promise.resolve();
            }
            throw new Error("Fixture exceeded its timer callback budget");
        };
    }
    document.addEventListener("input", event => {
        if (event.isTrusted && event.target.id === "website-details") websiteEdits += 1;
    }, { capture: true });
    document.addEventListener("click", event => {
        clicks.push({ id: event.target.closest("button, textarea")?.id, trusted: event.isTrusted });
    }, { capture: true });
    function base64url(bytes) {
        return btoa(String.fromCharCode(...new Uint8Array(bytes)))
            .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    const verification = "publickey-credentials-get";
    const registration = "publickey-credentials-create";
    window.passkeyFixture.setPolicyInspection = mode => {
        // Mask the JS inspection APIs without changing the browser's enforcement.
        const allowed = { allowsFeature: feature => feature === registration || feature === verification };
        const directives = [verification, registration];
        const policy = {
            "unavailable": undefined,
            "affirmative-without-list": allowed,
            "denied-without-list": { allowsFeature: feature => feature === registration },
            "failed-read": {
                features: () => directives,
                allowsFeature() { throw new Error("Fixture cannot inspect permission"); }
            },
            "contradictory-read": { features: () => [registration], allowsFeature: () => true },
            "malformed-read": { allowsFeature: () => "allowed" },
            "indeterminate-read": {},
            "string-list": { ...allowed, features: () => directives.join(" ") },
            "mixed-list": { ...allowed, features: () => [...directives, 7] },
            "noncallable-list": { ...allowed, features: directives },
            "null-modern": null,
            "null-modern-with-legacy": null
        }[mode];
        Object.defineProperty(document, "permissionsPolicy", { configurable: true, value: policy });
        const legacy = mode === "null-modern-with-legacy" ? allowed : undefined;
        Object.defineProperty(document, "featurePolicy", { configurable: true, value: legacy });
    };
    if (policyInspection) {
        const nativePolicy = document.permissionsPolicy ?? document.featurePolicy;
        window.passkeyFixture.nativePolicy = {
            create: nativePolicy?.allowsFeature(registration),
            get: nativePolicy?.allowsFeature(verification)
        };
        window.passkeyFixture.setPolicyInspection(policyInspection);
    }
    if (missingApi === true) Object.defineProperty(window, "PublicKeyCredential", { value: undefined });
    if (!navigator.credentials) return;
    for (const method of ["create", "get"]) {
        if (missingApi === method) {
            Object.defineProperty(navigator.credentials, method, { value: undefined });
            continue;
        }
        const native = navigator.credentials[method].bind(navigator.credentials);
        Object.defineProperty(navigator.credentials, method, {
            async value(options) {
                const publicKey = options?.publicKey;
                const operation = {
                    method,
                    rp: publicKey?.rpId ?? publicKey?.rp?.id,
                    challenge: publicKey && base64url(publicKey.challenge),
                    credentialIds: publicKey?.allowCredentials?.map(item => base64url(item.id)),
                    algorithms: publicKey?.pubKeyCredParams?.map(item => item.alg),
                    hints: publicKey?.hints,
                    authenticatorAttachment: publicKey?.authenticatorSelection?.authenticatorAttachment,
                    userVerification: publicKey?.userVerification ?? publicKey?.authenticatorSelection?.userVerification
                };
                const signal = options?.signal;
                signal?.addEventListener("abort", () => { operation.aborted = true; }, { once: true });
                operations.push(operation);
                try {
                    if (method === "get" && verificationError) throw verificationError;
                    const credential = await native(options);
                    operation.clientData = JSON.parse(new TextDecoder().decode(credential.response.clientDataJSON));
                    operation.credentialId = base64url(credential.rawId);
                    if (method === "get") {
                        operation.flags = new Uint8Array(credential.response.authenticatorData)[32];
                        if (clientContextOverride) {
                            const changed = { ...operation.clientData, ...clientContextOverride.context };
                            for (const field of clientContextOverride.omitted) delete changed[field];
                            Object.defineProperty(credential.response, "clientDataJSON", {
                                value: new TextEncoder().encode(JSON.stringify(changed)).buffer
                            });
                            operation.returnedClientData = JSON.parse(JSON.stringify(changed));
                            clientContextOverride = undefined;
                        }
                    }
                    operation.native = "response";
                    if (method === heldMethod) {
                        heldMethod = undefined;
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
    #pageContexts = new Map();
    #unexpectedRequests = [];
    #loggedRawError = false;
    #hostDocument;
    #parentDocument;
    #initialLayout;

    constructor(devtools, cardHtml, website) {
        this.devtools = devtools;
        this.cardHtml = cardHtml;
        this.website = website;
        devtools.listen("Target.attachedToTarget", info => this.#attachFrame(info));
        devtools.listen("Target.detachedFromTarget", info => this.#frames.delete(info.sessionId));
        devtools.listen("Fetch.requestPaused", (info, session) => this.#fulfill(info, session));
        devtools.listen("Runtime.consoleAPICalled", ({ args }) => {
            this.#loggedRawError ||= args.some(argument => {
                const properties = argument.preview?.properties?.map(item => item.value) ?? [];
                return [argument.value, argument.description, ...properties].some(value =>
                    typeof value === "string" && value.includes(rawBrowserError));
            });
        });
        devtools.listen("Runtime.executionContextCreated", ({ context }, session) => {
            if (session === this.hostSession && context.auxData?.isDefault) {
                this.#pageContexts.set(context.auxData.frameId, context.id);
            }
        });
    }

    async load({
        host = chatOrigin, allowCreate = true, allowGet = true, opaqueHost = false,
        cardAddress = cardOrigin, missingApi = false, policyInspection, controlledTimers = false, frameWidth,
        intermediateOrigin, topLevelCard = false, websiteKeyAge = 0, previousWebsiteKeyAge
    } = {}) {
        const allowedOrigin = opaqueHost ? "*" : cardAddress;
        const allow = [
            "publickey-credentials-create " + (allowCreate ? allowedOrigin : "'none'"),
            "publickey-credentials-get " + (allowGet ? allowedOrigin : "'none'")
        ].join("; ");
        this.cardUrl = cardAddress + "/client-card.html";
        this.bootstrapUrl = cardAddress + "/bootstrap.html";
        this.frameFixture = { missingApi, policyInspection, controlledTimers };
        const sameOriginFrame = host === cardAddress && !intermediateOrigin && !opaqueHost;
        const cardInPageSession = topLevelCard || sameOriginFrame;
        const hostBody = (childUrl, childAllow, opaque, width) =>
            "<!doctype html><meta charset=utf-8><title>Offline passkey rehearsal</title>"
                + "<body style='margin:0'><script>(" + mountHost + ")("
                + JSON.stringify(childUrl) + ", " + JSON.stringify(childAllow)
                + ", " + JSON.stringify(opaque) + ", " + JSON.stringify(width ?? null) + ")</script>";
        this.#parentDocument = intermediateOrigin ? {
            url: intermediateOrigin + "/passkey-intermediate.html",
            body: hostBody(this.bootstrapUrl, allow, false)
        } : undefined;
        this.#hostDocument = {
            url: host + "/passkey-fixture.html",
            opaque: opaqueHost,
            body: this.#parentDocument
                ? hostBody(this.#parentDocument.url, "publickey-credentials-create *; publickey-credentials-get *",
                    false, frameWidth)
                : hostBody(sameOriginFrame ? this.cardUrl : this.bootstrapUrl, allow, opaqueHost, frameWidth)
        };
        if (this.target) {
            await this.devtools.send("Target.closeTarget", { targetId: this.target });
            this.#frames.clear();
            this.#pageContexts.clear();
        }
        this.target = (await this.devtools.send("Target.createTarget", { url: "about:blank" })).targetId;
        this.hostSession = (await this.devtools.send(
            "Target.attachToTarget", { targetId: this.target, flatten: true }
        )).sessionId;
        await this.devtools.send("Fetch.enable", {}, this.hostSession);
        await this.devtools.send("Target.activateTarget", { targetId: this.target });
        await this.devtools.send("Target.setAutoAttach", {
            autoAttach: true, waitForDebuggerOnStart: true, flatten: true
        }, this.hostSession);
        if (this.website || cardInPageSession) {
            await this.devtools.send("Page.enable", {}, this.hostSession);
            await this.devtools.send("Runtime.enable", {}, this.hostSession);
            await this.devtools.send("Page.addScriptToEvaluateOnNewDocument", {
                source: `if (location.href === ${JSON.stringify(standaloneUrl)}) (${observeCredentials})();
                    if (location.href === ${JSON.stringify(this.cardUrl)})
                        (${observeCredentials})(${JSON.stringify(this.frameFixture)});`
            }, this.hostSession);
        }
        const pageAuthenticator = this.website || cardInPageSession
            ? await this.#addAuthenticator(this.hostSession) : undefined;
        if (this.website) {
            this.websiteAuthenticator = pageAuthenticator;
            if (previousWebsiteKeyAge !== undefined) {
                await this.enrollOnWebsite(previousWebsiteKeyAge);
                this.previousWebsiteTicket = this.ticket;
                await this.devtools.send("Page.navigate", { url: "about:blank" }, this.hostSession);
                await this.until("standalone enrollment closed", () =>
                    this.evaluate('location.href === "about:blank"', this.hostSession));
            }
            await this.enrollOnWebsite(websiteKeyAge);
        }
        await this.devtools.send("Page.navigate", {
            url: topLevelCard ? this.cardUrl : this.#hostDocument.url
        }, this.hostSession);
        this.bridgeSession = this.hostSession;
        if (this.#parentDocument) {
            const bridgeFrame = await this.until("intermediate frame target", () =>
                [...this.#frames.values()].find(frame => frame.intermediate && frame.ready));
            this.bridgeSession = bridgeFrame.session;
        }
        if (cardInPageSession) {
            // A same-process child does not have a separate attached target.
            const contextId = await this.until("card execution context in the page target", async () => {
                const { frameTree } = await this.devtools.send("Page.getFrameTree", {}, this.hostSession);
                const frame = topLevelCard ? frameTree.frame : frameTree.childFrames?.[0]?.frame;
                return frame?.url === this.cardUrl && this.#pageContexts.get(frame.id);
            });
            this.frame = { session: this.hostSession, contextId, authenticator: pageAuthenticator };
        } else {
            this.frame = await this.until("cross-origin iframe target", () =>
                [...this.#frames.values()].find(frame => !frame.intermediate && frame.ready));
            await this.until("frame bootstrap document", () =>
                this.evaluate("location.href === " + JSON.stringify(this.bootstrapUrl)));
            // Navigating the attached target guarantees that its observer runs before the card.
            await this.evaluate("location.replace(" + JSON.stringify(this.cardUrl) + ")");
        }
        await this.until("expected frame and bridge handshake", async () => {
            const state = await this.evaluate("location.href === " + JSON.stringify(this.cardUrl)
                + " && Boolean(window.passkeyFixture) && Boolean(document.querySelector('#result'))");
            return state && (topLevelCard || (await this.messages()).some(message =>
                message?.method === "ui/notifications/initialized"));
        });
        await this.settle();
        this.#initialLayout = { width: await this.evaluate("innerWidth"), count: (await this.messages()).length };
    }

    async enrollOnWebsite(websiteKeyAge) {
        await this.devtools.send("Page.navigate", { url: standaloneUrl }, this.hostSession);
        await this.until("website Create test passkey control", () =>
            this.evaluate("Boolean(document.querySelector('#register-test')?.getClientRects().length)",
                this.hostSession));
        assert.deepEqual(await this.evaluate("window.passkeyFixture.operations", this.hostSession), []);
        if (websiteKeyAge) {
            await this.evaluate(`window.passkeyFixture.advanceClock(-${websiteKeyAge})`, this.hostSession);
        }
        await this.click("register-test", this.hostSession);
        this.ticket = await this.until("website verification ticket", () =>
            this.evaluate("document.querySelector('#test-details')?.value", this.hostSession));
        assert.ok(/^[\x20-\x7e]{1,2048}$/.test(this.ticket), "bounded website transfer");
        const [creation, ...unexpected] = await this.evaluate("window.passkeyFixture.operations",
            this.hostSession);
        assert.deepEqual(unexpected, []);
        assert.equal(creation.method, "create");
        assert.equal(creation.native, "response");
        assert.equal(creation.returned, true);
        assert.equal(creation.clientData.origin, issuer);
        assert.equal(creation.clientData.crossOrigin ?? false, false);
        assert.equal(Object.hasOwn(creation.clientData, "topOrigin"), false);
        this.websiteCreation = creation;
    }

    async #attachFrame({ sessionId, targetInfo }) {
        if (targetInfo.type !== "iframe") return;
        const firstFrame = this.#frames.size === 0;
        const frame = { session: sessionId, intermediate: Boolean(this.#parentDocument) && firstFrame };
        this.#frames.set(sessionId, frame);
        await this.devtools.send("Fetch.enable", {}, sessionId);
        await this.devtools.send("Page.enable", {}, sessionId);
        await this.devtools.send("Runtime.enable", {}, sessionId);
        if (frame.intermediate) {
            await this.devtools.send("Target.setAutoAttach", {
                autoAttach: true, waitForDebuggerOnStart: true, flatten: true
            }, sessionId);
        } else {
            await this.devtools.send("Page.addScriptToEvaluateOnNewDocument", {
                source: "(" + observeCredentials + ")(" + JSON.stringify(this.frameFixture) + ")", runImmediately: true
            }, sessionId);
            if (!this.website) frame.authenticator = await this.#addAuthenticator(sessionId);
        }
        frame.ready = true;
        await this.devtools.send("Runtime.runIfWaitingForDebugger", {}, sessionId);
    }

    async #addAuthenticator(session) {
        await this.devtools.send("WebAuthn.enable", {}, session);
        const { authenticatorId } = await this.devtools.send("WebAuthn.addVirtualAuthenticator", {
            options: {
                protocol: "ctap2",
                transport: "usb",
                hasResidentKey: true,
                hasUserVerification: true,
                isUserVerified: true,
                automaticPresenceSimulation: true
            }
        }, session);
        return authenticatorId;
    }

    async #fulfill({ requestId, request, resourceType }, session) {
        let html;
        if (resourceType === "Document" && request.method === "GET") {
            if (request.url === this.#hostDocument.url) html = this.#hostDocument.body;
            if (request.url === this.#parentDocument?.url) html = this.#parentDocument.body;
            if (request.url === this.bootstrapUrl) html = "<!doctype html><title>Offline iframe bootstrap</title>";
            if (request.url === this.cardUrl) html = this.cardHtml;
            if (this.website && request.url === standaloneUrl) html = this.website.html;
        }
        const favicons = [new URL("/favicon.ico", this.#hostDocument.url).href, issuer + "/favicon.ico"];
        if (this.#parentDocument) favicons.push(new URL("/favicon.ico", this.#parentDocument.url).href);
        if (request.method === "GET" && favicons.includes(request.url)) {
            await this.devtools.send("Fetch.fulfillRequest", { requestId, responseCode: 204 }, session);
        } else if (html === undefined) {
            this.#unexpectedRequests.push(resourceType);
            await this.devtools.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }, session);
        } else {
            const responseHeaders = request.url === standaloneUrl
                ? this.website.headers
                : [{ name: "Content-Type", value: "text/html; charset=utf-8" }];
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

    async evaluate(expression, session) {
        const { result, exceptionDetails } = await this.devtools.send("Runtime.evaluate", {
            expression, returnByValue: true, awaitPromise: true,
            contextId: session === undefined ? this.frame.contextId : undefined
        }, session ?? this.frame.session);
        assert.ok(!exceptionDetails, "fixture browser evaluation failed");
        return result.value;
    }

    async click(id, session) {
        const point = await this.evaluate(`(() => {
            const button = document.getElementById(${JSON.stringify(id)});
            if (!button || button.disabled || !button.getClientRects().length) return null;
            button.scrollIntoView({ block: "nearest", inline: "nearest" });
            const { x, y, width, height } = button.getBoundingClientRect();
            return { x: x + width / 2, y: y + height / 2 };
        })()`, session);
        assert.ok(point, id + " has no clickable control");
        for (const type of ["mousePressed", "mouseReleased"]) {
            await this.devtools.send("Input.dispatchMouseEvent", {
                type, ...point, button: "left", clickCount: 1
            }, this.hostSession);
        }
        await this.#waitForActivation(id, session);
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

    async #waitForActivation(id, session) {
        await this.until("trusted click on " + id, () =>
            this.evaluate(`window.passkeyFixture.clicks.at(-1)?.id === ${JSON.stringify(id)}
                && window.passkeyFixture.clicks.at(-1).trusted`, session));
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
            authenticatorId: this.websiteAuthenticator ?? this.frame.authenticator, isBogusSignature, isBadUV
        }, this.website ? this.hostSession : this.frame.session);
    }

    async operations() {
        return this.evaluate("window.passkeyFixture.operations");
    }

    async status() {
        return this.evaluate("document.querySelector('#rehearsal-status')?.textContent.trim() ?? ''");
    }

    async messages() {
        return this.evaluate("window.bridgeMessages ?? []", this.bridgeSession);
    }

    async settle() {
        // Let the card and parent process queued messages and UI updates before inspecting side effects.
        await this.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
        await this.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))",
            this.bridgeSession);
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
        assert.equal(this.#loggedRawError, false, "browser log contained a raw error");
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

async function register(card, { keyboard = false, enclosingOrigin = chatOrigin } = {}) {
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
    checkClientContext(creation.clientData, enclosingOrigin);
    assert.equal(creation.clientData.challenge, creation.challenge);
    assert.ok(creation.algorithms.includes(-7), "ES256 must be offered");
    assert.ok(creation.credentialId);
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage("Passkey creation");
    return creation;
}

function checkClientContext(clientData, enclosingOrigin) {
    assert.equal(clientData.origin, cardOrigin);
    if (enclosingOrigin === cardOrigin) {
        assert.equal(clientData.crossOrigin ?? false, false);
        assert.equal(Object.hasOwn(clientData, "topOrigin"), false);
    } else {
        assert.equal(clientData.crossOrigin, true);
        assert.equal(clientData.topOrigin, enclosingOrigin);
    }
}

function checkAssertion(assertion, creation, { includesUV = true, enclosingOrigin = chatOrigin } = {}) {
    assert.equal(assertion.method, "get");
    assert.equal(assertion.native, "response");
    assert.deepEqual(assertion.credentialIds, [creation.credentialId]);
    assert.equal(assertion.credentialId, creation.credentialId);
    assert.equal(assertion.userVerification, "required");
    assert.equal(assertion.clientData.type, "webauthn.get");
    checkClientContext(assertion.clientData, enclosingOrigin);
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
    await checkFallbackLink(card);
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
    assert.match(await card.status(), /signature|invalid|could(?: not|n[’']t) verify|could(?: not|n[’']t) check/i);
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

async function checkVerificationContextRefusal(card, button, change, omitted = []) {
    const countBefore = (await card.operations()).length;
    await card.evaluate(`window.passkeyFixture.overrideVerificationContext(
        ${JSON.stringify(change)}, ${JSON.stringify(omitted)})`);
    await card.click(button);
    await card.until("assertion with mismatched frame details returned", async () =>
        (await card.operations())[countBefore]?.returned);
    await card.settle();
    const status = await card.status();
    assert.match(status, /frame|origin|enclos/i);
    assert.match(status, /match|differ|unexpected|verif|wrong|invalid/i);
    const operations = await card.operations();
    assert.equal(operations.length, countBefore + 1, "the fixture made one request per press");
    const attempt = operations[countBefore];
    assert.equal(attempt.native, "response");
    assert.equal(attempt.clientData.origin, cardOrigin, "the unmodified assertion came from the card");
    for (const [field, value] of Object.entries(change)) {
        assert.equal(attempt.returnedClientData[field], value);
    }
    for (const field of omitted) assert.equal(Object.hasOwn(attempt.returnedClientData, field), false);
    assert.notEqual(status, approved);
    assert.equal(await canUseControl(card, button), false, "a frame mismatch must end the test");
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Frame mismatch refusal");
    await card.assertPassiveBridge();
}

async function checkSameOriginNativeApproval(card, policyInspection) {
    await card.load({ host: cardOrigin, policyInspection });
    assert.deepEqual(await card.evaluate(`({
        framed: window.top !== window,
        top: window.top.location.origin,
        ancestors: Array.from(location.ancestorOrigins),
        enclosing: document.getElementById("parentSite").innerText.trim()
    })`), { framed: true, top: cardOrigin, ancestors: [cardOrigin], enclosing: "Same as card address" });
    assert.equal(await canSeeControl(card, "reveal-site"), false);
    await checkFictionalReview(card);
    await checkFallbackLink(card);
    assert.deepEqual(await card.operations(), [], "opening a same-origin frame must stay passive");
    const creation = await register(card, { enclosingOrigin: cardOrigin });
    await card.click("approve-test");
    await card.until("same-origin native approval", async () => await card.status() === approved);
    const operations = await card.operations();
    assert.equal(operations.length, 2);
    checkAssertion(operations[1], creation, { enclosingOrigin: cardOrigin });
    await card.assertNoDecisionMessage("Verified approval in a same-origin frame");
    await card.assertPassiveBridge();
    console.log(policyInspection
        ? "PASS boolean-only policy inspection allows genuine same-origin WebAuthn"
        : "PASS same-origin iframe uses genuine same-origin WebAuthn");
}

async function pendingResponse(card, index) {
    const operation = await card.until("native response held outside the card", async () => {
        const response = (await card.operations())[index];
        return response?.native === "response" && response;
    });
    assert.equal(operation.returned, undefined, "the fixture must hold delivery to the card");
    return operation;
}

async function visibleStatusSize(card) {
    return card.evaluate(`(() => {
        const status = document.querySelector("#rehearsal-status");
        const { width, height } = status.getBoundingClientRect();
        return { width, height, visible: status.checkVisibility({ visibilityProperty: true }) };
    })()`);
}

async function checkPendingControls(card) {
    assert.match(await card.evaluate("document.body.innerText"), /(?:one|1) minute|60 seconds/i);
    await checkControl(card, "end-test", "End test");
    assert.equal(await canUseControl(card, "end-test"), true, "a pending operation can be ended");
    await checkFallbackLink(card);
}

async function checkPendingProgress(card, phase, previousSize) {
    const status = await card.status();
    assert.match(status, /wait|pending|respond|prompt|follow|open|complet/i);
    assert.match(status, phase);
    await checkPendingControls(card);
    assert.deepEqual(await visibleStatusSize(card), previousSize, "progress changed the status size");
    await card.assertNoDecisionMessage("Pending credential");
    return status;
}

async function checkNativeApprovalWithoutInspection(card, host, { optOut = false, checkProgress = false } = {}) {
    await card.load({ host, policyInspection: "unavailable", frameWidth: checkProgress ? 390 : undefined });
    await checkUnknownVerificationPermission(card, { create: true, get: true });
    await checkFictionalReview(card);
    await checkFallbackLink(card);
    assert.equal(await canUseControl(card, "register-test"), true);
    if (optOut) {
        for (const id of ["verify-website", "website-details"]) assert.equal(await canUseControl(card, id), false);
    }
    await card.evaluate(`document.getElementById("register-test").click();
        document.getElementById("approve-test")?.click()`);
    await card.settle();
    assert.deepEqual(await card.operations(), [], "loading and scripted clicks must stay passive");

    const idleSize = checkProgress ? await visibleStatusSize(card) : undefined;
    if (checkProgress) {
        assert.ok(idleSize.visible && idleSize.height > 0, "the idle card reserves a visible status area");
        await card.evaluate('window.passkeyFixture.hold("create")');
        await card.click("register-test");
        await pendingResponse(card, 0);
        await checkPendingProgress(card, /creat|regist|new|save|passkey/i, idleSize);
        assert.equal(await canUseControl(card, "approve-test"), false, "pending creation cannot approve");
        await card.evaluate("window.passkeyFixture.release()");
    } else {
        await card.click("register-test");
    }
    await card.until("native registration enables approval", () => canUseControl(card, "approve-test"));
    const [creation] = await card.operations();
    assert.equal(creation.native, "response");
    assert.equal(creation.rp, new URL(cardOrigin).hostname);
    assert.equal(creation.clientData.challenge, creation.challenge);
    assert.deepEqual(creation.hints, ["client-device"]);
    assert.equal(creation.authenticatorAttachment, undefined, "a device hint cannot force attachment");
    checkClientContext(creation.clientData, host);

    if (checkProgress) {
        assert.deepEqual(await visibleStatusSize(card), idleSize);
        // Delay actual signature verification to observe checking separately from the device prompt.
        await card.evaluate(`(() => {
            const fixture = window.passkeyFixture;
            const verify = crypto.subtle.verify.bind(crypto.subtle);
            crypto.subtle.verify = async (...args) => {
                await new Promise(resolve => { fixture.resumeSignatureCheck = resolve; });
                return verify(...args);
            };
            fixture.hold();
        })()`);
    }
    await card.click("approve-test");
    if (checkProgress) {
        await pendingResponse(card, 1);
        const waiting = await checkPendingProgress(card, /approv|verify|verif|assertion|confirm|response/i, idleSize);
        await card.evaluate("window.passkeyFixture.release()");
        await card.until("returned signature being checked", () =>
            card.evaluate("typeof window.passkeyFixture.resumeSignatureCheck === 'function'"));
        const checking = await card.status();
        assert.match(checking, /check|validat|verif/i);
        assert.notEqual(checking, waiting, "status stayed on the device prompt after the response arrived");
        assert.notEqual(checking, approved, "approval preceded local verification");
        assert.deepEqual(await visibleStatusSize(card), idleSize);
        await checkPendingControls(card);
        await card.assertNoDecisionMessage("Local verification");
        await card.evaluate("window.passkeyFixture.resumeSignatureCheck()");
    }
    await card.until("native approval without policy inspection", async () => await card.status() === approved);
    const operations = await card.operations();
    assert.equal(operations.length, 2, "each trusted press performs one operation");
    checkAssertion(operations[1], creation, { enclosingOrigin: host });
    assert.equal(operations[1].hints, undefined, "the creation hint must not carry into verification");
    if (checkProgress) assert.deepEqual(await visibleStatusSize(card), idleSize);
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Local approval");
    await card.assertPassiveBridge();
    console.log(`PASS ${host} supports native test approval without either policy inspection API`);
}

async function checkNativeCreationDeniedWithoutInspection(card) {
    await card.load({ host: skybridgeOrigin, allowCreate: false, policyInspection: "unavailable" });
    await checkUnknownVerificationPermission(card, { create: false, get: true });
    assert.equal(await canUseControl(card, "register-test"), true);
    await card.click("register-test");
    await card.until("native registration refused by the browser", async () => (await card.operations())[0]?.returned);
    await card.settle();
    const operations = await card.operations();
    assert.equal(operations.length, 1, "real browser refusal must not retry");
    assert.equal(operations[0].method, "create");
    assert.match(operations[0].native, /^(?:NotAllowedError|SecurityError)$/);
    assert.match(await card.status(), /browser|security|site|restrict|refus/i);
    assert.doesNotMatch(await card.status(), /NotAllowedError|SecurityError/);
    assert.equal(await canUseControl(card, "approve-test"), false);
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Real registration refusal");
    await card.assertPassiveBridge();
    console.log("PASS hidden inspection leaves cross-origin browser enforcement intact");
}

async function checkSameOriginFrameMismatches(card) {
    for (const { change, omitted } of [
        { change: { topOrigin: cardOrigin } },
        { change: { origin: otherHost } },
        { change: {}, omitted: ["origin"] }
    ]) {
        await card.load({ host: cardOrigin });
        await register(card, { enclosingOrigin: cardOrigin });
        await checkVerificationContextRefusal(card, "approve-test", change, omitted);
    }
    console.log("PASS a top-origin claim or wrong or missing card origin ends a same-origin rehearsal");
}

async function checkTopLevelCardIsPassive(card) {
    await card.load({ topLevelCard: true });
    assert.equal(await card.evaluate("window === window.top && location.ancestorOrigins.length === 0"), true);
    await checkFallbackLink(card);
    for (const id of ["register-test", "approve-test", "website-details", "verify-website"]) {
        assert.equal(await canUseControl(card, id), false, id + " is usable in a top-level card");
    }
    await card.settle();
    assert.deepEqual(await card.operations(), [], "top-level card requested credentials");
    assert.notEqual(await card.status(), approved);
    console.log("PASS opening the card as a top-level document offers only the browser fallback");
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
    const ended = await card.until("ended status", async () => {
        const status = await card.status();
        return /test (?:has )?ended|ended the test/i.test(status) && status;
    });
    assert.equal((await card.operations())[1].aborted, true, "End test must abort the pending operation");
    await card.assertNoDecisionMessage("End test");
    await card.evaluate("window.passkeyFixture.release()");
    await card.until("stale assertion returned", () =>
        card.evaluate("window.passkeyFixture.operations[1]?.returned"));
    await card.settle();
    assert.equal(await card.status(), ended, "late result overwrote the ended status");
    assert.equal((await card.operations()).length, 2, "late completion must not retry");
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Late assertion");
    await card.assertPassiveBridge();
    console.log("PASS End test deactivates a pending approval, including a valid late assertion");
}

async function checkOperationDeadline(card, button) {
    const usesWebsiteKey = button === "verify-website";
    await card.load({ controlledTimers: true, websiteKeyAge: usesWebsiteKey ? 260_000 : 0 });
    if (button === "approve-test") await register(card);
    if (usesWebsiteKey) {
        // The aged ticket will expire before either deadline based on time in the card.
        await pasteWebsiteDetails(card, card.ticket);
    }
    const index = (await card.operations()).length;
    const creating = button === "register-test";
    const method = creating ? "create" : "get";
    await card.evaluate(`window.passkeyFixture.hold(${JSON.stringify(method)})`);
    await card.click(button);
    await pendingResponse(card, index);
    const pending = await card.status();
    const beforeDeadline = usesWebsiteKey ? 30_000 : 59_999;
    await card.evaluate(`window.passkeyFixture.advanceTimers(${beforeDeadline})`);
    assert.equal((await card.operations())[index].aborted, undefined, "the operation ended before its deadline");
    assert.equal(await canUseControl(card, "end-test"), true);
    assert.notEqual(await card.status(), approved);

    if (button === "approve-test") {
        // Release with wall and monotonic clocks at the deadline while the timeout callback is still queued.
        await card.evaluate("window.passkeyFixture.advanceClock(1); window.passkeyFixture.release()");
    } else {
        const untilDeadline = creating ? 1 : 11_000;
        await card.evaluate(`window.passkeyFixture.advanceTimers(${untilDeadline})`);
    }
    const terminal = await card.until("visible timeout or expiry", async () => {
        const status = await card.status();
        return status !== pending && /tim(?:e|ed)[ -]?out|time limit|expir|took too long|ran out of time/i.test(status) && status;
    });
    const stage = creating ? /creat|regist|sav/i : /verif|approv|assertion/i;
    assert.match(terminal, stage, "the timeout identifies the interrupted stage");
    assert.match(terminal, /new (?:compatibility )?card|fresh (?:compatibility )?card/i,
        "the timeout tells the holder to open a new card");
    assert.equal((await card.operations())[index].aborted, true, "expiry must abort the operation");
    for (const id of ["register-test", "approve-test", "verify-website"]) {
        assert.equal(await canUseControl(card, id), false, id + " remains available after expiry");
    }
    await checkFallbackLink(card);
    await card.evaluate("window.passkeyFixture.release()");
    await card.until("stale native result delivered", async () => (await card.operations())[index]?.returned);
    await card.evaluate("window.passkeyFixture.advanceTimers(61_000)");
    await card.settle();
    assert.equal(await card.status(), terminal, "stale completion overwrote terminal status");
    assert.equal((await card.operations()).length, index + 1, "expiry or stale completion retried the operation");
    await card.assertNoDecisionMessage("Operation deadline");
    await card.assertPassiveBridge();
    console.log("PASS deadline aborts " + button + " and rejects the late native response");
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
    await card.until("expired status", async () => /expir|time limit/i.test(await card.status()));
    assert.equal((await card.operations()).length, 1, "expired review requested a new credential operation");
    await card.assertNoDecisionMessage("Expired-review refusal");
    await card.assertPassiveBridge();
    console.log("PASS five-minute expiry refuses approval before a credential request");
}

async function unavailableReviewStaysPassive(card, options, label, reason) {
    await card.load(options);
    await checkFallbackLink(card);
    if (reason) {
        assert.match(await card.evaluate("document.querySelector('#result')?.innerText ?? ''"), reason);
    }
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
    assert.equal(await canUseControl(card, "verify-website"), false);
    assert.equal(await canUseControl(card, "website-details"), false);
    await card.evaluate(`document.getElementById("register-test")?.click();
        document.getElementById("approve-test")?.click();
        document.getElementById("verify-website")?.click()`);
    await card.settle();
    assert.deepEqual(await card.operations(), [], label + " requested credentials");
    assert.notEqual(await card.status(), approved);
    await card.assertNoDecisionMessage(label);
    await card.assertPassiveBridge();
    console.log("PASS " + label + " stays passive");
}

async function checkSiteDiagnostic(card, {
    label, host, category, showsOrigin = false, hidesPolicy = false, opaqueHost = false, omitted = []
}) {
    await unavailableReviewStaysPassive(card, {
        host, opaqueHost, policyInspection: hidesPolicy ? "unavailable" : undefined
    }, label, opaqueHost ? /visible web address|enclosing site/i : unverifiedHost);

    const display = await card.evaluate(`(() => {
        const row = document.querySelector("#parentSite")?.closest("dd");
        const policy = document.permissionsPolicy ?? document.featurePolicy;
        return {
            label: row?.previousElementSibling?.innerText.trim(),
            value: row?.getClientRects().length ? row.innerText.trim() : "",
            text: document.body.innerText,
            ancestors: Array.from(location.ancestorOrigins ?? []),
            permission: policy ? {
                get: policy.allowsFeature("publickey-credentials-get"),
                create: policy.allowsFeature("publickey-credentials-create")
            } : null,
            nativePermission: window.passkeyFixture.nativePolicy ?? null
        };
    })()`);
    assert.equal(display.label, "Enclosing site", label);
    assert.deepEqual(display.ancestors, [opaqueHost ? "null" : host], label);
    assert.deepEqual(display.permission, hidesPolicy ? null : { get: true, create: true }, label);
    if (hidesPolicy) {
        assert.deepEqual(display.nativePermission, { get: true, create: true }, label);
    }
    if (!opaqueHost) assert.match(display.value, /\bUnexpected\b/, label);
    const displayedUrls = display.value.match(/https?:\/\/[^\s()<>"“”]+/g) ?? [];
    assert.deepEqual(displayedUrls.map(url => url.replace(/\.$/, "")), showsOrigin ? [host] : [], label);
    if (category) assert.match(display.value, category, label + " did not explain the enclosing site");
    assert.equal(await canSeeControl(card, "reveal-site"), !showsOrigin && !opaqueHost, label);

    const bridge = JSON.stringify(await card.messages());
    assert.ok(!bridge.includes(host), label + " sent its origin to the host bridge");
    for (const marker of ["/passkey-fixture.html", ...omitted]) {
        assert.ok(!display.text.includes(marker), label + " displayed a private address detail");
        assert.ok(!bridge.includes(marker), label + " sent an address detail to the host bridge");
    }
}

async function checkRevealState(card, origin, revealed) {
    const label = revealed ? "Hide enclosing site" : "Reveal enclosing site";
    await checkControl(card, "reveal-site", label);
    const { nativeButton, expanded, text, visible, interactive, markup } = await card.evaluate(`(() => {
        const button = document.getElementById("reveal-site");
        const region = document.getElementById("enclosing-origin");
        const interactive = "a, button, input, select, textarea, [contenteditable], [role=link], [role=button]";
        return {
            nativeButton: button instanceof HTMLButtonElement && !button.disabled,
            expanded: button.getAttribute("aria-expanded"),
            text: region.textContent,
            visible: Boolean(region.getClientRects().length && getComputedStyle(region).visibility === "visible"),
            interactive: Boolean(region.closest(interactive) || region.querySelector(interactive)),
            markup: document.documentElement.outerHTML
        };
    })()`);
    assert.equal(nativeButton, true);
    assert.equal(expanded, String(revealed));
    assert.equal(text, revealed ? origin : "");
    if (revealed) {
        assert.equal(visible, true, "the revealed origin must be displayed");
        assert.equal(interactive, false, "the origin must be plain text");
    } else {
        assert.ok(!markup.includes(new URL(origin).hostname), "the hidden origin is present in the DOM");
    }
    const { nodes } = await card.devtools.send("Accessibility.getFullAXTree", {}, card.frame.session);
    assert.ok(nodes.some(node => node.role?.value === "button" && node.name?.value === label),
        "the toggle must have its current accessible name");
    const accessibleText = nodes.flatMap(node => [node.name?.value, node.description?.value, node.value?.value])
        .filter(value => typeof value === "string").join("\n");
    assert.equal(accessibleText.includes(new URL(origin).hostname), revealed,
        "the accessibility tree must reflect the current privacy state");
}

async function enclosingSiteLayout(card) {
    return card.evaluate(`({
        viewportWidth: innerWidth,
        documentWidth: document.documentElement.scrollWidth,
        documentHeight: document.documentElement.scrollHeight,
        bodyHeight: document.body.scrollHeight
    })`);
}

async function checkRevealLifecycle(card, host) {
    await card.click("reveal-site");
    await checkRevealState(card, host, true);
    // The offline fixture drives the browser lifecycle notifications deterministically.
    await card.evaluate(`(() => {
        Object.defineProperty(document, "hidden", { configurable: true, value: true });
        Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
        document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
    })()`);
    await checkRevealState(card, host, false);
    await card.evaluate(`(() => {
        delete document.hidden;
        delete document.visibilityState;
        document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
    })()`);
    await checkRevealState(card, host, false);

    await card.click("reveal-site");
    await checkRevealState(card, host, true);
    await card.evaluate('window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }))');
    await checkRevealState(card, host, false);
}

async function checkLocalEnclosingSiteReveal(card, { policyInspection, frameWidth } = {}) {
    const longHost = ["north".repeat(11), "archive".repeat(7), "preview".repeat(7), "invalid"].join(".");
    const host = frameWidth ? "https://" + longHost + ":18443" : otherHost;
    await unavailableReviewStaysPassive(card, { host, policyInspection, frameWidth },
        "Unexpected enclosing site before reveal", unverifiedHost);
    assert.deepEqual(await card.evaluate("Array.from(location.ancestorOrigins)"), [host]);
    await checkRevealState(card, host, false);

    const initialMessages = await card.messages();
    const initialLayout = await enclosingSiteLayout(card);
    if (frameWidth) assert.equal(initialLayout.viewportWidth, frameWidth);
    assert.ok(initialLayout.documentWidth <= initialLayout.viewportWidth, "fixture starts without horizontal overflow");

    await card.evaluate("document.getElementById('reveal-site').click()");
    assert.deepEqual(await card.evaluate("window.passkeyFixture.clicks.at(-1)"),
        { id: "reveal-site", trusted: false });
    await checkRevealState(card, host, false);

    const suppliedHost = "https://site-in-host-message.invalid/synthetic-path?value=opaque";
    await card.evaluate(`window.sendToCard({
        jsonrpc: "2.0", method: "ui/notifications/host-context-changed",
        params: { origin: ${JSON.stringify(suppliedHost)}, url: ${JSON.stringify(suppliedHost)} }
    })`, card.hostSession);
    await card.activateByKeyboard("reveal-site");
    await checkRevealState(card, host, true);
    assert.equal(await card.evaluate(`document.documentElement.outerHTML.includes(
        ${JSON.stringify(new URL(suppliedHost).hostname)})`), false, "host message supplied the address");
    assert.equal(await card.evaluate("document.activeElement?.id"), "reveal-site");
    assert.match(await card.evaluate("document.querySelector('#parentSite').innerText"), /\bUnexpected\b/);
    for (const id of ["register-test", "approve-test", "website-details", "verify-website"]) {
        assert.equal(await canUseControl(card, id), false, "revealing an origin exposed " + id);
    }
    assert.deepEqual(await card.operations(), []);
    await checkFallbackLink(card);
    await card.settle();
    assert.deepEqual(await card.messages(), initialMessages, "revealing the origin sent a host message");
    assert.deepEqual(await enclosingSiteLayout(card), initialLayout, "revealing the origin changed outer layout");

    await card.evaluate("document.getElementById('reveal-site').click()");
    await checkRevealState(card, host, true);
    await card.activateByKeyboard("reveal-site");
    await checkRevealState(card, host, false);
    assert.equal(await card.evaluate("document.activeElement?.id"), "reveal-site");
    if (frameWidth) await checkRevealLifecycle(card, host);
    await card.settle();
    assert.deepEqual(await card.messages(), initialMessages, "hiding the origin sent a host message");
    assert.deepEqual(await enclosingSiteLayout(card), initialLayout, "hiding the origin changed outer layout");
    await card.assertPassiveBridge();
    console.log("PASS keyboard reveal and hide stay local with no layout or host message changes");
}

async function checkNestedEnclosingSiteReveal(card, intermediateOrigin = chatOrigin) {
    await unavailableReviewStaysPassive(card, { host: otherHost, intermediateOrigin },
        "Unexpected outer site with a trusted intermediate frame", unverifiedHost);
    assert.equal(await card.evaluate("location.origin", card.hostSession), otherHost);
    assert.equal(await card.evaluate("location.origin", card.bridgeSession), intermediateOrigin);
    const environment = await card.evaluate(`(() => {
        const policy = document.permissionsPolicy ?? document.featurePolicy;
        return {
            ancestors: Array.from(location.ancestorOrigins),
            create: policy?.allowsFeature("publickey-credentials-create"),
            get: policy?.allowsFeature("publickey-credentials-get")
        };
    })()`);
    assert.deepEqual(environment, { ancestors: [intermediateOrigin, otherHost], create: true, get: true },
        "Chromium must report the immediate ancestor first and affirm both permissions");
    await checkRevealState(card, otherHost, false);
    await card.click("reveal-site");
    await checkRevealState(card, otherHost, true);
    assert.match(await card.evaluate("document.querySelector('#parentSite').innerText"), /\bUnexpected\b/);
    for (const id of ["register-test", "approve-test", "website-details", "verify-website"]) {
        assert.equal(await canUseControl(card, id), false, "revealing the outer origin exposed " + id);
    }
    assert.deepEqual(await card.operations(), []);
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Revealing the outer origin");
    await card.assertPassiveBridge();
    console.log("PASS the wrong outer site disables both passkey paths despite the supported immediate ancestor");
}

async function checkMixedDesktopAncestors(card) {
    await unavailableReviewStaysPassive(card, { host: cardOrigin, intermediateOrigin: otherHost },
        "Same-origin outer site with a foreign intermediate frame");
    const environment = await card.evaluate(`(() => {
        const policy = document.permissionsPolicy ?? document.featurePolicy;
        return {
            top: window.top.location.origin,
            ancestors: Array.from(location.ancestorOrigins),
            create: policy?.allowsFeature("publickey-credentials-create"),
            get: policy?.allowsFeature("publickey-credentials-get")
        };
    })()`);
    assert.deepEqual(environment, { top: cardOrigin, ancestors: [otherHost, cardOrigin], create: true, get: true },
        "the fixture has a readable same-origin top and a foreign intermediate despite affirmative policy");
    assert.doesNotMatch(await card.evaluate('document.getElementById("parentSite").innerText'),
        /Same as card address/i);
}

async function checkEnclosingSiteDiagnostics(card) {
    for (const hostname of ["openai.com", "www.openai.com", "chat.openai.com", "www.chatgpt.com", "platform.openai.com"]) {
        await checkSiteDiagnostic(card, {
            label: "Recognized public site " + hostname,
            host: "https://" + hostname,
            showsOrigin: true,
            hidesPolicy: hostname === "www.chatgpt.com"
        });
    }

    const otherHttps = /\bHTTPS\b|secure (?:web ?site|address|origin)/i;
    for (const site of [
        { label: "Unfamiliar HTTPS site", host: otherHost, category: otherHttps,
            omitted: ["fixture.invalid"] },
        { label: "Private network address", host: "https://192.168.165.27", category: /local|private|\bIP\b/i,
            omitted: ["192.168.165.27"] },
        { label: "Hostile ChatGPT suffix", host: "https://chatgpt.com.ponsonby-fixture.invalid",
            category: otherHttps, omitted: ["chatgpt.com.ponsonby-fixture.invalid", "ponsonby-fixture.invalid"] },
        { label: "Nondefault OpenAI port", host: "https://www.openai.com:18443",
            category: /port|HTTPS|openai\.com/i, omitted: ["www.openai.com", "18443"], hidesPolicy: true },
        { label: "ChatGPT subdomain", host: "https://internal-example.chatgpt.com",
            category: /chatgpt(?:\.com)?/i, omitted: ["internal-example"] },
        { label: "Skybridge lookalike", host: "https://skybridge.oaistatic.com.fixture.invalid",
            category: otherHttps, omitted: ["skybridge.oaistatic.com.fixture.invalid"] },
        { label: "Opaque embedding host", host: otherHost, opaqueHost: true,
            category: /opaque|unavailable|hidden|unknown|not (?:available|reported|visible)/i,
            omitted: ["fixture.invalid"] }
    ]) {
        await checkSiteDiagnostic(card, site);
    }
}

async function checkFallbackLink(card) {
    const link = await card.evaluate(`(() => {
        const element = document.querySelector("#standalone");
        return {
            visible: element instanceof HTMLAnchorElement && element.getClientRects().length > 0
                && getComputedStyle(element).visibility === "visible",
            href: element?.href,
            tabbable: element?.tabIndex >= 0
        };
    })()`);
    assert.deepEqual(link, { visible: true, href: standaloneUrl, tabbable: true });
}

async function canUseControl(card, id) {
    return (await canSeeControl(card, id)) && card.evaluate(`(() => {
        const control = document.getElementById(${JSON.stringify(id)});
        return !control.disabled && !control.readOnly && control.getAttribute("aria-disabled") !== "true";
    })()`);
}

async function pasteWebsiteDetails(card, ticket, { mayDiscard = false, replace = false } = {}) {
    let fieldState;
    try {
        await card.until("visible editable website details", async () => {
            fieldState = await card.evaluate(`(() => {
                const field = document.querySelector("#website-details");
                const control = document.querySelector("#verify-website");
                const visibility = node => node ? getComputedStyle(node).visibility : null;
                return {
                    isTextarea: field instanceof HTMLTextAreaElement,
                    hasLayout: Boolean(field?.getClientRects().length),
                    visible: visibility(field) === "visible",
                    disabled: field?.disabled ?? null,
                    readOnly: field?.readOnly ?? null,
                    verificationHasLayout: Boolean(control?.getClientRects().length),
                    verificationDisabled: control?.disabled ?? null
                };
            })()`);
            return fieldState.isTextarea && fieldState.hasLayout && fieldState.visible
                && !fieldState.disabled && !fieldState.readOnly;
        });
    } catch (error) {
        const capabilityState = await card.evaluate(`(() => {
            const result = document.querySelector("#result")?.innerText ?? "";
            const policy = document.permissionsPolicy ?? document.featurePolicy;
            return {
                ready: /frame permits a verification request/i.test(result),
                registrationOnly: /(?:register|registration|create)[^.!?]{0,40}(?:passkey|allowed)/i.test(result),
                denied: /block|denied/i.test(result),
                unknown: /doesn.t tell|unknown/i.test(result),
                scopeMismatch: /doesn.t match|enclosing site|web address/i.test(result),
                relatedOrigin: /related origin|related site|issuer/i.test(result),
                secure: isSecureContext,
                hasAPI: typeof PublicKeyCredential === "function",
                canGet: policy?.allowsFeature("publickey-credentials-get") ?? null,
                canCreate: policy?.allowsFeature("publickey-credentials-create") ?? null,
                documentFocused: document.hasFocus()
            };
        })()`);
        throw new Error("Card has no editable textarea for manual transfer "
            + JSON.stringify({ fieldState, capabilityState }), { cause: error });
    }
    await card.click("website-details");
    assert.equal(await card.evaluate("document.activeElement?.id"), "website-details",
        "trusted click focused the website details textarea");
    if (replace) {
        await card.evaluate("document.querySelector('#website-details').select()");
    } else {
        assert.ok(await card.evaluate("document.querySelector('#website-details').value === ''"),
            "the website details textarea starts empty");
    }
    const priorEdits = await card.evaluate("window.passkeyFixture.websiteEdits");
    await card.devtools.send("Input.insertText", { text: ticket }, card.hostSession);
    assert.equal(await card.evaluate("window.passkeyFixture.websiteEdits"), priorEdits + 1,
        "the focused textarea received a trusted input event");
    if (!mayDiscard) {
        assert.ok(await card.evaluate("document.querySelector('#website-details').value === "
            + JSON.stringify(ticket)), "the browser entered the supplied details");
    }
    await card.settle();
    assert.deepEqual(await card.operations(), [], "pasting requested an assertion");
}

async function checkUnknownVerificationPermission(card, nativePolicy) {
    assert.deepEqual(await card.evaluate(`({
        noPolicyInterface: document.permissionsPolicy === undefined && document.featurePolicy === undefined,
        nativePolicy: window.passkeyFixture.nativePolicy
    })`), { noPolicyInterface: true, nativePolicy });
    const report = await card.evaluate(`({
        text: document.body.innerText,
        explanation: document.querySelector("#result")?.innerText ?? ""
    })`);
    assert.match(report.text, /Passkey verification\s*[:–—-]?\s*Unknown\b/i);
    assert.match(report.text, /Passkey (?:creation|registration)\s*[:–—-]?\s*Unknown\b/i);
    assert.doesNotMatch(report.explanation, /frame permits a verification request/i);
    assert.match(report.explanation, /(?:can(?:not|[’']t)|does(?: not|n[’']t)|unable|unknown|unavailable)/i);
    assert.match(report.explanation, /passkey|verif|permission/i);
    assert.match(report.text, /(?:browser|device)[^.!?]{0,100}(?:may|might|can)[^.!?]{0,50}(?:refus|declin|block|den(?:y|ied))/i);
    assert.equal(await canUseControl(card, "approve-test"), false);
}

async function checkRelatedOriginAssertion(card, listed, { hidesPolicy = false, host = chatOrigin } = {}) {
    await card.load({ host, allowCreate: hidesPolicy, policyInspection: hidesPolicy ? "unavailable" : undefined });
    await checkFallbackLink(card);
    if (hidesPolicy) {
        await checkUnknownVerificationPermission(card, { create: true, get: true });
    } else {
        const policy = await card.evaluate(`(() => {
            const policy = document.permissionsPolicy ?? document.featurePolicy;
            return {
                create: policy?.allowsFeature("publickey-credentials-create"),
                get: policy?.allowsFeature("publickey-credentials-get")
            };
        })()`);
        assert.deepEqual(policy, { create: false, get: true });
        assert.equal(await canUseControl(card, "register-test"), false, "registration lacks delegation");
    }
    if (host === skybridgeOrigin) {
        const instructions = await card.evaluate("document.body.innerText");
        assert.match(instructions, /copy[\s\S]{0,140}before[\s\S]{0,55}approv|before[\s\S]{0,55}approv[\s\S]{0,140}copy/i,
            "website transfer instructions tell the holder to copy details before website approval");
        assert.match(instructions, /\bpaste\b/i);
    }
    assert.deepEqual(await card.operations(), [], "loading the card starts no ceremony");
    const originRows = await card.evaluate(`(() => {
        const visible = element => Boolean(element?.getClientRects().length)
            && getComputedStyle(element).visibility === "visible";
        return ["address", "parentSite"].map(id => {
            const field = document.getElementById(id);
            const definition = field?.closest("dd");
            const term = definition?.previousElementSibling;
            if (term?.localName !== "dt" || !visible(term) || !visible(definition) || !visible(field)) {
                return null;
            }
            return [term.innerText.trim(), definition.innerText.trim()];
        });
    })()`);
    assert.deepEqual(originRows, [
        ["Card address", cardOrigin],
        ["Enclosing site", host === cardOrigin ? "Same as card address" : host]
    ], "the visible origin rows show the exact card and enclosing origins");
    assert.equal(await card.evaluate(`(() => {
        const verify = document.querySelector("#verify-website");
        const fallback = document.querySelector("#standalone");
        return Boolean(verify && fallback
            && verify.compareDocumentPosition(fallback) & Node.DOCUMENT_POSITION_FOLLOWING);
    })()`), true, "test controls precede the fallback link");
    await pasteWebsiteDetails(card, card.ticket);
    await card.evaluate("document.querySelector('#verify-website').click()");
    await card.settle();
    assert.deepEqual(await card.operations(), [], "scripted verification started an assertion");
    assert.notEqual(await card.status(), approved);

    if (listed) await card.overrideAssertion({ isBogusSignature: true });
    await card.click("verify-website");
    await card.until("returned website assertion", async () => (await card.operations())[0]?.returned);
    const [first, ...unexpected] = await card.operations();
    assert.deepEqual(unexpected, []);
    assert.equal(first.method, "get");
    assert.equal(first.rp, new URL(issuer).hostname);
    assert.deepEqual(first.credentialIds, [card.websiteCreation.credentialId]);
    await card.until("visible verification refusal", async () =>
        Boolean(await card.status()) && canUseControl(card, "verify-website"));
    assert.notEqual(await card.status(), approved, "the refused assertion approved the fictional message");
    if (hidesPolicy) await card.assertNoDecisionMessage("Refused verification under unknown permission");
    await card.assertPassiveBridge();

    if (!listed) {
        assert.equal(first.native, "SecurityError", "Chromium rejected the unlisted related origin");
        console.log("PASS browser rejects the actual card when the issuer list omits its address");
        return;
    }

    checkAssertion(first, card.websiteCreation, { enclosingOrigin: host });
    await card.overrideAssertion();
    await card.click("verify-website");
    await card.until("verified website approval in the card", async () => await card.status() === approved);
    const operations = await card.operations();
    assert.equal(operations.length, 2);
    const verified = operations[1];
    assert.equal(verified.rp, new URL(issuer).hostname);
    checkAssertion(verified, card.websiteCreation, { enclosingOrigin: host });
    assert.notEqual(verified.challenge, first.challenge, "a retry uses a fresh challenge");
    if (hidesPolicy) await card.assertNoDecisionMessage("Verified fictional approval under unknown permission");
    await card.assertPassiveBridge();
    console.log(hidesPolicy
        ? `PASS ${host} under unknown inspection verifies the exact website credential and rejects a bad signature`
        : "PASS verification with the exact website-created credential, delegated get, blocked create and rejected bad signature");
}

async function expiredOrInvalidWebsiteDetails(card, expired, policyInspection) {
    await card.load({ allowCreate: false, policyInspection });
    await checkFallbackLink(card);
    const input = expired ? card.ticket : "invalid";
    await pasteWebsiteDetails(card, input);
    // Start from visible, usable controls so expiry is the reason for the refusal.
    await card.until("usable website verification control", () => canUseControl(card, "verify-website"));
    if (expired) await card.evaluate("window.passkeyFixture.expire()");
    await card.click("verify-website");
    await card.until("visible website details refusal", async () =>
        /expir|invalid|details|again/i.test(await card.status()));
    assert.notEqual(await card.status(), approved);
    assert.deepEqual(await card.operations(), [], "invalid website details requested credentials");
    await card.assertPassiveBridge();
    const permission = policyInspection ? "unknown" : "affirmative";
    console.log("PASS " + (expired ? "expired" : "malformed")
        + ` website details stay local and passive with ${permission} verification permission`);
}

async function idleWebsiteDetailsExpire(card, valid) {
    await card.load({ allowCreate: false, controlledTimers: true });
    await checkFallbackLink(card);
    const initialValue = valid ? card.ticket : "fictional-invalid-details-a720";

    if (valid) {
        // Give an already-issued ticket four minutes of age before pasting it.
        await card.evaluate("window.passkeyFixture.advanceTimers(240_000)");
    }
    await pasteWebsiteDetails(card, initialValue, { mayDiscard: !valid });
    if (valid) {
        await card.evaluate("window.passkeyFixture.advanceTimers(50_000)");
        assert.ok(await card.evaluate("document.querySelector('#website-details')?.value === "
            + JSON.stringify(initialValue)), "late-pasted valid details remain usable before the original deadline");
        await card.evaluate("window.passkeyFixture.advanceTimers(11_000)");
    } else {
        await card.evaluate("window.passkeyFixture.advanceTimers(301_000)");
    }

    await card.until("website details erased while idle", () => card.evaluate(`(() => {
        const field = document.querySelector("#website-details");
        return !field?.value && !document.body.innerText.includes(${JSON.stringify(initialValue)});
    })()`));
    assert.deepEqual(await card.operations(), [], "idle cleanup requested credentials");
    assert.notEqual(await card.status(), approved);
    assert.ok(await card.evaluate("window.passkeyFixture.clicks.every(click => click.id !== 'verify-website')"),
        "the test never presses Verify");
    await card.assertPassiveBridge();
    console.log("PASS " + (valid ? "late-pasted website details expire at the original deadline"
        : "malformed website details are discarded within five minutes") + " without a verification request");
}

async function checkWebsiteWithNoDelegation(card, host = chatOrigin) {
    await card.load({ host, allowCreate: false, allowGet: false });
    await checkFallbackLink(card);
    assert.match(await card.evaluate("document.querySelector('#result')?.innerText ?? ''"), /blocks passkey verification/i);
    assert.equal(await canUseControl(card, "verify-website"), false);
    await card.evaluate("document.querySelector('#verify-website')?.click()");
    await card.settle();
    assert.deepEqual(await card.operations(), [], "the website enrollment did not bypass denied delegation");
    await card.assertPassiveBridge();
    console.log(`PASS ${host} website credential cannot start an assertion without get delegation`);
}

async function checkSkybridgeFrameMismatches(card) {
    for (const { change, omitted } of [
        { change: { topOrigin: chatOrigin } },
        { change: {}, omitted: ["topOrigin"] },
        { change: { crossOrigin: false } },
        { change: { origin: issuer } },
        { change: {}, omitted: ["origin"] }
    ]) {
        await card.load({ host: skybridgeOrigin, policyInspection: "unavailable" });
        await pasteWebsiteDetails(card, card.ticket);
        await checkVerificationContextRefusal(card, "verify-website", change, omitted);
    }
    console.log("PASS Skybridge ends rehearsals with a wrong or missing top or card origin or a false cross-origin claim");
}

async function checkImmediateVerificationErrors(card) {
    const responses = new Set();
    for (const [name, meaning] of [
        ["NotAllowedError", /refus|declin|not allow|didn[’']t allow|did not complete|didn[’']t complete/i],
        ["AbortError", /interrupt|stop|abort/i],
        ["SecurityError", /security|site|origin|address|restrict/i]
    ]) {
        await card.load({ host: skybridgeOrigin, policyInspection: "unavailable" });
        await pasteWebsiteDetails(card, card.ticket);
        await card.evaluate(`window.passkeyFixture.refuseVerification(${JSON.stringify(name)},
            ${JSON.stringify(rawBrowserError)})`);
        const statusBefore = await card.status();
        await card.click("verify-website");
        await card.until("immediate " + name, async () => (await card.operations())[0]?.returned);
        await card.settle();
        const refusal = await card.status();
        assert.ok(refusal && refusal !== statusBefore, "the refusal must be visible");
        const [attempt, ...unexpected] = await card.operations();
        assert.deepEqual(unexpected, [], "a browser refusal must not retry verification automatically");
        assert.equal(attempt.native, name);
        assert.equal(attempt.returned, true);
        assert.equal(attempt.clientData, undefined);
        assert.notEqual(refusal, approved);
        assert.match(refusal, meaning);
        assert.ok(!refusal.includes(rawBrowserError) && !refusal.includes(name), "a raw error was rendered");
        assert.equal(await card.evaluate("document.body.innerText.includes(" + JSON.stringify(rawBrowserError) + ")"),
            false, "raw error detail leaked elsewhere on the card");
        assert.doesNotMatch(refusal, /you cancel|request cancel(?:l)?ed or blocked/i);
        await checkFallbackLink(card);
        await card.assertNoDecisionMessage("Immediate browser refusal");
        await card.assertPassiveBridge();
        responses.add(refusal);
    }
    assert.equal(responses.size, 3, "browser refusal, interruption and security error need distinct guidance");
    console.log("PASS immediate refusal, interruption and security errors have distinct local guidance and a fallback");
}

async function checkNativeRefusalWithUnknownPermission(card) {
    await card.load({ allowGet: false, policyInspection: "unavailable" });
    await checkUnknownVerificationPermission(card, { create: true, get: false });
    await pasteWebsiteDetails(card, card.ticket);
    const beforePress = await card.status();
    await card.click("verify-website");
    await card.until("browser refusal", async () => (await card.operations())[0]?.returned);

    const [attempt, ...extra] = await card.operations();
    assert.deepEqual(extra, []);
    assert.equal(attempt.method, "get");
    assert.equal(attempt.rp, new URL(issuer).hostname);
    assert.deepEqual(attempt.credentialIds, [card.websiteCreation.credentialId]);
    assert.match(attempt.native, /^(?:NotAllowedError|SecurityError)$/,
        "native browser policy must refuse the assertion");
    assert.equal(attempt.clientData, undefined);
    await card.settle();
    const refusal = await card.status();
    assert.ok(refusal.length > 0 && refusal !== beforePress, "the refusal must be visible");
    assert.notEqual(refusal, approved);
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Native browser refusal");
    await card.assertPassiveBridge();
    console.log("PASS real browser denial never verifies a test when policy inspection is unavailable");
}

async function checkReinspectionBeforeVerification(card) {
    await card.load({ policyInspection: "unavailable" });
    await pasteWebsiteDetails(card, card.ticket);
    await card.until("website verification can be requested", () => canUseControl(card, "verify-website"));
    // The previous absence of inspection must never outlive a newly observable denial.
    await card.evaluate(`window.addEventListener("click", event => {
        if (event.isTrusted && event.target.closest("#verify-website")) {
            window.passkeyFixture.setPolicyInspection("denied-without-list");
        }
    }, { capture: true, once: true })`);
    await card.click("verify-website");
    assert.equal(await card.evaluate('document.permissionsPolicy?.allowsFeature("publickey-credentials-get")'), false,
        "the fixture exposes the denial before the verification button handles the click");
    await card.settle();
    assert.deepEqual(await card.operations(), [], "verification ignored the newly reported denial");
    assert.notEqual(await card.status(), approved);
    await checkFallbackLink(card);
    await card.assertPassiveBridge();
    console.log("PASS an explicit denial observed at the trusted press stops verification");
}

async function checkInterruptedWebsitePreparation(card, interruption) {
    await card.load({ policyInspection: "unavailable", controlledTimers: interruption === "operation deadline" });
    await checkUnknownVerificationPermission(card, { create: true, get: true });
    await pasteWebsiteDetails(card, card.ticket);

    // Hold the real challenge digest after the trusted click and before WebAuthn.
    await card.evaluate(`(() => {
        const fixture = window.passkeyFixture;
        const digest = crypto.subtle.digest.bind(crypto.subtle);
        crypto.subtle.digest = async (...args) => {
            const result = await digest(...args);
            const click = fixture.clicks.at(-1);
            if (click?.id === "verify-website" && click.trusted && !fixture.resumePreparation) {
                await new Promise(resolve => { fixture.resumePreparation = resolve; });
            }
            return result;
        };
    })()`);
    await card.click("verify-website");
    await card.until("challenge preparation after the trusted Verify press", () =>
        card.evaluate("typeof window.passkeyFixture.resumePreparation === 'function'"));
    assert.deepEqual(await card.operations(), [], "WebAuthn ran before the prepared challenge returned");

    if (interruption === "denied") {
        assert.equal(await card.evaluate("document.permissionsPolicy === undefined"), true);
        await card.evaluate('window.passkeyFixture.setPolicyInspection("denied-without-list")');
        assert.equal(await card.evaluate('document.permissionsPolicy.allowsFeature("publickey-credentials-get")'), false);
    } else if (interruption === "operation deadline") {
        // Challenge preparation counts against the minute even before any credential request.
        await card.evaluate("window.passkeyFixture.advanceClock(60_000)");
    } else {
        await card.evaluate("window.passkeyFixture.expire()");
    }
    await card.evaluate("window.passkeyFixture.resumePreparation()");
    await card.assertNoDecisionMessage("Interrupted website verification");
    assert.deepEqual(await card.operations(), [], "interrupted preparation requested credentials");
    assert.notEqual(await card.status(), approved);
    if (interruption === "operation deadline") {
        assert.match(await card.status(), /tim(?:e|ed)[ -]?out|time limit|expir|took too long|ran out of time/i);
    }
    await checkFallbackLink(card);
    await card.assertPassiveBridge();
    console.log(`PASS verification ${interruption} during challenge preparation makes no credential request`);
}

async function checkWebsiteExpiryDuringKeyImport(card) {
    await card.load({ controlledTimers: true, websiteKeyAge: 260_000 });
    await pasteWebsiteDetails(card, card.ticket);
    // Hold delivery of the real imported key while the card can still run its deadline callback.
    await card.evaluate(`(() => {
        const fixture = window.passkeyFixture;
        const importKey = crypto.subtle.importKey.bind(crypto.subtle);
        crypto.subtle.importKey = async (...args) => {
            const key = await importKey(...args);
            await new Promise(resolve => { fixture.releaseWebsiteKeyImport = resolve; });
            fixture.websiteKeyImportReturned = true;
            return key;
        };
    })()`);
    await card.click("verify-website");
    await card.until("real website public key import held", () =>
        card.evaluate("typeof window.passkeyFixture.releaseWebsiteKeyImport === 'function'"));
    await checkPendingControls(card);
    assert.deepEqual(await card.operations(), [], "verification requested a credential before key import");
    await card.evaluate("window.passkeyFixture.advanceTimers(30_000)");
    assert.equal(await canUseControl(card, "end-test"), true, "the operation ended before website expiry");

    // The aged key reaches its five-minute deadline before the card or operation does.
    await card.evaluate("window.passkeyFixture.advanceTimers(11_000)");
    const expired = await card.until("visible website expiry while key import is still held", async () => {
        const status = await card.status();
        return /expir|time limit|tim(?:e|ed)[ -]?out|took too long/i.test(status) && status;
    });
    assert.equal(await card.evaluate("window.passkeyFixture.websiteKeyImportReturned === true"), false);
    assert.equal(await canUseControl(card, "verify-website"), false);
    assert.equal(await canUseControl(card, "end-test"), false);
    await checkFallbackLink(card);

    await card.evaluate("window.passkeyFixture.releaseWebsiteKeyImport()");
    await card.until("late key import returned", () =>
        card.evaluate("window.passkeyFixture.websiteKeyImportReturned === true"));
    await card.settle();
    assert.deepEqual(await card.operations(), [], "late key import requested WebAuthn");
    assert.equal(await card.status(), expired, "late key import changed the expiry status");
    assert.equal(await canUseControl(card, "verify-website"), false);
    await card.assertNoDecisionMessage("Website expiry during key import");
    await card.assertPassiveBridge();
    console.log("PASS website key expires during import and late completion stays passive");
}

async function checkReplacingRejectedWebsiteKey(card) {
    await card.load({ controlledTimers: true, previousWebsiteKeyAge: 260_000 });
    assert.ok(card.previousWebsiteTicket !== card.ticket, "the website created separate tickets");
    await pasteWebsiteDetails(card, card.previousWebsiteTicket);
    // Keep the ticket well-formed and let Web Crypto reject unusable key bytes on the first import.
    await card.evaluate(`(() => {
        const fixture = window.passkeyFixture;
        const importKey = crypto.subtle.importKey.bind(crypto.subtle);
        crypto.subtle.importKey = async () => {
            crypto.subtle.importKey = importKey;
            try {
                return await importKey("spki", new Uint8Array(), { name: "ECDSA", namedCurve: "P-256" },
                    false, ["verify"]);
            } catch (error) {
                fixture.rejectedWebsiteKeyImport = error.name;
                throw error;
            }
        };
    })()`);
    const beforePress = await card.status();
    await card.click("verify-website");
    await card.until("invalid public key produced a local retry state", async () => {
        const status = await card.status();
        return status !== beforePress
            && /invalid|could(?: not|n[’']t)|try (?:again|a new)|fresh details/i.test(status)
            && canUseControl(card, "website-details");
    });
    assert.equal(await card.evaluate("window.passkeyFixture.rejectedWebsiteKeyImport"), "DataError");
    assert.deepEqual(await card.operations(), [], "invalid public key started a WebAuthn request");
    await checkFallbackLink(card);

    // Let the rejected ticket's expiry pass while the original card and replacement remain fresh.
    await card.evaluate("window.passkeyFixture.advanceTimers(41_000)");
    await pasteWebsiteDetails(card, card.ticket, { replace: true });
    await card.click("verify-website");
    await card.until("replacement website key verified", async () => await card.status() === approved);
    const operations = await card.operations();
    assert.equal(operations.length, 1, "only the replacement should reach WebAuthn");
    checkAssertion(operations[0], card.websiteCreation);
    assert.equal(operations[0].rp, new URL(issuer).hostname);
    await checkFallbackLink(card);
    await card.assertNoDecisionMessage("Replacement website key");
    await card.assertPassiveBridge();
    console.log("PASS rejecting an aged website key does not expire a fresh replacement");
}

function checkWellKnownRequests(fixture, expected) {
    if (expected) {
        assert.ok(fixture.requests.length > 0, "Chromium fetched the relying party’s related-origin list");
    } else {
        assert.deepEqual(fixture.requests, [], "no related-origin request should reach the issuer");
    }
    for (const request of fixture.requests) {
        assert.deepEqual(request, {
            wellKnown: true, hadCookie: false, hadAuthorization: false, hadReferrer: false
        });
    }
}

async function main(cardPath, websitePath, headersPath, mcpUrl, optOutCardPath) {
    assert.ok(cardPath && websitePath && headersPath && mcpUrl && optOutCardPath,
        "usage: node passkey_rehearsal.mjs V7_CARD_HTML RESPONSE_HTML HEADERS_JSON MCP_URL OPT_OUT_CARD_HTML");
    const mcp = new URL(mcpUrl);
    assert.ok(mcp.protocol === "https:" && !mcp.username && !mcp.password);
    const digest = createHash("sha256").update(mcpUrl).digest("hex").slice(0, 32);
    cardOrigin = "https://mcp-endpoint-" + digest + ".web-sandbox.oaiusercontent.com";
    const [html, websiteHtml, headerText, optOutHtml] = await Promise.all([
        readFile(cardPath, "utf8"), readFile(websitePath), readFile(headersPath, "utf8"),
        readFile(optOutCardPath, "utf8")
    ]);
    const headers = JSON.parse(headerText);
    assert.ok(Array.isArray(headers) && headers.some(header => header.name.toLowerCase() === "content-security-policy"),
        "pass the captured website HTTP headers as an array of {name,value}");
    const website = { html: websiteHtml, headers };
    await withOfflineChrome(async devtools => {
        const card = new OfflineCard(devtools, html);
        await approvalWithBadSignatureControl(card);
        assert.equal(await canSeeControl(card, "reveal-site"), false, "trusted ChatGPT offered reveal");
        await checkSameOriginNativeApproval(card);
        await checkNativeApprovalWithoutInspection(card, chatOrigin, { checkProgress: true });
        await checkNativeApprovalWithoutInspection(card, skybridgeOrigin);
        await checkNativeCreationDeniedWithoutInspection(card);
        await checkSameOriginFrameMismatches(card);
        await checkTopLevelCardIsPassive(card);
        await endingRejectsPendingAssertion(card);
        await checkOperationDeadline(card, "register-test");
        await checkOperationDeadline(card, "approve-test");
        await changedReviewCannotApprove(card);
        await expiredReviewCannotApprove(card);
        await unavailableReviewStaysPassive(card, { allowCreate: false, allowGet: false },
            "Denied credential policy", /blocks passkey verification/i);
        await unavailableReviewStaysPassive(card, { missingApi: true },
            "Missing passkey API", /passkey|webauthn/i);
        await checkEnclosingSiteDiagnostics(card);
        await checkLocalEnclosingSiteReveal(card, { frameWidth: 280 });
        await checkNestedEnclosingSiteReveal(card);
        await checkNestedEnclosingSiteReveal(card, skybridgeOrigin);
        await checkMixedDesktopAncestors(card);
        await unavailableReviewStaysPassive(card, { cardAddress: otherHost },
            "Wrong card address", /card address/i);
        await unavailableReviewStaysPassive(card, { policyInspection: "unavailable", missingApi: true },
            "Unknown policy with no passkey API", /passkey|webauthn/i);
        await unavailableReviewStaysPassive(card, { policyInspection: "unavailable", missingApi: "get" },
            "Unknown policy with no verification method");
        await unavailableReviewStaysPassive(card, { policyInspection: "unavailable", host: otherHost },
            "Unknown policy with the wrong embedding host", unverifiedHost);
        await unavailableReviewStaysPassive(card, { policyInspection: "unavailable", cardAddress: otherHost },
            "Unknown policy with the wrong card address", /card address/i);
        await unavailableReviewStaysPassive(card, { policyInspection: "denied-without-list" },
            "Explicit verification denial without feature enumeration");
        await unavailableReviewStaysPassive(card, { policyInspection: "failed-read" },
            "A throwing permission inspection");
        await unavailableReviewStaysPassive(card, { policyInspection: "contradictory-read" },
            "Contradiction between feature enumeration and permission");
        await unavailableReviewStaysPassive(card, { policyInspection: "malformed-read" },
            "A nonboolean permission inspection");
        await unavailableReviewStaysPassive(card, { policyInspection: "indeterminate-read" },
            "A present policy API without inspection");
        for (const [policyInspection, label] of [
            ["string-list", "Both directives returned as a string"],
            ["mixed-list", "Both directives in an array containing a nonstring"],
            ["noncallable-list", "A present noncallable feature enumerator"],
            ["null-modern", "Null modern policy with no legacy API"],
            ["null-modern-with-legacy", "Null modern policy with affirmative legacy inspection"]
        ]) {
            await unavailableReviewStaysPassive(card, { policyInspection }, label);
        }
        await checkSameOriginNativeApproval(card, "affirmative-without-list");
    });
    await withOfflineChrome(async devtools => {
        const card = new OfflineCard(devtools, optOutHtml);
        await checkNativeApprovalWithoutInspection(card, cardOrigin, { optOut: true });
        await checkLocalEnclosingSiteReveal(card, { policyInspection: "unavailable" });
    });
    await withRelatedOriginFixture(issuer, [cardOrigin], async fixture => {
        await withOfflineChrome(async devtools => {
            const card = new OfflineCard(devtools, html, website);
            await checkWebsiteWithNoDelegation(card);
            await checkWebsiteWithNoDelegation(card, skybridgeOrigin);
            await expiredOrInvalidWebsiteDetails(card, true);
            await expiredOrInvalidWebsiteDetails(card, false);
            await idleWebsiteDetailsExpire(card, true);
            await idleWebsiteDetailsExpire(card, false);
            await expiredOrInvalidWebsiteDetails(card, true, "unavailable");
            await expiredOrInvalidWebsiteDetails(card, false, "unavailable");
            await checkReinspectionBeforeVerification(card);
            await checkInterruptedWebsitePreparation(card, "denied");
            await checkInterruptedWebsitePreparation(card, "expired");
            await checkInterruptedWebsitePreparation(card, "operation deadline");
            await checkWebsiteExpiryDuringKeyImport(card);
            checkWellKnownRequests(fixture, false);
            await checkOperationDeadline(card, "verify-website");
            await checkReplacingRejectedWebsiteKey(card);
            await checkNativeRefusalWithUnknownPermission(card);
            await checkImmediateVerificationErrors(card);
            await checkRelatedOriginAssertion(card, true);
            await checkRelatedOriginAssertion(card, true, { hidesPolicy: true });
            await checkRelatedOriginAssertion(card, true, { host: skybridgeOrigin, hidesPolicy: true });
            await checkRelatedOriginAssertion(card, true, { host: cardOrigin });
            await checkSkybridgeFrameMismatches(card);
            checkWellKnownRequests(fixture, true);
        }, fixture);
    });
    await withRelatedOriginFixture(issuer, [otherHost], async fixture => {
        await withOfflineChrome(async devtools => {
            await checkRelatedOriginAssertion(new OfflineCard(devtools, html, website), false);
            checkWellKnownRequests(fixture, true);
        }, fixture);
    });
}

await main(...process.argv.slice(2));
