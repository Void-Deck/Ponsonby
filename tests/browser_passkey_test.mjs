// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { withOfflineChrome } from "./devtools.mjs";

const origin = "https://issuer.example.test";
const target = "/authorize?view=passkey-test";
const subject = "Saturday at the marina";
const create = "Create test passkey";
const approve = "Approve test email";
const end = "End test";

function observeCredentials(missingApi) {
    const fixture = { operations: [], clicks: [], elapsed: 0, hold: false };
    window.passkeyTestFixture = fixture;
    const wallTime = Date.now.bind(Date);
    Date.now = () => wallTime() + fixture.elapsed;
    const monotonicTime = performance.now.bind(performance);
    Object.defineProperty(performance, "now", { value: () => monotonicTime() + fixture.elapsed });
    document.addEventListener("click", event => {
        if (event.target.closest("button")) {
            fixture.clicks.push({
                label: event.target.closest("button").innerText.trim(), trusted: event.isTrusted
            });
        }
    }, { capture: true });

    if (missingApi) {
        Object.defineProperty(window, "PublicKeyCredential", { value: undefined });
        return;
    }
    if (!navigator.credentials) return;
    const base64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
        .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    for (const method of ["create", "get"]) {
        const native = navigator.credentials[method].bind(navigator.credentials);
        Object.defineProperty(navigator.credentials, method, {
            async value({ publicKey, ...options }) {
                const operation = {
                    method,
                    challenge: base64url(publicKey.challenge),
                    rp: publicKey.rp?.id ?? publicKey.rpId,
                    algorithms: publicKey.pubKeyCredParams?.map(parameter => parameter.alg),
                    userVerification: publicKey.userVerification
                        ?? publicKey.authenticatorSelection?.userVerification,
                    credentialIds: publicKey.allowCredentials?.map(credential => base64url(credential.id))
                };
                fixture.operations.push(operation);
                try {
                    const credential = await native({ publicKey, ...options });
                    operation.credentialId = base64url(credential.rawId);
                    operation.clientData = JSON.parse(new TextDecoder().decode(credential.response.clientDataJSON));
                    operation.flags = method === "create"
                        ? new Uint8Array(credential.response.getAuthenticatorData())[32]
                        : new Uint8Array(credential.response.authenticatorData)[32];
                    if (method === "get" && fixture.hold) {
                        await new Promise(resolve => { fixture.resume = resolve; });
                    }
                    return credential;
                } catch (error) {
                    operation.error = error.name;
                    throw error;
                } finally {
                    operation.returned = true;
                }
            }
        });
    }
}

class BrowserPasskeyTest {
    #blockedRequests = [];
    #fixtureUrl;

    constructor(devtools, html, headers) {
        this.devtools = devtools;
        this.html = html;
        this.headers = headers;
        this.devtools.listen("Fetch.requestPaused", (info, session) => this.#fulfill(info, session));
    }

    async open({ fixtureOrigin = origin, missingApi = false } = {}) {
        if (this.tab) await this.devtools.send("Target.closeTarget", { targetId: this.tab });
        this.#fixtureUrl = fixtureOrigin + target;
        this.tab = (await this.devtools.send("Target.createTarget", { url: "about:blank" })).targetId;
        this.session = (await this.devtools.send("Target.attachToTarget", {
            targetId: this.tab, flatten: true
        })).sessionId;
        await this.send("Page.enable");
        await this.send("Fetch.enable");
        await this.send("Page.addScriptToEvaluateOnNewDocument", {
            source: "(" + observeCredentials + ")(" + missingApi + ")"
        });
        await this.send("WebAuthn.enable");
        this.authenticator = (await this.send("WebAuthn.addVirtualAuthenticator", {
            options: {
                protocol: "ctap2",
                transport: "internal",
                hasResidentKey: true,
                hasUserVerification: true,
                isUserVerified: true,
                automaticPresenceSimulation: true
            }
        })).authenticatorId;
        await this.send("Page.navigate", { url: this.#fixtureUrl });
        await this.until("rendered test message", async () =>
            (await this.evaluate("document.body?.innerText ?? ''")).includes(subject));
        await this.settle();
    }

    async #fulfill({ requestId, request, resourceType }, session) {
        if (request.method === "GET" && request.url === this.#fixtureUrl && resourceType === "Document") {
            await this.devtools.send("Fetch.fulfillRequest", {
                requestId,
                responseCode: 200,
                responseHeaders: this.headers,
                body: this.html.toString("base64")
            }, session);
            return;
        }
        if (request.method === "GET" && request.url === new URL("/favicon.ico", this.#fixtureUrl).href) {
            await this.devtools.send("Fetch.fulfillRequest", { requestId, responseCode: 204 }, session);
            return;
        }
        this.#blockedRequests.push({ method: request.method, resourceType });
        await this.devtools.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }, session);
    }

    async send(method, params = {}) {
        return this.devtools.send(method, params, this.session);
    }

    async evaluate(expression) {
        const { result, exceptionDetails } = await this.send("Runtime.evaluate", {
            expression, returnByValue: true, awaitPromise: true
        });
        assert.ok(!exceptionDetails, "fixture browser evaluation failed: " + exceptionDetails?.text);
        return result.value;
    }

    async until(label, read) {
        const deadline = Date.now() + 8_000;
        while (Date.now() < deadline) {
            this.devtools.check();
            const observed = await read();
            if (observed) return observed;
            await delay(25);
        }
        assert.fail("Timed out waiting for " + label);
    }

    button(label) {
        return `[...document.querySelectorAll("button")].find(button =>
            button.innerText.trim() === ${JSON.stringify(label)})`;
    }

    async available(label) {
        return this.evaluate(`(() => {
            const element = ${this.button(label)};
            return Boolean(element?.getClientRects().length
                && getComputedStyle(element).visibility === "visible"
                && !element.disabled && element.getAttribute("aria-disabled") !== "true");
        })()`);
    }

    async click(label) {
        assert.equal(await this.available(label), true, "available button " + label);
        const point = await this.evaluate(`(() => {
            const element = ${this.button(label)};
            element.scrollIntoView({block: "center"});
            const {x, y, width, height} = element.getBoundingClientRect();
            return {x: x + width / 2, y: y + height / 2};
        })()`);
        for (const type of ["mousePressed", "mouseReleased"]) {
            await this.send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
        }
        await this.assertTrustedClick(label);
    }

    async activateByKeyboard(label) {
        const focused = `document.activeElement === (${this.button(label)})`;
        for (let step = 0; step < 8 && !(await this.evaluate(focused)); step += 1) {
            await this.pressKey("Tab", "Tab", 9);
        }
        assert.equal(await this.evaluate(focused), true, "Tab must reach " + label);
        assert.equal(await this.evaluate('document.activeElement.matches(":focus-visible")'), true);
        await this.pressKey(" ", "Space", 32);
        await this.assertTrustedClick(label);
    }

    async pressKey(key, code, windowsVirtualKeyCode) {
        for (const type of ["rawKeyDown", "keyUp"]) {
            await this.send("Input.dispatchKeyEvent", { type, key, code, windowsVirtualKeyCode });
        }
    }

    async assertTrustedClick(label) {
        await this.until("trusted click for " + label, () =>
            this.evaluate(`window.passkeyTestFixture.clicks.at(-1)?.trusted
                && window.passkeyTestFixture.clicks.at(-1).label === ${JSON.stringify(label)}`));
    }

    async operations() {
        return this.evaluate("window.passkeyTestFixture.operations");
    }

    async approved() {
        const body = await this.evaluate("document.body.innerText");
        return /test approval[^.\n]{0,40}verifi|verifi[^.\n]{0,40}test approval/i.test(body);
    }

    async register({ keyboard = false } = {}) {
        if (keyboard) await this.activateByKeyboard(create);
        else await this.click(create);
        await this.until("test-only approval control", () => this.available(approve));
        const [creation, ...otherOperations] = await this.operations();
        assert.deepEqual(otherOperations, []);
        assert.equal(creation.method, "create");
        assert.equal(creation.returned, true);
        assert.ok(creation.credentialId);
        assert.deepEqual(creation.algorithms, [-7], "require ES256");
        assert.equal(creation.userVerification, "required");
        assert.equal(creation.flags & 5, 5, "register with UP and UV");
        assert.equal(creation.rp ?? new URL(origin).hostname, new URL(origin).hostname);
        assertClientData(creation, "webauthn.create");
        assert.equal(await this.approved(), false, "registration is not approval");
        const websiteDetails = await this.evaluate(`(() => {
            const field = document.querySelector("#test-details");
            return {
                available: field instanceof HTMLTextAreaElement && field.readOnly
                    && field.getClientRects().length > 0,
                value: field?.value ?? ""
            };
        })()`);
        assert.ok(websiteDetails.available, "the active website offers a readonly ticket for manual transfer");
        assert.ok(/^[\x20-\x7e]{1,2048}$/.test(websiteDetails.value),
            "the website ticket is bounded printable ASCII");
        return creation;
    }

    async settle() {
        await this.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    }

    assertNoNetwork() {
        assert.deepEqual(this.#blockedRequests, [], "page attempted additional requests");
    }
}

function assertClientData(operation, type) {
    assert.equal(operation.clientData.type, type);
    assert.equal(operation.clientData.origin, origin);
    assert.equal(operation.clientData.crossOrigin ?? false, false);
    assert.equal(Object.hasOwn(operation.clientData, "topOrigin"), false);
    assert.equal(operation.clientData.challenge, operation.challenge);
}

function assertAssertion(operation, creation) {
    assert.equal(operation.method, "get");
    assert.equal(operation.returned, true);
    assert.equal(operation.userVerification, "required");
    assert.deepEqual(operation.credentialIds, [creation.credentialId]);
    assert.equal(operation.credentialId, creation.credentialId);
    assert.notEqual(operation.challenge, creation.challenge);
    assertClientData(operation, "webauthn.get");
}

async function verifyApproval(page) {
    await page.open();
    assert.equal(await page.available(approve), false);
    assert.equal(await page.evaluate("Boolean(document.querySelector('#test-details')?.value)"), false,
        "loading cannot issue a verification ticket");
    assert.deepEqual(await page.operations(), [], "loading starts no ceremony");
    await page.evaluate(`(${page.button(create)}).click();
        (${page.button(approve)})?.click();`);
    await page.settle();
    assert.deepEqual(await page.operations(), [], "scripted clicks start no ceremony");
    const creation = await page.register({ keyboard: true });
    await page.evaluate(`(${page.button(approve)}).click()`);
    await page.settle();
    assert.equal((await page.operations()).length, 1, "scripted approval starts no assertion");

    for (const [index, override] of [
        [1, { isBogusSignature: true, isBadUV: false }],
        [2, { isBogusSignature: false, isBadUV: true }]
    ]) {
        await page.send("WebAuthn.setResponseOverrideBits", { authenticatorId: page.authenticator, ...override });
        await page.click(approve);
        await page.until("assertion returned", async () => (await page.operations())[index]?.returned);
        const assertion = (await page.operations())[index];
        assertAssertion(assertion, creation);
        assert.equal(assertion.flags & 5, override.isBadUV ? 1 : 5);
        await page.until("approval retry available", () => page.available(approve));
        await page.settle();
        assert.equal(await page.approved(), false, "faulty assertion verifies");
    }

    await page.send("WebAuthn.setResponseOverrideBits", {
        authenticatorId: page.authenticator, isBogusSignature: false, isBadUV: false
    });
    await page.click(approve);
    await page.until("visible verified test approval", () => page.approved());
    const operations = await page.operations();
    assert.equal(operations.length, 4);
    assertAssertion(operations[3], creation);
    assert.equal(operations[3].flags & 5, 5);
    assert.equal(new Set(operations.map(operation => operation.challenge)).size, operations.length);
    assert.match(await page.evaluate("document.body.innerText"), /no (?:email|mail) was sent/i);
    console.log("PASS explicit trusted creation and approval, fresh challenges, bad signature and missing UV");
}

async function verifyInvalidatedApprovals(page) {
    await page.open();
    await page.register();
    await page.evaluate("window.passkeyTestFixture.hold = true");
    await page.click(approve);
    await page.until("held virtual assertion", () => page.evaluate("Boolean(window.passkeyTestFixture.resume)"));
    await page.click(end);
    await page.evaluate("window.passkeyTestFixture.resume()");
    await page.until("late virtual assertion returned", async () => (await page.operations())[1]?.returned);
    await page.settle();
    assert.equal(await page.available(approve), false, "ending must disallow approval");
    assert.equal(await page.approved(), false, "late assertion verifies after ending");

    await page.open();
    await page.register();
    await page.evaluate("window.passkeyTestFixture.elapsed = 301_000");
    if (await page.available(approve)) await page.click(approve);
    await page.settle();
    assert.equal((await page.operations()).length, 1, "expired review requests an assertion");
    assert.match(await page.evaluate("document.body.innerText"), /expir/i);
    assert.equal(await page.approved(), false);

    await page.open();
    await page.register();
    const changed = await page.evaluate(`(() => {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (!node.parentElement.getClientRects().length || !node.textContent.includes(${JSON.stringify(subject)})) continue;
            node.textContent = node.textContent.replace(${JSON.stringify(subject)}, "Sunday at the pier");
            return true;
        }
        return false;
    })()`);
    assert.equal(changed, true, "fixture found the displayed subject");
    assert.match(await page.evaluate("document.body.innerText"), /Sunday at the pier/);
    if (await page.available(approve)) await page.click(approve);
    await page.until("review invalidated", async () =>
        !(await page.available(approve)) || await page.approved());
    await page.settle();
    assert.equal(await page.approved(), false, "altered visible message verifies");
    console.log("PASS End test invalidates a pending approval, expiry and altered message refusal");
}

async function verifyUnavailableBrowsers(page) {
    for (const conditions of [
        { missingApi: true },
        { fixtureOrigin: "https://127.0.0.1" },
        { fixtureOrigin: "http://issuer.example.test" }
    ]) {
        await page.open(conditions);
        assert.equal(await page.available(create), false, "unavailable environment can create a credential");
        assert.deepEqual(await page.operations(), []);
        assert.equal(await page.approved(), false);
    }
    console.log("PASS missing API, HTTPS IP literal and insecure DNS origin stay passive");
}

async function main(htmlPath, headersPath) {
    assert.ok(htmlPath && headersPath, "usage: node browser_passkey_test.mjs RESPONSE_HTML HEADERS_JSON");
    const html = await readFile(htmlPath);
    const headers = JSON.parse(await readFile(headersPath, "utf8"));
    assert.ok(Array.isArray(headers) && headers.some(header => header.name.toLowerCase() === "content-security-policy"),
        "pass the captured HTTP headers as an array of {name,value}");
    await withOfflineChrome(async devtools => {
        const page = new BrowserPasskeyTest(devtools, html, headers);
        await verifyApproval(page);
        await verifyInvalidatedApprovals(page);
        await verifyUnavailableBrowsers(page);
        page.assertNoNetwork();
    });
}

await main(...process.argv.slice(2));
