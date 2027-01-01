// SPDX-License-Identifier: AGPL-3.0-only
// Rehearse the captured v2 resource in offline Chromium. The credential and host
// response are fixtures. Server proof verification and physical passkeys are separate.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { withOfflineChrome } from "./devtools.mjs";

const issuer = "https://login.example.test";
const relyingParty = "login.example.test";
const chatOrigin = "https://chatgpt.com";
const resource = "https://reader.example.test/mcp";
const originDigest = createHash("sha256").update(resource).digest("hex").slice(0, 32);
const widget = "https://mcp-endpoint-" + originDigest + ".web-sandbox.oaiusercontent.com";
const metadataKey = "ponsonby/review";
const browserLabel = "Approve in browser";
const rawError = "Private fictional authenticator error";
const unsafeMarkup = '<img alt="Fictional" src="https://example.invalid/unsafe">';
const untrustedAddress = "https://example.invalid/untrusted";
const hostPage = "/approval-fixture-host";
const cardPage = "/approval-fixture-card";
const bootstrapPage = "/approval-fixture-bootstrap";

function mountHost(cardUrl, mayUsePasskey, hostCapabilities, toolResult) {
    const frame = document.createElement("iframe");
    frame.title = "Fictional approval card";
    frame.style = "display:block;border:0;width:100%;height:100vh";
    frame.sandbox = "allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox";
    const cardAddress = new URL(cardUrl).origin;
    frame.allow = "publickey-credentials-get " + (mayUsePasskey ? cardAddress : "'none'");
    window.approvalMessages = [];
    window.sendToApproval = message => frame.contentWindow.postMessage({
        jsonrpc: "2.0", ...message
    }, cardAddress);
    window.addEventListener("message", event => {
        if (event.source !== frame.contentWindow || event.origin !== cardAddress) return;
        window.approvalMessages.push(event.data);
        if (event.data?.method === "ui/initialize") {
            window.sendToApproval({
                id: event.data.id,
                result: {
                    protocolVersion: "2026-01-26",
                    hostInfo: { name: "Fictional approval host", version: "1.0.0" },
                    hostCapabilities,
                    hostContext: {},
                }
            });
        }
        if (event.data?.method === "ui/notifications/initialized") {
            window.sendToApproval({ method: "ui/notifications/tool-result", params: toolResult });
        }
    });
    frame.src = cardUrl;
    document.body.append(frame);
}

// The stub observes the ceremony without deciding whether the page should start
// it. Its successful response has the right shape but no valid server signature.
function observeCard({ inspection, noWebAuthn, noCrypto, noActivation, rawError }) {
    const observer = {
        prompts: [],
        releases: [],
        approvePolicy: true,
        trustedClicks: [],
        pendingTimers: [],
        hostResultCount: 0,
    };
    window.approvalFixture = observer;
    window.addEventListener("message", event => {
        if (event.source === parent && event.data?.method === "ui/notifications/tool-result") {
            observer.hostResultCount += 1;
        }
    });
    if (inspection) {
        const api = {
            allowsFeature(feature) {
                if (inspection === "throws") throw new Error(rawError);
                return feature === "publickey-credentials-get" && observer.approvePolicy;
            }
        };
        for (const property of ["featurePolicy", "permissionsPolicy"]) {
            Object.defineProperty(document, property, {
                value: inspection === "unknown" ? undefined : api,
            });
        }
    }
    if (noCrypto) Object.defineProperty(window, "crypto", { value: undefined });
    if (noActivation) Object.defineProperty(navigator, "userActivation", { value: undefined });
    document.addEventListener("click", event => {
        if (event.isTrusted) observer.trustedClicks.push(event.target.closest("button, a")?.innerText ?? "");
    }, true);

    const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)))
        .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    Object.defineProperty(navigator, "credentials", {
        value: noWebAuthn ? undefined : {
            get({ publicKey }) {
                const [credential] = publicKey.allowCredentials ?? [];
                const id = credential?.id && encode(credential.id);
                const challenge = encode(publicKey.challenge);
                observer.prompts.push({
                    rpId: publicKey.rpId, userVerification: publicKey.userVerification,
                    credentialType: credential?.type, credentialId: id,
                    allowCount: publicKey.allowCredentials?.length, challenge,
                    userActivated: navigator.userActivation.isActive,
                });
                return new Promise((resolve, reject) => {
                    observer.releases.push(verified => {
                        if (!verified) {
                            reject(new DOMException(rawError, "NotAllowedError"));
                            return;
                        }
                        const clientDataJSON = new TextEncoder().encode(JSON.stringify({
                            type: "webauthn.get", challenge, origin: location.origin,
                            crossOrigin: true, topOrigin: "https://chatgpt.com",
                        })).buffer;
                        const authenticatorData = new Uint8Array(37);
                        authenticatorData[32] = 5;
                        resolve({
                            type: "public-key", id, rawId: credential.id,
                            response: {
                                clientDataJSON, authenticatorData: authenticatorData.buffer,
                                signature: Uint8Array.of(48, 6, 2, 1, 1, 2, 1, 1).buffer,
                                userHandle: null,
                            },
                            getClientExtensionResults: () => ({}),
                        });
                    });
                });
            },
        },
    });

    // Advance only the established waiting notice, without changing other clocks.
    const schedule = window.setTimeout.bind(window);
    const clear = window.clearTimeout.bind(window);
    const waiting = new Map();
    let nextWaiting = -1;
    window.setTimeout = (callback, milliseconds, ...args) => {
        if (milliseconds !== 30_000) return schedule(callback, milliseconds, ...args);
        const id = nextWaiting--;
        waiting.set(id, () => callback(...args));
        observer.pendingTimers.push(id);
        return id;
    };
    window.clearTimeout = id => id < 0 ? waiting.delete(id) : clear(id);
    observer.advanceWait = () => {
        for (const [id, callback] of waiting) {
            waiting.delete(id);
            callback();
        }
    };
}

function inspectControls() {
    const visible = element => Boolean(element.getClientRects().length)
        && !element.closest("[hidden], [inert]")
        && getComputedStyle(element).visibility === "visible"
        && Number(getComputedStyle(element).opacity) !== 0;
    const label = element => (element.getAttribute("aria-label") ?? element.innerText)
        .trim().replace(/\s+/g, " ");
    const enabled = element => !element.matches(":disabled") && element.getAttribute("aria-disabled") !== "true";
    const links = [...document.querySelectorAll("a")].filter(visible);
    const buttons = [...document.querySelectorAll("button, [role=button]")].filter(visible);
    return {
        browser: links.filter(link => label(link) === "Approve in browser").map(link => ({
            href: link.href, target: link.target, rel: [...link.relList], tabIndex: link.tabIndex,
        })),
        send: buttons.filter(button => /^(approve|send|verify)/i.test(label(button))
            && label(button) !== "Approve in browser").map(button => ({
            label: label(button), enabled: enabled(button),
        })),
        decline: buttons.filter(button => /^decline/i.test(label(button)))
            .map(button => ({label: label(button), enabled: enabled(button)})),
    };
}

function hasPrivateValue(value, privateValues) {
    if (typeof value === "string") return privateValues.some(needle => value.includes(needle));
    return value !== null && typeof value === "object"
        && Object.values(value).some(child => hasPrivateValue(child, privateValues));
}

class ApprovalCard {
    #contexts = new Map();
    #requests = [];
    #popups = [];

    constructor(devtools, html, toolResult, config) {
        const {
            host = chatOrigin, cardAddress = widget, mayUsePasskey = true, hostCapabilities = { serverTools: {} },
            inspection, noWebAuthn = false, noCrypto = false, noActivation = false,
        } = config;
        this.devtools = devtools;
        this.html = html;
        this.hostUrl = host + hostPage;
        this.cardUrl = cardAddress + cardPage;
        this.bootstrapUrl = cardAddress + bootstrapPage;
        this.sameOrigin = host === cardAddress;
        this.observer = `(${observeCard})(${JSON.stringify({
            inspection, noWebAuthn, noCrypto, noActivation, rawError,
        })})`;
        this.hostHtml = "<!doctype html><meta charset=utf-8>"
            + '<meta name="viewport" content="width=device-width, initial-scale=1">'
            + '<title>Fictional approval rehearsal</title><body style="margin:0">'
            + `<script>(${mountHost})(${JSON.stringify(this.sameOrigin ? this.cardUrl : this.bootstrapUrl)},`
            + `${mayUsePasskey},${JSON.stringify(hostCapabilities)},`
            + JSON.stringify(toolResult).replaceAll("<", "\\u003c") + ")</script>";
        devtools.listen("Runtime.executionContextCreated", ({ context }, session) => {
            if (session === this.hostSession && context.auxData?.isDefault) {
                this.#contexts.set(context.auxData.frameId, context.id);
            }
        });
        devtools.listen("Target.attachedToTarget", async ({ sessionId, targetInfo }, owner) => {
            if (owner !== this.hostSession || targetInfo.type !== "iframe") return;
            await devtools.send("Fetch.enable", {}, sessionId);
            await devtools.send("Page.enable", {}, sessionId);
            await devtools.send("Page.addScriptToEvaluateOnNewDocument", { source: this.observer }, sessionId);
            await devtools.send("Runtime.runIfWaitingForDebugger", {}, sessionId);
            this.cardSession = sessionId;
        });
        devtools.listen("Fetch.requestPaused", (request, session) => this.fulfill(request, session));
        devtools.listen("Page.windowOpen", (popup, session) => {
            if (session === this.hostSession || session === this.cardSession) this.#popups.push(popup);
        });
    }

    async open(expectsReview = true) {
        this.target = (await this.devtools.send("Target.createTarget", { url: "about:blank" })).targetId;
        this.hostSession = (await this.devtools.send("Target.attachToTarget", {
            targetId: this.target, flatten: true,
        })).sessionId;
        await this.devtools.send("Page.enable", {}, this.hostSession);
        await this.devtools.send("Fetch.enable", {}, this.hostSession);
        await this.devtools.send("Runtime.enable", {}, this.hostSession);
        await this.devtools.send("Target.activateTarget", { targetId: this.target });
        await this.devtools.send("Emulation.setDeviceMetricsOverride", {
            width: 390, height: 900, deviceScaleFactor: 1, mobile: false,
        }, this.hostSession);
        await this.devtools.send("Target.setAutoAttach", {
            autoAttach: true, waitForDebuggerOnStart: true, flatten: true,
        }, this.hostSession);
        if (this.sameOrigin) {
            await this.devtools.send("Page.addScriptToEvaluateOnNewDocument", {
                source: `if (location.href === ${JSON.stringify(this.cardUrl)}) ${this.observer};`,
            }, this.hostSession);
        }
        await this.devtools.send("Page.navigate", { url: this.hostUrl }, this.hostSession);
        if (this.sameOrigin) {
            this.cardSession = this.hostSession;
            this.contextId = await this.until("same-origin card context", async () => {
                const { frameTree } = await this.devtools.send("Page.getFrameTree", {}, this.hostSession);
                const card = frameTree.childFrames?.[0]?.frame;
                return card?.url === this.cardUrl && this.#contexts.get(card.id);
            });
        } else {
            await this.until("isolated frame target", () => this.cardSession);
            await this.until("isolated frame document", () =>
                this.evaluate("location.href === " + JSON.stringify(this.bootstrapUrl)));
            await this.evaluate("location.replace(" + JSON.stringify(this.cardUrl) + ")");
        }
        await this.until("card initialization", async () => this.hostValue(
            '(window.approvalMessages ?? []).some(message => message?.method === "ui/notifications/initialized")'
        ));
        await this.until("tool result delivered to the card", () =>
            this.evaluate("approvalFixture.hostResultCount === 1"));
        if (expectsReview) {
            await this.until("initial browser approval link", async () => (await this.controls()).browser.length);
        }
        await this.settle();
        const protocolIsExact = await this.hostValue(`(() => {
            const init = window.approvalMessages.filter(message => message?.method === "ui/initialize");
            const ready = window.approvalMessages.filter(message => message?.method === "ui/notifications/initialized");
            return init.length === 1 && ready.length === 1 && init[0]?.id === 1
                && init[0]?.jsonrpc === "2.0" && init[0]?.params?.protocolVersion === "2026-01-26"
                && ready[0]?.jsonrpc === "2.0";
        })()`);
        assert(protocolIsExact, "unexpected MCP Apps initialization");
        assert.equal(await this.evaluate("innerWidth"), 390, "exercise 390px available card width");
    }

    async fulfill({ requestId, request, resourceType }, session) {
        const html = new Map([
            [this.hostUrl, this.hostHtml], [this.cardUrl, this.html],
            [this.bootstrapUrl, "<!doctype html><title>Offline card frame</title>"],
        ]).get(request.url);
        if (resourceType === "Document" && request.method === "GET" && html !== undefined) {
            await this.devtools.send("Fetch.fulfillRequest", {
                requestId, responseCode: 200, body: Buffer.from(html).toString("base64"),
                responseHeaders: [
                    { name: "Content-Type", value: "text/html; charset=utf-8" },
                    { name: "Cache-Control", value: "no-store" },
                ],
            }, session);
            return;
        }
        if (request.method === "GET" && request.url === new URL("/favicon.ico", this.hostUrl).href) {
            await this.devtools.send("Fetch.fulfillRequest", { requestId, responseCode: 204 }, session);
            return;
        }
        this.#requests.push(resourceType);
        await this.devtools.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }, session);
    }

    async close() {
        if (this.target) await this.devtools.send("Target.closeTarget", { targetId: this.target });
    }

    async evaluate(expression) {
        return this.#evaluate(expression, this.cardSession, this.contextId);
    }

    async hostValue(expression) {
        return this.#evaluate(expression, this.hostSession);
    }

    async #evaluate(expression, session, contextId) {
        const { result, exceptionDetails } = await this.devtools.send("Runtime.evaluate", {
            expression, contextId, returnByValue: true, awaitPromise: true,
        }, session);
        assert(!exceptionDetails, "offline browser evaluation failed");
        return result.value;
    }

    async until(label, read) {
        const deadline = performance.now() + 8_000;
        do {
            this.devtools.check();
            const value = await read();
            if (value) return value;
            await delay(25);
        } while (performance.now() < deadline);
        assert.fail("Timed out waiting for " + label);
    }

    async settle() {
        const paint = "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))";
        await this.evaluate(paint);
        await this.hostValue(paint);
    }

    async controls() {
        return this.evaluate("(" + inspectControls + ")()");
    }

    async focusBrowserLink() {
        const focusIsOnLink = `document.activeElement?.localName === "a"
            && (document.activeElement.getAttribute("aria-label") ?? document.activeElement.innerText)
                .trim() === ${JSON.stringify(browserLabel)}`;
        for (let tab = 0; tab < 12; tab += 1) {
            if (await this.evaluate(focusIsOnLink)) break;
            await this.press("Tab", 9);
        }
        assert(await this.evaluate(focusIsOnLink), "Tab could not reach Approve in browser");
        assert(await this.evaluate('document.activeElement.matches(":focus-visible")'), "link focus is not visible");
    }

    async press(key, windowsVirtualKeyCode) {
        for (const type of ["rawKeyDown", "keyUp"]) {
            await this.devtools.send("Input.dispatchKeyEvent", {
                type, key, code: key, windowsVirtualKeyCode,
            }, this.hostSession);
        }
    }

    async clickSend({ trusted = true, beforeClick } = {}) {
        const { send } = await this.controls();
        const label = send.find(button => button.enabled)?.label;
        assert(label, "no visible enabled inline approval");
        const point = await this.evaluate(`(() => {
            const button = [...document.querySelectorAll("button, [role=button]")].find(element =>
                (element.getAttribute("aria-label") ?? element.innerText).trim().replace(/\\s+/g, " ")
                    === ${JSON.stringify(label)} && element.getClientRects().length);
            if (!button) return null;
            if (!${trusted}) {
                button.click();
                return {x: 0, y: 0};
            }
            button.scrollIntoView({block: "center", inline: "nearest"});
            const {x, y, width, height} = button.getBoundingClientRect();
            return {x: x + width / 2, y: y + height / 2};
        })()`);
        assert(point, "inline approval could not be targeted");
        if (!trusted) return;
        await beforeClick?.();
        for (const type of ["mousePressed", "mouseReleased"]) {
            await this.devtools.send("Input.dispatchMouseEvent", {
                type, ...point, button: "left", clickCount: 1,
            }, this.hostSession);
        }
    }

    async notify(message) {
        await this.hostValue("window.sendToApproval(" + JSON.stringify(message).replaceAll("<", "\\u003c") + ")");
    }

    async reviewLink(expected) {
        const { browser } = await this.controls();
        assert.equal(browser.length, 1, "one visible approval link is required");
        assert(browser[0].href === expected, "link changes the review reference or its destination");
        assert.equal(browser[0].target, "_blank");
        assert(browser[0].rel.includes("noreferrer") && browser[0].rel.includes("noopener"),
            "browser approval must isolate opener and referrer");
        assert(browser[0].tabIndex >= 0, "link must be keyboard reachable");
    }

    async assertNoInline() {
        const { send, decline } = await this.controls();
        assert(!send.some(button => button.enabled) && !decline.some(button => button.enabled),
            "an inline decision remains actionable");
    }

    async assertNoEffects(expectedPrompts = 0, expectedPopups = 0) {
        await this.settle();
        assert.equal(await this.evaluate("approvalFixture.prompts.length"), expectedPrompts,
            "unexpected WebAuthn request");
        assert.equal(await this.hostValue('approvalMessages.filter(message => message?.method === "tools/call").length'),
            0, "unexpected decision request");
        assert.deepEqual(this.#requests, [], "card attempted an unexpected browser request");
        assert.equal(this.#popups.length, expectedPopups, "unexpected number of new browser targets");
        assert(await this.evaluate("location.href === " + JSON.stringify(this.cardUrl)), "card navigated itself");
    }

    async assertPrivateBridgeValues(privateValues) {
        const safe = await this.hostValue(`(() => {
            const passive = approvalMessages.filter(message => message?.method !== "tools/call");
            return !(${hasPrivateValue})(passive, ${JSON.stringify(privateValues)});
        })()`);
        assert(safe, "card disclosed private review data in nondecision host messages");
    }

    async openBrowserLink(expected, expectedPrompts = 0) {
        await this.focusBrowserLink();
        await this.press("Enter", 13);
        const opened = await this.until("new target from trusted browser link", () => this.#popups[0]);
        assert(opened.url === expected && opened.userGesture, "browser link did not open the exact review on Enter");
        assert.equal(await this.hostValue('approvalMessages.filter(message => message?.method === "tools/call").length'),
            0, "browser link submitted an inline decision");
        assert.equal(await this.evaluate("approvalFixture.prompts.length"), expectedPrompts,
            "browser link changed the inline prompt count");
    }

    async screenshot(name) {
        const directory = process.env.PONSONBY_CARD_SHOTS;
        if (!directory) return;
        const { data } = await this.devtools.send("Page.captureScreenshot", { format: "png" }, this.hostSession);
        await writeFile(join(directory, name + ".png"), Buffer.from(data, "base64"), { mode: 0o600 });
    }
}

async function main(captureDirectory) {
    assert(captureDirectory, "usage: node tests/approval_card.mjs /path/to/capture-dir");
    const [onHtml, offHtml, resultRaw] = await Promise.all(
        ["card.html", "off.html", "result.json"].map(file => readFile(join(captureDirectory, file), "utf8")));
    const toolResult = JSON.parse(resultRaw);
    const reviewRaw = toolResult?._meta?.[metadataKey];
    assert.equal(typeof reviewRaw, "string", "capture must preserve the exact review JSON string");
    const review = JSON.parse(reviewRaw);
    assert(typeof review.nonce === "string" && /^[a-f0-9]{64}$/.test(review.nonce), "invalid review nonce in fixture");
    assert.equal(review.rpId, relyingParty);
    assert(typeof review.credentialId === "string" && review.credentialId, "fixture must bind a website credential");
    const expectedLink = issuer + "/send-review#" + review.nonce;
    const addressValues = [review.from, review.to, review.cc, review.bcc].flat();
    const messageValues = [review.subject, review.body, ...addressValues, review.reply?.inReplyTo,
        ...(review.reply?.references ?? [])].filter(value => typeof value === "string" && value.trim());
    assert(Array.isArray(review.bcc) && review.bcc.length > 0, "fixture needs Bcc coverage");
    assert(review.reply?.inReplyTo && review.reply?.references?.length, "fixture needs reply coverage");
    const privateValues = [...messageValues, review.nonce, review.credentialId];
    const { content, structuredContent } = toolResult;
    assert(!hasPrivateValue({ content, structuredContent }, privateValues),
        "model-facing content discloses private fixture data");
    const approvalDomain = Object.hasOwn(review, "sentFolder") ? "ponsonby/chat-send/v2" : "ponsonby/chat-send/v1";
    // A JSON parser accepts this whitespace, but hashing reserialized review bytes must fail.
    const spacedReview = "\n" + reviewRaw + "\n";
    const spacedResult = { ...toolResult, _meta: { ...toolResult._meta, [metadataKey]: spacedReview } };
    const challenge = createHash("sha256").update([approvalDomain, "send", spacedReview].join("\n")).digest("base64url");

    await withOfflineChrome(async devtools => {
        async function run(name, config, exercise, html = onHtml, result = toolResult) {
            const card = new ApprovalCard(devtools, html, result, config);
            try {
                const expectsReview = config.expectsReview !== false;
                await card.open(expectsReview);
                if (expectsReview) await card.reviewLink(expectedLink);
                await exercise(card);
                await card.assertPrivateBridgeValues(privateValues);
                process.stdout.write("OK " + name + "\n");
            } catch (error) {
                throw new Error("Approval card case failed: " + name, { cause: error });
            } finally {
                await card.close();
            }
        }

        await run("trusted click, cancel, and one uncertain inline decision", {}, async card => {
            const text = await card.evaluate("document.body.innerText");
            assert(messageValues.every(value => text.includes(value)), "the visible card omits a saved message value");
            assert(/\bBcc\b/.test(text) && /\bReply\b/i.test(text), "Bcc and reply must be identifiable in the card");
            assert(!text.includes(review.nonce) && !text.includes(review.credentialId),
                "review reference and credential must stay out of visible message text");
            assert((await card.controls()).send.some(button => button.enabled), "eligible card must offer inline approval");
            await card.screenshot("approval-inline-390");
            await card.assertNoEffects();

            await card.notify({ method: "ui/notifications/approval", params: { approved: true, passkeyVerified: true } });
            await card.clickSend({ trusted: false });
            await card.press("Escape", 27);
            await card.assertNoEffects();

            await card.clickSend();
            await card.until("explicitly requested website verification", () => card.evaluate("approvalFixture.prompts.length === 1"));
            const observedCeremony = await card.evaluate(`(() => {
                const [prompt] = approvalFixture.prompts;
                return prompt.rpId === ${JSON.stringify(relyingParty)}
                    && prompt.credentialId === ${JSON.stringify(review.credentialId)}
                    && prompt.credentialType === "public-key" && prompt.allowCount === 1
                    && prompt.challenge === ${JSON.stringify(challenge)}
                    && prompt.userVerification === "required" && prompt.userActivated
                    && approvalFixture.trustedClicks.length === 1;
            })()`);
            assert(observedCeremony, "inline ceremony must use the paired website credential after a trusted click");
            await card.evaluate("approvalFixture.releases.shift()(false)");
            await card.until("inline decision available after passkey cancellation", async () =>
                (await card.controls()).send.some(button => button.enabled));
            await card.reviewLink(expectedLink);
            const canceledText = await card.evaluate("document.body.innerText");
            assert(!canceledText.includes(rawError), "authenticator detail became public");
            const globalSendDenial = /\b(?:no (?:message|mail|e-?mail)|nothing) (?:(?:was|has been) )?sent(?=[.!?\n]|$)|\b(?:message|mail|e-?mail) (?:was|has) not (?:been )?sent(?=[.!?\n]|$)/i;
            assert(!globalSendDenial.test(canceledText),
                "canceling in this card cannot establish whether another route sent the message");
            await card.assertNoEffects(1);

            await card.clickSend();
            await card.until("second explicit website verification", () => card.evaluate("approvalFixture.prompts.length === 2"));
            await card.evaluate("approvalFixture.releases.shift()(true)");
            const decision = await card.until("one proof forwarded to the decision tool", () => card.hostValue(`(() => {
                const calls = approvalMessages.filter(message => message?.method === "tools/call");
                if (calls.length === 0) return null;
                const [call] = calls;
                return {
                    id: call.id, total: calls.length, methodIsDecision: call.params?.name === "decide_send_draft",
                    explicitSend: call.params?.arguments?.decision === "send",
                };
            })()`));
            assert(decision.id !== undefined && decision.total === 1 && decision.methodIsDecision
                && decision.explicitSend, "wrong decision forwarded after verification");
            await card.assertNoInline();
            await card.evaluate("approvalFixture.advanceWait()");
            await card.notify({ id: "unrelated-fixture-request", result: { content: [{ type: "text", text: rawError }] } });
            await card.press("Escape", 27);
            await card.settle();
            await card.assertNoInline();
            assert.equal(await card.hostValue('approvalMessages.filter(message => message?.method === "tools/call").length'),
                1, "uncertain decision was retried");
            assert(!(await card.evaluate("document.body.innerText")).includes(rawError), "unmatched host response changed the card");
        }, onHtml, spacedResult);

        await run("no inline operation when policy changes before a trusted click", { inspection: "dynamic" }, async card => {
            await card.clickSend({ beforeClick: () => card.evaluate("approvalFixture.approvePolicy = false") });
            await card.assertNoEffects();
            await card.reviewLink(expectedLink);
        });

        await run("no forwarding when policy changes during verification", { inspection: "dynamic" }, async card => {
            await card.clickSend();
            await card.until("website verification before the policy change", () =>
                card.evaluate("approvalFixture.prompts.length === 1"));
            await card.evaluate("approvalFixture.approvePolicy = false; approvalFixture.releases.shift()(true)");
            await card.assertNoEffects(1);
            await card.reviewLink(expectedLink);
        });

        await run("browser handoff supersedes an outstanding inline prompt", {}, async card => {
            await card.clickSend();
            await card.until("outstanding inline verification before browser handoff", () =>
                card.evaluate("approvalFixture.prompts.length === 1 && approvalFixture.releases.length === 1"));
            await card.reviewLink(expectedLink);
            await card.openBrowserLink(expectedLink, 1);

            // Return a credential after the user has already chosen the browser.
            await card.evaluate("approvalFixture.releases.shift()(true)");
            await card.devtools.send("Target.activateTarget", { targetId: card.target });
            await card.assertNoEffects(1, 1);
            await card.assertNoInline();
        });

        await run("host closes a pending verification", {}, async card => {
            await card.clickSend();
            await card.until("website verification before host close", () => card.evaluate("approvalFixture.prompts.length === 1"));
            await card.notify({ id: 42, method: "ui/resource-teardown", params: {} });
            await card.until("host teardown acknowledgement", () => card.hostValue(
                "approvalMessages.some(message => message?.id === 42 && Object.hasOwn(message, 'result'))"));
            await card.evaluate("approvalFixture.releases.shift()(true)");
            await card.assertNoEffects(1);
            await card.assertNoInline();
        });

        await run("server tools capability accepts listChanged false", {
            hostCapabilities: { serverTools: { listChanged: false } },
        }, async card => {
            await card.assertNoEffects();
            await card.clickSend();
            await card.until("explicit verification with listChanged false", () =>
                card.evaluate("approvalFixture.prompts.length === 1"));
            await card.evaluate("approvalFixture.releases.shift()(false)");
            await card.assertNoEffects(1);
            await card.reviewLink(expectedLink);
        });

        for (const [name, config] of [
            ["ChatGPT policy denies the credential", { mayUsePasskey: false }],
            ["undetectable browser policy", { inspection: "unknown" }],
            ["failed browser policy inspection", { inspection: "throws" }],
            ["host offers no server tools", { hostCapabilities: {} }],
            ["host reports null capabilities", { hostCapabilities: null }],
            ["host reports capabilities as an array", { hostCapabilities: [{ serverTools: {} }] }],
            ["host reports server tools as a boolean", { hostCapabilities: { serverTools: true } }],
            ["host reports server tools as null", { hostCapabilities: { serverTools: null } }],
            ["host reports server tools as an array", { hostCapabilities: { serverTools: [] } }],
            ["host reports listChanged as a string", { hostCapabilities: { serverTools: { listChanged: "false" } } }],
            ["host reports listChanged as null", { hostCapabilities: { serverTools: { listChanged: null } } }],
            ["host reports an unrecognized server tools field", {
                hostCapabilities: { serverTools: { listChanged: false, available: true } },
            }],
            ["browser lacks WebAuthn", { noWebAuthn: true }],
            ["browser lacks Web Crypto", { noCrypto: true }],
            ["browser lacks activation inspection", { noActivation: true }],
            ["native Skybridge host", { host: "https://skybridge.oaistatic.com" }],
            ["native same-origin host", { host: widget }],
            ["unrecognized top origin", { host: "https://chatgpt.com.example.invalid" }],
            ["unrecognized card origin", { cardAddress: "https://other.web-sandbox.oaiusercontent.com" }],
        ]) {
            await run(name, config, async card => {
                await card.assertNoInline();
                await card.assertNoEffects();
            });
        }

        await run("opt-out shows working keyboard fallback with no inline effects", {}, async card => {
            await card.assertNoInline();
            await card.assertNoEffects();
            await card.screenshot("approval-browser-390");
            await card.openBrowserLink(expectedLink);
        }, offHtml);

        const malformed = {
            ...toolResult,
            _meta: { ...toolResult._meta, [metadataKey]: [reviewRaw] },
        };
        await run("array-wrapped private review is rejected", { expectsReview: false }, async card => {
            assert.equal((await card.controls()).browser.length, 0, "malformed review offered browser approval");
            await card.assertNoInline();
            await card.assertNoEffects();
        }, onHtml, malformed);

        const modified = {
            ...toolResult,
            reviewUrl: untrustedAddress,
            _meta: {
                ...toolResult._meta,
                browserUrl: untrustedAddress,
                [metadataKey]: JSON.stringify({ ...review, subject: unsafeMarkup }),
            },
        };
        await run("saved text is inert and supplied link hints have no authority", {}, async card => {
            assert(await card.evaluate("document.body.innerText.includes(" + JSON.stringify(unsafeMarkup) + ")"),
                "markup in a saved subject must render as text");
            assert(await card.evaluate("!document.querySelector('img[alt=Fictional]')"),
                "saved subject injected an element");
            await card.assertNoEffects();
        }, offHtml, modified);
    });
}

await main(process.argv[2]);
