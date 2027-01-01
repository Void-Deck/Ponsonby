// SPDX-License-Identifier: AGPL-3.0-only

import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { withOfflineChrome } from "../devtools.mjs";

const { issuer, mailcow, port, pin, owners } = JSON.parse(process.argv[2]);
const connections = "/authorize?view=connections";
const width = 390;
const fixtureInput = createInterface({ input: process.stdin });
const responses = fixtureInput[Symbol.asyncIterator]();
const cancellation = new AbortController();
const stop = () => cancellation.abort();
process.on("SIGTERM", stop);
process.stdout.on("error", stop);
fixtureInput.on("close", stop);

const monitored = { newMail: "allowedUnsubscribed", body: false };
const spare = { newMail: "permissionOff", body: true };
const otherMailbox = { newMail: "permissionOff", body: false };

class BrowserCheck extends Error {}

function commandFailureCategory(error) {
    const message = error?.message ?? "";
    if (message.startsWith("Chrome did not answer ")) return "no DevTools response";
    if (/context.*destroyed|cannot find (?:execution )?context|inspected target navigated/i.test(message)) {
        return "navigation replaced the execution context";
    }
    if (/object.*(?:not found|unavailable)|find object|invalid remote object|same JavaScript world/i.test(message)) {
        return "browser object unavailable";
    }
    if (/Chrome stopped|session.*(?:closed|not found)|target.*(?:closed|detached)|EPIPE/i.test(message)) {
        return "browser or tab disconnected";
    }
    return "browser command failed";
}

class BrowserCommandFailure extends BrowserCheck {
    constructor(phase, method, category) {
        super(`${phase} failed during ${method} (${category})`);
        this.category = category;
    }
}

function requireCheck(condition, label) {
    if (!condition) throw new BrowserCheck(label);
}

async function fixture(operation, details = {}) {
    process.stdout.write(JSON.stringify({ operation, ...details }) + "\n");
    const response = await responses.next();
    requireCheck(!response.done, "local fixture stopped");
    return JSON.parse(response.value);
}

function newMailState(article) {
    const rows = [...(article?.querySelectorAll("li") ?? [])]
        .map(item => item.innerText.trim().replace(/\s+/g, " "))
        .filter(text => text.startsWith("New mail "));
    if (rows.length !== 1) return null;
    const [permission, subscription, ...additionalStates] = rows[0].slice("New mail ".length)
        .split("·").map(state => state.trim());
    if (additionalStates.length !== 0) return null;
    if (permission === "Allowed" && subscription === "No subscription") return "allowedUnsubscribed";
    if (permission === "Permission off" && subscription === "No subscription can deliver") return "permissionOff";
    return null;
}

function readTerm(section, name) {
    const terms = [...section.querySelectorAll("dt")].filter(term => term.innerText.trim() === name);
    const value = terms.length === 1 ? terms[0].nextElementSibling : null;
    return value?.tagName === "DD" ? value.innerText.trim().replace(/\s+/g, " ") : "";
}

function showsSeededPermissions(permissions, body) {
    const choices = permissions.split("·").map(value => value.trim());
    const grants = choices.filter(value => !value.endsWith(" off")).sort();
    const expected = body ? ["List inbox messages", "Open messages"] : ["List inbox messages"];
    return grants.length === expected.length && grants.every((value, index) => value === expected[index])
        && !choices.includes("List inbox messages off")
        && choices.includes("Open messages off") === !body;
}

function renewalIsOn(renewal) {
    return /^On(?=$|\s|\p{P})/u.test(renewal);
}

async function runUntilStopped(devtools) {
    cancellation.signal.throwIfAborted();
    let interrupt;
    const interrupted = new Promise((_, reject) => {
        interrupt = () => reject(new BrowserCheck("Chromium rehearsal was interrupted"));
        cancellation.signal.addEventListener("abort", interrupt, { once: true });
    });
    try {
        await Promise.race([run(devtools), interrupted]);
    } finally {
        cancellation.signal.removeEventListener("abort", interrupt);
    }
}

class ConnectionsTab {
    constructor(devtools, role) {
        this.devtools = devtools;
        this.role = role;
        this.phase = "creating the browser tab";
    }

    async open() {
        const { browserContextId } = await this.send("Target.createBrowserContext", {
            disposeOnDetach: true
        });
        const { targetId } = await this.send("Target.createTarget", {
            browserContextId, url: "about:blank"
        });
        const { sessionId } = await this.send("Target.attachToTarget", { targetId, flatten: true });
        this.session = sessionId;
        await this.send("Page.enable");
        await this.send("Emulation.setDeviceMetricsOverride", {
            width, height: 844, deviceScaleFactor: 2, mobile: true
        });
        await this.send("Fetch.enable", { patterns: [{ urlPattern: mailcow + "/*" }] });
    }

    async send(method, parameters = {}) {
        const phase = `${this.role} tab ${this.phase}`;
        try {
            return await this.devtools.send(method, parameters, this.session);
        } catch (error) {
            if (error instanceof BrowserCheck) throw error;
            throw new BrowserCommandFailure(phase, method, commandFailureCategory(error));
        }
    }

    async evaluate(expression, { returnByValue = true, duringNavigation = false } = {}) {
        let reply;
        try {
            reply = await this.send("Runtime.evaluate", { expression, returnByValue, awaitPromise: true });
        } catch (error) {
            if (duringNavigation && error.category === "navigation replaced the execution context") return undefined;
            throw error;
        }
        requireCheck(!reply.exceptionDetails, `${this.role} tab ${this.phase} could not evaluate the document`);
        return returnByValue ? reply.result.value : reply.result.objectId;
    }

    async awaitDocument(previous, label) {
        const deadline = Date.now() + 8_000;
        while (Date.now() < deadline) {
            if (await this.evaluate(`document.readyState === "complete"
                && location.origin === ${JSON.stringify(issuer)}
                && document.visibilityState === "visible"
                && performance.timeOrigin !== ${previous}`, { duringNavigation: true })) {
                this.phase = `checking layout after ${label}`;
                await this.checkLayout();
                return;
            }
            await delay(25);
        }
        throw new BrowserCheck(`${this.role} tab had no visible issuer page after ${label}`);
    }

    async checkLayout() {
        requireCheck(await this.evaluate(`document.visibilityState === "visible"
            && window.innerWidth === ${width} && visualViewport.width === ${width}
            && document.documentElement.scrollWidth <= ${width}`), "issuer page did not fit the visible 390 px viewport");
    }

    async assertOwner() {
        requireCheck(await this.evaluate(`document.body.innerText.includes(${JSON.stringify(owners[this.role])})
            && !document.documentElement.textContent.includes(
                ${JSON.stringify(owners[this.role === "owner" ? "other" : "owner"])}
            )`), "page omitted the verified mailbox or disclosed a different mailbox");
    }

    async signIn() {
        this.phase = "signing in through the fictional Mailcow";
        await this.send("Page.bringToFront");
        const previous = await this.evaluate("performance.timeOrigin");
        const navigation = await this.send("Page.navigate", { url: issuer + connections });
        requireCheck(!navigation.errorText, `${this.role} tab could not open the issuer sign-in page`);
        await this.awaitDocument(previous, "Mailcow sign-in");
        await this.assertOwner();
        await this.assertText("Your connections", "signed-in overview has no owner heading");
    }

    async redirectFromMailcow({ requestId, request, resourceType }) {
        requireCheck(request.method === "GET" && resourceType === "Document",
            "unexpected request to the synthetic Mailcow page");
        const location = await fixture("profile", { role: this.role, url: request.url });
        await this.send("Fetch.fulfillRequest", {
            requestId, responseCode: 302, responseHeaders: [
                { name: "Location", value: location }, { name: "Cache-Control", value: "no-store" }
            ]
        });
    }

    async assertText(expected, failure) {
        requireCheck(await this.evaluate(`document.body.innerText.includes(${JSON.stringify(expected)})`), failure);
    }

    async overview(expected) {
        const count = expected.length;
        this.phase = "checking the connections overview";
        await this.send("Page.bringToFront");
        await this.assertOwner();
        requireCheck(await this.evaluate(`(() => {
            const readTerm = ${readTerm};
            const newMailState = ${newMailState};
            const showsSeededPermissions = ${showsSeededPermissions};
            const renewalIsOn = ${renewalIsOn};
            const articles = [...document.querySelectorAll("article")];
            if (articles.length !== ${count} || readTerm(document, "Unexpired sessions") !== "${count}"
                || readTerm(document, "With renewal") !== "${count}") return false;
            return ${JSON.stringify(expected)}.every(connection =>
                articles.filter(article => newMailState(article) === connection.newMail
                    && renewalIsOn(readTerm(article, "Renewal"))
                    && showsSeededPermissions(readTerm(article, "Saved permissions"), connection.body)).length === 1);
        })()`), "overview did not distinguish session count, renewal, saved permissions and notification states");
        if (count === 0) {
            requireCheck(!await this.evaluate(this.hasButton(this.button("review"))),
                "empty overview retained a disconnect control");
        }
    }

    button(value) {
        return `[...document.querySelectorAll('button[name="action"]')]
            .filter(button => button.value === ${JSON.stringify(value)})`;
    }

    hasButton(buttons) {
        return `(${buttons}).some(button => button.getClientRects().length > 0 && !button.disabled)`;
    }

    reviewButton(expectedMailState) {
        return `(${this.button("review")}).filter(button =>
            (${newMailState})(button.closest("article")) === ${JSON.stringify(expectedMailState)})`;
    }

    async press(buttons, label, action) {
        this.phase = `finding ${label}`;
        await this.send("Page.bringToFront");
        const button = `(${buttons})[0]`;
        const problem = await this.evaluate(`(() => {
            const matches = ${buttons};
            if (matches.length !== 1) return "expected one matching button";
            const [submitter] = matches;
            if (submitter.type !== "submit" || submitter.matches(":disabled")) return "button cannot submit";
            const form = submitter.form;
            if (!form) return "button has no form";
            // A control named action shadows the form's JavaScript action property.
            const method = Element.prototype.getAttribute.call(form, "method");
            const target = Element.prototype.getAttribute.call(form, "action");
            const methodOverride = submitter.getAttribute("formmethod");
            const targetOverride = submitter.getAttribute("formaction");
            if (method?.toLowerCase() !== "post"
                || (methodOverride !== null && methodOverride.toLowerCase() !== "post")) return "method is not POST";
            const expected = ${JSON.stringify(issuer + connections)};
            if (target === null || URL.parse(target, document.baseURI)?.href !== expected
                || (targetOverride !== null && URL.parse(targetOverride, document.baseURI)?.href !== expected)) {
                return "submission target is not the connections route";
            }
            return null;
        })()`);
        requireCheck(problem === null, label + ": " + (problem ?? "could not inspect button"));
        this.phase = `checking the accessible name of ${label}`;
        const objectId = await this.evaluate(button, { returnByValue: false });
        requireCheck(objectId, `browser button unavailable while checking ${label}`);
        const { nodes } = await this.send("Accessibility.getPartialAXTree", { objectId, fetchRelatives: false });
        requireCheck(nodes.some(node => node.role?.value === "button"
            && node.name?.value?.toLowerCase().includes(label.split(" ")[0].toLowerCase())),
            "missing accessible button name for " + label);

        this.phase = `tabbing to ${label}`;
        const focused = `document.activeElement === (${button})`;
        for (let step = 0; step < 48 && !await this.evaluate(focused); step += 1) {
            await this.key("Tab", "Tab", 9);
        }
        requireCheck(await this.evaluate(`document.visibilityState === "visible"
            && (${focused}) && document.activeElement.matches(":focus-visible")
            && (() => {
                const bounds = document.activeElement.getBoundingClientRect();
                return bounds.left >= 0 && bounds.right <= window.innerWidth
                    && bounds.width > 0 && bounds.height > 0
                    && bounds.top < window.innerHeight && bounds.bottom > 0;
            })()`), "Tab failed to reach keyboard focus within the viewport for " + label);

        this.phase = `submitting ${label} with Space`;
        const previous = await this.evaluate("performance.timeOrigin");
        await this.key(" ", "Space", 32);
        await this.awaitDocument(previous, label);
        await fixture("post", { action });
    }

    async key(key, code, windowsVirtualKeyCode) {
        for (const type of ["rawKeyDown", "keyUp"]) {
            await this.send("Input.dispatchKeyEvent", { type, key, code, windowsVirtualKeyCode });
        }
    }

    async review(expectedMailState) {
        await this.press(this.reviewButton(expectedMailState), "Review disconnect", "review");
        await this.assertOwner();
        await this.assertText("Disconnect this connection?", "missing confirmation heading");
        requireCheck(await this.evaluate(`/renew/i.test(document.body.innerText)
            && /notif/i.test(document.body.innerText)`), "review omitted renewal or notification consequences");
    }

    async formBody(value) {
        this.phase = "reading the rendered form for the isolation check";
        const body = await this.evaluate(`(() => {
            const matches = ${this.button(value)};
            if (matches.length !== 1 || !matches[0].form) return null;
            return new URLSearchParams(new FormData(matches[0].form, matches[0])).toString();
        })()`);
        requireCheck(typeof body === "string" && body.length > 0, "missing browser submission for isolation check");
        return body;
    }

    async controlsCookie() {
        this.phase = "checking the issuer controls cookie";
        const { cookies } = await this.send("Network.getCookies", { urls: [issuer + connections] });
        const active = cookies.filter(cookie => cookie.name === "__Host-ponsonby-controls");
        requireCheck(active.length === 1 && active[0].httpOnly && active[0].secure,
            "issuer controls cookie was missing or lost its browser protections");
        return active[0].name + "=" + active[0].value;
    }

    async cancel() {
        await this.press(this.button("close"), "Cancel disconnect", "close");
        requireCheck(!await this.evaluate(this.hasButton(this.button("disconnect"))),
            "cancel page retained the confirmation control");
    }

    async disconnect() {
        await this.press(this.button("disconnect"), "Confirm disconnect", "disconnect");
        await this.assertText("Connection disconnected", "missing disconnect receipt");
    }

    async signOut() {
        const cookie = await this.controlsCookie();
        const body = await this.formBody("review");
        const signOut = `[...document.querySelectorAll("button")].filter(button =>
            button.innerText.trim() === "Sign out of Ponsonby")`;
        await this.press(signOut, "Sign out of Ponsonby", null);
        const { cookies } = await this.send("Network.getCookies", { urls: [issuer + connections] });
        requireCheck(!cookies.some(cookie => cookie.name === "__Host-ponsonby-controls"),
            "signed-out browser retained an owner controls cookie");
        requireCheck(!await this.evaluate(this.hasButton(this.button("review"))),
            "signed-out browser still offered a review");
        await fixture("replay", { body, cookie });
    }
}

async function run(devtools) {
    const owner = new ConnectionsTab(devtools, "owner");
    const other = new ConnectionsTab(devtools, "other");
    await owner.open();
    await other.open();
    const tabs = new Map([[owner.session, owner], [other.session, other]]);
    devtools.listen("Fetch.requestPaused", (info, session) => tabs.get(session).redirectFromMailcow(info));

    await owner.signIn();
    await owner.overview([monitored, spare]);
    await other.signIn();
    await other.overview([otherMailbox]);
    const otherCookie = await other.controlsCookie();

    await owner.review("allowedUnsubscribed");
    const body = await owner.formBody("disconnect");
    const originalCookie = await owner.controlsCookie();
    await fixture("replay", { body, cookie: otherCookie });
    await owner.cancel();
    await fixture("replay", { body, cookie: originalCookie });
    await fixture("checkpoint", { name: "cancelled" });

    await owner.signIn();
    await owner.overview([monitored, spare]);
    await owner.review("allowedUnsubscribed");
    await owner.disconnect();
    await fixture("checkpoint", { name: "disconnected" });

    await owner.signIn();
    await owner.overview([spare]);
    await owner.review("permissionOff");
    await owner.disconnect();

    await owner.signIn();
    await owner.overview([]);
    await other.signIn();
    await other.overview([otherMailbox]);
    await other.signOut();
    await fixture("checkpoint", { name: "finished" });
}

try {
    await withOfflineChrome(runUntilStopped, { hostname: new URL(issuer).hostname, port, pin });
} catch (error) {
    const label = error instanceof BrowserCheck ? error.message
        : `Chromium rehearsal could not complete (${commandFailureCategory(error)})`;
    if (!cancellation.signal.aborted) process.stdout.write(JSON.stringify({ operation: "failure", label }) + "\n");
    process.exitCode = 1;
} finally {
    process.stdin.destroy();
}
