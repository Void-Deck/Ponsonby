// SPDX-License-Identifier: AGPL-3.0-only
// Run with Node 24, Chromium, OpenSSL and a compiled http_session test binary.

import { execFileSync, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { withOfflineChrome } from "./devtools.mjs";

const hostname = "issuer.example.test";
const issuer = `https://${hostname}`;
const mailcow = "https://reader.imap.test:9443";
const mailbox = "fictional-holder@example.test";
const connections = "/authorize?view=connections";
const viewHeader = "x-ponsonby-passkey-view";
const sessionName = "__Host-ponsonby-passkeys";
const refusalMarker = "fixture-refusal-marker";
const refusalBody = `${refusalMarker}: fictional upstream details`;

class BrowserCheck extends Error {}

function requireCheck(condition, label) {
    if (!condition) throw new BrowserCheck(label);
}

async function waitFor(label, observe) {
    const deadline = Date.now() + 8_000;
    do {
        const result = await observe();
        if (result) return result;
        await delay(25);
    } while (Date.now() < deadline);
    throw new BrowserCheck(`Timed out waiting for ${label}`);
}

async function publish(directory, name, value) {
    const staging = join(directory, `.${name}`);
    await writeFile(staging, value, { flag: "wx", mode: 0o600 });
    await rename(staging, join(directory, name));
}

async function readMessage(directory, name) {
    return waitFor(name, async () => {
        try {
            return await readFile(join(directory, name), "utf8");
        } catch (error) {
            if (error.code !== "ENOENT") throw error;
        }
    });
}

async function readBody(stream, limit) {
    const chunks = [];
    let length = 0;
    for await (const chunk of stream) {
        length += chunk.length;
        requireCheck(length <= limit, "Local issuer exchange exceeded its byte limit");
        chunks.push(chunk);
    }
    return Buffer.concat(chunks, length);
}

function issuerRequest(port, method, path, headers, body) {
    return new Promise((resolveReply, reject) => {
        const outgoing = httpRequest({
            host: "127.0.0.1", port, method, path, headers,
            agent: false, signal: AbortSignal.timeout(5_000),
        }, incoming => {
            readBody(incoming, 65_536).then(bytes => resolveReply({
                status: incoming.statusCode, headers: incoming.rawHeaders, body: bytes,
            }), reject);
        });
        outgoing.on("error", reject);
        outgoing.end(body);
    });
}

function responseHeaders(rawHeaders) {
    const preserved = [];
    for (let index = 0; index < rawHeaders.length; index += 2) {
        const name = rawHeaders[index].toLowerCase();
        if (!["connection", "content-length", "transfer-encoding"].includes(name)) {
            preserved.push(rawHeaders[index], rawHeaders[index + 1]);
        }
    }
    return preserved;
}

async function bridge(directory, port) {
    const keyPath = join(directory, "https.key");
    const certPath = join(directory, "https.crt");
    execFileSync("openssl", [
        "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", `/CN=${hostname}`, "-addext", `subjectAltName=DNS:${hostname}`,
        "-keyout", keyPath, "-out", certPath,
    ], { stdio: "ignore", timeout: 8_000 });
    const key = await readFile(keyPath);
    const cert = await readFile(certPath);
    const spki = new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" });
    const pin = createHash("sha256").update(spki).digest("base64");
    let failure;
    let cookie;
    let initialView;
    let pendingView;
    let stage = "setup";
    let refuseNextStart = false;

    async function handle(request, response) {
        requireCheck(request.headers.host === hostname, "Browser used a different issuer host");
        const { method, url } = request;
        if (method === "GET" && url === "/favicon.ico") {
            response.writeHead(204).end();
            return;
        }
        const body = await readBody(request, 16_384);
        if (method !== "GET") {
            requireCheck(url === "/passkeys" && (
                (method === "POST" && stage === "setup") || (method === "DELETE" && stage === "cancel")
            ), "Browser made an unexpected passkey request");
            const { origin, referer } = request.headersDistinct;
            if (origin?.length === 1 && origin[0] === "null") {
                throw new BrowserCheck(`${method} /passkeys carried a null Origin`);
            }
            requireCheck(origin?.length === 1 && origin[0] === issuer,
                `${method} /passkeys did not carry the exact issuer Origin`);
            requireCheck(referer === undefined, `${method} /passkeys carried a Referer header`);
            const fetchMode = request.headersDistinct["sec-fetch-mode"];
            requireCheck(fetchMode?.length === 1 && fetchMode[0] === "cors",
                `${method} /passkeys did not use Fetch's CORS mode`);
            const browserCookies = (request.headers.cookie ?? "").split(";")
                .map(pair => pair.trim()).filter(pair => pair.startsWith(`${sessionName}=`));
            requireCheck(Boolean(cookie) && browserCookies.length === 1 && browserCookies[0] === cookie,
                `${method} /passkeys omitted the verified session cookie`);
            const proof = request.headersDistinct[viewHeader];
            requireCheck(proof?.length === 1 && proof[0] === (method === "POST" ? initialView : pendingView),
                `${method} /passkeys omitted the current view proof`);
            requireCheck(method === "POST" ? JSON.parse(body).action === "enroll" : body.length === 0,
                `${method} /passkeys did not request the visible action`);
            stage = "waiting";
        }
        if (method === "POST" && refuseNextStart) {
            refuseNextStart = false;
            stage = "refused";
            response.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store" }).end(refusalBody);
            return;
        }

        const headers = { ...request.headers, connection: "close" };
        delete headers["transfer-encoding"];
        delete headers["content-length"];
        if (method === "POST") headers["content-length"] = String(body.length);
        const reply = await issuerRequest(port, method, url, headers, body);
        if (method === "GET" && url.startsWith("/callback?")) {
            for (let index = 0; index < reply.headers.length; index += 2) {
                if (reply.headers[index].toLowerCase() !== "set-cookie") continue;
                const pair = reply.headers[index + 1].split(";", 1)[0];
                if (pair.startsWith(`${sessionName}=`) && pair.length > sessionName.length + 1) cookie = pair;
            }
            requireCheck(Boolean(cookie), "Fresh Mailcow callback did not set the passkey session cookie");
        }
        if (method === "POST") {
            requireCheck(reply.status === 200, "Issuer refused Chromium's Set up passkey request");
            const { view, options } = JSON.parse(reply.body);
            requireCheck(typeof view === "string" && view.length > 0 && view !== initialView && Boolean(options?.create),
                "Issuer did not issue the next view and passkey creation options");
            pendingView = view;
            stage = "cancel";
        }
        if (method === "DELETE") {
            requireCheck(reply.status === 200, "Issuer refused Chromium's Cancel request");
            stage = "cancelled";
        }
        response.writeHead(reply.status, [...responseHeaders(reply.headers), "Content-Length", String(reply.body.length)]);
        response.end(reply.body);
    }

    const server = createServer({ key, cert, requestTimeout: 10_000 }, (request, response) => {
        request.setTimeout(8_000, () => request.destroy());
        handle(request, response).catch(error => {
            failure ??= error instanceof BrowserCheck ? error : new BrowserCheck("Local HTTPS issuer exchange failed");
            response.writeHead(400).end();
        });
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    return {
        origin: { hostname, port: server.address().port, pin },
        setInitialView(value) {
            requireCheck(typeof value === "string" && value.length > 0, "Issuer page had no view proof");
            initialView = value;
        },
        async denyOtherOrigins(method) {
            const setup = method === "POST";
            requireCheck(Boolean(cookie) && stage === (setup ? "setup" : "cancel"),
                "Browser did not reach the expected enrollment stage");
            for (const origin of ["null", mailcow]) {
                const headers = {
                    host: hostname, origin, cookie, [viewHeader]: setup ? initialView : pendingView,
                    "sec-fetch-site": "same-origin",
                };
                const body = setup ? JSON.stringify({ action: "enroll" }) : undefined;
                if (setup) {
                    headers["content-type"] = "application/json";
                    headers["content-length"] = String(Buffer.byteLength(body));
                }
                const reply = await issuerRequest(port, method, "/passkeys", headers, body);
                const originKind = origin === "null" ? "null" : "foreign";
                requireCheck(reply.status >= 400 && reply.status < 500,
                    `Issuer accepted ${method} /passkeys with a ${originKind} Origin`);
            }
        },
        cancelled() {
            return stage === "cancelled";
        },
        armStartRefusal(view) {
            requireCheck(stage === "cancelled" && typeof view === "string" && view.length > 0 && view !== pendingView,
                "No fresh unpaired passkey page for the start refusal");
            initialView = view;
            refuseNextStart = true;
            stage = "setup";
        },
        assertStartRefused() {
            requireCheck(stage === "refused", "Browser did not receive the fixture's HTTP 403");
        },
        check() {
            if (failure) throw failure;
        },
        close() {
            server.close();
            server.closeAllConnections();
        },
    };
}

async function exercise(devtools, server, directory) {
    const { targetId } = await devtools.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await devtools.send("Target.attachToTarget", { targetId, flatten: true });
    const send = (method, params) => devtools.send(method, params, sessionId);
    const binding = "recordEnrollmentWebAuthn";
    let attemptedWebAuthn = false;
    devtools.listen("Runtime.bindingCalled", event => {
        if (event.name === binding) attemptedWebAuthn = true;
    });
    await send("Runtime.enable");
    await send("Runtime.addBinding", { name: binding });
    await send("Page.addScriptToEvaluateOnNewDocument", { source: `
        if (navigator.credentials) {
            for (const method of ["create", "get"]) {
                Object.defineProperty(navigator.credentials, method, { value: () => {
                    globalThis.${binding}("");
                    return Promise.reject(new DOMException("Unexpected WebAuthn call", "NotAllowedError"));
                } });
            }
        }` });
    await send("Page.enable");
    await send("Fetch.enable", { patterns: [{ urlPattern: `${mailcow}/*` }] });
    devtools.listen("Fetch.requestPaused", async ({ requestId, request, resourceType }) => {
        const url = new URL(request.url);
        requireCheck(url.origin === mailcow && url.pathname === "/oauth/authorize"
            && request.method === "GET" && resourceType === "Document",
        "Browser did not reach the fictional Mailcow authorization page");
        const query = url.searchParams;
        requireCheck(query.get("redirect_uri") === `${issuer}/callback` && query.get("scope") === "profile"
            && query.get("code_challenge_method") === "S256" && Boolean(query.get("state"))
            && /^[A-Za-z0-9_-]{43}$/.test(query.get("code_challenge") ?? ""),
        "Issuer did not begin a bound Mailcow profile sign-in");
        await publish(directory, "profile-challenge", query.get("code_challenge"));
        await readMessage(directory, "profile-ready");
        const callback = new URLSearchParams({ state: query.get("state"), code: "fictional-holder-passkey-profile-code" });
        await send("Fetch.fulfillRequest", {
            requestId, responseCode: 302, responseHeaders: [
                { name: "Location", value: `${issuer}/callback?${callback}` },
                { name: "Cache-Control", value: "no-store" },
            ],
        });
    });

    async function evaluate(expression, navigationExpected = false) {
        server.check();
        try {
            const reply = await send("Runtime.evaluate", { expression, returnByValue: true });
            requireCheck(!reply.exceptionDetails, "Could not read the browser passkey page");
            return reply.result.value;
        } catch (error) {
            if (navigationExpected && /context.*destroyed|cannot find (?:execution )?context/i.test(error.message)) return;
            throw error;
        }
    }
    const control = (tag, name) => `[...document.querySelectorAll(${JSON.stringify(tag)})].find(element =>
        element.innerText.trim().replace(/\\s+/g, " ") === ${JSON.stringify(name)}
        && !element.matches(":disabled") && element.getClientRects().length > 0
        && getComputedStyle(element).visibility === "visible")`;
    async function click(tag, name) {
        const point = await evaluate(`(() => {
            const element = ${control(tag, name)};
            if (!element) return null;
            element.scrollIntoView({ block: "center" });
            const rect = element.getBoundingClientRect();
            return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
        })()`);
        requireCheck(point, `No usable ${name} control`);
        await send("Input.dispatchMouseEvent", { type: "mousePressed", ...point, button: "left", clickCount: 1 });
        await send("Input.dispatchMouseEvent", { type: "mouseReleased", ...point, button: "left", clickCount: 1 });
    }

    await send("Page.bringToFront");
    await send("Page.navigate", { url: issuer + connections });
    await waitFor("the verified connections page", () => evaluate(`
        location.origin === ${JSON.stringify(issuer)} && document.readyState === "complete"
            && document.body.innerText.includes("Your connections")
            && document.body.innerText.includes(${JSON.stringify(mailbox)})
            && Boolean(${control("a", "Manage mailbox passkey")})`, true));
    await click("a", "Manage mailbox passkey");
    await waitFor("the passkey management page", () => evaluate(`
        location.pathname === "/passkeys" && document.readyState === "complete"
            && isSecureContext && Boolean(navigator.credentials)
            && Boolean(${control("button", "Set up passkey")})`, true));
    server.setInitialView(await evaluate(`document.querySelector("main[data-view]")?.dataset.view`));
    const unconditionalSendingClaim = String.raw`/(?:^|[.!?]\s+|\n)\s*(?:(?:approved|real|mail|email)\s+)?sending(?:\s+(?:mail|messages))?\s+is\s+(?:currently\s+)?(?:unavailable|not available|disabled|off)(?=\s*(?:[.!?]|$))/im`;
    const claimsSendingUnavailable = () => evaluate(`${unconditionalSendingClaim}.test(document.body.innerText)`);
    const initialClaim = await claimsSendingUnavailable();
    await server.denyOtherOrigins("POST");
    await click("button", "Set up passkey");
    await waitFor("the Create passkey control", () => evaluate(`Boolean(${control("button", "Create passkey")})`));
    requireCheck(!attemptedWebAuthn, "Set up passkey invoked WebAuthn before Create passkey");
    requireCheck(!initialClaim && !await claimsSendingUnavailable(),
        "Passkey page made an unconditional claim that sending is unavailable");
    await server.denyOtherOrigins("DELETE");
    await click("button, a", "Cancel");
    await waitFor("the issuer to cancel enrollment and close Create passkey", async () => {
        const closed = await evaluate(`!(${control("button", "Create passkey")})`, true);
        return closed && server.cancelled();
    });
    requireCheck(!attemptedWebAuthn, "Cancelling setup invoked WebAuthn");

    async function reopenUnpaired() {
        const previous = await evaluate("performance.timeOrigin", true);
        await send("Page.navigate", { url: `${issuer}/passkeys` });
        await waitFor("the unpaired mailbox setup control", () => evaluate(`
            location.pathname === "/passkeys" && document.readyState === "complete"
                && performance.timeOrigin !== ${previous}
                && Boolean(${control("button", "Set up passkey")})`, true));
    }

    await reopenUnpaired();
    server.armStartRefusal(await evaluate(`document.querySelector("main[data-view]")?.dataset.view`));
    await click("button", "Set up passkey");
    await waitFor("a safe explanation of failed passkey verification", () => evaluate(String.raw`(() => {
        const text = document.body.innerText.replace(/\s+/g, " ");
        return /(?:verification (?:could not|couldn['’]t) start|(?:could not|couldn['’]t) start (?:passkey )?verification)/i.test(text)
            && /no changes? (?:was |were |has been |have been )?made/i.test(text)
            && /HTTP\s+403/i.test(text);
    })()`));
    server.assertStartRefused();
    requireCheck(!await evaluate(`document.body.innerText.includes(${JSON.stringify(refusalMarker)})`),
        "Failed start displayed the response body");
    requireCheck(!await evaluate(`Boolean(${control("button", "Create passkey")})`),
        "Failed start offered to create a passkey");
    requireCheck(!attemptedWebAuthn, "Failed start invoked WebAuthn");
    await reopenUnpaired();
    server.check();
}

async function main(testBinary) {
    const directory = await mkdtemp(join(tmpdir(), "ponsonby-holder-browser-"));
    let fixture;
    let finished;
    let server;
    try {
        fixture = spawn(resolve(testBinary), ["passkey_enrollment::browser_passkey_setup_and_cancel", "--ignored", "--exact"], {
            env: {
                PATH: process.env.PATH ?? "/usr/bin:/bin", TMPDIR: directory,
                PONSONBY_HOLDER_BROWSER_DIR: directory,
            },
            stdio: "ignore",
        });
        finished = once(fixture, "close").then(([status]) => status, () => null);
        const port = Number(await readMessage(directory, "issuer-port"));
        requireCheck(Number.isInteger(port) && port > 0 && port <= 65535, "Invalid loopback issuer fixture port");
        server = await bridge(directory, port);
        await withOfflineChrome(devtools => exercise(devtools, server, directory), server.origin);
        await publish(directory, "journey-complete", "done");
        const status = await Promise.race([finished, delay(5_000, null, { ref: false })]);
        requireCheck(status === 0, "Rust did not confirm the synthetic Mailcow journey");
    } finally {
        server?.close();
        if (fixture && fixture.exitCode === null && fixture.signalCode === null && fixture.pid !== undefined) {
            fixture.kill("SIGTERM");
            if (!await Promise.race([finished.then(() => true), delay(1_500, false, { ref: false })])) {
                fixture.kill("SIGKILL");
                await finished;
            }
        }
        await rm(directory, { recursive: true, force: true });
    }
    console.log("PASS Chromium holder passkey setup and cancel with exact issuer Origin");
}

const [testBinary] = process.argv.slice(2);
if (process.versions.node.split(".")[0] !== "24" || !testBinary) {
    console.error("Usage: Node 24 tests/holder_passkey_browser.mjs HTTP_SESSION_TEST_BINARY");
    process.exitCode = 2;
} else {
    try {
        await main(testBinary);
    } catch (error) {
        console.error(error instanceof BrowserCheck ? error.message : "Holder passkey browser fixture failed");
        process.exitCode = 1;
    }
}
