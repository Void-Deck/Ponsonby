// SPDX-License-Identifier: AGPL-3.0-only
// Run with Node 24, a Chromium executable, and the compiled outbox_delivery test binary.
// This launcher uses a private profile, local HTTPS, a fictional authenticator and a TLS mail sink.

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, webcrypto, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';

const domain = 'login.example.test';
const viewport = { width: 360, height: 780 };
const limit = 8192;
const fixtureEnv = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: homedir(),
    TMPDIR: tmpdir(),
    LANG: process.env.LANG ?? 'C',
};

async function waitFor(description, read, duration = 8_000) {
    const deadline = performance.now() + duration;
    do {
        const value = await read();
        if (value) return value;
        await pause(40);
    } while (performance.now() < deadline);
    throw new Error('Timed out waiting for ' + description);
}

async function publish(directory, name, value) {
    const staging = join(directory, '.' + name);
    await writeFile(staging, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
    await rename(staging, join(directory, name));
}

async function readJson(directory, name, duration) {
    return waitFor(name, async () => {
        try {
            return JSON.parse(await readFile(join(directory, name), 'utf8'));
        } catch (error) {
            if (error.code === 'ENOENT') return;
            throw error;
        }
    }, duration);
}

async function loopback(directory) {
    const keyPath = join(directory, 'https.key');
    const certPath = join(directory, 'https.crt');
    execFileSync('openssl', [
        'req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
        '-subj', '/CN=' + domain, '-addext', 'subjectAltName=DNS:' + domain,
        '-keyout', keyPath, '-out', certPath,
    ], { env: fixtureEnv, stdio: 'ignore', timeout: 8_000 });
    const key = await readFile(keyPath);
    const cert = await readFile(certPath);
    const spki = new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' });
    const pin = createHash('sha256').update(spki).digest('base64');

    let phase;
    let failure;
    const server = createServer({ key, cert, requestTimeout: 10_000 }, (request, response) => {
        handle(request, response).catch((error) => {
            failure ??= error;
            response.writeHead(400).end('Fixture request refused');
        });
    });
    async function handle(request, response) {
        if (request.url === '/favicon.ico' && request.method === 'GET') {
            response.writeHead(204).end();
            return;
        }
        assert(phase, 'unexpected request before a review was selected');
        if (request.url === phase.path && request.method === 'GET') {
            response.writeHead(200, Object.fromEntries(phase.page.headers)).end(phase.page.html);
            return;
        }

        assert(request.url === '/send-review' && request.method === 'POST', 'unexpected HTTPS request');
        assert(phase.mayPost && phase.posts === 0, 'decision POST before verification or repeated POST');
        phase.posts += 1;
        const chunks = [];
        let size = 0;
        for await (const chunk of request) {
            size += chunk.length;
            assert(size <= limit, 'browser POST exceeds the form limit');
            chunks.push(chunk);
        }
        assert(size > 0, 'empty browser POST');
        await publish(directory, phase.decision + '-post.json', {
            method: request.method,
            path: request.url,
            headers: request.rawHeaders.flatMap((name, index, entries) =>
                index % 2 === 0 ? [[name, entries[index + 1]]] : []
            ),
            body: Buffer.concat(chunks).toString('base64'),
        });
        const result = await readJson(directory, phase.decision + '-result.json', 10_000);
        assert.equal(result.decision, phase.decision, 'unexpected decision from Rust fixture');
        phase.confirmed = true;
        response.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' })
            .end('Rust fixture confirmed ' + result.decision);
    }

    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return {
        port: server.address().port,
        pin,
        select: (decision, page) => {
            assert(!phase || phase.confirmed, 'previous browser decision did not settle');
            phase = { decision, page, path: '/preview/' + decision, posts: 0, mayPost: false };
            return phase;
        },
        assertHealthy: () => {
            if (failure) throw failure;
        },
        close: () => {
            server.close();
            server.closeAllConnections();
        },
    };
}

function devtools(browser) {
    const pending = new Map();
    let nextId = 0;
    let buffered = '';
    browser.stdio[4].setEncoding('utf8').on('data', (chunk) => {
        buffered += chunk;
        let end = buffered.indexOf('\0');
        while (end >= 0) {
            const message = JSON.parse(buffered.slice(0, end));
            buffered = buffered.slice(end + 1);
            const request = pending.get(message.id);
            if (request) {
                pending.delete(message.id);
                clearTimeout(request.timer);
                if (message.error) {
                    const error = new Error('DevTools refused ' + request.method);
                    error.contextChanged = /execution context|cannot find context/i.test(message.error.message);
                    request.reject(error);
                } else {
                    request.resolve(message.result);
                }
            }
            end = buffered.indexOf('\0');
        }
    });
    function close() {
        for (const request of pending.values()) {
            clearTimeout(request.timer);
            request.reject(new Error('Chrome closed during ' + request.method));
        }
        pending.clear();
    }
    browser.on('exit', close);
    browser.stdio[3].on('error', close);
    browser.stdio[4].on('error', close);
    return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
        const id = ++nextId;
        const timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error('DevTools timed out during ' + method));
        }, 5_000);
        pending.set(id, { resolve, reject, timer, method });
        browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
    });
}

function watchProcess(child) {
    return {
        child,
        done: new Promise((resolve) => {
            child.once('exit', (code) => resolve(code));
            child.once('error', () => resolve(null));
        }),
    };
}

async function stopProcess(ownedProcess) {
    if (!ownedProcess) return;
    const { child, done } = ownedProcess;
    if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
    child.kill('SIGTERM');
    const stopped = await Promise.race([done.then(() => true), pause(1_500, false, { ref: false })]);
    if (!stopped) {
        child.kill('SIGKILL');
        await Promise.race([done, pause(1_500)]);
    }
}

// Chrome's virtual authenticator increments a signature counter. The fixture supplies a
// WebAuthn-shaped ES256 assertion with a zero counter while leaving Chromium's input and
// form submission untouched. Only the Rust component decides whether the assertion is valid.
function installPasskey(privateKey, expected) {
    const text = new TextEncoder();
    const hash = (bytes) => crypto.subtle.digest('SHA-256', bytes);
    const base64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
        .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    const fromBase64url = (encoded) => Uint8Array.from(
        atob(encoded.replaceAll('-', '+').replaceAll('_', '/')), (character) => character.charCodeAt(0),
    );
    const key = crypto.subtle.importKey(
        'jwk', privateKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'],
    );
    function derSignature(raw) {
        function integer(bytes) {
            const start = bytes.findIndex((byte, offset) => byte !== 0 || offset === bytes.length - 1);
            const padding = bytes[start] >= 128 ? [0] : [];
            return [2, bytes.length - start + padding.length, ...padding, ...bytes.slice(start)];
        }
        const bytes = new Uint8Array(raw);
        const r = integer(bytes.slice(0, 32));
        const s = integer(bytes.slice(32));
        return Uint8Array.from([48, r.length + s.length, ...r, ...s]).buffer;
    }

    let cancelPrompt;
    let latestChallenge;
    let verificationAllowed = false;
    const evidence = { calls: 0, canceled: 0, trusted: 0, scripted: 0, optionsMatch: false };
    document.addEventListener('click', (event) => {
        const button = event.target.closest('button[name=decision]');
        if (!button) return;
        latestChallenge = button.dataset.challenge;
        evidence[event.isTrusted ? 'trusted' : 'scripted'] += 1;
    }, true);
    globalThis.reviewEvidence = () => ({ ...evidence, promptPending: Boolean(cancelPrompt) });
    globalThis.cancelReviewPrompt = () => cancelPrompt();
    globalThis.allowReviewVerification = () => { verificationAllowed = true; };

    Object.defineProperty(navigator.credentials, 'get', {
        async value({ publicKey: options }) {
            evidence.calls += 1;
            const challenge = base64url(options.challenge);
            const allowed = options.allowCredentials;
            evidence.optionsMatch = (
                options.userVerification === 'required'
                && (options.rpId ?? location.hostname) === location.hostname
                && /^[A-Za-z0-9_-]{43}$/.test(challenge)
                && challenge === latestChallenge
                && allowed?.length === 1
                && allowed[0].type === 'public-key'
                && base64url(allowed[0].id) === expected.credential
            );
            if (!evidence.optionsMatch) throw new Error('WebAuthn options differ from the preview');
            if (!verificationAllowed) {
                await new Promise((resolve, reject) => {
                    cancelPrompt = () => {
                        cancelPrompt = undefined;
                        evidence.canceled += 1;
                        reject(new DOMException('Fixture canceled verification', 'NotAllowedError'));
                    };
                });
            }
            const clientData = text.encode(JSON.stringify({
                type: 'webauthn.get', challenge, origin: location.origin, crossOrigin: false,
            }));
            const authenticatorData = new Uint8Array(37);
            authenticatorData.set(new Uint8Array(await hash(text.encode(location.hostname))));
            authenticatorData[32] = 0x05;
            const signed = new Uint8Array(69);
            signed.set(authenticatorData);
            signed.set(new Uint8Array(await hash(clientData)), authenticatorData.length);
            const rawSignature = await crypto.subtle.sign(
                { name: 'ECDSA', hash: 'SHA-256' }, await key, signed,
            );
            return {
                type: 'public-key', id: expected.credential, rawId: fromBase64url(expected.credential).buffer,
                response: {
                    authenticatorData: authenticatorData.buffer,
                    clientDataJSON: clientData.buffer,
                    userHandle: fromBase64url(expected.userHandle).buffer,
                    signature: derSignature(rawSignature),
                },
                getClientExtensionResults: () => ({}),
            };
        },
    });
}

function inspectPreview(expected, origin, width) {
    const form = document.querySelector('form');
    const confirmation = form?.querySelector('input[type=checkbox][name=confirm]');
    const proof = form?.querySelector('input[type=hidden][name=proof]');
    const send = form?.querySelector('button[name=decision][value=send]');
    const decline = form?.querySelector('button[name=decision][value=decline]');
    const text = document.body.innerText;
    const controlsFit = [confirmation, send, decline].every((control) => {
        if (!control) return false;
        const box = control.getBoundingClientRect();
        return box.width > 0 && box.height > 0 && box.left >= 0 && box.right <= width + 1;
    });
    return {
        topLevelSecure: top === window && isSecureContext && location.origin === origin,
        mailMatches: [...expected.addresses, expected.body, expected.parent].every((part) => text.includes(part)),
        subjectMatches: expected.subject ? text.includes(expected.subject)
            : /(?:no|blank|empty)\s+subject|subject[:\s()]+(?:blank|empty)/i.test(text),
        hasReply: /reply/i.test(text),
        hasForm: form?.method === 'post' && new URL(form.action).pathname === '/send-review'
            && new URL(form.action).origin === origin && form.dataset.credentialId === expected.credential
            && /^[a-f0-9]{64}$/.test(proof?.value ?? ''),
        hasConfirmation: confirmation?.value === 'yes' && !confirmation.checked
            && [...confirmation.labels].some((label) => label.innerText.trim()),
        hasDecisions: send?.innerText.trim() === 'Send this message' && decline?.innerText.trim() === 'Decline'
            && /^[A-Za-z0-9_-]{43}$/.test(send.dataset.challenge)
            && /^[A-Za-z0-9_-]{43}$/.test(decline.dataset.challenge)
            && send.dataset.challenge !== decline.dataset.challenge,
        fitsCompactViewport: controlsFit && innerWidth <= width + 1
            && document.documentElement.scrollWidth <= width + 1,
    };
}

async function press(send, sessionId, key, code, windowsVirtualKeyCode, text) {
    const details = { key, code, windowsVirtualKeyCode };
    await send('Input.dispatchKeyEvent', {
        ...details, type: text ? 'keyDown' : 'rawKeyDown', text,
    }, sessionId);
    await send('Input.dispatchKeyEvent', { ...details, type: 'keyUp' }, sessionId);
}

async function focusWithKeyboard(evaluate, tab, selector) {
    const matches = await evaluate('keyboard focus target', (target) => document.activeElement.matches(target), selector);
    if (!matches) {
        for (let attempt = 0; attempt < 12; attempt += 1) {
            await tab();
            if (await evaluate('keyboard focus target', (target) => document.activeElement.matches(target), selector)) break;
        }
    }
    assert(await evaluate('visible keyboard focus', (target) => {
        const active = document.activeElement;
        const style = getComputedStyle(active);
        const outline = style.outlineStyle !== 'none' && Number.parseFloat(style.outlineWidth) > 0;
        return active.matches(target) && active.matches(':focus-visible')
            && (outline || style.boxShadow !== 'none');
    }, selector), 'review control must be reachable by keyboard with a visible focus indicator');
}

async function exercisePage(send, sessionId, server, origin, phase) {
    async function evaluate(stage, fn, ...args) {
        const expression = '(' + fn.toString() + ')(...' + JSON.stringify(args) + ')';
        const reply = await send('Runtime.evaluate', {
            expression, returnByValue: true, awaitPromise: true,
        }, sessionId);
        if (reply.exceptionDetails) {
            const exception = reply.exceptionDetails.exception?.className;
            const recognized = ['Error', 'TypeError', 'ReferenceError', 'SyntaxError', 'RangeError', 'DOMException'];
            const kind = recognized.includes(exception) ? exception : 'unknown exception';
            throw new Error(phase.decision + ' browser evaluation failed at ' + stage + ' (' + kind + ')');
        }
        return reply.result.value;
    }
    async function loaded(path) {
        try {
            return await evaluate(
                'document readiness', (expectedPath) => document.readyState === 'complete' && location.pathname === expectedPath, path,
            );
        } catch (error) {
            if (error.contextChanged) return false;
            throw error;
        }
    }
    const target = 'button[name=decision][value=' + phase.decision + ']';
    const confirmation = 'input[name=confirm]';
    const tab = () => press(send, sessionId, 'Tab', 'Tab', 9);
    const activate = () => press(send, sessionId, 'Enter', 'Enter', 13, '\r');
    const evidence = () => evaluate('passkey fixture evidence', () => globalThis.reviewEvidence());
    const navigate = await send('Page.navigate', { url: origin + phase.path }, sessionId);
    assert(!navigate.errorText, 'could not navigate to the pinned HTTPS fixture');
    await waitFor('browser preview', () => loaded(phase.path));

    const inspection = await evaluate('rendered review', inspectPreview, phase.page.expected, origin, viewport.width);
    for (const [property, passes] of Object.entries(inspection)) {
        assert(passes, phase.decision + ' preview failed ' + property);
    }
    function noPost(stage) {
        server.assertHealthy();
        assert.equal(phase.posts, 0, 'unexpected form POST ' + stage);
    }
    assert.equal((await evidence()).calls, 0, 'preview must not prompt on load');
    noPost('on load');

    let uncheckedActivations = 0;
    if (phase.decision === 'send') {
        await focusWithKeyboard(evaluate, tab, target);
        await activate();
        const unchecked = await evidence();
        assert.equal(unchecked.trusted, 1, 'unchecked Send control did not receive a trusted activation');
        assert.equal(unchecked.calls, 0, 'unchecked Send must not prompt');
        assert.equal(await evaluate('unchecked confirmation', (selector) =>
            document.querySelector(selector).checked, confirmation), false, 'unchecked Send must not check the box');
        noPost('after activation without confirming');
        uncheckedActivations = unchecked.trusted;
    }

    await focusWithKeyboard(evaluate, tab, confirmation);
    if (phase.decision === 'send') {
        await press(send, sessionId, ' ', 'Space', 32, ' ');
        assert(await evaluate('confirmation state', (selector) => document.querySelector(selector).checked, confirmation));
    }
    await evaluate('scripted click control', (selector) => document.querySelector(selector).click(), target);
    const scripted = await evidence();
    assert.equal(scripted.scripted, 1, 'scripted-click control did not reach the button');
    assert.equal(scripted.calls, 0, 'scripted click must not prompt');
    noPost('after a scripted click');

    await focusWithKeyboard(evaluate, tab, target);
    await activate();
    const prompt = await evidence();
    assert(prompt.optionsMatch && prompt.promptPending && prompt.calls === 1
        && prompt.trusted === uncheckedActivations + 1,
        'first trusted keyboard activation should request the displayed user-verified passkey');
    noPost('while verification is pending');

    await evaluate('cancel passkey prompt', () => globalThis.cancelReviewPrompt());
    const canceled = await evidence();
    assert(canceled.canceled === 1 && !canceled.promptPending && canceled.calls === 1,
        'fixture did not cancel the first passkey prompt');
    noPost('after canceling verification');
    assert(await loaded(phase.path), 'cancellation should keep the preview open');
    if (phase.decision === 'send') {
        assert(await evaluate('confirmation state', (selector) => document.querySelector(selector).checked, confirmation),
            'cancellation should preserve the holder checkbox for an explicit retry');
    }

    await focusWithKeyboard(evaluate, tab, target);
    await evaluate('permit simulated verification', () => globalThis.allowReviewVerification());
    phase.mayPost = true;
    await activate();
    await waitFor('one Rust-confirmed ' + phase.decision + ' decision', async () => {
        server.assertHealthy();
        return phase.confirmed && await loaded('/send-review');
    }, 12_000);
    assert.equal(phase.posts, 1, 'expected one browser POST after verification');
    assert.equal(await evaluate('displayed decision receipt', () => document.body.innerText), 'Rust fixture confirmed ' + phase.decision);
    console.log(phase.decision + ' passed preview, trusted keyboard, cancel, and Rust decision checks');
}

async function main(chrome, testBinary) {
    const directory = await mkdtemp(join(tmpdir(), 'ponsonby-browser-'));
    let server;
    let browser;
    let rust;
    let send;
    try {
        server = await loopback(directory);
        const origin = 'https://' + domain + ':' + server.port;
        const keyPair = await webcrypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
        );
        const privateKey = await webcrypto.subtle.exportKey('jwk', keyPair.privateKey);
        const publicKey = Buffer.from(await webcrypto.subtle.exportKey('raw', keyPair.publicKey));
        rust = watchProcess(spawn(testBinary, [
            'browser_journey::browser_passkey_journey', '--ignored', '--exact',
        ], {
            env: { ...fixtureEnv, PONSONBY_BROWSER_JOURNEY_DIR: directory },
            stdio: ['ignore', 'inherit', 'inherit'],
        }));
        await publish(directory, 'pair.json', { port: server.port, key: publicKey.toString('base64url') });
        const sendPage = await readJson(directory, 'send-page.json', 12_000);

        // Changing HOME can stall TLS navigation on macOS even with a separate Chrome profile.
        browser = watchProcess(spawn(chrome, [
            '--headless', '--remote-debugging-pipe', '--user-data-dir=' + join(directory, 'profile'),
            '--ignore-certificate-errors-spki-list=' + server.pin,
            '--host-resolver-rules=MAP ' + domain + ' 127.0.0.1, MAP * ~NOTFOUND',
            '--no-proxy-server', '--disable-background-networking', '--disable-component-update',
            '--disable-quic', '--disable-sync', '--disable-extensions',
            '--use-mock-keychain', '--password-store=basic', '--no-first-run', '--no-default-browser-check', 'about:blank',
        ], {
            env: fixtureEnv,
            stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
        }));
        send = devtools(browser.child);
        const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
        const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
        await send('Page.enable', {}, sessionId);
        await send('Emulation.setDeviceMetricsOverride', {
            ...viewport, deviceScaleFactor: 1, mobile: true,
        }, sessionId);
        const source = '(' + installPasskey.toString() + ')('
            + JSON.stringify(privateKey) + ',' + JSON.stringify({
                credential: sendPage.expected.credential,
                userHandle: sendPage.expected.userHandle,
            }) + ')';
        const injection = await send('Page.addScriptToEvaluateOnNewDocument', { source }, sessionId);
        assert(injection.identifier, 'Chrome did not register the passkey fixture');

        await exercisePage(send, sessionId, server, origin, server.select('send', sendPage));
        const declinePage = await readJson(directory, 'decline-page.json', 12_000);
        await exercisePage(send, sessionId, server, origin, server.select('decline', declinePage));
        const status = await Promise.race([rust.done, pause(5_000, null, { ref: false })]);
        assert.equal(status, 0, 'Rust browser rehearsal did not exit successfully');
        server.assertHealthy();
    } finally {
        if (send) await send('Browser.close').catch(() => {});
        await Promise.all([stopProcess(browser), stopProcess(rust)]);
        server?.close();
        await rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    }
}

const [chrome, testBinary] = process.argv.slice(2);
if (process.versions.node.split('.')[0] !== '24' || !chrome || !testBinary) {
    console.error('Usage: Node 24 tests/send_review_browser.mjs CHROME OUTBOX_DELIVERY_TEST_BINARY');
    process.exitCode = 2;
} else {
    try {
        await main(chrome, testBinary);
    } catch (error) {
        console.error(error.message);
        process.exitCode = 1;
    }
}
