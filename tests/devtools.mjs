// SPDX-License-Identifier: AGPL-3.0-only

import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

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

function startChrome(profile, relatedOrigin) {
    const bypass = ["<-loopback>"];
    const mappings = [];
    const tls = [];
    if (relatedOrigin) {
        bypass.push(relatedOrigin.hostname);
        mappings.push(`MAP ${relatedOrigin.hostname} 127.0.0.1:${relatedOrigin.port}`);
        tls.push("--ignore-certificate-errors-spki-list=" + relatedOrigin.pin);
    }
    mappings.push("MAP * ~NOTFOUND", "EXCLUDE 127.0.0.1");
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
        // DevTools serves the documents. Only the optional issuer can reach the loopback TLS fixture.
        "--proxy-server=http://127.0.0.1:9",
        "--proxy-bypass-list=" + bypass.join(";"),
        "--host-resolver-rules=" + mappings.join(", "),
        ...tls,
        "about:blank"
    ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
}

export async function withOfflineChrome(run, relatedOrigin) {
    const profile = await mkdtemp(join(tmpdir(), "ponsonby-passkey-"));
    const chrome = startChrome(profile, relatedOrigin);
    const finished = once(chrome, "close").catch(() => []);
    const devtools = new DevTools(chrome);
    try {
        await run(devtools);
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
