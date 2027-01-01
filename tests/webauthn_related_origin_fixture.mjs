// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";

export async function withRelatedOriginFixture(issuer, list, run) {
    const hostname = new URL(issuer).hostname;
    const directory = await mkdtemp(join(tmpdir(), "ponsonby-webauthn-"));
    let server;
    try {
        const config = join(directory, "tls.cnf");
        const privateKey = join(directory, "key.pem");
        const certificate = join(directory, "cert.pem");
        await writeFile(config, "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=leaf\n"
            + "[subject]\nCN=Fictional passkey fixture\n[leaf]\n"
            + "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            + "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + hostname + "\n",
        { mode: 0o600, flag: "wx" });
        const generated = spawnSync("openssl", [
            "req", "-config", config, "-new", "-newkey", "rsa:2048", "-x509",
            "-sha256", "-nodes", "-days", "1", "-keyout", privateKey, "-out", certificate
        ], { stdio: "ignore", timeout: 5_000 });
        assert.equal(generated.status, 0, "generate a throwaway certificate for the offline issuer");
        const [key, cert] = await Promise.all([readFile(privateKey), readFile(certificate)]);
        const identity = new X509Certificate(cert);
        assert.equal(identity.checkHost(hostname), hostname);
        const spki = identity.publicKey.export({ format: "der", type: "spki" });
        const pin = createHash("sha256").update(spki).digest("base64");

        const requests = [];
        server = createServer({ key, cert }, (request, response) => {
            const wellKnown = request.method === "GET"
                && request.headers.host === hostname
                && request.url === "/.well-known/webauthn";
            const favicon = request.method === "GET"
                && request.headers.host === hostname
                && request.url === "/favicon.ico";
            if (favicon) {
                response.writeHead(204).end();
                return;
            }
            requests.push({
                wellKnown,
                hadCookie: "cookie" in request.headers,
                hadAuthorization: "authorization" in request.headers,
                hadReferrer: "referer" in request.headers
            });
            if (!wellKnown) {
                response.writeHead(404).end();
                return;
            }
            response.writeHead(200, {
                "content-type": "application/json",
                "cache-control": "no-store"
            });
            response.end(JSON.stringify({ origins: list }));
        });
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
        await run({ hostname, pin, port: server.address().port, requests });
    } finally {
        if (server) {
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
        }
        await rm(directory, { recursive: true, force: true });
    }
}
