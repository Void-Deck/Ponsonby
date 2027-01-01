"""Generate an offline browser check for the public MCP Apps client card."""

import argparse
import json
import sys
from pathlib import Path

BROWSER_JOURNEY = r"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Client card browser checks</title>
<style>
body { font: 1rem system-ui, sans-serif; max-width: 54rem; margin: 2rem auto; padding: 0 1rem; }
#checks section { margin: 1.25rem 0; }
output[data-result="pass"] { color: #18572a; }
output[data-result="fail"] { color: #9d1728; }
iframe { display: block; width: 100%; height: 34rem; border: 1px solid #777; }
</style>
<h1>Client card browser checks</h1>
<p>Offline checks use synthetic browser policy and retain the browser’s actual enclosing origin. Open this page from a local file or a local HTTP server.</p>
<p><output id="summary">Waiting for browser checks</output></p>
<section>
<h2>Native browser preview</h2>
<p>The preview uses native browser policy, an opaque frame origin and denied credential permissions.</p>
<button id="preview" type="button">Show preview</button>
</section>
<div id="checks"></div>
<script>
const card = __MCP_UI_RESOURCE__;
const verifyFeature = "publickey-credentials-get";
const registerFeature = "publickey-credentials-create";
const hypotheticalOrigin =
    "https://mcp-endpoint-30393706bcee2d33c92320f6edcb845b.web-sandbox.oaiusercontent.com";
const walkthrough = "https://issuer.example.test/authorize?view=passkey-test";
const localParentReason = window.location.protocol === "file:"
    ? "The browser hides the enclosing site."
    : "Ponsonby can’t verify the enclosing site as ChatGPT. Use the browser test.";

const rowLabels = ["Secure context", "Passkey API", "Passkey verification", "Passkey registration"];
const cases = [
    {
        name: "Modern policy takes precedence",
        environment: {modern: [true, false], legacy: [false, true]},
        expected: ["Yes", "Yes", "Allowed", "Blocked"]
    },
    {
        name: "Modern denial cannot fall through to legacy allowance",
        environment: {modern: [false, false], legacy: [true, true]},
        expected: ["Yes", "Yes", "Blocked", "Blocked"]
    },
    {
        name: "Legacy policy admits registration only",
        environment: {legacy: [false, true]},
        expected: ["Yes", "Yes", "Blocked", "Allowed"]
    },
    {
        name: "Unknown verification feature",
        environment: {modern: [false, true], known: [registerFeature]},
        expected: ["Yes", "Yes", "Unknown", "Allowed"]
    },
    {
        name: "Policy without feature enumeration",
        environment: {modern: [true, false], unlisted: true},
        expected: ["Yes", "Yes", "Allowed", "Unknown"]
    },
    {
        name: "No policy interface",
        environment: {},
        expected: ["Yes", "Yes", "Unknown", "Unknown"]
    },
    {
        name: "Insecure context with affirmative policy",
        environment: {secure: false, modern: [true, true]},
        expected: ["No", "Yes", "Allowed", "Allowed"]
    },
    {
        name: "Missing passkey API with affirmative policy",
        environment: {api: false, modern: [true, true]},
        expected: ["Yes", "No", "Allowed", "Allowed"]
    },
    {
        name: "Opaque window origin with affirmative policy",
        reason: "This card has no visible web address.",
        environment: {origin: "null", modern: [true, true]},
        expected: ["Yes", "Yes", "Allowed", "Allowed"]
    },
    {
        name: "Local enclosing site with both permissions",
        environment: {modern: [true, true]},
        expected: ["Yes", "Yes", "Allowed", "Allowed"],
        reason: localParentReason
    }
];

function installEnvironment(environment, verify, register) {
    const forbiddenCalls = [];
    Object.defineProperty(window, "fixtureForbiddenCalls", {value: forbiddenCalls});

    function rejectCall(name) {
        return function () {
            forbiddenCalls.push(name);
            throw new Error("Unexpected browser API call in client card");
        };
    }

    const features = [verify, register];
    function makePolicy(values) {
        if (values === undefined) return undefined;

        const policy = {
            allowsFeature(feature) {
                return values[features.indexOf(feature)] === true;
            }
        };
        if (!environment.unlisted) {
            policy.features = () => environment.known ?? features;
        }
        return policy;
    }

    class SimulatedPublicKeyCredential {}
    for (const method of [
        "isUserVerifyingPlatformAuthenticatorAvailable", "isConditionalMediationAvailable",
        "getClientCapabilities"
    ]) {
        SimulatedPublicKeyCredential[method] = rejectCall("PublicKeyCredential." + method);
    }

    Object.defineProperty(document, "permissionsPolicy", {value: makePolicy(environment.modern)});
    Object.defineProperty(document, "featurePolicy", {value: makePolicy(environment.legacy)});
    Object.defineProperty(window, "isSecureContext", {value: environment.secure});
    Object.defineProperty(window, "origin", {value: environment.origin});
    Object.defineProperty(window, "PublicKeyCredential", {
        value: environment.api ? SimulatedPublicKeyCredential : undefined
    });
    // Credential Management can exist without the PublicKeyCredential interface.
    Object.defineProperty(navigator, "credentials", {
        value: {get: rejectCall("credentials.get"), create: rejectCall("credentials.create")}
    });

    for (const method of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "open"]) {
        window[method] = rejectCall(method);
    }
    navigator.sendBeacon = rejectCall("sendBeacon");
    document.addEventListener("securitypolicyviolation", () => forbiddenCalls.push("CSP violation"));
}

function frameHtml(environment) {
    const csp = "<meta http-equiv=\"Content-Security-Policy\" content=\""
        + "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        + "base-uri 'none'; form-action 'none'\">";
    let prelude = csp;
    if (environment !== undefined) {
        const input = {secure: true, api: true, origin: hypotheticalOrigin, ...environment};
        const invocation = `(${installEnvironment})(${JSON.stringify(input)}, ${JSON.stringify(verifyFeature)}, ${JSON.stringify(registerFeature)})`;
        prelude += "<script>" + invocation + "</" + "script>";
    }
    // Insert the fixture before the card executes, preserving the original markup.
    const head = card.match(/<head(?:\s[^>]*)?>/i);
    const doctype = card.match(/^\s*<!doctype\b[^>]*>/i);
    const insertion = head ?? doctype;
    if (insertion === null) return prelude + card;
    const index = insertion.index + insertion[0].length;
    return card.slice(0, index) + prelude + card.slice(index);
}

function hasExactKeys(value, keys) {
    return value !== null && typeof value === "object" && !Array.isArray(value)
        && Object.keys(value).length === keys.length
        && keys.every(key => Object.hasOwn(value, key));
}

function isInitializeRequest(message) {
    if (!hasExactKeys(message, ["jsonrpc", "id", "method", "params"])) return false;
    if (message.jsonrpc !== "2.0" || message.method !== "ui/initialize") return false;
    if (!Number.isSafeInteger(message.id) && typeof message.id !== "string") return false;

    const params = message.params;
    if (!hasExactKeys(params, ["appInfo", "protocolVersion", "appCapabilities"])) return false;
    if (!hasExactKeys(params.appInfo, ["name", "version"])) return false;
    return params.protocolVersion === "2026-01-26"
        && typeof params.appInfo.name === "string" && params.appInfo.name.length > 0
        && typeof params.appInfo.version === "string" && params.appInfo.version.length > 0
        && hasExactKeys(params.appCapabilities, []);
}

function isInitializedNotice(message) {
    if (message === null || typeof message !== "object") return false;
    const validFields = Object.hasOwn(message, "params")
        ? hasExactKeys(message, ["jsonrpc", "method", "params"]) && hasExactKeys(message.params, [])
        : hasExactKeys(message, ["jsonrpc", "method"]);
    return validFields && message.jsonrpc === "2.0"
        && message.method === "ui/notifications/initialized";
}

function isSizeNotice(message) {
    if (!hasExactKeys(message, ["jsonrpc", "method", "params"])) return false;
    if (message.jsonrpc !== "2.0" || message.method !== "ui/notifications/size-changed") return false;
    const sizes = message.params;
    if (sizes === null || typeof sizes !== "object" || Array.isArray(sizes)) return false;
    const dimensions = Object.keys(sizes);
    return dimensions.length > 0 && dimensions.every(dimension =>
        ["width", "height"].includes(dimension)
        && Number.isFinite(sizes[dimension]) && sizes[dimension] >= 0
    );
}

const checksByFrame = new Map();
let appIdentity;
window.addEventListener("message", event => {
    const check = checksByFrame.get(event.source);
    if (check === undefined) return;

    const message = event.data;
    if (!check.requested && isInitializeRequest(message)) {
        const info = message.params.appInfo;
        const identity = JSON.stringify([info.name, info.version]);
        appIdentity ??= identity;
        if (identity !== appIdentity) check.unexpectedMessages += 1;

        check.requested = true;
        event.source.postMessage({
            jsonrpc: "2.0",
            id: message.id,
            result: {
                protocolVersion: "2026-01-26",
                hostInfo: {name: "Offline browser fixture", version: "1.0.0"},
                hostCapabilities: {}
            }
        }, "*");
        return;
    }
    if (check.requested && !check.initialized && isInitializedNotice(message)) {
        check.initialized = true;
        return;
    }
    if (check.requested && isSizeNotice(message)) return;

    check.unexpectedMessages += 1;
    if (check.observed) check.report();
});

function updateSummary() {
    const results = [...document.querySelectorAll("#checks output")];
    const passed = results.filter(result => result.dataset.result === "pass").length;
    const pending = results.filter(result => result.dataset.result === undefined).length;
    const failed = results.length - passed - pending;
    document.getElementById("summary").textContent =
        `${passed}/${cases.length} passed, ${failed} failed, ${pending} pending`;
}

function checkFrame(testCase) {
    const scenario = document.createElement("section");
    const title = document.createElement("h2");
    const status = document.createElement("output");
    const diagnostics = document.createElement("p");
    const frame = document.createElement("iframe");
    const check = {
        requested: false,
        initialized: false,
        unexpectedMessages: 0,
        observed: false,
        report() {
            const frameDocument = frame.contentDocument;
            const body = frameDocument?.body;
            const heading = [...(body?.querySelectorAll("h1,h2,h3,h4,h5,h6,[role=heading]") ?? [])]
                .some(node => node.innerText.trim() === "Can this chat use passkeys?"
                    && node.getClientRects().length > 0);
            const visibleText = body?.innerText.replace(/\s+/g, " ").trim() ?? "";
            const observed = rowLabels.map(label => {
                const row = new RegExp(label + "\\s*[:–—-]?\\s*(Allowed|Blocked|Unknown|Yes|No)\\b");
                return visibleText.match(row)?.[1] ?? "Missing";
            });
            const expectedRows = observed.every((value, index) => value === testCase.expected[index]);
            const report = frameDocument?.querySelector("#result")?.innerText.trim() ?? "";
            const positiveReport = report.includes("The frame permits a verification request");
            const passkeyActions = [...(body?.querySelectorAll("button") ?? [])]
                .filter(button => button.getClientRects().length > 0)
                .map(button => button.innerText.trim());
            const canCreate = passkeyActions.includes("Create test passkey");
            const offersApproval = passkeyActions.includes("Approve test email");
            const buttonsMatch = !canCreate && !offersApproval;
            const reasonMatches = testCase.reason === undefined || report.includes(testCase.reason);
            const standalone = frameDocument?.querySelector("a#standalone");
            const linkRelations = standalone?.rel.split(/\s+/).sort().join(" ");
            const walkthroughAvailable = standalone?.href === walkthrough && standalone.target === "_blank"
                && linkRelations === "noopener noreferrer" && standalone.getClientRects().length > 0;
            const browserSupportClaim = /(?:^|[.!?]\s+)(?:your|this) (?:device|browser|chat) (?:can use|supports?) passkeys(?:[.!]|$)/i;
            const verificationClaim = /(?:^|[.!?]\s+)passkey verification (?:works|succeeded|is supported)(?:[.!]|$)/i;
            const claimsSupport = browserSupportClaim.test(visibleText) || verificationClaim.test(visibleText);
            const reportIsAccurate = !positiveReport && reasonMatches && !claimsSupport;
            const forbiddenCalls = frame.contentWindow?.fixtureForbiddenCalls;
            const hasNoSideEffects = forbiddenCalls?.length === 0 && check.unexpectedMessages === 0;
            const frameWindow = frame.contentWindow;
            const environmentLoaded = frameWindow?.origin === (testCase.environment.origin ?? hypotheticalOrigin)
                && frameWindow?.isSecureContext === (testCase.environment.secure ?? true)
                && (typeof frameWindow?.PublicKeyCredential === "function") === (testCase.environment.api ?? true);
            const handshakeCompleted = check.requested && check.initialized;
            const passed = heading && expectedRows && reportIsAccurate && hasNoSideEffects
                && environmentLoaded && handshakeCompleted && walkthroughAvailable && buttonsMatch;
            status.textContent = testCase.name + (passed ? " — PASS" : " — FAIL");
            status.dataset.result = passed ? "pass" : "fail";
            diagnostics.textContent = `Rows in display order: ${observed.join(", ")}. `
                + `Expected: ${testCase.expected.join(", ")}. `
                + `Heading: ${heading}. Accurate report: ${reportIsAccurate}. `
                + `Visible passkey buttons: ${buttonsMatch}. Environment: ${environmentLoaded}. `
                + `Bridge: ${handshakeCompleted}. Walkthrough: ${walkthroughAvailable}. `
                + `Forbidden calls: ${forbiddenCalls?.join(", ") || "none"}. `
                + `Unexpected messages: ${check.unexpectedMessages}.`;
            updateSummary();
        }
    };
    status.textContent = testCase.name + " — pending";
    frame.title = testCase.name;
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin");
    frame.setAttribute("allow", "publickey-credentials-get 'none'; publickey-credentials-create 'none'");
    // The settle window lets the app process the host reply and immediate effects.
    frame.addEventListener("load", () => window.setTimeout(() => {
        check.observed = true;
        check.report();
    }, 500), {once: true});
    frame.srcdoc = frameHtml(testCase.environment);
    title.append(status);
    scenario.append(title, diagnostics, frame);
    document.getElementById("checks").append(scenario);
    checksByFrame.set(frame.contentWindow, check);
}

cases.forEach(checkFrame);
updateSummary();

document.getElementById("preview").addEventListener("click", event => {
    const frame = document.createElement("iframe");
    frame.title = "Client card under native browser policy";
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("allow", "publickey-credentials-get 'none'; publickey-credentials-create 'none'");
    frame.srcdoc = frameHtml();
    event.currentTarget.replaceWith(frame);
    checksByFrame.set(frame.contentWindow, {
        requested: false, initialized: false, unexpectedMessages: 0, observed: false
    });
});
</script>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("card", type=Path, help="card.html captured using capture_browser_passkey_response")
    fixture = parser.parse_args().card.read_text(encoding="utf-8")
    card = json.dumps(fixture).replace("<", "\\u003c")
    sys.stdout.write(BROWSER_JOURNEY.replace("__MCP_UI_RESOURCE__", card))


if __name__ == "__main__":
    main()
