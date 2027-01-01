// SPDX-License-Identifier: AGPL-3.0-only
// Installation settings are embedded in the static resource. The tool result
// supplies only the request locator, never a destination or a trust decision.
const browser = document.getElementById("browser");
let serverTools = false;

function supportsServerTools(capability) {
  if (!capability || Object.getPrototypeOf(capability) !== Object.prototype) return false;
  return Object.keys(capability).every(name =>
    name === "listChanged" && typeof capability.listChanged === "boolean");
}

function policyPermitsVerification() {
  const name = "publickey-credentials-get";
  const policy = document.permissionsPolicy === undefined
    ? document.featurePolicy : document.permissionsPolicy;
  if (!policy || typeof policy.allowsFeature !== "function") return false;
  if (policy.features !== undefined) {
    const features = policy.features();
    if (!Array.isArray(features) || !features.includes(name)) return false;
  }
  return policy.allowsFeature(name) === true;
}

function canVerifyHere(review) {
  try {
    if (!serverTools || !window.isSecureContext || !crypto.subtle ||
        typeof navigator.credentials?.get !== "function") return false;
    // The original single-origin resource remains a separate, isolated fixture.
    if (!site) return true;
    const ancestors = location.ancestorOrigins;
    const web = "https://chatgpt.com";
    return site.inline && location.origin === site.widget && window.origin === site.widget &&
      ancestors?.length === 1 && ancestors[0] === web && hostOrigin === web &&
      review.rpId === new URL(site.issuer).hostname &&
      typeof window.PublicKeyCredential === "function" &&
      typeof navigator.userActivation?.isActive === "boolean" && policyPermitsVerification();
  } catch {
    return false;
  }
}

function offerBrowser(review) {
  if (!site) return;
  // A fragment stays out of HTTP requests and referrers. The destination must
  // authenticate the holder before resolving the locator to a preview.
  browser.href = site.issuer + "/send-review#" + review.nonce;
  browser.hidden = false;
  browser.addEventListener("click", event => {
    if (!event.isTrusted || !["review", "verifying", "browser"].includes(phase)) {
      event.preventDefault();
      return;
    }
    browserOnly("Continue in Ponsonby. Sign in and use your passkey to confirm the same message.");
  });
}

function browserOnly(message) {
  phase = "browser";
  actions.hidden = true;
  promptController?.abort();
  statusLine.textContent = message;
}
