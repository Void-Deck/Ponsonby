// SPDX-License-Identifier: AGPL-3.0-only
// Keep a missing inspection API distinct from an inconclusive or failed query.
const chatEnabled = "{{chatEnabled}}" === "true";
const chatOrigins = new Set(["https://chatgpt.com", "https://skybridge.oaistatic.com"]);
const widget = "{{widget}}";

function policyFor(name) {
  try {
    const modern = document.permissionsPolicy;
    const policy = modern === undefined ? document.featurePolicy : modern;
    if (policy === undefined) return "No API";
    if (!policy || typeof policy !== "object" || typeof policy.allowsFeature !== "function")
      return "Unknown";
    const enumerates = "features" in policy;
    if (enumerates) {
      if (typeof policy.features !== "function") return "Unknown";
      const features = policy.features();
      if (!Array.isArray(features)) return "Unknown";
      for (const feature of features) {
        if (typeof feature !== "string" || !feature.length) return "Unknown";
      }
      if (!features.includes(name)) return "Unknown";
    }
    const allowed = policy.allowsFeature(name);
    // An unknown directive can also produce false.
    if (allowed === false && enumerates) return "Blocked";
    if (allowed === true) return "Allowed";
  } catch {}
  return "Unknown";
}

// These public names can be shown without asking. They never authorize a request.
const publicSites = new Set([
  "https://openai.com", "https://www.openai.com", "https://chat.openai.com",
  "https://www.chatgpt.com", "https://platform.openai.com"
]);

function describeMismatch(origin) {
  if (publicSites.has(origin)) return origin;
  if (origin === widget) return "Couldn’t verify all enclosing sites";
  try {
    const site = new URL(origin);
    if (site.protocol !== "https:" && site.protocol !== "http:") return "App or other non-web address";
    if (site.origin !== origin) return "Unrecognized address";
    const host = site.hostname;
    if (!host.includes(".") || host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host) ||
        host.endsWith(".localhost") || host.endsWith(".local")) return "Local or IP address";
    if (site.protocol === "http:") return "Other HTTP site";
    if (site.port) return "Nonstandard HTTPS port";
    if (host.endsWith(".chatgpt.com")) return "ChatGPT subdomain";
    if (host.endsWith(".openai.com")) return "OpenAI subdomain";
    if (host.endsWith(".web-sandbox.oaiusercontent.com")) return "Sandbox subdomain";
    return "Other HTTPS site";
  } catch {
    return "Unrecognized address";
  }
}

function outerOrigin() {
  try {
    const parents = location.ancestorOrigins;
    const top = parents?.[parents.length - 1];
    if (typeof top === "string" && top !== "null") return top;
  } catch {}
  return "";
}

// A matching outer address alone can conceal a cross-origin frame in the middle.
function allFramesMatchCard() {
  try {
    const parents = location.ancestorOrigins;
    if (!parents?.length || window.origin !== widget) return false;
    let frame = window;
    for (let index = 0; index < parents.length; index++) {
      if (parents[index] !== widget || frame === window.top) return false;
      frame = frame.parent;
      if (frame.origin !== widget) return false;
    }
    return frame === window.top;
  } catch {
    return false;
  }
}

function enclosingSite() {
  if (window.parent === window) return {label:"Outside a chat", problem:"Open this card inside ChatGPT."};
  const top = outerOrigin();
  if (chatOrigins.has(top)) return {label:top, origin:top};
  if (top === widget && allFramesMatchCard()) return {label:"Same as card address", origin:widget};
  if (top) return {
    label:"Unexpected · " + describeMismatch(top),
    problem:"Ponsonby can’t verify the enclosing site as ChatGPT. Use the browser test."
  };
  return {label:"Hidden", problem:"The browser hides the enclosing site."};
}

// This display path has no role in deciding which site can request a passkey.
function undisclosedOrigin() {
  if (window.parent === window) return "";
  const origin = outerOrigin();
  if (!origin || chatOrigins.has(origin) || origin === widget || publicSites.has(origin)) return "";
  try {
    const site = new URL(origin);
    if ((site.protocol === "https:" || site.protocol === "http:") && site.origin === origin)
      return site.origin;
  } catch {}
  return "";
}

function offerSiteDisclosure() {
  if (!undisclosedOrigin()) return;
  const button = document.getElementById("reveal-site");
  const text = document.getElementById("enclosing-origin");
  const hint = document.getElementById("site-hint");
  const [reveal, hide] = button.children;

  function display(origin) {
    const shown = origin !== "";
    text.textContent = origin;
    text.hidden = !shown;
    button.setAttribute("aria-expanded", String(shown));
    reveal.setAttribute("aria-hidden", String(shown));
    hide.setAttribute("aria-hidden", String(!shown));
    hint.setAttribute("aria-hidden", String(shown));
  }

  button.addEventListener("click", event => {
    if (!event.isTrusted || document.hidden) return;
    display(text.hidden ? undisclosedOrigin() : "");
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) display("");
  });
  window.addEventListener("pagehide", () => display(""));
  document.getElementById("site-disclosure").hidden = false;
}

const initialSite = enclosingSite();

function inspect(outerSite = enclosingSite()) {
  let getApi = false;
  let createApi = false;
  try {
    getApi = typeof window.PublicKeyCredential === "function" &&
      typeof navigator.credentials?.get === "function";
    createApi = typeof navigator.credentials?.create === "function" &&
      ["getPublicKey", "getPublicKeyAlgorithm", "getAuthenticatorData"].every(
        method => typeof window.AuthenticatorAttestationResponse?.prototype[method] === "function");
  } catch {}
  const address = !window.origin || window.origin === "null" ? "Hidden" :
    window.origin === widget ? "Matches" : "Mismatch";
  const secure = window.isSecureContext === true;
  const cryptoApi = Boolean(window.crypto?.subtle && window.crypto.getRandomValues);
  const activation = Boolean(navigator.userActivation);
  const get = policyFor("publickey-credentials-get");
  const create = policyFor("publickey-credentials-create");
  const rows = {
    secure, api:getApi, cryptoApi, activation, createApi,
    get:get === "No API" ? "Unknown" : get,
    create:create === "No API" ? "Unknown" : create,
    address:address === "Matches" ? widget : address,
    parentSite:outerSite.label,
    websiteAccess:chatEnabled ? "Enabled" : "Off"
  };
  // Keep every individual result visible even when several checks fail.
  const blocked = [
    [!secure, "This card needs a secure connection."],
    [!getApi, "This browser doesn’t provide the passkey verification API."],
    [get === "Blocked", "This chat blocks passkey verification inside the card."],
    [get !== "Allowed" && get !== "No API", "Ponsonby couldn’t confirm passkey verification permission. Use the browser test."],
    [address === "Hidden", "This card has no visible web address."],
    [address === "Mismatch", "The card address doesn’t match this installation."],
    [!outerSite.origin, outerSite.problem],
    [outerSite.origin !== initialSite.origin, "The enclosing site changed. Open a new card."],
    [!cryptoApi, "This browser can’t check the passkey signature."],
    [!activation, "This browser can’t confirm a button press."]
  ].find(([failed]) => failed);
  if (blocked) return {rows, reason:blocked[1], verify:false, register:false};
  // Only an absent inspection interface leaves the decision to the browser.
  // A failed query, partial answer or explicit refusal never qualifies.
  if (get === "No API" && create === "No API") {
    const reason = createApi
      ? "Permission is unknown. This chat can’t check in advance. You can try creating a test passkey below. Your browser may block the request."
      : chatEnabled
        ? "Permission is unknown. You can try a website test passkey below. Your browser may block the request."
        : "Permission is unknown. Use the browser test to create a passkey.";
    return {rows, reason, verify:chatEnabled, register:createApi};
  }
  if (get === "No API" || create === "No API") {
    return {rows, reason:"Passkey settings changed during the check. Open a new card.", verify:false, register:false};
  }
  const register = createApi && create === "Allowed";
  if (!chatEnabled && !register) {
    return {rows, reason:"Registration is unavailable here and your operator hasn’t enabled website passkeys. Use the browser test.", verify:false, register:false};
  }
  const reason = register ? "The frame permits a verification request. The test below is optional." :
    !createApi ? "This browser can’t create a test key here. Try a website passkey below." :
    create === "Blocked" ? "This chat blocks registration. Try a website passkey below." :
    "Registration permission is unknown. Try a website passkey below.";
  return {rows, reason, verify:chatEnabled, register};
}

const initial = inspect(initialSite);
for (const [id, value] of Object.entries(initial.rows)) {
  document.getElementById(id).textContent = value === true ? "Yes" : value === false ? "No" : value;
}
document.getElementById("result").textContent = initial.reason;
offerSiteDisclosure();
