// SPDX-License-Identifier: AGPL-3.0-only
// Keep a missing inspection API distinct from an inconclusive or failed query.
const chatEnabled = "{{chatEnabled}}" === "true";
const chat = "https://chatgpt.com";
const widget = "{{widget}}";

function policyFor(name) {
  try {
    const policy = document.permissionsPolicy ?? document.featurePolicy;
    if (policy == null) return "No API";
    if (typeof policy.allowsFeature !== "function") return "Unknown";
    if (typeof policy.features === "function" && !policy.features().includes(name)) return "Unknown";
    const allowed = policy.allowsFeature(name);
    // An unknown directive can also produce false.
    if (allowed === false && typeof policy.features === "function") return "Blocked";
    if (allowed === true) return "Allowed";
  } catch {}
  return "Unknown";
}

function enclosingSite() {
  if (window.parent === window) return "Outside a chat";
  try {
    const parents = location.ancestorOrigins;
    if (parents?.length) {
      const top = parents[parents.length - 1];
      if (top && top !== "null") return top === chat ? "ChatGPT" : "Unexpected";
    }
  } catch {}
  return "Hidden";
}

function inspect() {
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
  const parentSite = enclosingSite();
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
    parentSite:parentSite === "ChatGPT" ? chat : parentSite,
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
    [parentSite === "Outside a chat", "Open this card inside ChatGPT."],
    [parentSite === "Hidden", "The browser hides the enclosing site."],
    [parentSite === "Unexpected", "Ponsonby can’t verify the enclosing site as ChatGPT. Use the browser test."],
    [!cryptoApi, "This browser can’t check the passkey signature."],
    [!activation, "This browser can’t confirm a button press."]
  ].find(([failed]) => failed);
  if (blocked) return {rows, reason:blocked[1], verify:false, register:false};
  if (get === "No API") {
    // Only the fictional website test may ask the browser to decide on click.
    const reason = chatEnabled
      ? "Permission is unknown. You can try a website test passkey below. Your browser may block the request."
      : "Permission is unknown and website passkeys are off in chat. Use the browser test.";
    return {rows, reason, verify:chatEnabled, register:false};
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

const initial = inspect();
for (const [id, value] of Object.entries(initial.rows)) {
  document.getElementById(id).textContent = value === true ? "Yes" : value === false ? "No" : value;
}
document.getElementById("result").textContent = initial.reason;
