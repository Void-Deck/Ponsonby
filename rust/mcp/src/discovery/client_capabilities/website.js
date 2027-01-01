// SPDX-License-Identifier: AGPL-3.0-only
// The user transfers public test material only. It is never an identity,
// grant or proof that the issuer enrolled a particular mailbox.
const issuer = new URL("{{issuer}}");
function decode(text, min, max) {
  requireMatch(/^[A-Za-z0-9_-]+$/.test(text));
  const bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")),
    ch => ch.charCodeAt(0));
  requireMatch(bytes.length >= min && bytes.length <= max && base64url(bytes) === text);
  return bytes;
}

const testDuration = 5 * 60 * 1000;

function detailsExpiry(text) {
  const expires = text.split(".", 4)[2];
  return /^[0-9]{13}$/.test(expires) ? Number(expires) : 0;
}

// Pasting is not a request to verify. Retain unfinished input for at
// most five minutes, or until the website's earlier expiry.
function limitPasteLifetime(field, signal, onExpiry) {
  let timer;
  let deadline;
  function clear() {
    clearTimeout(timer);
    deadline = undefined;
    field.value = "";
  }
  function expire() {
    clear();
    onExpiry();
  }
  field.addEventListener("input", () => {
    if (!field.value) return clear();
    const now = Date.now();
    const until = detailsExpiry(field.value);
    deadline = Math.min(deadline ?? now + testDuration, until || Infinity);
    clearTimeout(timer);
    if (deadline <= now) expire();
    else timer = setTimeout(expire, deadline - now);
  }, {signal});
  signal.addEventListener("abort", clear, {once:true});
  return clear;
}

function readTestDetails(text) {
  requireMatch(text.length <= 2048);
  const fields = text.split(".");
  const [version, site, expires, credential, handle, spki, flags] = fields;
  requireMatch(fields.length === 7 && version === "ponsonby-test-v1" &&
    site === base64url(utf8.encode(issuer.origin)) && /^[0-9]{13}$/.test(expires) &&
    (flags === "0" || flags === "8"));
  const until = Number(expires);
  requireMatch(until > Date.now() && until <= Date.now() + testDuration);
  const id = decode(credential, 1, 1023);
  const user = decode(handle, 32, 32);
  const publicKey = decode(spki, 91, 91);
  return {until, id, handle:user, publicKey, backupEligible:Number(flags)};
}

async function importTestKey({id, handle, publicKey, backupEligible}) {
  const key = await crypto.subtle.importKey("spki", publicKey,
    {name:"ECDSA", namedCurve:"P-256"}, false, ["verify"]);
  return {id, handle, key, backupEligible};
}
