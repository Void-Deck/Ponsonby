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

async function readTestDetails(text) {
  requireMatch(text.length <= 2048);
  const fields = text.split(".");
  const [version, site, expires, credential, handle, spki, flags] = fields;
  requireMatch(fields.length === 7 && version === "ponsonby-test-v1" &&
    site === base64url(utf8.encode(issuer.origin)) && /^[0-9]{13}$/.test(expires) &&
    (flags === "0" || flags === "8"));
  const until = Number(expires);
  requireMatch(until > Date.now() && until <= Date.now() + 300000);
  const id = decode(credential, 1, 1023);
  const user = decode(handle, 32, 32);
  const publicKey = decode(spki, 91, 91);
  const key = await crypto.subtle.importKey("spki", publicKey,
    {name:"ECDSA", namedCurve:"P-256"}, false, ["verify"]);
  return {until, id, handle:user, key, backupEligible:Number(flags)};
}
