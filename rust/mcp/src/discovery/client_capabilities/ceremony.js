function requireMatch(ok) {
  if (!ok) throw new Error("Test verification failed");
}

function equal(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

// WebAuthn encodes ES256 as a DER sequence of positive integers.
// Web Crypto expects two fixed-width unsigned values.
function signatureBytes(buffer) {
  const der = new Uint8Array(buffer);
  requireMatch(der.length >= 8 && der.length <= 72 && der[0] === 48 && der[1] === der.length - 2);
  const signature = new Uint8Array(64);
  let at = 2;
  for (const end of [32, 64]) {
    requireMatch(der[at++] === 2);
    const size = der[at++];
    requireMatch(size > 0 && size <= 33 && at + size <= der.length && der[at] < 128);
    const value = der.subarray(at, at + size);
    at += size;
    const padded = value[0] === 0;
    if (padded) requireMatch(size > 1 && value[1] >= 128);
    const digits = padded ? value.subarray(1) : value;
    requireMatch(digits.length <= 32);
    signature.set(digits, end - digits.length);
  }
  requireMatch(at === der.length);
  return signature;
}

class FrameMismatch extends Error {}

function hasSameOriginFrameFields(client) {
  return (client.crossOrigin === false || client.crossOrigin === undefined) &&
    client.topOrigin === undefined;
}

async function checkCeremony(credential, challenge, rpId, creating) {
  requireMatch(credential?.type === "public-key" && credential.rawId.byteLength > 0 &&
    credential.rawId.byteLength <= 1023);
  const response = credential.response;
  const client = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(response.clientDataJSON));
  if (client.origin !== window.origin || !{{matchesFrame}}) throw new FrameMismatch();
  requireMatch(client.type === (creating ? "webauthn.create" : "webauthn.get") &&
    client.challenge === base64url(challenge));

  const data = new Uint8Array(creating ? response.getAuthenticatorData() : response.authenticatorData);
  requireMatch(data.length >= 37 && equal(data.subarray(0, 32), await hash(utf8.encode(rpId))));
  const flags = data[32];
  // Require user presence and verification, and consistent backup flags.
  requireMatch((flags & 5) === 5 && (!(flags & 16) || (flags & 8)));
  if (creating) {
    const id = new Uint8Array(credential.rawId);
    requireMatch((flags & 64) && data.length > 55 + id.length &&
      data[53] * 256 + data[54] === id.length && equal(data.subarray(55, 55 + id.length), id));
  } else {
    requireMatch(!(flags & 64));
  }
  return data;
}

async function register(rpId, name, signal, {hints, onResponse} = {}) {
  const challenge = random();
  const handle = random();
  const credential = await navigator.credentials.create({signal, publicKey:{
    rp:{id:rpId, name:"Ponsonby test"},
    user:{id:handle, name, displayName:name},
    challenge, hints, pubKeyCredParams:[{type:"public-key", alg:-7}],
    authenticatorSelection:{residentKey:"required", requireResidentKey:true, userVerification:"required"},
    attestation:"none", timeout:60000
  }});
  onResponse?.();
  const data = await checkCeremony(credential, challenge, rpId, true);
  const response = credential.response;
  requireMatch(response.getPublicKeyAlgorithm() === -7);
  const publicKey = new Uint8Array(response.getPublicKey());
  const key = await crypto.subtle.importKey("spki", publicKey,
    {name:"ECDSA", namedCurve:"P-256"}, false, ["verify"]);
  return {id:new Uint8Array(credential.rawId), handle, key, publicKey, backupEligible:data[32] & 8};
}

async function verify(rpId, passkey, message, signal, canRequest, onResponse) {
  // A distinct purpose prevents this proof from ever representing a send.
  const review = JSON.stringify({nonce:base64url(random()), message});
  const challenge = await hash(utf8.encode("ponsonby/fictional-email/v1\napprove\n" + review));
  // The test can expire or lose permission while the challenge is prepared.
  requireMatch(canRequest());
  const credential = await navigator.credentials.get({signal, publicKey:{
    challenge, rpId, userVerification:"required", timeout:60000,
    allowCredentials:[{type:"public-key", id:passkey.id}]
  }});
  onResponse?.();
  const data = await checkCeremony(credential, challenge, rpId, false);
  const response = credential.response;
  requireMatch(equal(new Uint8Array(credential.rawId), passkey.id) &&
    (data[32] & 8) === passkey.backupEligible &&
    (response.userHandle === null || equal(new Uint8Array(response.userHandle), passkey.handle)));
  const signed = new Uint8Array(data.length + 32);
  signed.set(data);
  signed.set(await hash(response.clientDataJSON), data.length);
  requireMatch(await crypto.subtle.verify({name:"ECDSA", hash:"SHA-256"}, passkey.key,
    signatureBytes(response.signature), signed));
}
