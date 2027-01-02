// SPDX-License-Identifier: AGPL-3.0-only
"use strict";
const form = document.querySelector("form");
const buttons = form.querySelectorAll("button");
const confirmation = form.elements.namedItem("confirm");
const statusLine = document.getElementById("status");

function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decode(encoded) {
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

async function sign(button) {
  const expectedId = form.dataset.credentialId;
  const publicKey = {
    challenge: decode(button.dataset.challenge),
    rpId: location.hostname,
    userVerification: "required",
    timeout: 60000
  };
  if (expectedId !== undefined) {
    publicKey.allowCredentials = [{type: "public-key", id: decode(expectedId)}];
  }
  const credential = await navigator.credentials.get({publicKey});
  if (!credential) throw new Error();
  const credentialId = encode(credential.rawId);
  if (expectedId !== undefined && credentialId !== expectedId) throw new Error();
  const response = credential.response;
  const assertion = {
    nonce: form.elements.namedItem("proof").value,
    decision: button.value,
    credentialId,
    userHandle: response.userHandle == null ? null : encode(response.userHandle),
    clientDataJSON: encode(response.clientDataJSON),
    authenticatorData: encode(response.authenticatorData),
    signature: encode(response.signature)
  };
  return encode(new TextEncoder().encode(JSON.stringify(assertion)));
}

function lock(locked) {
  for (const button of buttons) button.disabled = locked;
  confirmation.disabled = locked;
}

function hidden(name, value) {
  const field = document.createElement("input");
  field.type = "hidden";
  field.name = name;
  field.value = value;
  form.append(field);
}

async function choose(event) {
  event.preventDefault();
  const button = event.currentTarget;
  if (button.disabled || !event.isTrusted || !navigator.userActivation?.isActive) return;
  const sending = button.value === "send";
  if (sending && !form.reportValidity()) return;
  lock(true);
  statusLine.textContent = sending
    ? "Use your passkey to send this message."
    : "Use your passkey to decline this request.";
  let assertion;
  try {
    assertion = await sign(button);
  } catch {
    lock(false);
    statusLine.textContent = "Verification didn’t finish. Nothing was sent from this page. You can try again.";
    button.focus();
    return;
  }
  // Keep all controls locked while the browser navigates. Never submit twice
  // when the server may have received a decision.
  if (sending) hidden("confirm", "yes");
  hidden("decision", button.value);
  hidden("assertion", assertion);
  statusLine.textContent = "Checking your decision…";
  form.submit();
}

form.addEventListener("submit", event => event.preventDefault());
if (window.top === window && window.isSecureContext && navigator.credentials?.get &&
    navigator.userActivation && window.PublicKeyCredential) {
  for (const button of buttons) button.addEventListener("click", choose);
  lock(false);
  statusLine.textContent = "Use your passkey to confirm either choice. Declining keeps the draft.";
}
