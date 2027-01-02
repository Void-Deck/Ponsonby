// SPDX-License-Identifier: AGPL-3.0-only
"use strict";

const main = document.querySelector("main");
const choices = document.getElementById("choices");
const statusLine = document.getElementById("status");
const options = document.getElementById("options");
const proceed = document.getElementById("continue");
const cancel = document.getElementById("cancel");
let view = main.dataset.view;
let action;
let next;
let answers = {};

function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decode(encoded) {
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

async function exchange(method, body) {
  const endpoint = new URL(main.dataset.path, location.origin);
  if (endpoint.origin !== location.origin || endpoint.pathname !== location.pathname) throw new Error();
  const response = await fetch(endpoint, {
    method,
    headers: {"Content-Type": "application/json", "X-Ponsonby-Passkey-View": view},
    // WebKit can send a null Origin for same-origin mode under no-referrer.
    // Use Fetch's CORS mode for the exact local endpoint. Never follow redirects.
    mode: "cors",
    referrerPolicy: "no-referrer",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (!response.ok) throw new RequestFailed(response.status);
  const step = await response.json();
  view = step.view;
  return step;
}

class RequestFailed extends Error {
  constructor(status) {
    super();
    this.status = status;
  }
}

function show(text) {
  statusLine.textContent = text;
}

function finish(text) {
  view = undefined;
  answers = {};
  next = undefined;
  options.hidden = true;
  show(text);
  statusLine.focus();
}

function unknown() {
  finish("Couldn’t confirm the change. Sign in again and check which passkey is paired.");
}

function offer(label, message, step) {
  next = step;
  options.hidden = false;
  proceed.disabled = false;
  cancel.disabled = false;
  proceed.textContent = label;
  show(message);
  proceed.focus();
}

function decodeDescriptors(descriptors) {
  return descriptors.map(item => ({...item, id: decode(item.id)}));
}

function create(publicKey) {
  return navigator.credentials.create({publicKey: {
    ...publicKey,
    challenge: decode(publicKey.challenge),
    user: {...publicKey.user, id: decode(publicKey.user.id)},
    excludeCredentials: decodeDescriptors(publicKey.excludeCredentials)
  }});
}

function get(publicKey) {
  return navigator.credentials.get({publicKey: {
    ...publicKey,
    challenge: decode(publicKey.challenge),
    allowCredentials: decodeDescriptors(publicKey.allowCredentials)
  }});
}

async function answer(credential) {
  const response = credential.response;
  const assertion = {
    credentialId: encode(credential.rawId),
    clientDataJSON: encode(response.clientDataJSON)
  };
  if (next.kind === "create") {
    const stage = await exchange("POST", {...assertion, attestationObject: encode(response.attestationObject)});
    prompt(stage.options);
    return;
  }
  answers[next.kind] = {
    ...assertion,
    userHandle: response.userHandle == null ? null : encode(response.userHandle),
    authenticatorData: encode(response.authenticatorData),
    signature: encode(response.signature)
  };
  if (next.follow) {
    prompt({prove: {newCredential: next.follow}});
    return;
  }
  const result = await exchange("POST", answers);
  if (result.done !== true) throw new Error();
  finish(action === "remove" ? "Passkey removed from this mailbox." : "Passkey paired with this mailbox.");
}

function prompt(step) {
  if (step.create) {
    offer("Create passkey", "Create a passkey in your password manager or on this device.", {
      kind: "create", publicKey: step.create
    });
  } else if (step.prove?.currentCredential) {
    offer("Verify current passkey", action === "remove"
      ? "Verify the current passkey to remove it from this mailbox."
      : "Verify the passkey currently paired with this mailbox.", {
      kind: "currentCredential", publicKey: step.prove.currentCredential, follow: step.prove.newCredential
    });
  } else if (step.prove?.newCredential) {
    offer("Verify new passkey", "Verify the new passkey to finish setting it up.", {
      kind: "newCredential", publicKey: step.prove.newCredential
    });
  } else {
    throw new Error();
  }
}

function userClick(event) {
  return event.isTrusted && navigator.userActivation?.isActive;
}

async function choose(event) {
  if (!userClick(event)) return;
  action = event.currentTarget.dataset.action;
  choices.hidden = true;
  show("Preparing passkey verification…");
  statusLine.focus();
  try {
    const step = await exchange("POST", {action});
    prompt(step.options);
  } catch (error) {
    const detail = error instanceof RequestFailed ? ` (HTTP ${error.status})` : "";
    finish(`Passkey verification couldn’t start${detail}. No change was made. Sign in again and retry from Your connections.`);
  }
}

async function usePasskey(event) {
  if (!userClick(event) || !next) return;
  proceed.disabled = true;
  cancel.disabled = true;
  show("Follow your browser’s passkey prompt.");
  let credential;
  try {
    credential = await (next.kind === "create" ? create(next.publicKey) : get(next.publicKey));
    if (!credential || credential.type !== "public-key") throw new Error();
  } catch {
    show("Verification didn’t finish. Try again or cancel.");
    proceed.disabled = false;
    cancel.disabled = false;
    proceed.focus();
    return;
  }
  try {
    await answer(credential);
  } catch {
    unknown();
  }
}

async function cancelChange(event) {
  if (!userClick(event)) return;
  proceed.disabled = true;
  cancel.disabled = true;
  try {
    const result = await exchange("DELETE");
    if (result.done !== true) throw new Error();
    finish("Passkey change cancelled.");
  } catch {
    unknown();
  }
}

if (window.top === window && window.isSecureContext && window.PublicKeyCredential &&
    navigator.credentials?.create && navigator.credentials?.get && navigator.userActivation) {
  for (const button of choices.querySelectorAll("button")) {
    button.addEventListener("click", choose);
    button.disabled = false;
  }
  proceed.addEventListener("click", usePasskey);
  cancel.addEventListener("click", cancelChange);
  show("Choose how to manage this mailbox’s passkey.");
}
