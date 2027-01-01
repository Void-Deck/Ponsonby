// SPDX-License-Identifier: AGPL-3.0-only
// The issuer serves this script inline alongside the shared fictional ceremony.
// There is no message bridge or credential exchange with the application.
const utf8 = new TextEncoder();
const hash = async bytes => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
const random = () => crypto.getRandomValues(new Uint8Array(32));
const byId = id => document.getElementById(id);

function supported() {
  try {
    return window.top === window && window.isSecureContext &&
      window.origin === location.origin && location.protocol === "https:" &&
      /^[a-z0-9.-]+\.[a-z][a-z0-9-]*$/i.test(location.hostname) &&
      typeof window.PublicKeyCredential === "function" && window.crypto?.subtle &&
      typeof navigator.credentials?.create === "function" &&
      typeof navigator.credentials?.get === "function" &&
      typeof window.AuthenticatorAttestationResponse?.prototype.getPublicKey === "function" &&
      typeof window.AuthenticatorAttestationResponse?.prototype.getPublicKeyAlgorithm === "function" &&
      typeof window.AuthenticatorAttestationResponse?.prototype.getAuthenticatorData === "function";
  } catch {
    return false;
  }
}

function start() {
  const site = location.hostname;
  const name = "Ponsonby test " + base64url(random()).slice(0, 8);
  byId("site").textContent = site;
  byId("name").textContent = name;
  byId("key").hidden = false;
  const preview = byId("message");
  const message = preview.innerText;
  const create = byId("register-test");
  const approve = byId("approve-test");
  const end = byId("end-test");
  const status = byId("status");
  const transfer = byId("transfer");
  const details = byId("test-details");
  const copied = byId("copy-status");
  const lifetime = new AbortController();
  let deadline;
  let timer;
  let passkey;
  let pending = false;

  function finish(text) {
    if (lifetime.signal.aborted) return;
    lifetime.abort();
    clearTimeout(timer);
    passkey = undefined;
    details.value = copied.textContent = "";
    transfer.hidden = true;
    create.hidden = approve.hidden = end.hidden = true;
    status.textContent = text;
    status.focus();
  }

  function expire() {
    finish("Test expired. Reload this page to start again.");
  }

  function current() {
    if (lifetime.signal.aborted) return false;
    if (Date.now() >= deadline.wall || performance.now() >= deadline.monotonic) expire();
    else if (!supported() || !preview.isConnected || preview.innerText !== message)
      finish("The example changed. Reload this page to start again.");
    return !lifetime.signal.aborted;
  }

  async function step(event) {
    const button = event.currentTarget;
    if (!event.isTrusted || navigator.userActivation?.isActive === false ||
        button.hidden || pending || (button === approve) !== Boolean(passkey)) return;
    if (!deadline) {
      const duration = 5 * 60 * 1000;
      deadline = {wall:Date.now() + duration, monotonic:performance.now() + duration};
      timer = setTimeout(expire, duration);
    }
    if (!current()) return;
    end.hidden = false;
    button.disabled = pending = true;
    try {
      if (button === create) {
        status.textContent = "Follow your device’s instructions to create the test passkey.";
        const key = await register(site, name, lifetime.signal);
        if (!current()) return;
        passkey = key;
        if ("{{chatEnabled}}" === "true") {
          details.value = ["ponsonby-test-v1", base64url(utf8.encode(window.origin)), deadline.wall,
            base64url(key.id), base64url(key.handle), base64url(key.publicKey), key.backupEligible].join(".");
          transfer.hidden = false;
        }
        create.hidden = true;
        approve.hidden = false;
        status.textContent = "Test passkey ready. Review the fictional email, then verify it with your passkey.";
        approve.focus();
      } else {
        status.textContent = "Verify the example with your test passkey.";
        await verify(site, passkey, message, lifetime.signal, current);
        if (current()) finish("Test approval verified. No email was sent.");
      }
    } catch (error) {
      if (!current()) return;
      if (error?.name === "NotAllowedError" || error?.name === "AbortError") {
        status.textContent = "Request canceled or blocked. Nothing approved. Try again or end the test.";
      } else if (button === create) {
        finish("Couldn’t create or check the test passkey. Check your password manager for a saved key.");
      } else {
        status.textContent = "Couldn’t verify this test approval. Try again or end the test.";
      }
    } finally {
      button.disabled = pending = false;
    }
  }

  byId("copy-details").addEventListener("click", async event => {
    if (!event.isTrusted || transfer.hidden || pending || !passkey || !current()) return;
    try {
      await navigator.clipboard.writeText(details.value);
      if (current()) copied.textContent = "Copied. Paste only into the test box in the card.";
    } catch {
      if (!current()) return;
      details.focus();
      details.select();
      copied.textContent = "Copy the selected text using your device’s Copy command.";
    }
  });
  create.addEventListener("click", step);
  approve.addEventListener("click", step);
  end.addEventListener("click", event => {
    if (event.isTrusted && !end.hidden) finish("Test ended. Nothing was approved or sent.");
  });
  window.addEventListener("pagehide", () => finish("Test ended. Reload to try again."), {once:true});
  status.textContent = "Create a test passkey, then verify it within five minutes.";
  create.hidden = false;
}

if (supported()) start();
