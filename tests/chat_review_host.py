#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run a fictional MCP Apps host on a private loopback port for the manual chat test."""

import argparse
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST_PAGE = r"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Ponsonby local passkey rehearsal</title>
<h1>Chat review rehearsal</h1>
<p id="status" role="status">Generating a fictional test key.</p>
<iframe id="card" title="Send review" sandbox="allow-scripts allow-same-origin"
        width="750" height="750"></iframe>
<script>
const statusText = document.querySelector('#status');
const card = document.querySelector('#card');
const decision = '__FIXTURE_DECISION__';
const message = '__FIXTURE_MESSAGE__';
const sentCopy = __FIXTURE_SENT_COPY__;
const label = decision === 'send' ? 'Send this message' : 'Decline';
const text = new TextEncoder();
const urlAlphabet = /\+/g;
const credentialId = Uint8Array.of(0xff, 0xfb, ...text.encode('fictional-journey-credential'));
const userHandle = Uint8Array.of(0xa5, 0xff, ...text.encode('fictional-journey-user-handle'));
const origin = 'https://review.example.test';
const rp = 'review.example.test';
let keyPair = null;
let reviewRaw = null;
let cardResult = null;
let expectedMail = null;
let notified = false;
let syntheticChecked = false;
let displayChecked = false;
let trustedButton = false;
let verificationCalls = 0;
let rejectedObserved = false;
let issuedAssertion = false;
let toolCalls = 0;
let failed = false;

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const sha256 = bytes => crypto.subtle.digest('SHA-256', bytes);
const base64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(urlAlphabet, '-').replace(/\//g, '_').replace(/=+$/, '');
function bytes(value) {
  if (Object.prototype.toString.call(value) === '[object ArrayBuffer]') return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new Error('The app did not supply BufferSource data.');
}
function sameBytes(left, right) {
  return left.length === right.length && left.every((byte, i) => byte === right[i]);
}
async function request(path, value) {
  const response = await fetch(path, value === undefined ? {} : {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(value),
  });
  if (response.status === 202) return null;
  if (!response.ok) throw new Error('Local rehearsal request failed.');
  return response.json();
}
async function awaitValue(path, tries) {
  for (let attempt = 0; attempt < tries; attempt++) {
    const value = await request(path);
    if (value !== null) return value;
    await delay(150);
  }
  throw new Error('Local rehearsal did not reach the next stage in time.');
}
function send(message) {
  card.contentWindow.postMessage({jsonrpc: '2.0', ...message}, window.location.origin);
}
function fail() {
  if (failed) return;
  failed = true;
  statusText.textContent = 'Local rehearsal failed. Check the Rust test output.';
}
function displayFailure(field) {
  fail();
  statusText.textContent = `Local rehearsal failed. The review card did not show the expected ${field}.`;
}
function buttonName(element) {
  return element.textContent.trim().replace(/\s+/g, ' ');
}
function visible(element) {
  if (!element) return false;
  const window = element.ownerDocument.defaultView;
  for (let current = element; current; current = current.parentElement) {
    const style = window.getComputedStyle(current);
    if (current.hidden || style.display === 'none' || style.visibility === 'hidden'
        || style.visibility === 'collapse' || Number(style.opacity) === 0) return false;
  }
  return true;
}
function sameText(element, expected) {
  return visible(element) && element.textContent.replace(/\r\n/g, '\n') === expected;
}
function exactTag(tag, expected) {
  const elements = [...card.contentDocument.querySelectorAll(tag)].filter(visible);
  return elements.length === 1 && sameText(elements[0], expected);
}
function detailTerms(label) {
  return [...card.contentDocument.querySelectorAll('dl dt')]
    .filter(term => term.textContent.trim() === label);
}
function exactDetail(terms, expected) {
  const term = terms[0];
  const detail = term?.nextElementSibling;
  return terms.length === 1 && visible(term) && detail?.localName === 'dd' && sameText(detail, expected);
}
function replyMismatch(reply) {
  const modes = new Map([['reply', 'Reply'], ['replyAll', 'Reply all']]);
  const expectedMode = modes.get(reply.mode);
  const otherMode = [...modes.values()].find(label => label !== expectedMode);
  const modeTerms = detailTerms(expectedMode);
  if (!expectedMode || detailTerms(otherMode).length || modeTerms.length !== 1 || !visible(modeTerms[0])) {
    return 'reply mode';
  }
  if (!exactDetail(modeTerms, reply.inReplyTo)) return 'reply parent';
  if (!exactDetail(detailTerms('References'), reply.references.join('\n'))) return 'ordered references';
  return null;
}
function sentCopyMismatch() {
  const folder = expectedMail.sentFolder;
  const elements = [...card.contentDocument.querySelectorAll('body *')].filter(visible);
  if (!elements.some(element => sameText(element, folder)
      || element.innerText?.includes(`“${folder}”`) || element.innerText?.includes(`"${folder}"`))) {
    return 'private Sent folder';
  }
  const detail = 'dd, p, li, aside, div, section, small';
  const disclosures = elements
    .filter(element => element.matches(detail) && !element.querySelector(detail))
    .flatMap(element => element.innerText.trim().replace(/\s+/g, ' ').split(/[.!?,;]|\bbut\b/i));
  const retainsBcc = disclosures.some(clause => /\bbcc\b/i.test(clause)
    && /\b(?:keep\w*|retain\w*|include\w*|stor\w*|sav\w*|preserv\w*|remain\w*|stay\w*)\b/i.test(clause)
    && /\b(?:sent|private|copy)\b/i.test(clause)
    && !/\b(?:no|not|never|without)\b/i.test(clause));
  return retainsBcc ? null : 'explanation of Bcc in the private Sent copy';
}
function displayMismatch() {
  if (!exactTag('h1', expectedMail.subject)) return 'subject';
  if (!exactTag('article', expectedMail.body)) return 'message body';
  for (const [label, values] of Object.entries({
    From: [expectedMail.from], To: expectedMail.to, Cc: expectedMail.cc, Bcc: expectedMail.bcc,
  })) {
    const terms = detailTerms(label).filter(visible);
    if (!exactDetail(terms, values.length ? values.join('\n') : 'None')) return `${label} addresses`;
  }
  const reply = replyMismatch(expectedMail.reply);
  if (reply !== null) return reply;
  return sentCopy ? sentCopyMismatch() : null;
}
function verifyDisplay() {
  const mismatch = displayMismatch();
  if (mismatch !== null) {
    displayFailure(mismatch);
    throw new Error('Card review differs from the saved fixture.');
  }
}
async function confirmVisibleStatus(result) {
  const text = result?.content?.[0]?.text;
  if (typeof text !== 'string' || !text.trim()) throw new Error('Missing Rust terminal status.');
  const expected = text.replace(/\r\n/g, '\n');
  for (let attempt = 0; attempt < 45; attempt++) {
    const statuses = [...card.contentDocument.querySelectorAll('[role="status"]')];
    if (statuses.some(status => sameText(status, expected))) return;
    await delay(150);
  }
  displayFailure('terminal status');
  throw new Error('The card never displayed the Rust terminal status.');
}
function enabledDecisionButtons() {
  return [...card.contentDocument.querySelectorAll('button')].filter(button => (
    ['Send this message', 'Decline'].includes(buttonName(button)) && visible(button)
      && !button.matches(':disabled') && !button.closest('[inert]')
      && [...button.getClientRects()].some(rect => rect.width > 0 && rect.height > 0)
  ));
}
function readyDecisionButton() {
  const ready = enabledDecisionButtons().filter(button => button.getAttribute('aria-disabled') !== 'true');
  const sendButtons = ready.filter(button => buttonName(button) === 'Send this message');
  const declineButtons = ready.filter(button => buttonName(button) === 'Decline');
  if (sendButtons.length !== 1 || declineButtons.length !== 1) return null;
  return decision === 'send' ? sendButtons[0] : declineButtons[0];
}
function decisionWaitingNotice() {
  return [...card.contentDocument.querySelectorAll('[role="status"]')]
    .filter(visible)
    .map(status => buttonName(status))
    .find(text => /\bdo not send again\b/i.test(text) && /\bcheck\b[^.!?]*\brequest\b/i.test(text));
}
async function checkLateResult(originalId) {
  if (decisionWaitingNotice()) throw new Error('The waiting notice appeared before 30 seconds.');
  const frame = card.contentWindow;
  frame.advanceFixtureDecisionClock();
  const notice = decisionWaitingNotice();
  if (!notice || enabledDecisionButtons().length !== 0) {
    displayFailure('waiting notice with both decisions unavailable');
    throw new Error('The review did not stay non-actionable during the wait.');
  }
  const wrongId = 'fixture-unmatched-decision';
  if (originalId === wrongId) throw new Error('Fixture response ID must differ from the decision ID.');
  const receivedWrongId = new Promise(resolve => {
    function observe(event) {
      if (event.source !== window || event.origin !== window.location.origin || event.data?.id !== wrongId) return;
      frame.removeEventListener('message', observe);
      resolve();
    }
    frame.addEventListener('message', observe);
  });
  send({id: wrongId, result: {content: [{type: 'text', text: 'Unmatched fixture outcome.'}]}});
  await receivedWrongId;
  if (toolCalls !== 1 || verificationCalls !== 2 || decisionWaitingNotice() !== notice
      || enabledDecisionButtons().length !== 0) {
    displayFailure('unchanged waiting notice after an unrelated result');
    throw new Error('An unmatched result changed the review.');
  }
}
async function waitForReviewDisplay() {
  let mismatch = null;
  for (let attempt = 0; attempt < 60; attempt++) {
    if (readyDecisionButton()) {
      mismatch = displayMismatch();
      if (mismatch === null) return;
    }
    await delay(150);
  }
  if (mismatch !== null) displayFailure(mismatch);
  throw new Error('The review did not show both enabled decision buttons and the exact message.');
}
async function checkSyntheticClick() {
  await waitForReviewDisplay();
  await request('/display', {mailFieldsMatch: true});
  verifyDisplay();
  const button = readyDecisionButton();
  if (!button) throw new Error('Decision buttons disappeared before the synthetic control.');
  displayChecked = true;
  if (card.contentWindow.navigator.userActivation.isActive) throw new Error('Synthetic negative requires inactive frame.');
  button.click();
  await delay(800);
  if (failed || verificationCalls !== 0 || toolCalls !== 0) throw new Error('Synthetic click activated approval.');
  syntheticChecked = true;
  statusText.textContent = `Synthetic click was ignored. Click “${label}” to exercise rejected verification.`;
}
// Web Crypto returns raw r || s; the WebAuthn ES256 assertion field uses DER.
function derSignature(raw) {
  const values = new Uint8Array(raw);
  if (values.length !== 64) throw new Error('Expected an ES256 fixture signature.');
  function integer(half) {
    let offset = 0;
    while (half[offset] === 0 && offset < half.length - 1) offset++;
    const value = [...half.subarray(offset)];
    if (value[0] & 0x80) value.unshift(0);
    return [0x02, value.length, ...value];
  }
  const pair = [...integer(values.subarray(0, 32)), ...integer(values.subarray(32))];
  return Uint8Array.of(0x30, pair.length, ...pair).buffer;
}
async function firstVerificationRejected() {
  try {
    statusText.textContent = 'Fictional authenticator rejected the first verification.';
    await delay(800);
    if (failed || toolCalls !== 0 || verificationCalls !== 1) throw new Error('Rejected verification emitted work.');
    await request('/rejection', {trustedClick: true, verificationRejected: true});
    rejectedObserved = true;
    statusText.textContent = `Rejected verification emitted no call. Click “${label}” again for the verified assertion.`;
  } catch (_) {
    fail();
  }
}
window.resolveFictionalPasskey = async (source, options) => {
  const reliedOnTrustedClick = trustedButton;
  trustedButton = false;
  verificationCalls++;
  try {
    if (failed || source !== card.contentWindow || !displayChecked || !syntheticChecked || !reliedOnTrustedClick) {
      throw new Error('The fixture must be requested by the expected trusted click.');
    }
    verifyDisplay();
    const publicKey = options?.publicKey;
    const domain = sentCopy ? 'ponsonby/chat-send/v2' : 'ponsonby/chat-send/v1';
    const challenge = await sha256(text.encode(`${domain}\n${decision}\n${reviewRaw}`));
    const allowed = publicKey?.allowCredentials;
    if (publicKey?.rpId !== rp || publicKey?.userVerification !== 'required'
        || allowed?.length !== 1 || allowed[0].type !== 'public-key'
        || !sameBytes(bytes(allowed[0].id), credentialId)
        || !sameBytes(bytes(publicKey.challenge), new Uint8Array(challenge))) {
      throw new Error('App requested different WebAuthn options.');
    }
    if (verificationCalls === 1) {
      void firstVerificationRejected();
      throw new DOMException('Fictional verification rejected.', 'NotAllowedError');
    }
    if (verificationCalls !== 2 || !rejectedObserved) throw new Error('Unexpected verification order.');
    const clientData = text.encode(JSON.stringify({
      type: 'webauthn.get', challenge: base64url(challenge), origin, crossOrigin: false,
    }));
    const authData = new Uint8Array(37);
    authData.set(new Uint8Array(await sha256(text.encode(rp))));
    authData[32] = 0x05;
    const clientHash = new Uint8Array(await sha256(clientData));
    const signed = Uint8Array.of(...authData, ...clientHash);
    const signature = await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, keyPair.privateKey, signed);
    issuedAssertion = true;
    return {
      type: 'public-key', id: base64url(credentialId.buffer), rawId: credentialId.slice().buffer,
      response: {authenticatorData: authData.buffer, clientDataJSON: clientData.buffer,
        signature: derSignature(signature), userHandle: userHandle.slice().buffer},
      getClientExtensionResults: () => ({}),
    };
  } catch (error) {
    if (error?.name !== 'NotAllowedError') fail();
    throw new DOMException('Fictional verification rejected.', 'NotAllowedError');
  }
};
card.addEventListener('load', () => {
  if (!cardResult) return;
  card.contentDocument.addEventListener('click', event => {
    const button = event.target.closest('button');
    if (button && buttonName(button) === label && event.isTrusted
        && card.contentWindow.navigator.userActivation.isActive) {
      trustedButton = true;
    }
  }, {capture: true});
});
window.addEventListener('message', async event => {
  if (event.origin !== window.location.origin || event.source !== card.contentWindow) return;
  const {id, method, params, jsonrpc} = event.data ?? {};
  if (jsonrpc !== '2.0') return;
  try {
    if (method === 'ui/initialize') {
      send({id, result: {protocolVersion: '2026-01-26',
        hostInfo: {name: 'Ponsonby fictional local host', version: '1.0.0'},
        hostCapabilities: {serverTools: {}}, hostContext: {}}});
    } else if (method === 'ui/notifications/initialized' && cardResult && !notified) {
      notified = true;
      send({method: 'ui/notifications/tool-result', params: cardResult});
      await checkSyntheticClick();
    } else if (method === 'tools/call') {
      toolCalls++;
      const verifiedClick = !failed && rejectedObserved && issuedAssertion && toolCalls === 1
        && params?.name === 'decide_send_draft' && params?.arguments?.decision === decision;
      await request('/decision', {verifiedClick, arguments: params?.arguments ?? {}});
      if (!verifiedClick || typeof id === 'undefined') return fail();
      await checkLateResult(id);
      statusText.textContent = 'The card showed its waiting notice. Both decisions remain unavailable while Rust completes.';
      const result = await awaitValue('/result', 180);
      send({id, result});
      await confirmVisibleStatus(result);
      await request('/terminal', {statusMatches: true});
      statusText.textContent = 'The card displayed the exact verified outcome from Rust after the waiting notice.';
    }
  } catch (_) {
    fail();
  }
});
async function start() {
  keyPair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign', 'verify']);
  if (keyPair.privateKey.extractable) throw new Error('Private key is extractable.');
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const device = Array.from(publicKey, byte => byte.toString(16).padStart(2, '0')).join('');
  await request('/pair', {device, decision, message, sentCopy});
  // Both files must be present before loading the iframe and starting its handshake.
  [expectedMail, cardResult] = await Promise.all([awaitValue('/expected', 300), awaitValue('/review', 300)]);
  reviewRaw = cardResult?._meta?.['ponsonby/review'];
  const review = JSON.parse(reviewRaw);
  if (review.device !== device || review.credentialId !== base64url(credentialId.buffer) || review.rpId !== rp) {
    throw new Error('Rust review and fictional passkey do not match.');
  }
  if (sentCopy ? !expectedMail.sentFolder || review.sentFolder !== expectedMail.sentFolder
      : Object.hasOwn(review, 'sentFolder')) {
    throw new Error('The private Sent folder in the review does not match the fixture.');
  }
  statusText.textContent = 'Waiting for the sandboxed review card.';
  card.src = '/card';
}
start().catch(fail);
</script>
</html>
"""

# Run before the resource's scripts. Stub WebAuthn and advance only the waiting timer.
CARD_PRELUDE = b"""<script>
{
    const schedule = window.setTimeout.bind(window);
    const cancel = window.clearTimeout.bind(window);
    const waitingTimer = -1;
    let waiting = null;
    window.setTimeout = (callback, milliseconds, ...args) => {
        if (milliseconds !== 30000) return schedule(callback, milliseconds, ...args);
        if (waiting !== null) throw new Error('Multiple decision waiting timers.');
        waiting = () => callback.apply(window, args);
        return waitingTimer;
    };
    window.clearTimeout = id => {
        if (id === waitingTimer) waiting = null;
        else cancel(id);
    };
    window.advanceFixtureDecisionClock = () => {
        if (waiting === null) throw new Error('The card did not schedule a 30-second waiting notice.');
        const callback = waiting;
        waiting = null;
        callback();
    };
}
Object.defineProperty(window.navigator, 'credentials', {
    configurable: false,
    value: Object.freeze({ get: options => window.parent.resolveFictionalPasskey(window, options) })
});
</script>\n"""


def unique_object(fields):
    value = dict(fields)
    if len(value) != len(fields):
        raise ValueError("duplicate JSON key")
    return value


def affirmative_fields(value, *fields):
    return (isinstance(value, dict) and set(value) == set(fields)
            and all(value[field] is True for field in fields))


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def do_GET(self):
        if self.path == "/":
            page = HOST_PAGE.replace("__FIXTURE_DECISION__", self.server.decision)
            page = page.replace("__FIXTURE_MESSAGE__", self.server.message)
            page = page.replace("__FIXTURE_SENT_COPY__", json.dumps(self.server.sent_copy))
            self.send_bytes(200, page.encode(), "text/html; charset=utf-8")
            return
        resource = {
            "/card": ("card.html", "text/html; charset=utf-8"),
            "/review": ("review.json", "application/json"),
            "/expected": ("expected.json", "application/json"),
            "/result": ("result.json", "application/json"),
        }.get(self.path)
        if resource is None:
            self.send_bytes(404, b"{}", "application/json")
            return
        filename, mime = resource
        try:
            data = (self.server.state / filename).read_bytes()
        except FileNotFoundError:
            self.send_bytes(202, b"{}", "application/json")
            return
        if self.path == "/card":
            doctype = re.match(br"\s*<!doctype html\s*>", data, re.IGNORECASE)
            offset = doctype.end() if doctype else 0
            data = data[:offset] + CARD_PRELUDE + data[offset:]
        self.send_bytes(200, data, mime)

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096 or self.headers.get_content_type() != "application/json":
                raise ValueError("invalid request framing")
            if self.headers.get("Origin") != f"http://127.0.0.1:{self.server.server_port}":
                raise ValueError("request did not originate from the local fixture")
            value = json.loads(self.rfile.read(size), object_pairs_hook=unique_object)
            if self.path == "/pair" and isinstance(value, dict):
                if (set(value) != {"device", "decision", "message", "sentCopy"}
                        or not isinstance(value["device"], str)
                        or value["decision"] != self.server.decision
                        or value["message"] != self.server.message
                        or value["sentCopy"] is not self.server.sent_copy):
                    raise ValueError("pairing shape")
                if re.fullmatch(r"04[0-9a-f]{128}", value["device"]) is None:
                    raise ValueError("invalid device key")
                filename = "pair.json"
            elif self.path == "/decision" and isinstance(value, dict):
                if set(value) != {"verifiedClick", "arguments"} or not isinstance(value["verifiedClick"], bool):
                    raise ValueError("decision framing")
                if not isinstance(value["arguments"], dict):
                    raise ValueError("decision arguments must be an object")
                filename = "decision.json"
            elif self.path == "/rejection" and affirmative_fields(value, "trustedClick", "verificationRejected"):
                filename = "rejection.json"
            elif self.path == "/display" and affirmative_fields(value, "mailFieldsMatch"):
                filename = "display.json"
            elif self.path == "/terminal" and affirmative_fields(value, "statusMatches"):
                filename = "terminal.json"
            else:
                raise ValueError("unknown request")
            # The lock makes creating the one-shot input and exposing its complete bytes indivisible.
            with self.server.write_lock:
                target = self.server.state / filename
                if target.exists():
                    raise ValueError("input already supplied")
                staging = target.with_suffix(".staging")
                with staging.open("xb") as file:
                    file.write(json.dumps(value).encode())
                os.replace(staging, target)
        except (TypeError, ValueError, OSError):
            self.send_bytes(400, b"{}", "application/json")
            return
        self.send_bytes(200, b"{}", "application/json")

    def send_bytes(self, code, data, mime):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, _format, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path, help="empty private temporary directory shared with the local Rust test")
    parser.add_argument("--decision", choices=("send", "decline"), default="send")
    parser.add_argument("--message", choices=("standard", "whitespace", "empty"),
                        help="defaults to standard for send and whitespace-only subject for decline")
    parser.add_argument("--sent-copy", action="store_true", help="exercise review with a fictional private Sent grant")
    args = parser.parse_args()
    if (args.state.is_symlink() or not args.state.is_dir()
            or args.state.stat().st_mode & 0o077 or any(args.state.iterdir())):
        parser.error("state must be an empty private directory (for example created by mktemp -d)")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.state = args.state
        server.decision = args.decision
        server.sent_copy = args.sent_copy
        server.message = args.message or ("standard" if args.decision == "send" else "whitespace")
        server.write_lock = threading.Lock()
        print(f"http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
