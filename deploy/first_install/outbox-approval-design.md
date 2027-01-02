# Outbox send approval design

This design covers approval and the guarded SMTP component for
[issue #135](https://github.com/Void-Deck/Ponsonby/issues/135).
Saving a draft never sends mail. The default installation leaves sending off.
The [optional direct setup](approved-sending.md) supports requesting a
review in chat and signing the decision in a browser. The
[installed tests](../../tests/installed_upgrade/README.md#rehearse-approval-of-one-fictional-draft)
use fictional mailboxes and a local mail sink.

## Approval boundary

An assistant request can name only a saved managed draft and its expected
revision. **Allow send requests** starts unchecked for each connection.
The mailbox owner must choose a verified draft destination and grant
both save and open access. Checking folders again clears the request choice.
The signed-in connections view shows the choice. On an enabled installation,
the holder must also select **Allow approved sends** and enroll a passkey
before the app can request review. Neither choice approves a message.

Prefer a review card inside the conversation. The mailbox holder makes the
decision. The assistant may request review and report the result. A chat
reply, tool call or automation alone cannot approve a message.

Show the sending mailbox, all To, Cc and Bcc addresses, the subject, the
entire plain-text body and any reply context before offering **Send this
message** or **Decline**. Do not let the assistant supply replacement fields
at approval. Reopen a changed message for a new decision. Both review paths
must claim the same pending request so only one can submit it.

### In-chat review component

A mailbox holder can review the exact saved message in an embedded
card. The offline rehearsal uses a simulated passkey and a local mail
server. Installed readers never expose the inline decision tool.

The Rust adapter describes two tools for a future host.

- `request_send_draft` accepts only a managed root `reference` and
  `expectedRevision`. Resolve these in the authenticated mailbox.
  Verify explicit permission to request submission and present this
  draft in the host. A request opens a review for at most five minutes.
  It cannot contact SMTP. The assistant receives a pending status.
- `decide_send_draft` accepts one decision with a passkey assertion.
  Even a caller with the entire review and both tool definitions must
  prove the holder verified that specific decision. A chat reply,
  automation or button click alone cannot do that.

The [MCP Apps bridge](https://developers.openai.com/plugins/build/chatgpt-ui)
carries the message and challenge in [component metadata](https://developers.openai.com/plugins/reference).
The decision tool has app-only visibility. Treat all client data as
untrusted. Tool visibility and host prompts cannot authorize a send.
The card displays plain text. **Approve in browser** stays available even
when **Send this message** and **Decline** are available in chat. Either
decision requires passkey verification. A decline leaves the draft intact.

#### Choose where to verify

The development adapter `http::send_review::ReviewSite` builds the v2 card
from the configured sign-in site and MCP endpoint. Review starts in the
card. Use the website by default. The browser link opens a new tab for the
same request. It carries only the private review nonce in the URL fragment.
The holder signs in through Mailcow to enroll the passkey. In the
installed service, the private link opens one preview without another
Mailcow sign-in. **Anyone who gets the unused link can read the full
draft, including Bcc.** Keep it out of chat text, logs and email.
Only the enrolled passkey can confirm a decision.

Offer the inline buttons only in the exact approved card, directly inside
`https://chatgpt.com`, with positive verification permission and an
available credential API. Check again on a trusted click and before
forwarding a proof. Native app frames, unrecognized hosts and unavailable
policy checks use the website. Canceling the prompt leaves the link
available. Switching to the browser during a prompt discards its result.
Once the card submits a decision, hide all approval controls. If the
receipt is missing, check the outcome before taking further action.

Both paths use one server-side `PendingReview`. The installed service
offers the browser path only. The page removes the fragment from browser
history before the user chooses **Review the draft**. A same-origin POST
exchanges the random 256-bit locator for that preview and a short-lived,
host-only review cookie. Reusing the link fails. The cookie cannot open
any other draft or grant mailbox access. A new preview in the same browser
replaces the current review cookie.

The adapter rechecks the original session, grant, pairing generation and
saved draft at preview and decision. It queues the preview while it still
holds the local permission and draft checks. The website gets a separate challenge
for each choice. The original access expiry or five minutes, whichever
comes first, ends both the review and the pending reservation. A restart
discards pending links and views.

If the service confirms that the original session or pairing is gone,
it withdraws the pending request when the holder uses the link or page.
A new request also checks for a replaced pairing. An unavailable store
or missing live draft blocks the review. Without conclusive evidence
the reservation can remain until its deadline.

The reader checks the session, pairing and draft again when the
mail server asks for the message body. Ponsonby hands the first bytes to
the TLS writer under those local checks. It waits for the result after
releasing them. If a check fails, Ponsonby closes the connection before
sending the body. A confirmed refusal requires a new review. If delivery is uncertain, Ponsonby blocks another
submission of that draft even after a restart.

#### What the server verifies

The [WebAuthn assertion](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
must match the registered credential, app origin and embedding origin.
For v2 the relying party ID is the full host of the sign-in site on
both paths. The operator must authorize the exact card as a
[related origin](https://www.w3.org/TR/webauthn-3/#sctn-related-origins).
For inline decisions the server also requires that exact signed card
origin, a cross-origin assertion and the exact ChatGPT web top origin.
The isolated v1 fixture continues to use its own app host.
This adapter accepts previously verified, counterless ES256 credentials
without extensions. It requires the registered backup eligibility, user
presence and user verification. Unsupported credentials fail closed.

The challenge is SHA-256 of the UTF-8 bytes of the review domain,
LF, the literal decision (`send` or `decline`), LF and the exact review
JSON string. This string includes a fresh random nonce and every field
presented for review. Do not reserialize it. A proof for another decision,
message or card fails without consuming the pending review.

Use `ponsonby/chat-send/v1` for the original review. A review that includes
a private Sent copy displays the exact folder and explains that the copy
includes Bcc. It carries `sentFolder` only in the private review and uses
`ponsonby/chat-send/v2`. An older card cannot approve an effect it did
not show. The signed-in browser binds the same choice in its review stamp.

Keep `ChatReview` only in memory, bound to the holder, connection, session
and pairing. Discard it at expiry or restart. Bound outstanding views
and cap decision requests at 8 KiB before buffering. Keep all review and
assertion data out of logs. For either choice recheck the live draft and
grant generation under the writer lock. A changed version or renewed
grant needs a new review. Browser and chat share the same claim.
If the result is uncertain, check the request before any further
action. Never resubmit automatically.

#### Before enabling a host

1. Provide separate mailbox-holder enrollment through Mailcow. Register
   the passkey with a fresh challenge, an opaque user handle and verified
   ownership. No tool or MCP bearer credential may register, replace or
   recover it. Let the holder remove it. Change the grant generation on
   replacement, withdrawal or regrant. Recheck it inside the claim.
2. Require an isolated origin, trusted host and complete, unobscured
   display. Confirm passkey support in the embedded frame, including
   permission to use `publickey-credentials-get`. For a cross-origin
   frame require the signed top origin to match the configured host.
   A passkey confirms user verification. The host must protect what
   the holder sees. Do not enable a client that can silently authorize
   decisions or substitute a different review.
3. Enforce that connection’s request permission and the separate holder
   pairing when exposing the registered tools. Bind the browser preview
   to its own short-lived session. Only a signed decision from the
   paired holder can authorize submission.
   Test enrollment, withdrawal and both review surfaces before activation.

#### ChatGPT compatibility

The [catalog](../../CONTRIBUTING.md#adding-an-mcp-tool) includes
`check_client_capabilities` and both send tool names in one change.
Previous sessions must review the additions together. An opted-in service exposes the request tool only with a paired passkey,
open and save access, the request grant and the separate submission grant.
The assistant cannot call a decision tool.

The [compatibility check](permissions.md#check-chat-compatibility) loads
a static MCP App resource under the same authentication rules as the tool.
It inspects the effective browser policy locally. The card exchanges only
initialization and sizing messages with the host. No tool argument,
reported capability or affirmative result is proof of a holder action.

ChatGPT assigns each remote app a [sandbox origin](https://developers.openai.com/plugins/build/chatgpt-ui#widget-origins).
An app cannot select its passkey origin by declaring a domain.
The [MCP Apps permission list](https://apps.extensions.modelcontextprotocol.io/api/variables/app.McpUiResourcePermissionsSchema.html)
does not promise access to passkeys. A cross-origin frame needs
[permission from its ancestors](https://www.w3.org/TR/webauthn-3/#sctn-permissions-policy).
A passkey enrolled for the installation website cannot simply be used
on the generated origin. Check the actual origin, frame permission,
enrollment and a user-verified assertion in each host. Keep the inline
route disabled until they pass.

#### Fictional approval in the compatibility card

The [optional device test](permissions.md#try-a-fictional-approval)
uses `client-capabilities-v7.html`. Refresh cached tool metadata to load
it. The catalog names, grants and session marker stay the same. Opening
the card inspects policy without invoking WebAuthn. It displays each
precondition and always links to the issuer’s standalone test.

Both in-chat paths require the exact [generated sandbox
origin](https://developers.openai.com/plugins/guides/widget-origin-migration)
for the configured MCP URL and a trusted user gesture. The fictional
test compares the browser's initial frame information with the current
frame and the returned [WebAuthn client data](https://www.w3.org/TR/webauthn-3/#dictdef-collectedclientdata).

- Under `https://chatgpt.com` or `https://skybridge.oaistatic.com`,
  require `crossOrigin: true` and a `topOrigin` equal to the exact
  outermost site that started this test. The two sites cannot substitute
  for each other.
- When the app embeds the card at its own generated origin, require at
  least one ancestor. Every ancestor must report that exact origin and
  be accessible as such all the way to the top. Require `crossOrigin`
  to be false or absent and `topOrigin` to be absent. A top-level copy
  of the card cannot qualify.

These arrangements describe browser behavior. They cannot identify a
particular app or establish authority to send mail. The desktop and
mobile tests add no site to the issuer's related-origin list. A same-origin
parent can read the card, so use fictional data only. Keep the signed-in
review and real approval checks separate.

An unavailable or unexpected outermost site disables both paths.
The enclosing-site row describes a mismatch locally. By default it names
only a fixed list of public sites. For an unexpected site shown as a
category, a trusted press can reveal the exact HTTP or HTTPS origin
reported by the browser for the outermost frame. If the row says
**Hidden**, there is no address to reveal.
The card shows plain text and clears it on hide, page exit or loss of
document visibility. The address stays out of messages and storage.
Revealing or hiding it leaves the card height unchanged.
The card reserves space for the steps to avoid signaling decisions by resizing.

The chat-only path uses the full sandbox hostname as the relying party.
One action creates a discoverable test key. The card suggests a local
authenticator without requiring one. A phone or security key can still work.
A second requests a user-verified assertion for the unmodified example.

The standalone test at `GET /authorize?view=passkey-test` requires
the configured issuer Host. Mixing the test selector with OAuth parameters
fails before sign-in or cookies. The response ignores cookies, forbids
framing and script connections, pins inline scripts and styles by hash
and permits passkey operations only on the site itself. It checks the
exact HTTPS origin and uses the sign-in hostname as the relying party.
Both standalone ceremonies reject cross-origin results and any top origin.

With [operator opt-in](../../setup/README.md#chatgpt-passkey-tests),
the sign-in site serves one [related origin](https://web.dev/articles/webauthn-related-origin-requests)
at `GET /.well-known/webauthn`. This allows supporting browsers to request
credentials for that relying party from the exact card origin. It has
site-wide effects. It cannot be restricted to the test or one mailbox.
A missing or mismatched setting publishes no trust. The reader recomputes
the origin from its installed resource, independently of the installer.

After website registration the holder can manually transfer the issuer,
expiry, public key, credential ID, random handle and backup eligibility
into the card. These fields are untrusted public test data. They cannot
establish website enrollment or mailbox identity. The card never accepts
a relying party from pasted data. It uses its configured issuer hostname
and requires the exact credential. No cross-site script bridge carries
the details. The browser may fetch the issuer’s related-origin list.
This path needs no registration in chat.

If the browser exposes neither policy inspection API, the card shows
**Unknown**. The holder can try creating and verifying a test passkey
in the card. The website-key option still requires operator opt-in.
The browser enforces its own policy on each request. If an inspection
API exists, the card requires an affirmative result for verification
and, for chat-created keys, registration too. A denial, failed query or
inconclusive answer disables the affected path. The card checks again
before requesting a credential and before accepting a result. This
exception never applies to mailbox enrollment or a send decision.

Each assertion checks its relying party, exact signed origin, frame context,
user verification, challenge and ES256 signature. A fresh nonce, test
purpose, decision and visible example bind the approval. A mismatch in
the returned frame details ends the test. The card distinguishes a
browser refusal (`NotAllowedError`), interruption (`AbortError`) and
site refusal (`SecurityError`) without displaying exception details or
assuming the person canceled. Pasting details alone never starts
verification. Unsubmitted details clear by their deadline, including
when the user leaves the card idle. The card distinguishes waiting for the
device from checking a returned credential. Each press starts a 60-second
limit within the original five-minute test and any earlier website expiry.
The card aborts pending work and checks both elapsed and wall time before
accepting results, even if a background tab delayed the timer. An ended or
expired test cannot accept a late result. The user can remove the test key
separately.

No credential, assertion or decision returns to Ponsonby or the assistant.
This exercise creates no pending send request, saved draft or SMTP
connection. It cannot establish that a host presented a trustworthy review.

### Browser fallback

Use the browser when the host cannot establish the required separation or
cannot display the entire review. A private link can locate a pending request.
Treat the unused link like the draft itself. Never send it to the assistant.
A GET, preview, link visit or automated fetch cannot approve it. Protect
the decision against cross-site requests. Keep review URLs, proofs,
recipients and content out of diagnostics.

### Shared checks

The approval component verifies the canonical saved source against the draft
revision. It accepts only managed plain-text drafts with at least one
recipient. For a reply the review must show the reply mode, the parent
message identifier and the thread references from that exact source.
Forward drafts are ineligible until the review can show their source lineage.
It compares the approval with a fresh observation of the holder, connection,
session, grant, mailbox, qualified folder and UIDVALIDITY, enrollment, managed
root, draft UID, revision, sender and exact persisted bytes. The bytes include
the full recipient lists. The caller supplies the original message marker,
qualified head and current grant. The current IMAP read and browser and MCP
authentication belong to their existing services. The grant generation must
change at withdrawal or regrant and old generations must stay retired.

Decline, withdrawal and expiry close a pending request. The submit path
invalidates a request when its authenticated holder presents the reviewed proof
and the live grant or draft differs. SQLite serializes changes and commits the
claim before it returns. A restart or lost outcome leaves that claim consumed.
A surviving in-process submission can report acceptance, definite rejection or
unknown. An accepted or uncertain effect blocks another request for the same
managed root across revisions and connections. A definite rejection permits
only a new request with new review. Decline and failure leave the draft intact.

The caller supplies the current time with the fresh draft. When that evidence
is unavailable, the ledger cannot determine whether the deadline passed.
Review then reports a change. An attempted submission with valid review
proof invalidates the pending request, even if a previous status check showed
it as expired. Neither result permits submission.

The approval database stores keyed identifiers and snapshot fingerprints with
timestamps and state. The installation must keep the file in private, durable
storage, persist initial file creation and protect the stable key and backups.
A restored or newly initialized database cannot prove that a later send did not
happen. Before enabling delivery, the installation recovery design must prevent
restored state from reviving approval or permitting repeat submission after a
possible effect. The activation caller must also coordinate local withdrawal
and draft edits at the final effect boundary. SQLite does not lock Mailcow.

A backup can contain a pending request for a message that Mailcow
accepted after the backup finished. Checking the restored database key,
schema and draft revision would still succeed. The original installation
must preserve the later submission record across recovery and invalidate
pending reviews. If it cannot prove that history, keep sending off for
the affected drafts. Neither signing in again nor an empty Sent folder
proves a previous submission failed. The wizard does not back up the optional approval stores.

### Recovering approval history

The development component `ApprovalStorage` owns the ledger and the
[mailbox passkey store](passkey-enrollment.md) for one service lifetime.
It keeps a checkpoint outside the backup that an operator can restore.
Both the installed rehearsal and the opt-in service use this checkpoint.

1. For a new installation only, call `initialize` with two empty, separate
   service-owned directories with mode 0700. The **state** directory holds
   the approval database and pairing record. The **anchor** directory holds
   the randomly generated key and the current authenticated checkpoint.
   All four files require mode 0600. The host must protect the directories,
   their ancestors and mounts against replacement.
2. Call `open` once at startup. It checks the exact stopped files against
   the current anchor before opening SQLite. It reserves the anchor and
   durably marks it in use before changing either file. It invalidates
   pending reviews and unfinished passkey ceremonies. Existing pairings
   and claims survive. The ledger has a 64 MiB limit and the pairing
   record a 4 MiB limit. A full store cannot accept new records.
3. Drain requests and call `shutdown` before backup. After closing the
   ledger and validating both stores, the service replaces the active
   marker with the checkpoint for those exact files. The rename publishes
   the checkpoint. Shutdown then syncs the directory and checks it again.
   If shutdown fails or its reply is lost, **do not take a backup**. A
   restart can use a surviving checkpoint only after verifying it against
   both files. An active marker or incomplete publication blocks startup.
   After confirmed shutdown, include the two stopped state files together
   in an encrypted backup. Keep the current anchor in independently
   protected storage. Never restore it from that backup.
4. Restore only while stopped. Both the original and a replacement host
   require the latest state and exclusive access to the current anchor.
   Fence the old host first. An older snapshot, missing anchor, unexpected
   files or absent checkpoint leaves all approvals unavailable. Keep the files
   for investigation. Never initialize fresh stores to clear a failure.

A simultaneous rollback of both directories cannot be detected from their
contents. Before enabling sending, qualify independent anchor custody and the
[manual recovery procedure](approved-sending.md#stop-back-up-and-recover). Reopening the
low-level ledger or passkey store alone does not check recovery history.

## Guarded SMTP submission

The installed reader has no external network. The Mailcow link component
can forward implicit TLS on a dedicated private `submission.sock` for an
explicitly configured reader UID. The standard launcher starts only the IMAPS and HTTPS forwards. The
opt-in launcher adds a separate destination with `--submission HOST PORT`. In an isolated rehearsal, configure
the relay with the fictional SMTP sink's host and port and wait for the
socket to bind before constructing the reader endpoint. The standalone API
also accepts a configured IPv4 loopback port.

The reader verifies the configured relay UID and the exact private directory
and socket before starting TLS. A replacement socket requires a new endpoint
constructed by trusted reader code. The reader verifies the upstream
certificate chain and enrolled Mailcow DNS name before SMTP. The relay
forwards only to the destination set at startup. It never reads credentials,
terminates TLS or accepts an upstream address from the reader or assistant.

Mailcow documents [implicit TLS on port 465](https://docs.mailcow.email/client/client-manual/).
On a private Docker network the intended upstream is
[Postfix on port 465](https://github.com/mailcow/mailcow-dockerized/blob/master/docker-compose.yml#L340-L373)
when the service is reachable there. The Dovecot service for IMAP can be on
a different machine. Configure the submission destination independently.
Before activation, qualify the route and preserve the [installation network
restriction](README.md) against implicit relay access. Require SMTP
authentication even on the private network.

Mailcow supports [protocol-specific app passwords](https://github.com/mailcow/mailcow-dockerized/blob/master/data/web/api/openapi.yaml#L4199-L4247).
One app password can cover IMAP and SMTP. Offer to use the mailbox's saved
app password only after the holder opts in to sending. Do not require a
second password when that credential already has SMTP access. Browser
sign-in and draft access grant no submission authority.
The optional access check authenticates over TLS and
disconnects before the mail transaction. It distinguishes a rejected
credential from an unavailable service. Success cannot authorize sending.

- **Withdrawal during submission.** Before each write of credentials,
  sender or recipients, the installed reader checks the current connection,
  grant, local draft revision and passkey pairing. It drops the exchange if
  any check fails. It reopens the provider draft after the server requests
  message data and verifies the approved snapshot before releasing the body.
  Withdrawing access cannot recall bytes the server has already received.
- **Exact message.** The component derives the sender, all envelope recipients
  and the message from the immutable snapshot checked under the claim. It
  requires acceptance of every recipient before sending message data. The wire
  message preserves canonical plain text and the In-Reply-To and References
  headers of a managed reply. It omits the private X-Ponsonby-Reply marker
  and the entire Bcc header, including its continuation lines. Bcc addresses
  remain envelope recipients. Attachments and other MIME require a separate reviewable format.
  [RFC 5322, destination fields](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6.3)
- **Acceptance and recovery.** Only the authoritative final SMTP success
  reply records acceptance. It confirms server responsibility. Final delivery
  may still fail. A failure before message data or a final SMTP rejection
  allows a new request and review. Ambiguous submission or process loss leaves
  the approval consumed and blocks another request for that managed root.
  Choose and qualify a holder-visible recovery procedure before activation.
  [RFC 5321, reliable delivery and replies](https://www.rfc-editor.org/rfc/rfc5321.html#section-6.1)
- **Sent copy.** Submission leaves the draft intact. Only offer **Save a
  copy in Sent** with a separate, initially unchecked holder grant. Verify
  the provider does not file automatically and identify one private Sent
  folder before supplying `SentCopy`. Without this evidence omit the option.
  The assistant cannot select a folder. Neither the send request nor draft
  access grants permission to file a copy.

#### Filing after acceptance

The component for [issue #171](https://github.com/Void-Deck/Ponsonby/issues/171)
checks that the folder belongs to the same holder, connection, mailbox and
grant revision as the approved draft. A changed destination, folder identity
or grant needs a fresh review. The caller owns the live grant lock. It must
check the grant and provider policy each time it releases APPEND data.

After recording SMTP acceptance durably, the worker can make one bounded
IMAPS attempt. Run this synchronous IMAP step on a worker that permits
blocking. Require the personal namespace, an explicit Sent role, an
owner-only ACL, lookup, read, insert and seen rights, UIDPLUS and the
reviewed UIDVALIDITY. Check the mailbox object ID when supported. EXAMINE
checks identity without reading messages. A server-side folder or sharing
change after the last check can still race APPEND.

The copy keeps Bcc, omits the private reply marker and sets only the seen
flag. Only a matching APPENDUID confirms the copy. A refusal or withdrawal
before releasing the message leaves no copy. After release, a lost or
invalid receipt leaves the copy uncertain. Report filing separately from
acceptance. The installed website reports both outcomes to the holder.
The card opens the website and receives no decision. Only the offline
inline-review component listens for a result in the card. After restart
the ledger remembers acceptance but cannot confirm the copy. Never repeat
SMTP or automatically retry filing.

Use the [permissions guide](permissions.md#review-a-send-request) and the
[two-mailbox test](../../tests/installed_upgrade/README.md#rehearse-approval-of-one-fictional-draft)
before enabling delivery. Qualify the actual provider and its copy behavior
separately.

## Browser review component

The fallback for [issue #169](https://github.com/Void-Deck/Ponsonby/issues/169)
requires the same passkey verification as the chat card. The caller
supplies the holder, a private server-side secret, the configured HTTPS
origin and the paired credential to `http::send_review::SendReview`.
The standalone component accepts a Mailcow browser login. The installed
reader resolves the holder from the original request and binds a fresh
secret to the redeemed preview. It omits credential identifiers and user
handles from the page. The browser asks for a discoverable passkey and
the server accepts only the credential paired with that mailbox.
The preview checks the supported credential format. The decision verifies
the signature against the paired key. The site needs a DNS name and a
passkey enrolled for that name.
IP addresses and embedded pages are ineligible.

The preview shows the complete saved plain-text message, including all
recipients and reply context. Opening it does not prompt for a passkey or
reserve the message. **Send this message** requires the review checkbox.
Both **Send this message** and **Decline** require the holder to verify
that decision with their passkey. Cancellation sends no form. If the
browser cannot verify a passkey, keep the draft. Never accept a checkbox
or form proof alone.

Each page has a fresh random proof. The server supplies a different
[WebAuthn challenge](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
for each button. Hash the UTF-8 bytes of `ponsonby/browser-send/v1`, the
decision (`send` or `decline`), the proof and the private ledger review stamp
with SHA-256. Put one LF between fields and no trailing LF. The keyed stamp
binds the request to the precise saved snapshot. The page receives the
challenges and proof. The stamp stays on the server. The static script submits the proof, decision,
confirmation for sending and an unpadded base64url encoding of the assertion
JSON in the `assertion` field. Its nonce must equal the page proof.

The server checks the authenticated holder and session, exact origin,
current pairing, proof, signed challenge and decision. Apply the chat
credential checks with a top-level origin and no embedding host. Reject
proofs from another page, action or the chat card. Check the live grant
and snapshot again inside the shared ledger transaction for both actions.
An open page cannot extend the original five-minute deadline.

Only an opted-in reader registers the route. Mailcow verifies the
[mailbox holder at enrollment](passkey-enrollment.md). The reader checks
the live pairing and its generation again on each review. It caps forms at
8 KiB before buffering and limits pending requests to four per holder and
32 overall. The separate loopback rehearsal uses a fictional SMTP secret.
The installed service requires the holder's specific consent before it can
use the saved mailbox credential. Only the operator can attest that the
provider does not already file copies. Without that setting the reader
neither offers filing nor accepts a session that requires it.

## Run the offline checks

From the `rust` directory on a Unix host, run
`cargo test --frozen --release --test outbox_approval --test outbox_delivery`.
The tests use fictional messages, temporary databases and a local TLS capture
server. They need no provider account and deliver no mail to real addresses.

### Check the card and browser link

From the repository root, use a temporary private directory, Node.js 24
and a Chromium executable. Set `CHROME` if needed.

```sh
capture=$(mktemp -d)
(cd rust && PONSONBY_REVIEW_CAPTURE="$capture" cargo test --frozen --release \
  --test outbox_delivery entry::capture_send_review_assets -- --ignored --exact)
node tests/approval_card.mjs "$capture"
```

Remove the temporary directory after the check. The browser exercise
uses simulated frames and credential responses to verify button choices,
keyboard access and handoff. The Rust suite separately verifies signed
assertions and competing decisions against the same local mail sink.
Neither check qualifies a live client or a real mailbox.

### Test the browser fallback

Use Node.js 24, OpenSSL and a Chromium executable. From the repository
root, set `CHROME` to that executable. Build the test binary.

```sh
cd rust
cargo test --frozen --release --test outbox_delivery --no-run
```

Set `OUTBOX_DELIVERY_TEST_BINARY` to the absolute executable path
printed by Cargo. Run the browser rehearsal from the repository root.

```sh
cd ..
node tests/send_review_browser.mjs "$CHROME" "$OUTBOX_DELIVERY_TEST_BINARY"
```

The fixture uses a disposable profile and a loopback HTTPS site. It runs
the production page, drives the keyboard and passes the browser’s form
back to the Rust component. A simulated authenticator signs with a
temporary key. The test checks that only a verified send reaches the
local TLS mail sink. It does not test a physical device or Mailcow login.

### Try the card locally

Use a disposable browser profile and two terminals in `rust/`. This
loopback host supplies a fictional credential and a simulated authenticator.
It does not test device enrollment, real passkeys or ChatGPT frame permissions.

In the first terminal, start the host and note the directory and local URL.

```sh
state=$(mktemp -d)
printf '%s\n' "$state"
python3 -I -B ../tests/chat_review_host.py --decision send "$state"
```

In the second terminal, use that directory and start the Rust test.

```sh
PONSONBY_CHAT_JOURNEY_DIR=/path/printed/above cargo test --frozen --release \
  --test outbox_delivery chat_journey::sandboxed_card_requires_a_verified_passkey \
  -- --ignored --exact
```

Open the local URL. The host checks that a scripted click has no effect.
When prompted, click **Send this message**. The simulated authenticator
refuses. Wait for the host to confirm no tool call. Click again to simulate
verification. The server checks the exact message against the capture.
Stop the host with Ctrl+C and discard the temporary directory. Repeat in
a new directory with `--decision decline` and **Decline**. That test expects
no connection to the mail server. The host checks all displayed addresses,
the subject, the message and the final result. The decline case includes
a subject made up of spaces. A separate cue marks it as blank.

For the optional private copy, start again with a fresh directory and
`--decision send --sent-copy`. Check the exact folder and the notice
that the copy includes Bcc. The host verifies that the signed review
includes the destination. The local peers check the submitted message
and private copy separately. A filing failure must never repeat submission.
