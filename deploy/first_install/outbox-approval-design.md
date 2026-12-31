# Outbox send approval design

This design covers approval and the guarded SMTP component for
[issue #135](https://github.com/Void-Deck/Ponsonby/issues/135).
Saving a draft still never sends mail. The running service has no approval
route, MCP send tool, submission permission or configured SMTP transport.

## Approval boundary

A future assistant request can name only a saved managed draft and its expected
revision. Live opt-in will be per connection and off by default. A review URL
can locate a request. Its holder must sign in with Mailcow before viewing the
message or acting. A GET, preview, link visit or automated fetch cannot claim
approval. The explicit browser action will need protection against cross-site
requests and must carry the proof for the exact rendered review. Treat the
subject and body as plain text and show the sending mailbox and every To, Cc and
Bcc address. Keep review URLs, proofs, recipients and content out of diagnostics.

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

## Guarded SMTP submission

The component connects only to a configured IPv4 loopback port. It verifies
the upstream certificate chain and enrolled Mailcow DNS name before SMTP.
The installed reader has no external network. Its mail relay currently
forwards IMAP and HTTPS. Before activation, add a fixed private submission
forward to the operator's Mailcow server and verify its health. Mailcow
documents [implicit TLS on port 465](https://docs.mailcow.email/client/client-manual/).
Use the enrolled Mailcow hostname for certificate verification. On a
private Docker network, the default destination is
[the Postfix service on port 465](https://github.com/mailcow/mailcow-dockerized/blob/master/docker-compose.yml#L340-L373)
when that service is reachable on the network.
The Dovecot destination for IMAP can be a different machine. Do not infer a
private SMTP address from it or accept a destination from the assistant.
Keep the [installation network restriction](README.md) against implicit
relay access. Require SMTP authentication even on the private network.

Mailcow supports [protocol-specific app passwords](https://github.com/mailcow/mailcow-dockerized/blob/master/data/web/api/openapi.yaml#L4199-L4247).
One app password can cover IMAP and SMTP. Offer to use the mailbox's saved
app password only after the holder opts in to sending. Do not require a
second password when that credential already has SMTP access. Browser
sign-in and draft access grant no submission authority.
The optional access check authenticates over TLS and
disconnects before the mail transaction. It distinguishes a rejected
credential from an unavailable service. Success cannot authorize sending.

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
- **Sent copy.** Submission leaves the draft intact. Qualify what Mailcow
  stores. If a separate Sent append is required, decide its rights,
  destination, privacy and receipt. Failure of a Sent copy must never trigger
  another SMTP submission.

Before enabling delivery, update the [permissions guide](permissions.md) and
exercise two fictional mailboxes with a captured mail sink. Verify the explicit
holder action, exact content and recipients, withdrawal and stale draft races,
an interrupted submission, restart behavior, and private-data handling.

## Run the offline checks

From the `rust` directory on a Unix host, run
`cargo test --frozen --release --test outbox_approval --test outbox_delivery`.
The tests use fictional messages, temporary databases and a local TLS capture
server. They need no provider account and deliver no mail to real addresses.
