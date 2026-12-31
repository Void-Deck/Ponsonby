# Outbox send approval design

This is the offline approval foundation for [issue #135](https://github.com/Void-Deck/Ponsonby/issues/135).
Saving a draft still never sends mail. The foundation has no public route, MCP
tool, permission, queue or mail transport. The permission and provider decisions
below are provisional.

## Approval boundary

A future assistant request can name only a saved managed draft and its expected
revision. Live opt-in will be per connection and off by default. A review URL
can locate a request. Its holder must sign in with Mailcow before viewing the
message or acting. A GET, preview, link visit or automated fetch cannot claim
approval. The explicit browser action will need protection against cross-site
requests and must carry the proof for the exact rendered review. Treat the
subject and body as plain text and show the sending mailbox and every To, Cc and
Bcc address. Keep review URLs, proofs, recipients and content out of diagnostics.

The offline component verifies the canonical saved source against the draft
revision. It accepts only standalone, managed plain-text drafts with at
least one recipient. It refuses threaded replies, even when their contents
are plain text. The approval record cannot represent a reply until its
review includes the thread and checks the exact saved headers.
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
A restored or newly initialized database cannot prove
that a later send did not happen. Before delivery can use this ledger, an
installation recovery design must prevent restored state from reviving approval
or permitting repeat submission after a possible effect. The same integration
must coordinate local withdrawal and draft edits at the final effect boundary.
SQLite does not lock Mailcow.

## Decisions before delivery

- **Submission and credentials.** Mailcow documents port 587 with STARTTLS and
  port 465 with implicit TLS. Qualify one authenticated route with certificate
  and host-name validation, and verify a distinct, holder-controlled credential
  with the minimum required provider permissions. Current setup grants no
  implicit SMTP relay access. Browser sign-in and existing draft access give no
  submission authority. [Mailcow manual configuration](https://docs.mailcow.email/client/client-manual/)
- **Exact message.** The offline review is limited to canonical managed
  plain text. Attachments and other MIME need a separate reviewable format and
  limits before support. Bind the future SMTP envelope to the reviewed sender
  and recipients. Keep Bcc addresses in the delivery envelope while removing
  their header from recipient-visible content. Prove the transformation and
  refuse partial-recipient submission before sending message data.
  [RFC 5322, destination fields](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6.3)
- **Acceptance and recovery.** Record acceptance only after the authoritative
  final SMTP success reply. It confirms server responsibility, and final
  delivery may still fail. Treat an interrupted transaction with possible
  acceptance as unknown. No automatic retry, replacement request for that
  draft root, or inference from a matching Message-ID. Choose a holder-visible
  recovery procedure and qualify it against interrupted submission.
  [RFC 5321, reliable delivery and replies](https://www.rfc-editor.org/rfc/rfc5321.html#section-6.1)
- **Sent copy.** Qualify what Mailcow stores after SMTP submission. If a separate
  Sent append is required, decide its rights, destination, privacy and receipt.
  Loss or failure of a Sent copy must never trigger another SMTP submission.

Before enabling delivery, update the [permissions guide](permissions.md) and
exercise two fictional mailboxes with a captured mail sink. Verify the explicit
holder action, exact content and recipients, withdrawal and stale draft races,
an interrupted submission, restart behavior, and private-data handling.

## Run the offline checks

From the `rust` directory on a Unix host, run
`cargo test --frozen --release --test outbox_approval`. The tests use fictional
messages and temporary databases. They do not connect to a mail server.
