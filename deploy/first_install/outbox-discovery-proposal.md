# Draft proposal for finding Outbox drafts

Design for a possible 0.4 change. The tools and permission below are proposed
and require approval before implementation. The [current permissions
guide](permissions.md) covers released behavior.
[Issue #92](https://github.com/Void-Deck/Ponsonby/issues/92)

## Managed discovery in Rust

The library slice walks settled UIDs from the selected Outbox ledger.
It reads only Subject, Message-ID and flags for a settled current head
using read-only IMAP, then rechecks the live managed-read grant and the
returned ledger heads before handoff. The result includes only the root
reference and a bounded subject. The root still uses the existing managed
open operation and full revision verification.

A page returns up to 25 rows and examines up to 32 ledger UIDs.
Continuation can be necessary after a short or empty page. The opaque
cursor is tied to the approval and query and expires 15 minutes after
the first page. Pending successors hide their earlier revisions.

The library does not change MCP tool discovery or dispatch. Finding and
opening independently saved drafts, new consent, and the installed-client
journey remain proposed below.

## Find a draft in a new chat

A mailbox holder saves “Bike repair estimate” with an assistant and later
revises it. They also save “Library volunteer rota” in webmail to the same
configured Outbox. Neither fictional draft has recipients. On **Allow access**,
they select their personal Outbox and explicitly allow the client to find and
open drafts there, including drafts saved by other apps.

In a new chat they ask, “Find my bike repair and library volunteer drafts
in this mailbox and open them for me.” The assistant searches by subject,
sees one current bike repair draft and one external library draft, then
opens each using the returned reference. The user can repeat the search after a
restart or a fresh authorization for the same Outbox. The journey leaves
the drafts and their read status unchanged.

## Scope and consent

- Add an operator ceiling for folder-wide draft reading, off by default.
  Offer an unchecked **Find and open all drafts in this folder** option
  beside managed draft reading. Show the mailbox and verified Outbox in
  the review. Explain that subjects can go to the connected client and
  its model provider, and opening a draft can disclose its text and
  recipients. The selected folder includes drafts saved by other apps.
- Only offer the option after verifying the exact mailbox and destination.
  Show both beside the checkbox. Bind the final approval on the server to
  the displayed choice and the current review. Clear it after rediscovery,
  a folder change or removal of managed reading. Reject stale submissions
  and require a fresh review when eligibility changes.
- Require both managed draft reading and the new choice for folder-wide
  operations. Draft saving, generic mail access, old draft-read grants
  and consent suggestions confer no folder-wide access. Each linked
  mailbox and connection needs its own approval. Reapproval starts with
  the new choice unchecked. Approved renewal retains only the same
  connection’s scope. Adding the tool also requires fresh catalog approval
  on each connection. Follow the [new tool review
  rules](../../CONTRIBUTING.md#adding-an-mcp-tool).
- Resolve the mailbox and folder from the live grant. Reuse the existing
  checks for a personal non-sending folder, effective read rights,
  provider folder identity where supported, and UIDVALIDITY. A shared
  folder, alias or replaced folder cannot stand in for the selected
  Outbox. Discovery requires only read rights. Keep configured and
  historical draft destinations [excluded from generic mail
  tools](https://github.com/Void-Deck/Ponsonby/issues/88). Check UIDPLUS
  during folder qualification as today. Verify this requirement with
  Mailcow even for a read-only grant.
- To withdraw access, revoke the approved connection. Leaving only this
  new option unchecked on another connection does not cancel an existing
  approval. Preserve the existing wider effects of withdrawing the original
  mailbox’s managed draft grant or switching its folder. Retire any
  dependent discovery grants, including ones on older connections.
  Removing the ceiling also stops folder-wide access.
- Check authority and folder binding before provider reads. Do the reads
  outside the final authorization guard. For a list or either kind of open,
  recheck the applicable grant, ceiling and folder under the same guard
  that orders revocation and response handoff. Discard the result if
  withdrawal wins. A response handed off first may still reach the client,
  which can retain it.

## Proposed MCP contract

**`list_drafts({ subject?, limit?, cursor? })`** lists the selected Outbox.
Omit `subject` to browse. With `subject`, use literal Unicode
case-insensitive substring matching against the decoded display subject.
Trim input and accept 1–128 Unicode scalar values. Reject control and bidi
formatting characters in the query. A missing or unusable subject appears
as `null` and never matches a subject filter. The display subject is plain
untrusted text, with control and bidi formatting removed
and a maximum of 512 Unicode scalar values. Match against that same display
value. Accept an integer `limit` of 1–25, default 10. Reject unknown fields,
including account and folder selectors.

A successful page returns `{ status: "found", drafts: [{ reference, kind, subject }], nextCursor? }`.
`kind` is `managed` or `external`. Reads for this page use bounded metadata
only. Fetch the flags and fields needed to establish eligibility, identity
and subject. Return no recipients, preview, body, raw headers or folder
coordinates. Query and subject text, draft references, cursors and raw
provider responses stay out of diagnostics and test output.

Return rows in descending provider UID order within a traversal. Capture an
initial UID upper bound and continue strictly below the last examined UID.
Use a bounded scan per call, counting candidates even when the filter finds
no match. A short or empty page with `nextCursor` means keep scanning with
the same subject and limit. An empty page without a cursor means the scan
found no further matches. A traversal observes live deletions, flag changes
and managed head changes. New UIDs above the initial bound wait for a fresh
scan. Restart from the first page to include new or revised drafts.

Bind expiring opaque cursors to the connection’s approval, verified folder
identity, UIDVALIDITY, normalized query and page limit. Use a single MCP
text item containing JSON, as for managed reads. An empty page is a
success with `drafts: []`. Malformed arguments return JSON-RPC error
`-32602`. For a valid call, check authority before any cursor lookup.
Return `{ status: "unavailable", message: "Outbox unavailable." }` on
denial, provider failure or interruption, without a partial page.
Only an authorized caller can receive `{ status: "restart", message:
"Start the Outbox search again." }` for an unusable well-formed cursor.
Both outcomes use the same normal result envelope as an unavailable
managed read, without `isError`.

Protect both external references and cursors against tampering and
disclosure. Use authenticated encryption or unguessable handles backed
by protected state. Decoding a value must reveal no mailbox, folder, UID,
query or other private binding. An unexpired cursor survives restart
and renewal on the same approval. A fresh approval requires a new scan.

**`get_draft({ reference })`** continues to accept the existing managed root
reference and opens the latest verified revision. Keep its successful
response and edit conflict behavior. Also accept a versioned opaque
external reference. In discovery and dispatch, preserve every existing
managed reference matching `^[A-Za-z0-9_-]{1,128}$`. Extend only
`get_draft` to accept `^external1[.][A-Za-z0-9_-]{43,512}$` as well.
The dot keeps the two sets disjoint even for caller-chosen roots.
Keep the `save_draft` schema and parser unchanged. Bind each external reference
to the approving connection, enrollment, folder identity, UIDVALIDITY and
one UID. It can survive service restart and renewal of that connection.
After reapproval, discover a fresh reference. An external reference never
authorizes access by itself or follows a draft to another UID or folder.

For an external draft, return `{ status: "found", kind: "external", draft }`
with `draft.subject` (string or null), `draft.body` (plain text), and
`draft.to`, `draft.cc` and `draft.bcc` (arrays of decoded addresses, empty
when the header is absent). Return no editable revision. Propose bounded
plain text and text extracted from compatible HTML. Exclude remote resource
loads, raw HTML and attachments. Users can still find an external draft
with unsupported or oversized text.
Opening it returns `Draft unavailable.` Define the MIME and size limits
before shipping and verify them with fictional Mailcow drafts.

For either reference kind, use the existing non-disclosing
`Draft unavailable.` result for a well-formed reference whose target is
absent, changed beyond verification or inaccessible.
Malformed arguments remain input errors. Preserve the current managed
`save_draft` flow and expected-revision check. External references are
ineligible for edits. Draft deletion, sending, importing external drafts
as managed history, and notifications are outside this proposal.
[Unavailable records](https://github.com/Void-Deck/Ponsonby/issues/2) ·
[Separate managed deletion](https://github.com/Void-Deck/Ponsonby/issues/3)

## Identify native drafts safely

Use the existing unsent predicate as the first proposed eligibility rule
(`\Draft` present and `\Deleted` absent) in the qualified folder. Confirm
that Mailcow webmail and the supported independent clients set those flags.
Folder membership alone does not make an arbitrary message a draft.

For each managed history, join the mailbox UID to the protected ledger and
return the root reference only for its settled current UID and verified
managed marker. Keep full revision verification when opening the draft.
A pending successor hides its predecessor. Exclude unsettled appends,
historical UIDs and records with ambiguous managed markers from the
external results. Lookup must account for known histories
of the same folder binding, including when the folder was previously
selected. Suppress an isolated record with ambiguous managed identity.
Refuse the page if the ledger or provider evidence cannot safely classify
the candidates. The ledger controls history even when subjects match or
a head disappears. Use read-only `EXAMINE` and `PEEK` reads even
when the connection can save drafts. Recheck native identity and flags
before returning an opened draft.

## Decisions and implementation order

1. Approve the scope, consent wording and the one-tool list/search interface.
   Decide whether the initial release can limit external opens to the
   supported text formats. Verify native flags, folder binding and
   representative MIME in disposable Mailcow accounts before fixing
   that compatibility contract.
2. Specify the operator ceiling and migrated original-mailbox behavior.
   Recommend offering the new option to the original mailbox only after
   the same explicit review and folder verification. Keep any legacy
   enrollment that cannot prove that boundary on managed-only access.
   Agree on scan and cursor bounds once representative mailbox sizes are
   known. Bounds must limit provider calls, bytes and elapsed time as
   well as returned rows.
3. Specify and test eligibility, cursor/reference binding and ledger
   classification first. Wire the folder-wide grant through browser
   review, token issuance, renewal and revocation. Then add discovery and
   external open together, with the generic mail exclusions and managed
   save/open verified as regression controls. Publish usage instructions
   when the installed-service and connected-client journeys pass.

## Acceptance evidence

| Boundary | Observable checks |
| --- | --- |
| Consent and upgrade | Two fictional linked mailboxes. Upgrade with an old managed-read session and a save-only session. Discover and call on each before and after explicit approval. A cached client and token refresh cannot acquire the new authority. Existing managed references keep working when eligible. |
| Revocation and folders | Deny cross-account and cross-connection references and cursors. Refuse shared, switched and replaced folders and changed UIDVALIDITY. Withdraw while a mock provider read is blocked. No Outbox metadata or draft body reaches the client after denial. Generic mail calls still exclude the same destinations. |
| History and native state | Show one settled current managed head and independent drafts with duplicate subjects. Hide stale versions, pending heads, orphaned appends and messages lacking the required flags. Exercise a copied marker, a damaged ledger and a newly superseded UID. Compare flags before and after reading. |
| Filtering and pages | Subjectless and encoded subjects, Unicode matches, bounded oversized headers, many nonmatching candidates, empty and terminal pages, tampered or mismatched cursors and concurrent changes. Bound provider work and verify that denied/incomplete scans produce no partial result. No body fetch during list or search. |
| Opening and mutation | Reconnect or restart, then rediscover and open managed and external fixtures. Check external text/HTML, unsupported MIME, deleted/flag-changed/moved records and malformed versus unavailable references. A ref issued for external read cannot edit, delete or send. A stale managed revision still conflicts. No attachment or remote resource fetch. |
| Client and privacy | In a fresh chat, use only the selected connection and find and open both fictional examples. Verify what the client sees for empty, unavailable and successful calls. Confirm that logs and fixtures preserve confidentiality and all reads leave native state unchanged. |

Check a folder change and a stale approval on a two-folder installation.
Cover the wider withdrawal rules for the migrated original mailbox.
Race revocation both during the read and between completion and handoff.
Verify denied calls never start provider reads and permitted reads use
`EXAMINE` and `PEEK`. Check discovery and direct calls with a managed root
named `external1`, a returned external reference, malformed values and
a tampered value. Check that neither decoded handles nor error responses
expose their bindings.

Derive the tests from the approved contract and client-visible wire outcomes.
Use local protocol fixtures to control races, installed tests to exercise
review and renewal, and a disposable Mailcow/client journey to qualify native
behavior.
