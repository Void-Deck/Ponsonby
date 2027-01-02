# Rust workspace

Start with `mcp/src/lib.rs` for the library modules. The HTTP adapter is in
`mcp/src/http`. The signed tool handlers in `mcp/src/stored_session` check
current access. The IMAP and CalDAV clients contact the configured services.
Tests in `mcp/tests` use synthetic identities, local peers and controlled
operation sequences.

For a short first run after fetching dependencies, use
`cargo test --frozen --release --test task_reader` from this directory.
The test exercises saved-task visibility and field comparisons.

## Replay consent and renewal

From this directory, run the mailbox journeys in isolation with

```sh
cargo test --frozen --release --test http_session journey -- --test-threads=1
```

The tests advance a clock through the ten-minute access and 30-day inactivity
boundaries. They exercise the HTTP handlers and SQLite with fictional
identities and local peers. The same-time cases run a fixed sequence of
refresh, reuse and revocation requests, then replay it with fresh storage.
The interactive journeys also check opt-in and unchecked approvals on
both mailbox paths, including the expiry challenge, renewal with the
original scope, and rejection of cross-mailbox references after rotation.
For both forms of renewable consent, the journeys exercise two successful
calls on each mailbox, restart and expiry at each independent deadline.
A second session for the same mailbox expires despite refresh, discovery
and unsuccessful calls. The clock controls request order and time.
These tests do not cover every thread interleaving. Ports and credentials
can differ between runs.

Use the [installed service checks](../tests/installed_upgrade/README.md#reconnect-and-renew-access-on-the-installed-service)
to test the submitted permissions and the resulting MCP calls.

The installed reader reports [live OAuth outcomes](../deploy/first_install/permissions.md#diagnose-renewal)
to a temporary local watch. See `mcp/src/http/diagnostics.rs` for the
event vocabulary and `mcp/src/http/diagnostics/watch.rs` for the receiver.
The observer does not read the session database.

## Replay notification delivery decisions

Run the bounded notification suite from this directory. The workspace
tests on GitHub also run these cases.

```sh
cargo test --frozen --release --lib worker::replay
```

To reproduce the four-feed scenario, run

```sh
cargo test --frozen --release --lib replay_observes_four_feeds_and_recovers_the_same_callback_after_a_gap
```

The test schedules 16 days of activity twice from fresh state and compares
the ordered decisions. The schedule in `worker/replay/observation.rs`
supplies fictional IMAP and CalDAV observations, callback outcomes and
logical times. The scenario invokes the same subscription,
observation, retry and acknowledgment decisions as the worker. It reopens
the encrypted store after a missed receipt and checks that the retry keeps
the same event ID. It supplies the result of an unsubscribe as an input.
The trace compares logical times and observable outcomes across runs.
Random storage keys and ciphertext can differ.

A separate two-inbox replay reserves both deliveries and acknowledges
one before reopening the store. It checks which callback is due just
before and at the retry deadline. It checks late and cross-mailbox
receipts, then expires one registration while the other continues to
receive arrivals. Both registration orders run twice from fresh state.

```sh
cargo test --frozen --release --lib replay_keeps_two_inboxes_independent_across_restart_retry_and_expiry
```

Other cases cover cursor resets, incomplete reads, appointment moves and
cancellations across a daylight saving change, withdrawal and expiry.
The calendar tests hold the reminder worker’s claim on the calendar while
foreground work waits. They distinguish clean release from interruption
and check that an uncertain write stays recorded. These replays use no
network services or sleeps. The installed tests separately exercise the
worker loop, provider transport and cancellation requests.

Use the consent and renewal journeys above for the access deadline and
the installed journeys below for protocol checks against fictional peers.
Verifying that a hosted client recovers and wakes up requires a separate
live test.

## Test event delivery

The [one-event trial](../deploy/event-trial.md) is off by default. The HTTP
adapter checks the subscription and the installed session. The optional Compose
service `event-delivery` handles the signed callback. An operator starts
one trial via the service's private control socket. The standalone
`event-trial DIR` command shares the same delivery and confirmation logic.

Run these checks from this directory after the release build.
The first starts the delivery service and its terminal client with a
fictional reader. The second tests the installed reader against a
fictional local sender with two disposable accounts.

```sh
python3 -I -B ../tests/installed_upgrade/event_service.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/event_trial.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
```

Run `cargo test --frozen --release --bin ponsonby-stage` for the sender
and signature checks. These tests never contact ChatGPT. Only the hosted
test can establish whether an idle assistant receives a receipt.

## Monitor an approved inbox or calendar

The [notification guide](../deploy/notifications.md) describes consent,
subscription, delivery and cancellation. The reader in
`mcp/src/http/dispatch/events/live` owns monitoring and encrypted progress.
The isolated sender verifies callbacks and signs one approved notice at
a time. No client bearer or provider credential goes to the sender.

Run the installed journeys with synthetic providers and a private socket
peer. They exercise browser approval and the resulting subscription.

```sh
python3 -I -B ../tests/installed_upgrade/live_holder_changes.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/live_change_crash.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/live_changes.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/live_events.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/retired_notifications.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/retired_reminders.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B ../tests/installed_upgrade/live_reminders.py \
  --candidate "$PWD/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
```

Notification storage uses a dedicated SQLite database at the existing
`notifications.v1` path in the sessions volume. This keeps notification
writes independent of sign-in transactions. The directory lock still
serializes registration, delivery and inspection. SQLite commits a changed
subscription and its authenticated inventory together. Each row seals
the callback, credential, cursor, baseline, pending queue and delivery
history under the opaque subscription ID. The inventory binds all IDs to
their encrypted rows, so a missing or substituted row stops the read.
The record count, IDs, sizes and file activity remain visible. Readers
still check the full bounded inventory. An unchanged row keeps its ciphertext.

The first save builds the database in memory, verifies its contents and
atomically replaces any authenticated 0.2 snapshot. Status queries never
perform conversion. For rollback, see [Stop and recover](../deploy/notifications.md#stop-and-recover).
Run `cargo test --frozen --release --lib storage_tests` for the migration,
integrity and interrupted write cases. The Linux image check runs the
upgrade journey with the published v0.2.1 executable. To repeat it locally,
build the `ponsonby-stage` binary from the `v0.2.1` tag in a separate
checkout and set `previous_stage` to its absolute path. The journey checks that
v0.2.1 retries an interrupted delivery after a restart. When the tool
catalog changes, the same delivery must stop. Both mailbox holders sign
in again, approve alerts and register new subscriptions. The new reader
must retry a fresh interrupted delivery with its original event ID and
retain the acknowledgment after a restart.

```sh
python3 -I -B ../tests/installed_upgrade/live_events.py \
  --previous "$previous_stage" --candidate "$PWD/target/release/ponsonby-stage" \
  --scratch-root "$(cd /tmp && pwd -P)"
```

The change feeds keep one encrypted baseline per subscription. Each entry
pairs a scoped reference with a keyed digest of the visible fields. The
worker compares complete projections, repeats the provider check before
delivery and advances one entry only on acknowledgment. An unavailable
provider leaves the previous baseline intact. A verified missing or replaced
identity still triggers the same local retirement as an interactive read.
Polling never advances the user's task progress checkpoint.

When a new task or appointment subscription needs its first snapshot,
it can wait for an active read of the same calendar within the request
deadline. It checks access again before reading. An active write or
unresolved read marker still blocks the subscription. Background checks
defer when the calendar is busy.

On a normal stop, the reader stops accepting notification work and
cancels background calendar reads. Started workers share the listener's
shutdown deadline. Foreground and background checks share the same storage
rules. A refusal before creating a marker stops that request. Failure to sync
or verify a newly created marker blocks that calendar and makes shutdown
fail, even if the mailbox session ends first. The same applies if a check
cannot remove its own marker safely. The running reader remembers each
failed calendar even if the marker disappears and another request opens a
fresh claim. Only records that survive on disk can protect a new process.
A callback already sent
can still record its acknowledgment. A crash during a managed calendar
check or an unresolved retirement still blocks access across restart.
Starting the reader never clears a previous unfinished check.

The provider library also compares task and appointment inventories.
Those comparisons do not authorize alerts. Run the detector tests
from this directory with fictional mail and calendars.

```sh
cargo test --frozen --release --test imap_arrivals --test caldav_changes --test caldav --test appointment_reminders
```

### New mail

Check current listing and monitoring consent before each provider call.
Use `ImapAccount::baseline_inbox` once when monitoring starts. Keep the
cursor private to that account, INBOX and grant. A new grant starts with a
fresh baseline. `watch_inbox` opens a bounded IMAPS connection and examines
INBOX read-only. If caught up, it waits up to eight seconds in IDLE when
supported. An IDLE response is only a hint to check the mailbox again.
The caller must pace new connections and back off on failure.

Each advance covers at most 256 consecutive UID positions. Stage the
arrivals and their new cursor together. A failure leaves the old cursor
in place. A changed UIDVALIDITY starts a quiet baseline and identifies a
gap. A message that leaves INBOX before the search may never be observed.
The detector requests neither message content nor read status.

### Tasks and appointments

Before polling, verify the current monitoring permission and the authority
to read the selected calendar. Use `CalDavAccount::inventory` only with
approval for the combined calendar and its mixed metadata checks. It reads
both task and appointment metadata. For an appointment-only calendar use
`CalDavAccount::event_only_inventory`, which never requests tasks. Supply a
callback that rechecks enrollment, credentials, policy and current authority
before each exchange and before returning the result. Filtering a snapshot
cannot authorize an earlier read.

Compare complete CalDAV inventories using `monitoring_snapshot` and
`changes_since`. Use independent subscriptions for tasks and appointments.
A change of origin, account, collection, calendar profile, component or
subscription generation starts a quiet baseline. An incomplete inventory
cannot replace the previous snapshot. Several edits between snapshots
can appear as one revision. A member missing from the next inventory
might have moved or become inaccessible.

Member names and revisions stay private. Before releasing any signal,
a caller must check the current monitoring grant and the visible projection
of the item, including the managed task identity. Availability alone does
not permit item notifications. A clock reaching a reminder time requires
separate scheduling. It need not change any calendar data.

## Dependency review

Keep the reviewed toolchain, dependency versions and lockfile together.
See [the dependency inventory](DEPENDENCIES.md) for resolved features,
build hooks and license metadata. A dependency change should identify why the
existing libraries are insufficient, who maintains the replacement, what
data it processes, and how to verify the change. Check transitive features,
native libraries and build scripts as well as the direct crate.
First-party Rust forbids unsafe code.

## Opening a missing task or draft

A well-formed `get_task` or `get_draft` call can return a text result with
`status` set to `unavailable`. Stop using that reference. The same result
covers a missing record and one this connection cannot read. This response
does not extend the connection's inactivity deadline. Input validation
still applies to authorized calls. If an edit reports a conflict, reopen the
record and review the latest revision if you have read access. With save-only
draft access, ask the mailbox holder to check the draft instead. For a
conflicting draft creation, check the original request before creating
another draft.

## Check the chat client

An approved session can use `check_client_capabilities` to display the
embedded browser policy without accessing the mailbox. If the host cannot
show the test, use the [standalone browser check](../deploy/first_install/permissions.md#try-a-fictional-approval)
on the sign-in site. It requires no session and uses the same fictional
challenge and verification logic with a top-level origin check. Run the
[two-mailbox upgrade](../tests/installed_upgrade/README.md#check-tool-review-across-an-upgrade)
to check the combined catalog review and the separate request permission.

To exercise the [fictional approval](../deploy/first_install/permissions.md#try-a-fictional-approval),
use Node.js 24, Chrome and OpenSSL. Set `CHROME` to the browser executable
if needed. From the repository root, capture the response headers, issuer
page and authenticated card with the synthetic installation.

```sh
capture=$(mktemp -d)
(cd rust && PONSONBY_PASSKEY_CAPTURE="$capture" cargo test --frozen --release \
  -p ponsonby-mcp --all-features --test http_session \
  passkey_test::capture_browser_passkey_response -- --ignored --exact)
python3 -I -B tests/client_card_host.py "$capture/card.html" > "$capture/index.html"
node tests/browser_passkey_test.mjs "$capture/response.html" "$capture/headers.json"
node tests/passkey_rehearsal.mjs "$capture/card.html" "$capture/response.html" \
  "$capture/headers.json" https://reader.example.test/mcp "$capture/card-off.html"
```

Open `index.html` as a local file to review the simulated browser policies
and display bridge. The two Node commands use temporary Chrome profiles and
a virtual authenticator. The tests exercise the standalone and in-chat
ceremonies, including verification with a website key when registration
in chat is blocked. When both policy inspection APIs are absent, exercise
creation and verification under both permitted and denied frame policies.
Check progress, explicit cancellation and late results after the card's
one-minute operation deadline or the earlier test expiry. The second card
capture checks the installation with website passkeys turned off.
A loopback HTTPS fixture serves the related-origin
list so Chrome can accept the exact card or reject an omitted address.
The offline checks exercise the web, Skybridge and same-origin frames,
scripted clicks, forged decisions, bad signatures and late results.
Remove the temporary directory afterwards.

For a device check, refresh the app's tools and open a new card in each
client. Record which frame arrangement it reports, whether a prompt
appears and whether the fictional approval verifies in the card. Keep
website-only results separate. Use only the example message. Never
include test details, private URLs or credentials in the report.

## Review one message for submission

The [opt-in installation](../deploy/first_install/approved-sending.md)
opens a private browser review from the chat card. A one-use link
selects the saved draft. The installed reader requires a signed passkey
decision on the website. The assistant cannot submit a decision.
See the [approval boundary](../deploy/first_install/outbox-approval-design.md)
and [two-mailbox rehearsal](../tests/installed_upgrade/README.md#rehearse-approval-of-one-fictional-draft)
for exact message checks and filing after SMTP acceptance.

## Threaded Outbox drafts in Rust

Use `save_draft` with `mode` set to `reply` or `replyAll`. Pass the
original message's opaque reference from listing or search as
`originalReference`. The connection needs permission to open the original,
list its sender and subject, and save drafts. Ponsonby checks the source and
destination again before writing. It reads only the threading and addressing
headers and subject, leaving the original unread if it was unread.
After inspecting the draft folder and any previous draft, Ponsonby reopens
the original before reserving the save. It then verifies the destination
again. A change after the last check can still race the save because IMAP
cannot lock both folders together.

For example, replace the placeholder reference with the result from the
connected mailbox and choose a fresh request ID.

```json
{
  "requestId": "first-reply",
  "mode": "reply",
  "originalReference": "MESSAGE_REFERENCE",
  "draft": { "body": "Thanks for the update." }
}
```

Omit the subject to use the reply subject. Omit all three recipient lists
to use reply defaults. To replace them, supply all three arrays inside
`draft`, including empty arrays for recipients to clear. For a standalone
draft, omit the original, use `new` or omit the mode, and supply all five
fields as before.

A reply starts with the original Reply-To address, falling back to From.
Explicit reply-all also includes visible To and Cc recipients. Ponsonby removes
the configured sender and duplicates and never copies Bcc. Review the bare
addresses before saving. Replace any of To, Cc or Bcc, including clearing all
three. For an edit, provide all five draft fields, the same mode and original,
and the draft's own `reference` and `expectedRevision`. With permission
to reopen drafts, `get_draft` returns the actual saved recipients and,
for replies, `mode`, `inReplyTo` and `references`. Keep the original
reference or look it up again before editing. To start a different thread,
create a new draft.

The saved draft contains In-Reply-To, References and a keyed source marker.
It contains no original access reference. This first version requires one
sender, at most one Reply-To mailbox and simple message identifiers.
Reply-all defaults require individual addresses in To and Cc. If the
original uses an address group, even an empty one, supply all three
recipient lists explicitly. This version supports plain text only. Run the offline checks with
`cargo test --frozen --release --test outbox_replies --test outbox`.

## Forward a message as an unsent draft

Use `save_draft` with `mode` set to `forward` and the original message's
opaque `originalReference` from listing or search. The connection needs
permission to open that message, list its subject and save drafts.
Ponsonby checks the message and its subject again before reserving the save.

```json
{
  "requestId": "first-forward",
  "mode": "forward",
  "originalReference": "MESSAGE_REFERENCE",
  "draft": {
    "to": ["colleague@example.com"],
    "cc": [],
    "bcc": [],
    "body": "Can you review the notes we discussed?"
  }
}
```

Supply all three recipient arrays, using empty arrays for any list you want
to leave empty. Ponsonby removes duplicate addresses, keeping the first
occurrence in To, Cc, then Bcc. Omit the subject on creation to use the
original subject with `Fwd:`, or supply your own. Ponsonby saves the plain
text you supply as the entire body. Include any quotation you want to
save in that text. The forward contains no automatically copied text,
recipients, attachments or reply-thread headers. The original keeps its
read state.

`get_draft` returns the saved content, revision, `mode: "forward"` and
an opaque `originalBinding` for comparing the saved draft's lineage. To
edit, supply the draft's `reference`, `expectedRevision`, all five draft
fields and a message reference for the same original. Obtain a fresh
reference from listing or search if needed. The binding itself grants no
access to the original. Create a separate draft to change the source or
mode. Saving and reopening do not send mail.
