# Rehearse the rc.1 to rc.3 upgrade and rollback

The [upgrade workflow](../../.github/workflows/upgrade.yml) pins both
released images and the rc.3 checkout that supplies the fixtures. Run
locally on Ubuntu 24.04 AMD64 with Python 3.12, OpenSSL, and a non-root
account with identity-mapped Docker access at `/var/run/docker.sock`.
Use a separate clean public rc.3 checkout for `--public-source`.

Run from the repository root that contains this harness.

```sh
public_source=/path/to/public-rc3-checkout
previous_ref=ghcr.io/void-deck/ponsonby-server@sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949
candidate_ref=ghcr.io/void-deck/ponsonby-server@sha256:9d4217aa0527396a2753504859aed7eaea51af7c2372c5847dffcc5c65ae6eeb
test "$(git -C "$public_source" rev-parse HEAD)" = 98b09625b79a7421c63dde481b01d49f37a7413c
docker pull --platform linux/amd64 "$previous_ref"
docker pull --platform linux/amd64 "$candidate_ref"
python3 -I -B tests/installed_upgrade/rehearse.py \
  --public-source "$public_source" \
  --previous "$(docker image inspect --format '{{.Id}}' "$previous_ref")" \
  --previous-ref "$previous_ref" --previous-revision d663179c98643007a9a7bf773c8454d4fc96f2b7 \
  --candidate "$(docker image inspect --format '{{.Id}}' "$candidate_ref")" \
  --candidate-ref "$candidate_ref" --candidate-revision 98b09625b79a7421c63dde481b01d49f37a7413c
```

The harness verifies each local image ID, registry digest, platform and
source revision label. The containers have no network or published ports.
The harness serves synthetic Mailcow HTTPS and IMAP through Unix sockets.
All generated state is temporary. Use `--scratch-root` to select a short
path if the default `/tmp` is unsuitable.

The rc.1 image issues an OAuth session before the harness stops the
reader and backs up the complete sessions directory. The same bearer
and message reference work on rc.3 before and after multi-mailbox
activation, then on rc.1 after restoring the complete backup. The
original refresh token issues a successor that can read the same
reference after activation and again after rollback. The test checks
the grant revision and permissions throughout. The second mailbox is
refused before activation. After activation it can list its own inbox
and can read its earlier message reference only after granting body
access. Both mailboxes are denied access to each other's references.
Both sessions for the second mailbox are rejected after rollback.

For supplementary native evidence, use `--native` and pass the absolute
paths of the compiled stage executables as `--previous` and `--candidate`.
Keep `--public-source` on the same rc.3 checkout. Native mode exercises
the same protocol and storage assertions without testing the containers.

## Trace a packaged image upgrade

Run `bash Scripts/check-image-upgrade "$image_id"` with a local Linux AMD64
image ID from the image build. Each rehearsal logs its candidate ID,
baseline digest (or `none` for the calendar rehearsal) and exit status.
The script stops on the first failure.

For a failure, use the rehearsal, synthetic scenario, operation, phase and
outcome to identify the failing exchange. A coincident cleanup or peer
failure can help distinguish a request failure from shutdown. Keep the
original failure when investigating. Do not print peer payloads, paths,
credentials or exception messages. Repeat with the same images and local
peers before attributing a failure to the packaged service.

Run both checks without Docker. The second uses a local stand-in that
fails while copying the executable and again during cleanup.

```sh
python3 -I -B tests/installed_upgrade/check_rehearsal_diagnostics.py
python3 -I -B tests/installed_upgrade/check_upgrade_packaging.py
```

## Rehearse an upgrade from a fresh rc.3 installation

Use the released Linux AMD64 rc.3 image by the digest in the
[image rehearsal](#rehearse-the-rc1-to-rc3-upgrade-and-rollback) above.
Use its `/opt/ponsonby/ponsonby-stage` executable and the candidate stage
executable. Run both natively on a Linux AMD64 host as a non-root user.
The rehearsal needs Python 3.12, OpenSSL, Unix sockets and a short local
scratch path. Run it separately from the other installed reader journeys.

```sh
python3 -I -B tests/installed_upgrade/fresh_rc3_upgrade.py \
  --previous "$previous_stage" --candidate "$stage" --scratch-root /tmp
```

Use the catalog in the checkout that built the candidate. The pinned rc.3
release predates the first tool addition. When the catalog has no additions,
the original credentials must still work and renew without another sign-in.

The previous executable initializes a new server-wide installation with two
fictional Mailcow accounts. One approves listing and message text. The other
approves listing alone. The rehearsal stops the reader, checks the backup,
then starts the candidate on the same installation. The operator grant
revision must stay unchanged. With a new tool on the candidate, both
original access and refresh tokens must fail. Each mailbox reviews the new
catalog and separately approves its previous permissions. The rehearsal
checks access to the original message references and renewal after review.
A new interactive approval omits renewal. A separate
approval adds body access for the second mailbox while its earlier
list-only connection stays restricted.

The rehearsal stops the candidate and restores the complete fixture
contents in place while its reader and provider listeners are stopped. It
compares the restored file lists, bytes, owners and modes with the backup
and checks that the original volume directories are still in place. The
rc.3 executable must accept and renew both original approvals and reject
the candidate-only approvals. The rehearsal tests the native reader and
owner commands with local providers. It requires no production data and
does not test a Compose deployment, a real Mailcow server, or elapsed
OAuth inactivity deadlines.

## Reconnect and renew access on the installed service

From the repository root, run these checks with a release build and
Python 3.12 as a non-root user. They use disposable data and local peers.
Use a short, absolute scratch path without symlinks. On macOS, use
`/private/tmp` in place of `/tmp`.

```sh
stage="$PWD/rust/target/release/ponsonby-stage"
python3 -I -B tests/installed_upgrade/remember_choices.py --candidate "$stage" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/renewable_access.py --candidate "$stage" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/reconnect_forms.py --candidate "$stage" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/unified_consent.py --candidate "$stage" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/oauth_diagnostics.py --candidate "$stage" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/expiry_choices.py --candidate "$stage" --scratch-root /tmp
```

The first five checks run in CI. They exercise separate mailbox approvals,
declined and unfinished reviews, provider eligibility, revocation, discovery
and refresh token rotation. `renewable_access.py` checks the inactivity
disclosure on each consent path. The [HTTP journeys](../../rust/README.md#replay-consent-and-renewal)
exercise the deadlines with a simulated clock.

`reconnect_forms.py` reads the HTML returned by the installed service.
It checks renewal and revocation on a single-mailbox installation before
activation of additional mailboxes. In multi-mailbox mode it submits
the displayed choices after a restart, then changes just one
search setting. It checks optional renewal on reconnect, clearing it and
declining a change. An unexchanged approval that adds search for an
additional mailbox leaves its prior search choice in place. It checks what
each mailbox can do through MCP, including which provider received a
fictional draft. After activation of additional
mailboxes, it checks that both mailbox roles retain subject search, renewal
and new mail alerts when submitted unchanged. Choosing No search must
remove the search tools without removing listing, including after refresh.
An allowed subject query with no matches returns an empty page. The test
also checks that a provider refusal and a search denied by consent have the
same public response. Only the provider refusal reaches the IMAP peer.
These checks exercise form submission and service responses.

`unified_consent.py` compares the migrated original mailbox with an
additional mailbox. It verifies that narrowing and later restoring inbox
access leaves older sessions restricted through restart and renewal. It checks
first use, blank reconnect and explicit app password replacement on fresh and
migrated installations. It compares a temporary provider failure with a
confirmed credential rejection. It also checks that rejected or canceled
changes preserve the saved credential, that successful changes disconnect
only the affected mailbox, and that the replacement persists through restart.
On the migrated original mailbox it also rediscovers a calendar with the
replacement and checks that only Allow access applies the change.
It covers a 1,024-byte password with thirteen calendar choices and refuses
an oversized password before contacting Mailcow. The same
check covers both permanent deletion reminders on an additional mailbox,
including the tools available after each approval.

`oauth_diagnostics.py` starts a [private OAuth watch](../../deploy/first_install/permissions.md#diagnose-renewal)
and exercises sign-in, denial, token exchange, rotation and replay for a
migrated installation. For both mailbox paths it submits the rendered
interactive consent form with renewal selected and then unchecked.
It verifies the returned scope, rotation and the distinct watch outcomes.
It checks the allowed fields, rejects malformed
local input and verifies that competing observers cannot displace each
other. It checks the socket after a signal, the deadline and the event limit.
It verifies that a failed installation check reports an anonymous refusal
and that refresh succeeds while a local observer’s receive queue is full.
A separate synthetic socket check exercises the local event format.
It rejects invalid combinations of stage, outcome and mailbox role.
It keeps the requested scope separate from the credential issued,
even when the two differ. That fixture does not issue a credential.

The last check waits just over ten minutes
with the reader stopped. After restart it distinguishes a signed expired
bearer from an anonymous request in the challenge and private watch.
It also checks renewal without a new sign-in. After an approval is left
unexchanged and the reader restarts, the last exchanged holder approval
still supplies the subject search choice. Exchanging a new approval
restores working search while the old bearer remains expired. The optional
`--previous` accepts a prior stage that supports interactive sign-in and
inbox field search for the original holder. Use the same tool catalog in both
builds so the test can isolate expiry from a new review requirement.
These local clients cannot establish which scopes a hosted app requests.

## Check mailbox owner activation in 0.3.1

Use the absolute paths to the native v0.3.0 and v0.3.1
`ponsonby-stage` executables. Run each command as a non-root user with the
two loopback relay ports free. These checks use fictional mailboxes and
local providers.

```sh
python3 -I -B tests/installed_upgrade/mailbox_consent.py --case owner-calendars-upgrade \
  --previous "$stage_030" --candidate "$stage_031" --scratch-root /tmp
python3 -I -B tests/installed_upgrade/original_history.py \
  --previous "$stage_030" --candidate "$stage_031" --scratch-root /tmp
```

The commands create and edit a managed task on v0.3.0 for an additional
mailbox and the original mailbox respectively.
Check that only the same owner can reopen the original task reference,
revision and saved progress after reconnecting and granting task access.
Use the installer tests separately for operator confirmation and recovery.

## Check current mailbox owner consent, drafts and replies

Use the current native stage with the same relay ports free.

```sh
python3 -I -B tests/installed_upgrade/mailbox_consent.py --case draft-create --case mailbox-owners \
  --candidate "$stage" --scratch-root /tmp
```

The rehearsal checks explicit draft creation, reuse, uncertain outcomes
and independent permissions on fresh, single-mailbox and mixed installations.
It also saves an unsent reply from the inbox and
a reply-all from an approved private folder. It checks the native thread
headers, recipient changes, reopening and exact retries. The two fictional
accounts try stale, cross-account and unauthorized references. The IMAP
peer records the header requests and draft appends. It provides no delivery
route. This check exercises the installed MCP service with simulated mail
providers. It does not establish compatibility with a particular mail client.

The same rehearsal [saves plain-text forwards](../../rust/README.md#forward-a-message-as-an-unsent-draft)
from the inbox and an approved private folder. It checks the explicit
recipients and text, subject defaults, absence of reply headers, and stable
lineage across reopening, editing and exact retries. The simulated IMAP
server checks that Ponsonby peeks only at the source subject. Cases also
cover a source that disappears before append, stale folder consent, a
destination that becomes shared and attempts to change or remove lineage.

## Rehearse approval of one fictional draft

Run from the repository root as a non-root user with the dependencies
listed in [Build and test](../../README.md#build-and-test). Keep the
loopback ports for the mailbox fixtures free.

```sh
(cd rust && cargo build --frozen --release -p ponsonby-mcp --features approval-rehearsal --bin ponsonby-stage)
python3 -I -B tests/installed_upgrade/approved_sending.py \
  --candidate "$PWD/rust/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
```

Use disposable data only. This test runs the installed reader with two
fictional mailboxes, a simulated passkey for each and a local TLS mail sink.
The feature requires the fixture origins, explicit private state and anchor
directories, and an unprivileged loopback port. The image build omits it.

Mailcow verifies the mailbox at enrollment. The owner separately grants
permission to request a send. The resulting card lets the holder open
one private preview without another Mailcow login. Keep the link private.
Anyone with the unused link can see every recipient and the full draft.

The test sends HTTP requests and signs the rendered challenges. It checks
a signed decline, one accepted submission and a lost receipt. It races
two uses of one link, removes and replaces a pairing, and revokes access
before first use. It rejects a different mailbox’s signature, an unsigned
decision, a stale expected revision, a change after preview and replay
after restart. The sink pauses before its SMTP 354 reply. Two overlapping
signed decisions must deliver only one message. In a separate test,
withdrawing the grant during the pause must produce a refusal and no
message body.

To test the installed opt-in without the rehearsal feature, run the
following commands from the repository root. The real Mailcow link points
only to local test peers. No external accounts or passwords are needed.

```sh
(cd rust && cargo build --frozen --release -p ponsonby-mcp --bin ponsonby-stage)
python3 -I -B tests/installed_upgrade/approved_sending.py --packaged \
  --candidate "$PWD/rust/target/release/ponsonby-stage" --scratch-root "$(cd /tmp && pwd -P)"
```

This also checks the saved credential, explicit permission to submit,
the distinct Sent permission, Bcc handling and an interrupted copy.
The sink holds the EHLO reply during withdrawal to check that no
authentication follows. A pause before the authentication challenge checks
that no password follows withdrawal. Holding the MAIL FROM reply separately
checks that no recipient addresses follow withdrawal.
Neither test qualifies a physical authenticator, hosted chat, real Mailcow
submission or recovery on a replacement host.

The isolated SSH installation rehearsal separately checks greeting-only
submission diagnostics in the packaged image. Its internal Docker bridge
supplies a working peer reached by DNS and private IPv4, a missing DNS alias,
a refused port, a wrong certificate name and a peer that holds TLS open
without a greeting. Local status keeps working while a saved alias is
broken, doctor reports the failure through the installed relay, and an
upgrade refuses to stop services when that route is still selected.

The candidate SSH rehearsal runs two isolated clients in sequence, each
with its own 15-minute deadline. The first covers the wizard, legacy
browser, remote installation, and offline restore. The second starts
only after the first passes. It checks that the wizard projects remain
offline and that the edge still uses only its original proxy bridge.
Both clients use the same disposable fixture. The direct client uses a
separate SSH key directory and operator home within that fixture.
The released-image rehearsal still runs as one isolated client.

The direct client repairs the managed route while the saved alias is
absent. Only during this client, a disposable runner helper binds to the
exact private mail bridge gateway and forwards ports 443, 465 and 993
to fixed fixture peers. After approving a fresh encrypted backup, the
installer stores the gateway as the submission destination and checks
the live relay. The rehearsal verifies the exact destination in the
settings and relay command, the private socket, and unchanged approval
stores and Sent filing choice.

## Use Your connections with a keyboard

Use the absolute path of the current native stage. Run as a non-root
user on a Unix host with Python 3.12, OpenSSL, Node.js 24 and Chromium.
Set `CHROME` to the browser executable if needed. Keep loopback ports
1443 and 1993 free. Run from the repository root.

```sh
python3 -I -B tests/installed_upgrade/owner_connections_browser.py \
  --candidate "$stage" --scratch-root /tmp
```

The rehearsal opens two isolated browser contexts at 390 CSS pixels.
It uses the installed service, a temporary loopback HTTPS bridge and
fictional Mailcow and IMAP accounts. The browser submits the actual
forms. It checks the signed-in mailbox, renewal, saved permissions,
cancellation, disconnection and sign-out. It also checks that unrelated
connections can still renew.

The keyboard checks use Tab and Space. They confirm that the focused
button intersects the viewport and matches `:focus-visible`. Inspect
the painted focus indicator separately.

Run this as a standalone command. To cancel, press Ctrl+C or send
SIGTERM to the Python process. It stops its dedicated browser process
group. A forced kill of Python prevents cleanup. A process that leaves
the group is outside its control.

This exercises the missing subscription and disabled permission states.
Use the [notification rehearsals](#check-new-mail-calendar-changes-and-appointment-reminders)
for delivery.
The bridge does not exercise a production proxy, a physical phone or
assistive technology.

## Check the 0.3.2 consent screen

The current mailbox-owner rehearsal also exercises independent permissions
for Archive and Notes, a choice of draft destination before permissions,
denial, saved choices and a form with more than 32 fields.

Set `stage_031` to the absolute path of the
native v0.3.1 stage. Use the same relay ports and an empty scratch directory.

```sh
python3 -I -B tests/installed_upgrade/owner_consent_continuity.py \
  --previous "$stage_031" --candidate "$stage" --scratch-root /tmp
```

This check reads the same message and draft, renews the connection and checks
the new form's saved choices. The current candidate requires a tool review before
the old tokens can be replaced. To reproduce the same-catalog upgrade to v0.3.2,
pass `--historical-catalog` with the v0.3.2 candidate. That run requires
the original tokens to remain usable across the upgrade.

## Check draft destinations across an upgrade

Use the native installed v0.2.0 and v0.2.1 `ponsonby-stage` executables.
Pass their absolute paths and run with a short scratch path as a non-root user.

```sh
python3 -I -B tests/installed_upgrade/mailbox_consent.py --case draft-history-upgrade \
  --previous "$previous_stage" --candidate "$stage" --scratch-root /tmp
```

The rehearsal creates a draft on v0.2.0 with fictional mailbox data.
It starts v0.2.1 on the same installation and sends a second authorized
draft read while the first is pending at the provider. Both reads return the
same draft revision. Migration appends no draft and preserves both ledgers.
The draft and its revision survive restart. A separate mailbox stays
excluded, and a private folder that aliases the drafts folder stays unreadable.

## Check renewal across an upgrade

Use two historical builds with the same tool catalog from before the
capabilities card. Build them in separate directories. The previous version needs multi-mailbox
support and fixed offline renewal. For a catalog change, use the
[tool review checks](#check-tool-review-across-an-upgrade) instead.
Keep both native executables available. With absolute paths, run

```sh
python3 -I -B tests/installed_upgrade/renewal_upgrade.py \
  --previous "$previous_stage" --candidate "$stage" --scratch-root /tmp
```

This optional check creates fictional approvals with the previous reader.
It stops that reader and starts the candidate on the same local installation.
For both mailbox roles, it checks interactive access, renewal, exchange of
an approved but unused code and replay of a spent code. The correct verifier
must revoke just the associated session, including a rotated credential.
The check must finish the code exchanges before the original codes expire.
It does not advance the installed reader’s clock or measure a 30-day lifetime.

For a previous reader that supports appointment changes, run the following
check with the same two executable paths. It checks the first reconnect
after an upgrade, before the candidate has saved new suggestions.

```sh
python3 -I -B tests/installed_upgrade/appointment_change_upgrade.py --consent-only \
  --previous "$previous_stage" --candidate "$stage" --scratch-root /tmp
```

## Check tool review across an upgrade

Use native release builds from separate build directories. Build the previous
reader with the current catalog. Build the same source again with
`search_messages` added to the set of shipped tools that require review.
The two builds should otherwise match. Pass both stage executable paths.

```sh
python3 -I -B tests/installed_upgrade/tool_review_upgrade.py \
  --previous "$previous_stage" --candidate "$review_stage" --scratch-root /tmp
```

The journey starts with a migrated installation and connects the original
mailbox and an additional mailbox with distinct approved permissions.
It replaces the reader on the same installation and tests the old bearer and
refresh credentials, including a call copied from discovery before the upgrade.
It also submits an earlier consent form and attempts to exchange an already
approved code within its original lifetime.

On **Allow access**, both holders see the name of the added tool and what it
can search. They can keep their previous choices. The original holder leaves
search off. The additional holder opts in. The journey checks each holder's
refreshed tool list and calls against the corresponding fictional mailbox.
It repeats these checks with rotated tokens after restarting the same candidate.

This exercises the native reader with local peers and one OAuth app.
Hosted reconnect prompts and browser rendering require separate verification.
See the [tool-review contract](https://github.com/Void-Deck/Ponsonby/issues/44).

For the historical notification status catalog change, run the same
two-mailbox journey with a previous build without `get_notification_status`
and a target that adds it. Both builds predate the capabilities card.

```sh
python3 -I -B tests/installed_upgrade/tool_review_upgrade.py --status-catalog-upgrade \
  --previous "$previous_stage" --candidate "$review_stage" --scratch-root /tmp
```

Both approval screens describe the new tool. The original mailbox keeps
its inbox alert approval and the other mailbox keeps it off. The journey
verifies discovery and direct status calls after each mailbox reviews
access and after renewal and restart.

### Check the capabilities card and send-request consent

Build the previous stage from the last supported source without
`check_client_capabilities`, `request_send_draft` or `decide_send_draft`. Build
the candidate with all three catalog entries. Use the same relay ports and no
live providers.

```sh
python3 -I -B tests/installed_upgrade/client_catalog_upgrade.py \
  --previous "$previous_stage" --candidate "$stage" --scratch-root /tmp
```

Two existing mailboxes review all three names in a single approval each.
Their previous access, renewal, pending consent forms and unused approvals
cannot bypass review. The rehearsal reads the installed UI resource and tests
invalid requests, checks inbox and draft isolation, and verifies that an
explicit send-request choice appears only on the approved mailbox's
Connections page. Both send tools are unavailable even after opting in. The
approved capabilities tool remains available after credential rotation and a
same-build restart. This HTTPS and IMAP fixture does not exercise a chat host
or passkey device.

The installed runtime comparison starts with the published v0.3.2 server.
For its two inbox-only approvals, the exact tools are `list_messages` and
`get_message`. The candidate must also offer `check_client_capabilities`.
To check both catalogs locally, set `stage_032` to the absolute path of
the native v0.3.2 stage executable.

```sh
python3 -I -B tests/installed_upgrade/owner_inbox_recovery.py --previous "$stage_032"
python3 -I -B tests/installed_upgrade/mailbox_consent.py --candidate "$stage" --case owner-inbox-recovery
```

Both commands cover limited and unlimited calendar history, separate
mailboxes and refusal of cross-mailbox references. The hosted SSH check
also runs the upgrade and restores the encrypted backup.

### Check notification subscriptions and pairing

Run the notification journey with the same two native executables.
For a focused status catalog upgrade, use a predecessor that ships
`get_notification_origin` and omits `get_notification_status`. The
journey reports whether it observed the prior catalog without status.

```sh
python3 -I -B tests/installed_upgrade/tool_review_notifications.py \
  --previous "$previous_stage" --candidate "$review_stage" --scratch-root /tmp
```

The local peer acknowledges a fictional task change from the previous
reader's paired subscription. Changes after the upgrade produce no callbacks while
the connection needs review, while the consent form is open, or after
approval without a new subscription. The journey verifies that the old
bearer, refresh token and pairing cannot control delivery or inspect status.
The reviewed connection sees the approved feeds as missing until a new
subscription. A new task subscription starts without an acknowledgment
and records one after a successful delivery.

After pairing and subscribing again, the reader delivers two distinct
provider changes on the new subscription. Repeating the subscription does
not create another delivery. The paired conversation's own confirmed write
stays quiet. This checks one task feed with local Unix-socket peers and healthy
acknowledgments. It leaves actual webhook delivery, lost acknowledgments and
hosted conversation behavior to their own checks.

## Check new mail, calendar changes and appointment reminders

From the repository root, use a release build of the reader and run each
journey in turn. The installed reader uses loopback ports 1443 and 1993
even when each fixture has its own socket directory. Two native readers
on the same host can prevent each other from starting. The peers and
appointments are fictional.

```sh
stage="$PWD/rust/target/release/ponsonby-stage"
python3 -I -B tests/installed_upgrade/live_holder_changes.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_holder_replacement.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/holder_appointment_replay.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_change_crash.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_changes.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_change_subscription_overlap.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_change_origins.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_events.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/retired_notifications.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/retired_reminders.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/live_reminders.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/calendar_reminder_overlap.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/task_progress.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
python3 -I -B tests/installed_upgrade/unavailable_records.py --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
```

To check inbox delivery across the change in available tools, set
`previous` to the absolute path of the native v0.2.1 stage executable.
Keep `stage` set to the current build.

```sh
python3 -I -B tests/installed_upgrade/live_events.py --previous "$previous" --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
```

The v0.2.1 reader retries an unacknowledged arrival after a restart.
The new reader converts the notification store to SQLite. It refuses
previous credentials and pairings. Neither pending nor new alerts may
reach the receiver before both approval and registration. Each mailbox
approves access and registers again. The new reader must retry a fresh
pending arrival with the same event ID after a restart.
Use `--same-catalog` with `--previous` only when testing a historical
upgrade that preserved the tool catalog. That path requires the same
pending arrival to survive the upgrade.

The task progress check saves single- and multi-sentence notes with monitoring
active. It also holds a calendar read open during a save. It verifies that the
writer waits, sends one conditional update and can reopen the revision from the
notification. A lost save response must not replay the write.

The unavailable records check uses the installed MCP client boundary. It
compares deleted and inaccessible tasks, checks a missing draft, rejects
malformed requests, and reopens the saved task after a revision conflict.

The original mailbox journey checks a migrated calendar, a previous
approval without notification access and delivery after token rotation.
The replacement journey changes the original mailbox's app password.
A new subscription must still deliver an appointment after a temporary
calendar outage. The appointment replay check resubmits a save with the
same request ID after replacing the password. The provider must receive
only one write.
The change journey covers an original mailbox without calendar setup
and independent task and appointment approvals on two additional mailboxes.
It rechecks the consent form after an unavailable calendar returns and
after a private folder policy is removed. It also stops and restarts the
notification sender while the form is open. Both checked and cleared
choices must survive the interruption. Use `--case sender-outage` with
`live_changes.py` to run just the sender check.

The full journey checks hidden edits, incomplete reports for both kinds of item, task
changes since the last user open, clean restarts, stale delivery, lost
acknowledgments, cancellation and withdrawal. These tests use a private
socket peer. The signed request tests check the external payload separately.

The full journey coordinates both reader stops with the fictional CalDAV
peer. Use `--case restart-overlap` to run this part separately. Before
shutdown the peer must have received and validated an appointment report.
The peer stops accepting new connections while it holds that response
open. Only after the same reader exits cleanly can the peer accept EOF
or a broken pipe on the held connection. A failed TLS handshake or any
other unexpected peer error still fails the test.

Before starting the second reader, the test verifies that closing the first
listener disconnects a deliberately queued client. The peer keeps its calendar
data but opens new sockets. The reader must resume from the last acknowledged
revision and report the next edit once. The final stop uses the appointment
feed that survived withdrawal on the other mailbox.
Diagnostics identify the peer, operation phase and reader lifetime by ordinal
and state. They omit request data and provider identifiers.

After the sender acknowledges an alert, the reader can check the calendar
again immediately. Taking the sender offline during that check can cancel
a connection before the first HTTP request. For each interruption, the
test waits for a fresh calendar discovery, appointment report, collection
inventory and final discovery, with no new alert. A pending check or an
old reply cannot stand in for that sequence.

The sender outage check opens fresh relay sockets for each reader.
It stops accepting new connections and finishes accepted exchanges
while the reader is still running. If a check fails before a planned
stop, the rehearsal reports that failure first. If cleanup also fails,
the next line identifies one additional failure by peer, operation,
reader lifetime and outcome. It omits request data and exception notes.

The full journey runs the shutdown controls automatically. To run just
those controls from the repository root, use

```sh
python3 -I -B tests/installed_upgrade/live_change_shutdown.py
```

The control pauses a local HTTPS connection after the TLS handshake,
before the first request byte. It verifies that the second reader stays
up until the request finishes. An unexpected empty or partial request
still fails. Only the validated report described above may close during
a verified stop.

The subscription overlap journey holds a calendar refresh while registering
the other change feed on the same connection. It checks both orders, distinct
callbacks and quiet initial baselines.

The origin journey checks task and appointment writes with five subscribers
on one OAuth connection. Two identify the same conversation through request
metadata and an explicit origin tag. Both stay quiet for their confirmed
writes, while the other conversation, unpaired and ambiguous subscriptions receive
them. Visible SOGo edits and writes without a conversation ID reach all five.
The journey also covers an unknown deletion outcome after the provider commits.

The interruption journey compares normal stops with a forced crash.
Add `--case idle` to the `live_change_crash.py` command to check an idle
restart. Use `--case orderly` for a stop during a task report. In both
cases the saved task must reopen at the same revision. In the second case
the subscription must resume polling without repeating the acknowledged
change. With `--case crash`, the fixture kills its own disposable reader
during a pending provider request.
The affected calendar must stay blocked after restart, no callback may
escape and the independent calendar must still work.

Use `--case anchor` to take write access away from the disposable
calendar storage during a held report. The reader must exit with a
failure. Restoring write access must leave the unresolved task blocked.
Use `--case acknowledgment` to send a delivery receipt after the listener
has stopped accepting connections. The reader must finish recording
the receipt before it exits. After restart, the subscription must show
the acknowledgment and resume checking without repeating the alert.
Omit `--case` to run all five checks.

On Linux with glibc and a C compiler, run the storage check as an
unprivileged user against the native reader.

```sh
python3 -I -B tests/installed_upgrade/live_change_pending_storage.py --candidate "$stage" --scratch-root /tmp
```

A test library intercepts file operations only in the disposable child.
The fixture verifies that the intended operation was reached. It checks
refusal before creation, failure to sync a new record or its directory,
and replacement or disappearance before verification. It also interrupts
a background check and runs a healthy control. A fresh reader without the
library checks the original task and an independent calendar after restart.
In the disappearance case the fixture deliberately removes the only durable
record. It retries the task on the same reader and makes no restart claim.
These simulated faults do not exercise a physical disk failure.

The inbox journey exercises separate mailbox approvals, registration,
pending deliveries, renewal and cancellation. It queries status before a
subscription, after registration with a quiet baseline, after an accepted
delivery and after restart. It checks isolation between mailboxes and
conversations, ambiguous and missing context, expiration and redaction.
One conversation registers two mailboxes in both orders. Until the second
request reaches the reader, only the first registration can be ready.
The journey checks each server receipt and its renewal deadline after a
fresh mailbox selection. It listens for unexpected callbacks for 17 seconds
after both selections, first with no new mail and again after one
acknowledged arrival per mailbox. Each arrival must reach the right
subscription exactly once during this window. Both messages must stay
unread. The peer cannot verify what a hosted assistant displays.
The capacity checks fill the subscription limit. They verify recovery after
an inbox permission change and after a change to the calendar time zone.
At the 32-reminder limit the peer must observe a quiet, authorized calendar
poll. Before each stop it finishes accepted requests while the reader is
still running. Each restart uses fresh sockets. An empty request line and
a malformed request line are separate failures. Neither diagnostic records
the request contents.

The reminder journey changes an appointment while delivery is pending.
It checks restart, rescheduling, recurrence, opening a renamed appointment
and withdrawal. It checks status for two paired reminder lead times on the
same callback and confirms cancellation leaves only the retained lead.
The overlap journey holds a background calendar read while the client
opens or deletes an appointment. It checks the saved revision before and
after reminder delivery, an intervening edit and a lost response after
the provider commits a deletion. Only the original operation may issue a
delete. The peer also distinguishes a temporary provider error from a
denied request that must stop before any calendar traffic.
These journeys replace the external sender with a local socket peer.
The sender has separate signature and delivery tests. To check wake-up
in a hosted client, follow [the live guide](../../deploy/notifications.md).


### Investigate a rejected task progress update

Use a disposable mailbox and a fictional managed task to investigate
[issue #36](https://github.com/Void-Deck/Ponsonby/issues/36). Keep calendar
monitoring active. Record the installed build revision and client version, then
open the task before saving progress. Check the advertised input schema and
whether the client accepts the arguments before sending them.

If the client shows `INVALID_ARGUMENT`, record these observations only:

- Whether the call reached Ponsonby (`yes`, `no` or `unknown`). Set `no` only
  if trusted client evidence confirms that it rejected the call before sending.
- The HTTP status if a response arrived, and the numeric JSON-RPC error code
  or structured MCP tool status if present. Mark unavailable observations as
  `unknown`. Record the client-visible error label separately.
- The argument names that were supplied. Omit all argument values and raw
  error text. Keep request and response dumps, references, headers, credentials,
  callback URLs and task or progress text out of the report.
- Whether reopening shows the same revision, a changed revision or an
  unavailable task. Keep the revision values private. Do this before deciding
  whether to attempt another write. If reopening fails, the write outcome is
  uncertain.

An HTTP success status can still carry a tool error. If you only observed a
client error label, leave the server outcome unknown. The local task progress
journey cannot establish how a connected assistant translated the response.

### Compare saved appointment subscriptions across versions

Use two readers with the same tool catalog. The previous reader must support
appointment changes without field names.
A revision with only the previous format's baseline cannot identify changed
fields. After the reader acknowledges the revision, the next edit should
identify the title. Repeat with an unacknowledged revision across restart
and check that the retry keeps its original identity and payload.

```sh
python3 -I -B tests/installed_upgrade/appointment_change_upgrade.py --previous "$previous_stage" --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
```

## Inspect private data on a disposable installation

The reconnect, task progress and calendar change journeys inspect the
reader's local files after verified provider activity. Reconnect confirms
that the IMAP peer received the draft subject and body and served a message
body to its approved reader. The task journey checks each confirmed progress
revision. The calendar journey opens a provider task with permission to
read tasks and categories. It verifies the returned category before
subscribing. A separate task retains its title-only change check. The
calendar journey also verifies returned appointment titles and locations.
The journeys check OAuth credentials and the webhook secret when they
arm a callback.

The scanner examines filenames and bounded binary files in installed
data, captured reader output and the reader's temporary directory. That
scope includes SQLite sidecars and retained files under those directories.
It looks for raw bytes, UTF-8 text, and both little-endian and big-endian
UTF-16 text. It also checks standard and URL-safe Base64 of the raw bytes
with trailing padding removed from the search patterns. The calendar
journey includes the decoded webhook key as a raw byte marker.

Scans run while the reader is active and after clean shutdown, including
after restart in the reconnect and calendar change journeys. Provider
fixtures and their inputs stay outside the scan. The check covers files
present at the scan points. Memory, deleted files, external backups and
logs outside the disposable reader's directories are outside its scope.

The reconnect journey runs the scanner controls before starting the reader.
The backup control puts a synthetic copy in a nested installed data
directory. Installer-produced backups require separate verification.
To run only the controls, use Python 3.12.

```sh
python3 -I -B tests/installed_upgrade/test_local_privacy.py
```

## Upgrade across images with an external installation key

On a disposable Linux AMD64 host, use a non-root account with access to
the local rootful Docker daemon. Disable user namespace remapping in this
isolated test environment. From the root of a clean checkout,
[build the image](../../rust/packaging/README.md#build-and-check-the-image)
and get its local ID in Bash.

```bash
set -e
bash Scripts/build-image
GITHUB_SHA="$(git rev-parse HEAD)"
CANDIDATE_IMAGE="$(docker image inspect --format '{{.Id}}' "ponsonby:git-$GITHUB_SHA")"
```

In the same shell, run the **Upgrade a running external-key installation
and check managed rollback** step from the
[isolated Compose stacks job](../../.github/workflows/verify.yml).
It pulls both previous images by their exact public digests.

The test creates two fictional connections on v0.2.1. It reopens drafts
and checks inbox delivery as the installed reader moves to a pinned
development image. That version adopts a separate read-only copy of
the original key. The same sessions and subscriptions remain usable after
adoption. The test takes a stopped backup of the active data without the key.

The candidate opens that layout and rejects both mailboxes' old access and
renewal credentials. Arrivals through the old subscriptions stay quiet.
Each mailbox holder reviews access using the saved mailbox credentials and
reopens the same unsent draft before pairing a new subscription. The new
subscriptions have distinct IDs. They retain their permissions and delivery
state when the candidate restarts and when the key returns to managed storage.
Each mailbox receives a separate message while the other stays unchanged.
Local peers stand in for the mail server and event receiver.

For a candidate with the same historical catalog as the pinned development
image, pass `--historical-catalog`. This mode requires the original credentials
and subscriptions to work on every image and after key changes. The Docker
rehearsal compares image identities and source revisions. Returning to managed
storage keeps the candidate image and its notification database.

For supplemental native evidence on macOS or Linux, use the same source
revisions for all three stage executables and pass their absolute paths:

```sh
python3.12 -I -B tests/installed_upgrade/installation_key_upgrade.py \
  --native-stages "$stage_021" "$stage_f7df179" --candidate "$stage"
```

Run with both loopback relay ports free for the fictional peers. The native
rehearsal uses the managed key throughout. It checks the stopped backup, draft
references, catalog review, pairing and restart. It cannot verify container
mounts, image metadata, external key adoption or the switch back to managed
storage.
