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
inbox field search for the original holder.
These local clients cannot establish which scopes a hosted app requests.

## Check renewal across an upgrade

Build the previous default branch and the candidate in separate directories.
Use a previous version with multi-mailbox support and fixed offline renewal.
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

### Check notification subscriptions and pairing

Run the notification journey with the same two native executables.

```sh
python3 -I -B tests/installed_upgrade/tool_review_notifications.py \
  --previous "$previous_stage" --candidate "$review_stage" --scratch-root /tmp
```

The local peer acknowledges a fictional task change from the previous
reader's paired subscription. Changes after the upgrade produce no callbacks while
the connection needs review, while the consent form is open, or after
approval without a new subscription. The journey verifies that the old
bearer, refresh token and pairing cannot control delivery.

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
```

The task progress check holds a calendar read open during a save. It verifies
that the writer waits, sends one conditional update and can reopen the
revision from the notification. A lost save response must not replay the write.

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

The subscription overlap journey holds a calendar refresh while registering
the other change feed on the same connection. It checks both orders, distinct
callbacks and quiet initial baselines.

The origin journey checks task and appointment writes with five subscribers
on one OAuth connection. Two identify the same conversation through request
metadata and an explicit origin tag. Both stay quiet for their confirmed
writes, while the other conversation, unpaired and ambiguous subscriptions receive
them. Visible SOGo edits and writes without a conversation ID reach all five.
The journey also covers an unknown deletion outcome after the provider commits.

The interruption journey kills its own disposable reader while a provider
request is pending. It checks that the affected calendar stays blocked
after restart, no callback escapes and the independent calendar still works.

The inbox journey exercises separate mailbox approvals, registration,
pending deliveries, renewal and cancellation. The capacity checks fill the
subscription limit. They verify recovery after an inbox permission change
and after a change to the calendar time zone. The reminder journey changes
an appointment while delivery is pending. It checks restart, rescheduling,
recurrence, opening a renamed appointment and withdrawal.
The overlap journey holds a background calendar read while the client
opens or deletes an appointment. It checks the saved revision before and
after reminder delivery, an intervening edit and a lost response after
the provider commits a deletion. Only the original operation may issue a
delete. The peer also distinguishes a temporary provider error from a
denied request that must stop before any calendar traffic.
These journeys replace the external sender with a local socket peer.
The sender has separate signature and delivery tests. To check wake-up
in a hosted client, follow [the live guide](../../deploy/notifications.md).


### Compare saved appointment subscriptions across versions

Use a previous reader that supports appointment changes without field names.
A revision with only the previous format's baseline cannot identify changed
fields. After the reader acknowledges the revision, the next edit should
identify the title. Repeat with an unacknowledged revision across restart
and check that the retry keeps its original identity and payload.

```sh
python3 -I -B tests/installed_upgrade/appointment_change_upgrade.py --previous "$previous_stage" --candidate "$stage" --scratch-root "$(cd /tmp && pwd -P)"
```
