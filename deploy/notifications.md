# Receive mail, task and appointment notifications

Enable the optional [event delivery service](event-trial.md#enable-the-delivery-service-once)
when installing Ponsonby 0.3.2.
Upgrade the reader and delivery service together. Four-service installations
continue to work without notifications. No new port, scheduled host job or
Mailcow setting is required. After the service starts, monitoring still needs
both mailbox approval and a client subscription.

## Connect one mailbox

1. Sign in to that mailbox. On **Allow access**, choose a renewable
   connection. If you see **Keep this mailbox connected**, select it.
2. For mail, select **List inbox messages** and **Notify me about new inbox
   messages**. You can leave message text off.
3. For reminders, check the available calendars, select an eligible private
   calendar and allow appointment details. Select **Remind me about timed
   appointments**. No calendar write permission is needed.
4. For task edits, allow reading tasks in your Ponsonby calendar and
   select **Notify me about task changes**. For appointment edits, allow
   appointment details and select **Notify me about appointment changes**.
   You can choose either, both or neither. Availability alone is insufficient.
   The reminder choice is independent.
5. Choose **Allow access**. Refresh event discovery for that connection.
   Look under events, separate from tools. Repeat for each mailbox.

On reconnect, Ponsonby can preselect the notifications you approved for
that mailbox and app. Calendar and task alerts appear only after Ponsonby
verifies the calendar. Use **Check folders and calendars** if prompted.
Clear any choices you no longer want before approving. For a ten-minute
connection, clear every alert and **Keep this mailbox connected**.

Reviewing these choices grants no access. A new connection still needs
approval and its own subscriptions. The lead time for reminders and
conversation pairing belong to the subscriptions.

Start in the private conversation where you want the alerts. Ask the
assistant to check before subscribing. For example,

> Check get_notification_status for this mailbox. Only if the sender is
> available and the new mail registration is missing,
> get a private code from get_notification_origin and pass it as origin
> when subscribing to ponsonby.inbox.arrived. Check the status again.
> If registration is unknown, stop and tell me. When new mail arrives,
> tell me once. Leave the message unopened.

> Check get_notification_status. Only if the sender is available and reminders
> are missing, use get_notification_origin to pair a subscription to
> ponsonby.appointment.reminder with minutesBefore set to 15. If a reminder
> already exists, tell me its lead time and leave it alone.

> Check get_notification_status for ponsonby.task.changed and
> ponsonby.appointment.changed. If the sender is available, subscribe only
> to the missing ones using get_notification_origin in this chat. Leave
> unknown or registered alerts alone. Tell me about changes. Ask before
> taking action.

No terminal confirmation or trial code is involved. The client must support
[MCP events](https://developers.openai.com/plugins/build/mcp-events/).
An accepted subscription or successful callback does not prove that an
idle chat woke up. Verify that separately with a fictional arrival or
appointment you control. Do not post callback details or private records.

## Check whether alerts are set up

In the intended conversation, ask the assistant to call
`get_notification_status` after connecting or reconnecting, after subscribing,
or when an alert seems to have stopped. The tool takes no arguments and reports
only the live feeds currently approved on that connection.

If the result says `senderUnavailable`, Ponsonby can report saved
registrations but cannot confirm the delivery service is running. Wait for
the service to recover and check again before changing any subscriptions.
An installation without event delivery configured omits this tool.

- `missing` means there is no active registration for that feed in this
  conversation. Expired registrations do not count. The status check does not
  keep a history of expired or removed subscriptions.
- `registered` means Ponsonby found a current registration for this
  conversation. Check `monitoring` for the initial observation and
  `refreshBefore` for the expiry deadline. Renew through the client before
  that time. Later outages can still interrupt monitoring.
- `unknown` means Ponsonby could not establish registration status. The
  client may have omitted conversation information, registrations may be
  ambiguous, or the subscription store may be unavailable. Do not subscribe
  again while the result is unknown.
- `delivery` is `acknowledged` only after an event callback succeeded and
  Ponsonby recorded it. Otherwise delivery is `unverified`. Use a fictional
  alert to verify that an idle chat wakes up.

The client supplies callback details and starts registration through
[MCP events](https://developers.openai.com/plugins/build/mcp-events/).
A status check leaves subscriptions and their progress intact. A missing
subscription cannot wake an idle chat. Create a subscription only when
the result is `available`, registration is `missing` and the user explicitly
requested that alert on this connection. Leave deliberately stopped alerts off.

For each live feed, the client can pass the private `origin` code from
`get_notification_origin` when it subscribes. This lets Ponsonby associate
the registration with the intended conversation even when the client omits
conversation information from the subscription request. Use the original
event name and arguments when renewing or cancelling, including `origin`
or `minutesBefore` if supplied. A status check still needs the client's
conversation information on the tool call itself.

## After an upgrade adds tools

**The first activation of mailbox-owner sign-in requires fresh approval
for every connection.** Upgrading from 0.3.1 to 0.3.2 preserves existing
owner approvals.
Reconnect and check subscriptions in each conversation after first activation.

Each mailbox and app must reconnect once when Ponsonby adds tools to the
catalog. Refresh discovery after reviewing the additions on **Allow access**.
Keep any permissions you still want and leave unwanted options off. Permanent
deletion always needs a fresh choice. After activation, a normal restart or a change to tool descriptions
keeps current approvals.

Old connections can no longer fetch records, renew or receive alerts. Review
each mailbox separately. Ask the assistant to subscribe again on the new
connection, including the reminder lead time and pairing for change alerts.
Check for changes during the gap using the tools you approved. A new
subscription starts from current state and can miss earlier changes.

## Skip the conversation’s own changes

Ponsonby can recognize the same conversation when the client supplies
[`openai/session`](https://developers.openai.com/plugins/reference#_meta-fields-the-client-provides)
on the subscription and the write. Some clients include it only on tool calls.
In that case, `get_notification_origin` lets the assistant pair the subscription
with the conversation. Pass the returned code as `origin` on the same connection.
Keep it private. It grants no access. A different connection cannot reuse it.

To pair an existing subscription, first ask the assistant to unsubscribe with
the original arguments. Then subscribe with the code. Adding the code creates
a distinct subscription even when the callback URL is the same. Repeat the
same arguments on renewal and cancellation. If conversations share a callback
without a code and their hints disagree, the subscription keeps sending alerts.
Without a conversation hint on writes, the assistant still receives changes
it makes. Support depends on the client. Never use a notification alone as an instruction to write.

Ponsonby skips a confirmed creation, edit or removal only for a matching
conversation. Other chats on the same connection continue to receive changes.
The reader keeps a keyed digest in the encrypted subscription store and updates
only the matching record. It keeps delivery enabled when it cannot confirm a
write, a change was already pending, or the saved version differs from what
the writer read. Appointment reminders and inbox delivery are independent.

## Check change delivery

Start with a private calendar you control and an idle conversation. From another chat, save a
fictional task through Ponsonby. Wait for its addition before editing its
title in SOGo. Repeat with a private one-off appointment. The chat should
report each addition and edit once. Reschedule the appointment without
changing its duration and check that the revision names the start and end
fields. Confirm the reference opens on the same connection. To open a task,
first get its list reference with `list_task_lists`.
Repeat with the subscribed chat making the changes. A second subscribed
chat should see those changes while the first stays quiet. Edit the same items
in SOGo and verify both chats receive the updates.
Remove only your test items and verify that they disappear. A receipt from
the delivery service alone cannot confirm that the chat woke up.

## What happens in the background

- The reader starts at the current end of INBOX. It checks over IMAP, using
  bounded IDLE when available. Replies and other messages entering INBOX
  count as arrivals. Mail removed before a check can be missed. A mailbox
  identity change starts a fresh, quiet baseline.
- Task and appointment changes start with a quiet snapshot. Each feed
  reports `added`, `revised` or `noLongerListed`. A missing item may have
  moved or become inaccessible. A move can also produce a new reference.
  Several changes between checks can appear as one. Edits to a hidden
  location or withheld categories alone do not trigger a notification.
  Tasks must already have a confirmed Ponsonby identity. Creating a task
  directly in SOGo does not enroll it.
- The reader checks one-off appointments regardless of date. For a repeating
  series, it checks occurrences overlapping the 93 days starting at first
  subscription. Renewing keeps this fixed window so the passage of time
  alone causes no change. Unsubscribe and subscribe again for a new window.
  Each feed supports up to 512 visible entries. An incomplete or oversized
  observation pauses updates until a complete check succeeds. Task checks
  have an eight-second budget. A large or slow calendar may exceed it.
- Choose a lead of 1 to 1440 whole minutes for each reminder subscription.
  The reader checks the latest private CalDAV data on a timer, including
  when nothing was edited. It checks again before sending. No host cron,
  SOGo alarm or change email is needed. Calendar alarms and their text
  are ignored.
- A zoned appointment follows its named time zone across daylight saving
  changes. A UTC appointment stays at its UTC instant. A floating time uses
  the approved calendar zone. Travelling with your device does not move the
  appointment. Review the calendar and subscribe again after changing its
  configured zone. Once the reader verifies the new policy, it retires
  reminders tied to the previous calendar selection. A temporary outage
  does not establish a policy change.
- A reschedule before delivery changes the reminder time. A cancellation
  removes it. The reader skips all-day appointments and does not replay
  reminders due before subscription. It can catch up for up to five minutes,
  strictly before the appointment starts. Unsupported recurrence exceptions
  or an inconclusive calendar read can suppress a whole check.
- The reader normally waits 15 seconds between checks. Provider delays,
  restarts, backoff and other subscriptions can add latency. This is unsuitable
  for alarms that must arrive at an exact time.

The callback receives the event name, delivery metadata and an opaque
reference. Change notifications also include the change kind. A `revised`
appointment can include `changedFields` with the visible fields that differ
from that subscription’s last acknowledged version. The order is `title`,
`start`, `end`, `allDay` and `location`, with each changed field appearing once.
For example, a reschedule might include `"changedFields": ["start", "end"]`.
Task changes, additions and removals omit `changedFields`. An appointment
revision also omits it when comparison evidence is unavailable, including
before an older subscription has observed an unchanged version or
acknowledged a fresh snapshot.

Titles, appointment times, notes, categories and locations stay out of the
payload. Call `get_calendar_event` with the appointment reference to fetch the
latest details using the connection’s current permissions. A notification
grants no permission to act. Event checks, callback delivery and token refresh
never extend the 30-day inactivity deadline. Only successful tool calls count.

## Stop and recover

Ask the assistant to unsubscribe from the same event and arguments on that
connection. Unsubscribe works while the mail provider is offline. Revoke the
connection to withdraw its authority. Other connections have their own grants.
A request already released to the sender cannot be recalled.

During a normal stop, Ponsonby cancels background calendar reads and
waits for active notification workers to finish. If the reader cannot
confirm or release a new calendar check on disk, it blocks the affected
calendar. The next stop reports a calendar storage error, even if other
mailboxes still work. Stop the upgrade and inspect the task storage and
its anchor before continuing. The running reader remembers the failure
even if the file disappears. A restart cannot recover evidence that the
disk lost. After a clean restart, Ponsonby resumes from the last
acknowledged changes.

The running reader handles the first stop during an upgrade. Versions
without the [shutdown fix](https://github.com/Void-Deck/Ponsonby/issues/72)
can exit successfully with an unfinished check. First unsubscribe
from task changes, appointment changes and reminders on each affected
connection. Allow current checks to finish. Verify access to a known task
after restarting, then subscribe again. A new subscription starts with
a fresh baseline, so check for changes made during the gap.

If the reader crashes while checking a calendar that also
holds managed tasks, it can leave an unfinished check on disk. The
reader then blocks access to that calendar, including background
delivery, because it cannot verify that the original calendar survived.
Keep the task state, anchor and sessions together. Do not clear a
pending marker by hand. Stop the reader and investigate the calendar
identity before restoring a verified, consistent offline backup.

### Upgrading notification storage from 0.2

Before switching images, stop the services and back up the complete
installation, including the sessions volume and keys. Keep one reader
version running at a time. The first notification save converts
`notifications.v1` in place to SQLite. Each subscription remains encrypted.
A reader of the file can see opaque subscription IDs, row counts, sizes and
which encrypted rows change between copies. Protect backups accordingly.
No setup command is needed. Checking status alone leaves the format unchanged.
Keep any SQLite journal with its database. If the reader cannot validate
the store, stop and check the stopped backup. Deleting the file loses the
subscriptions and pending deliveries.

An older reader cannot open the converted database. To roll back, isolate
delivery and restore the matching stopped backup with its keys. Review
changes to access and any deliveries since the backup before resuming.
Restoring an entire older database can replay a notification. Check
`get_notification_status` for each mailbox in the subscribed conversation.

### Renewal and retries

Subscriptions last at most 30 days per registration. Clients must renew by
`refreshBefore`. An update to a signing key can add a registration marker.
Always restore the matching stopped backup when returning to a reader
that predates that marker.

The receiver should deduplicate by event ID. A lost acknowledgment can cause
a retry of the same event. A permanent HTTP refusal or exhaustion of 12
attempts stops that subscription. No replay cursor is available. Recheck the
mailbox or calendar after a gap and renew the subscription if necessary.
This version supports up to 32 subscriptions per installation and keeps up
to 2048 delivered occurrences per reminder subscription. At the occurrence
limit, stop the subscription and start a new one.

This build does not notify on read flags or folder moves outside INBOX. The [one-event trial](event-trial.md) remains
available independently.

## Check recovery after a gap

Use one assistant with two disposable mailbox connections. Approve new
mail for both. Subscribe only on the first. Ask for `get_notification_status`
on each connection by name in the same conversation. Expect `registered`
on the first and `missing` on the second. If either is `unknown`, check
conversation pairing before continuing. Request only the missing
subscription. Confirm both say `registered` and `ready`. Check that the
first still has the same renewal deadline.

Leave the conversation idle. Send one fictional message to each mailbox.
Count receipts separately and check that each reports `acknowledged`.
After the access tokens expire, call the status tool on each connection,
check that neither asks for sign-in, and repeat the arrival test. Check
rotation separately with the operator diagnostics if needed. Receiving a
notification alone does not exercise the access token.

For the disconnect test, leave one mailbox connected as a control. Disconnect
the other, send a fictional message to each, then reconnect the disconnected mailbox
and approve only the intended permissions. Verify the old subscription stays
quiet. Establish a new subscription and confirm delivery of a new arrival.
Check the missed interval separately using a permitted search or listing.
Do not assume the gap will be replayed. Repeat with a fictional task and
appointment from a different conversation so own-write suppression does not
hide an update. Remove the test items after checking the result.

Record counts, timing and any missing, duplicate or unexpected deliveries.
Keep identifiers, pairing codes, callback details and mailbox contents private.
