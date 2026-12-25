# Receive mail, task and appointment notifications

Use a development build with the optional [event delivery service](event-trial.md#enable-the-delivery-service-once).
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
5. Approve access. Refresh event discovery for that connection. Look under
   events, separate from tools. Old connections and remembered selections
   cannot enable notifications. Repeat for each mailbox you want to use.

Ask the assistant in the intended private conversation to subscribe. For example,

> Subscribe to ponsonby.inbox.arrived for this connection. When new mail
> arrives, tell me once. Leave the message unopened.

> Subscribe to ponsonby.appointment.reminder with minutesBefore set to 15.
> Remind me about each timed appointment when it is due.

> Subscribe to ponsonby.task.changed and ponsonby.appointment.changed
> without arguments. Tell me what changed. Ask before taking action.

No terminal confirmation or trial code is involved. The client must support
[MCP events](https://developers.openai.com/plugins/build/mcp-events/).
An accepted subscription or successful callback does not prove that an
idle chat woke up. Verify that separately with a fictional arrival or
appointment you control. Do not post callback details or private records.

## Check change delivery

Start with a private calendar you control and an idle conversation. Save a
fictional task through Ponsonby. Wait for its addition before editing its
title in SOGo. Repeat with a private one-off appointment. The chat should
report each addition and edit once. Confirm the reference opens on the same
connection. To open a task, first get its list reference with `list_task_lists`.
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
reference. Change notifications also include the change kind. Titles,
times of appointments, notes, categories and locations stay out of the
payload. The client can request details separately using its current
permissions. A notification grants no permission to act. Event checks,
callback delivery and token refresh never extend the 30-day inactivity
deadline. Only successful tool calls count.

## Stop and recover

Ask the assistant to unsubscribe from the same event and arguments on that
connection. Unsubscribe works while the mail provider is offline. Revoke the
connection to withdraw its authority. Other connections have their own grants.
A request already released to the sender cannot be recalled.

After a clean restart, Ponsonby resumes from the last acknowledged
changes. If the reader crashes while checking a calendar that also
holds managed tasks, it can leave an unfinished check on disk. The
reader then blocks access to that calendar, including background
delivery, because it cannot verify that the original calendar survived.
Keep the task state, anchor and sessions together. Do not clear a
pending marker by hand. Stop the reader and investigate the calendar
identity before restoring a verified, consistent offline backup.

Subscriptions last at most 30 days per registration. Clients must renew by
`refreshBefore`. The reader stores an encrypted record in the private sessions
volume. Keep it with the rest of that volume in offline backups. Treat a restore
as a potential replay of both grants and pending deliveries. Stop delivery
before a rollback. Restore the matching pre-upgrade sessions backup if
the previous reader cannot interpret the new subscriptions. Recheck
permissions before resuming.

The receiver should deduplicate by event ID. A lost acknowledgment can cause
a retry of the same event. A permanent HTTP refusal or exhaustion of 12
attempts stops that subscription. No replay cursor is available. Recheck the
mailbox or calendar after a gap and renew the subscription if necessary.
This version supports up to 32 subscriptions per installation and keeps up
to 2048 delivered occurrences per reminder subscription. At the occurrence
limit, stop the subscription and start a new one.

This build does not notify on read flags or folder moves outside INBOX. The [one-event trial](event-trial.md) remains
available independently.
