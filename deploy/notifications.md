# Receive new mail and appointment reminders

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
4. Approve access. Refresh event discovery for that connection. Look under
   events, separate from tools. Old connections and remembered selections
   cannot enable notifications. Repeat for each mailbox you want to use.

Ask the assistant in the intended private conversation to subscribe. For example,

> Subscribe to ponsonby.inbox.arrived for this connection. When new mail
> arrives, tell me once. Leave the message unopened.

> Subscribe to ponsonby.appointment.reminder with minutesBefore set to 15.
> Remind me about each timed appointment when it is due.

No terminal confirmation or trial code is involved. The client must support
[MCP events](https://developers.openai.com/plugins/build/mcp-events/).
An accepted subscription or successful callback does not prove that an
idle chat woke up. Verify that separately with a fictional arrival or
appointment you control. Do not post callback details or private records.

## What happens in the background

- The reader starts at the current end of INBOX. It checks over IMAP, using
  bounded IDLE when available. Replies and other messages entering INBOX
  count as arrivals. Mail removed before a check can be missed. A mailbox
  identity change starts a fresh, quiet baseline.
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

Only the event name, delivery metadata and an opaque reference reach the
callback. The client can request details separately using its current
permissions. A notification grants no permission to act. Event checks,
callback delivery and token refresh never extend the 30-day inactivity
deadline. Only successful tool calls count.

## Stop and recover

Ask the assistant to unsubscribe from the same event and arguments on that
connection. Unsubscribe works while the mail provider is offline. Revoke the
connection to withdraw its authority. Other connections have their own grants.
A request already released to the sender cannot be recalled.

Subscriptions last at most 30 days per registration. Clients must renew by
`refreshBefore`. The reader stores an encrypted record in the private sessions
volume. Keep it with the rest of that volume in offline backups. Treat a restore
as a potential replay of both grants and pending deliveries. Stop delivery
before a rollback and recheck permissions before resuming.

The receiver should deduplicate by event ID. A lost acknowledgment can cause
a retry of the same event. A permanent HTTP refusal or exhaustion of 12
attempts stops that subscription. No replay cursor is available. Recheck the
mailbox or calendar after a gap and renew the subscription if necessary.
This version supports up to 32 subscriptions per installation and keeps up
to 2048 delivered occurrences per reminder subscription. At the occurrence
limit, stop the subscription and start a new one.

This build does not notify on task edits, appointment changes, read flags
or folder moves outside INBOX. The [one-event trial](event-trial.md) remains
available independently.
