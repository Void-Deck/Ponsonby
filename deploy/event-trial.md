# Test a single event in an idle chat

Use this temporary diagnostic to check whether a connected assistant can
respond to an [MCP event](https://developers.openai.com/plugins/build/mcp-events)
without polling. It does not watch mail, tasks or appointments. No provider
permissions change. Use a private operator terminal. Share the trial code
only in a private chat with the intended dot. You can also use an eligible
private cloud chat on the web or a desktop workspace with Work Cloud enabled.
Confirm that the chat has access to the plugin and that the workspace
allows event-triggered tasks before you start.

**Success means the assistant posts the exact receipt while the chat is idle.**
A verified callback, an HTTP success or a reply after another user message
does not establish that. The receipt is generated only after you trigger the
event. Never paste the receipt into the chat.

## Enable the delivery service once

The optional `event-delivery` service stays up between trials. It publishes
no ports, mounts no mailbox data and never receives an OAuth bearer.
The offline reader offers the trial over a read-only socket mount.
[Inbox alerts and appointment reminders](notifications.md) use a separate
socket on that mount. Running a trial changes no monitoring permissions.
A separate control socket is private to the delivery container. Both
directories use memory-backed storage. No trial is active at startup.

Use Linux AMD64 with Docker Compose, no UID remapping and a verified
[development image](../rust/packaging/README.md#development-images) that
includes the service. Identify a dedicated, empty local Docker bridge with
public DNS and outbound HTTPS. Verify host routing and firewall policy
exclude the host, Docker API, ingress, Mailcow and other private services.
A bridge name alone cannot establish this. Stop if isolation is uncertain.

**New installation.** Use the [event network option](first_install/README.md#add-event-delivery-during-setup).
The resulting Compose file already contains the service. Skip the additional
file below.

**Existing direct installation.** Finish the ordinary upgrade first. Keep
the original project, environment, Compose files, overrides and rollback
copies. Remove any previous temporary trial configuration. Adding the service
recreates the reader once and briefly interrupts requests.

1. Take [compose.direct-events.yaml](../rust/packaging/compose.direct-events.yaml)
   from the same revision as the running reader. Keep it with your installed
   Compose files and append it last to the existing file list. Keep that list
   for every command, including upgrades. For example, if the only existing
   files are `compose.yaml` and `compose.override.yaml`, the Linux Compose
   environment can use the following settings. Substitute your actual
   bridge and verified reader image digest.

   ```dotenv
   COMPOSE_FILE=compose.yaml:compose.override.yaml:compose.direct-events.yaml
   PONSONBY_EVENT_NETWORK=ponsonby-events
   PONSONBY_EVENT_IMAGE=ghcr.io/void-deck/ponsonby-server@sha256:REPLACE_WITH_VERIFIED_DIGEST
   ```

2. Inspect `docker compose --profile owner config` privately. Explicit
   `-f` flags override `COMPOSE_FILE`. Confirm the same image digest on all
   services and the owner profile. Refuse an existing unrelated volume
   named `<project>_event-socket`. Only the reader should gain
   `PONSONBY_EVENT_TRIAL_DIR=/run/ponsonby-events` and a read-only mount of
   the new socket volume. It must keep `network_mode: none`. Only delivery
   may write that volume or use the dedicated network. It also has its own
   private control tmpfs. Stop on any other change.
3. Run `docker compose up -d --no-deps --wait event-delivery ponsonby`.
   Check both services are healthy and use the expected image ID. Verify
   the live network membership and mounts match the reviewed configuration.
   Keep the new image pin aligned on subsequent upgrades.

## Start a trial

Use the installed project in a private terminal. Keep it open.

```sh
docker compose exec event-delivery ./ponsonby-stage event-trial --service /run/ponsonby-control
```

The client displays a 32-character trial code. The service permits one
trial at a time for up to 20 minutes. A second client cannot replace it.
Use Ctrl-C to cancel before confirming. If you lose terminal access,
stop the service to cancel an outstanding trial. No pending trial resumes
after a restart. Discovery requires a private socket and
two live locks, one for the service and one for the active trial. A crash
releases both locks. Restarting the service removes stale trial files
without advertising a subscription.

## Check the existing connection

1. While the trial is active, rescan the existing plugin. Look for
   `ponsonby.test` under events. No new tool should appear. If events are
   missing, check the plugin's event settings and conversation eligibility.
2. In the intended assistant's chat, substitute the trial code in this request.

   > Subscribe to ponsonby.test on this connection with the trial argument
   > CODE. When the event arrives, reply once with its receipt. Do not poll,
   > schedule a check, read any records or call any tools.

3. Wait for subscription confirmation and let the chat go idle. Enter the
   **separate confirmation code** shown by the client in that terminal only.
   This gives the reader one opportunity to authorize a fictional event.
   Wait for the assistant's reply without sending another message.
4. Compare the receipt with the terminal locally. Record only the stages
   reached and whether the receipt matched. Do not share codes, receipts,
   callback addresses, signatures, account names, headers or raw requests.
   If the terminal disconnects after confirmation, the outcome is unknown
   unless the chat shows a receipt you can match. Never retry automatically.

To test withdrawal separately, start a fresh trial and ask the assistant to
stop monitoring before you confirm delivery. The terminal client should exit
without sending. The service watches for a terminal disconnect until
the reader authorizes delivery. Neither withdrawal nor disconnect can
recall a delivery already in progress.

## Finish or disable the test

Stop the monitor in the chat and cancel any remaining terminal client.
The service removes the trial socket when the trial ends. It stays
healthy and continues any separately approved subscriptions. Rescan the plugin to check the event is gone.
There is no per-trial container or Compose file to remove.

To disable delivery, stop and remove only `event-delivery` using the
active Compose project. Restore the previous Compose file list and
settings or remove the service, its socket mount and variable on the
reader, and the event-only network and volume definitions from a
generated file. Recreate only the reader with
`docker compose up -d --no-deps --wait ponsonby`. Verify reader health
and network isolation. Keep all account and state volumes intact.
Remove the unreferenced event socket volume only after verifying project
ownership. Do not run `down -v`.

## Boundaries

- Only one trial subscription can be active. It ends after one attempt, cancellation,
  disconnection, restart, the requested lifetime, five minutes or expiry of
  the subscribing access token, whichever comes first. A duplicate request
  cannot extend the window. A renewed token cannot take over delivery.
  Discovery and event requests do not extend the tool inactivity deadline.
- The reader checks the same session and grant revision again before allowing
  delivery. The sender retains callback details only in memory. Only the
  fictional receipt appears in the event data. The reader never opens an
  outbound network connection for the test.
- This trial restricts callbacks to HTTPS on port 443 under `chatgpt.com`
  or `openai.com`, including the two roots. This is a local assumption about
  callback hosts. The sender checks resolved addresses at each connection,
  refuses private destinations and redirects, verifies the challenge and
  signs the exact sent bytes. If a different host is required, stop for review.
- The trial has no persistence or retries. It does not exercise the
  [background subscription lifecycle](notifications.md).
