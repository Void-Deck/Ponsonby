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

## Start the trial

These instructions assume Linux, Docker without UID remapping, and the
[direct deployment](../rust/packaging/README.md). Start with a verified
build that includes the trial **already running**. Check that the running
reader and its rendered Compose service use the same digest. Stop on any
mismatch. Recreating the reader briefly interrupts MCP requests.
Schedule an appropriate time. Preserve the normal project name, environment
and all existing Compose files, including overrides. Do not run an upgrade
or change an enrollment during the trial.

1. In a private shell, create a fresh empty directory on a local filesystem
   that supports Unix sockets. Use a separate path from the installation.
   Set `PIN` to the running reader's verified image reference including its
   registry digest. Use that same image for the sender.

   ```sh
   trial_dir=$(mktemp -d /run/ponsonby-event.XXXXXXXX)
   chown 62070:62070 "$trial_dir"
   chmod 0700 "$trial_dir"
   export PONSONBY_TRIAL_PATH="$trial_dir"
   ```

2. Save this as a temporary extra Compose file outside that directory.
   Append it last with `-f` to the normal Compose command. Check the rendered
   changes privately. Only the reader should gain a read-only bind and the
   trial path. Keep its network mode set to `none`. Apply with
   `up -d --no-deps ponsonby` and verify reader health.

   ```yaml
   services:
     ponsonby:
       environment:
         PONSONBY_EVENT_TRIAL_DIR: /trial
       volumes:
         - type: bind
           source: ${PONSONBY_TRIAL_PATH:?Set the private trial directory}
           target: /trial
           read_only: true
           bind:
             create_host_path: false
   ```

3. Run a separate sender in the foreground. It needs public DNS and HTTPS,
   no published ports and no access to the Mailcow or ingress networks.
   Never mount the Docker socket, configuration, credentials or state.
   Set `TRIAL_NETWORK` to an approved outbound network with no routes
   to private services. Stop if you cannot verify network isolation or
   directory ownership.

   ```sh
   docker run --rm -it --read-only --log-driver=none --cap-drop=ALL \
     --security-opt=no-new-privileges --user 62070:62070 \
     --network "$TRIAL_NETWORK" \
     --mount "type=bind,src=$trial_dir,dst=/trial" \
     "$PIN" event-trial /trial
   ```

   The sender displays a 32-character trial code and exits within 20 minutes.

## Check the existing connection

1. While the sender runs, rescan the existing plugin. Look for
   `ponsonby.test` under events. No new tool should appear. If events are
   missing, check the plugin's event settings and conversation eligibility.
2. In the intended assistant's chat, substitute the trial code in this request.

   > Subscribe to ponsonby.test on this connection with the trial argument
   > CODE. When the event arrives, reply once with its receipt. Do not poll,
   > schedule a check, read any records or call any tools.

3. Wait for subscription confirmation and let the chat go idle. Enter the
   **separate confirmation code** shown by the sender in that terminal only.
   This gives the reader one opportunity to authorize a fictional event.
   Wait for the assistant's reply without sending another message.
4. Compare the receipt with the terminal locally. Record only the stages
   reached and whether the receipt matched. Do not share codes, receipts,
   callback addresses, signatures, account names, headers or raw requests.
   Never retry an uncertain delivery automatically.

To test withdrawal separately, start a fresh trial and ask the assistant to
stop monitoring before you confirm delivery. The sender should exit without
sending. A withdrawal after the reader's final authorization cannot recall
a delivery already in progress.

## Clean up even if the test fails

Stop the monitor in the chat. Interrupt any remaining sender with Ctrl-C.
Use the original Compose command without the trial file to recreate just
`ponsonby`. Check health, network isolation and absence of the temporary
mount and environment variable. Remove only the temporary Compose file
and the empty trial directory with `rmdir "$trial_dir"`. If a socket
remains after an abrupt shutdown, verify that the sender has stopped and
that the socket belongs to this trial before removing it. Rescan the
plugin and confirm the event is gone.

## Boundaries

- Only one subscription can be active. It ends after one attempt, cancellation,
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
- This experiment omits persistent subscriptions, secret rotation, replay and
  retries. Keep [background monitoring](https://github.com/Void-Deck/Ponsonby/issues/4)
  off until hosted delivery is demonstrated and durable behavior is designed.
