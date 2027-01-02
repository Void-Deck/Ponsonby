# Enable approved sending

Sending is off by default. For an installation managed by the development
installer, choose during the next guided image upgrade or use
[Manage Ponsonby → Approved sending](../../setup/README.md#approved-sending).
The installer remembers the choice and checks a new route before downtime.
Setup manages the service commands, volumes and routes. Leave the manual
overlay out of that project. The same [mailbox holder steps](permissions.md#review-a-send-request)
and [recovery rules](#stop-back-up-and-recover) apply.

## Manual direct installation

Use this procedure only for a custom Compose project with manual upgrades
and recovery. Verify the route with disposable data first. Use the
verified Linux AMD64 image with the installed approved-sending commands.
The [approval design](outbox-approval-design.md) describes which actions an
approval authorizes.

The [Compose overlay](../../rust/packaging/compose.direct-approved-sending.yaml)
enables a separate private submission socket and exposes `/passkeys` and
`/send-review` on the existing HTTPS issuer. Both paths use the same sign-in
proxy as `/authorize`. The edge accepts GET and POST on these exact
paths. It also permits DELETE on `/passkeys` to cancel a pending change. The reader stays off the network. Mailcow
submission uses authenticated implicit TLS to a single destination set at
startup. The reader verifies Mailcow's enrolled TLS identity and never
sends the mailbox password to the proxy in plaintext.

## Prepare the private route and stores

1. Set `PONSONBY_MAILCOW_SUBMISSION_HOST` to the private Mailcow submission
   host reachable from `mail-link`. Set `PONSONBY_MAILCOW_SUBMISSION_PORT` if
   it differs from 465. Check that the listener presents a valid certificate
   for the enrolled Mailcow name and requires SMTP authentication for these
   clients. The Mailcow client network must have no implicit relay authority.
   Keep the existing IMAPS and HTTPS destinations and networks.
2. Set `PONSONBY_APPROVAL_STATE` and `PONSONBY_APPROVAL_ANCHOR` to two separate,
   absolute directories on the Docker host. Both directories must be empty for
   initial provisioning, with mode 0700 and owner UID 62070 as seen by the
   reader container. Use the corresponding host UID if Docker maps container
   UIDs. Protect both directories and their parents against replacement.
   Keep the anchor on independently protected durable storage outside project
   backups and snapshot or rollback scope. The two directories cannot be
   aliases or contain one another. The overlay mounts them only into the reader.
3. Set `PONSONBY_IMAGE` to the same verified digest reference the installed
   services use. With the project stopped, initialize the empty stores once.

```sh
docker run --rm --pull=never --platform linux/amd64 --network=none \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user=62070:62070 \
  --mount "type=bind,src=$PONSONBY_APPROVAL_STATE,target=/run/ponsonby-approval-state" \
  --mount "type=bind,src=$PONSONBY_APPROVAL_ANCHOR,target=/run/ponsonby-approval-anchor" \
  "$PONSONBY_IMAGE" initialize-approved-sending \
  /run/ponsonby-approval-state /run/ponsonby-approval-anchor
```

The command requires two empty stores and refuses to replace existing approval
history. If initialization is interrupted, retain the files and diagnose the
failure before making a new provisioning decision.

## Start with the overlay

Keep `compose.direct-approved-sending.yaml` beside the installed `compose.yaml`
as a private project file. Supply the installed `COMPOSE_PROJECT_NAME`,
`PONSONBY_SIGN_IN_HOST`, `PONSONBY_TRAEFIK_ENTRYPOINT` and
`PONSONBY_TRAEFIK_CERT_RESOLVER` values to match the existing project. Keep the
original environment and any address, calendar or event Compose files in the
invocation. With only `compose.yaml` in the original project, append this
overlay as follows.

```sh
docker compose -f compose.yaml -f compose.direct-approved-sending.yaml config --quiet
docker compose -f compose.yaml -f compose.direct-approved-sending.yaml up -d --wait
```

Use those same Compose options for future starts and stops. The standard
installer, automatic upgrade and restore commands support known project files
and layouts. This overlay is outside that contract. Leaving the custom file in
the project directory lets those tools refuse the layout before changing it.
Use a manual, stopped upgrade and preserve the same two approval stores.

Confirm service health and issuer routing. The mailbox holder opens
[Your connections](permissions.md#check-your-existing-connections), signs
in with Mailcow and chooses **Manage mailbox passkey** to enroll. They must
separately choose **Allow send requests** and **Allow approved sends** for the
connection. The Mailcow app password used for sending must permit SMTP. Keep
the review link private. A signed passkey decision in the browser is required
for the approved message.

See [Review a send request](permissions.md#review-a-send-request) for the holder steps.

The supplied overlay does not enable a separate private Sent copy. If you
establish that Mailcow does not file a copy itself, you can append
`--provider-does-not-file-sent` to the reader command. Each mailbox holder must
still authorize the optional filing when Ponsonby identifies and displays an
eligible private Sent folder.

## Read the result of a signed send

When Ponsonby can identify the step that failed, the browser shows it.
If the cause is unknown, the browser says so. It uses fixed descriptions
and never prints the server reply, the addresses or the message. The
approval history records the outcome without the reason.

- If the private link or secure connection failed, ask the operator to
  check the running relay, its submission destination and the Mailcow
  certificate. A healthy local socket alone cannot prove that the relay
  can reach the server.
- If Mailcow rejected sign-in, check that the saved app password permits
  SMTP. A connection or greeting failure does not establish a password problem.
- A temporary server problem can interrupt submission while Mailcow
  checks an address. Ask the operator to check the service. A timeout
  before the message body leaves Ponsonby also stops the submission.
- A refused sender or recipient stops the whole submission before the
  message body. Check the sender’s permission or the addresses in the draft.
- Ponsonby also stops before releasing the body if it loses permission
  or cannot verify the approved draft. The server can explicitly reject
  the message before or after receiving the body.

After a definite failure, resolve the problem and request a new review.
Ponsonby never repeats the submission automatically. If acceptance is
uncertain, ask the mail administrator to check the outcome before taking
any other action. Never resend a message because its Sent copy failed.

## Stop, back up and recover

- Stop the reader first for planned work on the Mailcow link. Wait for a clean
  stop before stopping or replacing the relay. The reader pins the private
  submission socket. After relay replacement, wait for it to be healthy and
  start the reader to admit the new socket.
- Back up only after a healthy reader drains and exits successfully. Check its
  container is stopped, its exit code is zero and it was not killed. Keep the
  reader stopped while taking the backup. Save `approvals.sqlite` and
  `holder-passkeys` together in an encrypted backup. Keep both files private
  with mode 0600. Leave `approval.key` and the current checkpoint on the
  independent anchor storage. Never include or restore the anchor with the
  state snapshot.
- Restore the latest stopped state with the current independent anchor. On a
  replacement host, fence the old reader and relay first. Keep exclusive access
  to that anchor. If the state and anchor disagree, the checkpoint is missing,
  or the last reader stopped uncleanly, keep sending disabled and preserve the
  stores. Restore the base services only after keeping the overlay and approval
  stores available for investigation. A simultaneous rollback of both stores
  defeats the freshness check.
- A possible provider acceptance blocks another submission of that draft.
  Keep its approval and draft history. Ask the provider administrator to
  reconcile the result using authorized records. An empty Sent folder and a
  new connection do not prove that submission failed. Never reinitialize the
  approval stores, restore an older anchor or copy the draft into a new request
  to clear an uncertain outcome.
