# Set up Ponsonby for a Mailcow server

Use this guide to set up a **new** Ponsonby Docker project on Linux AMD64.
The operator sets up Mailcow, OAuth, storage and service limits.
Each holder chooses access for a single mailbox on **Allow access**.
For the [expanded permissions](permissions.md), use the 0.3.2 image
with its matching source checkout or build this checkout locally.
Sending is off in this setup. A development build supports
[approved sending](approved-sending.md) on a separately managed direct installation.

For a new installation over SSH, use the [terminal installer](../../setup/README.md).
It bundles the matching host scripts and image address. The commands below
document the legacy source installation path, which keeps the private
browser handoff and the external key option.

## Before you start

The [guided installer’s HTTPS discovery](../../setup/README.md#review-https-options)
can help identify existing port bindings and proxy software on the host.
The source walkthrough uses a Traefik route.

- Use a trusted checkout of the public repository containing `Scripts/install`.
  The image alone does not include the host launcher. You need Python 3.11
  or newer, OpenSSL, access to the local Docker socket at
  `/var/run/docker.sock` and a system-wide Docker Compose plugin with
  `up --wait`. Use a reviewed image that supports server-wide setup. Specify
  its full local image ID or an immutable digest of the public
  `ghcr.io/void-deck/ponsonby-server` package. The published v0.1.0-rc.1
  image predates server-wide setup.
- Point two dedicated DNS names at Traefik. Use its Docker provider with
  support for per-router access log and tracing controls. Have HTTPS
  certificates in place or specify an existing certificate resolver.
  Check that upstream proxies and observability tools omit OAuth queries,
  headers and bodies.
- Identify two different Docker bridge networks. Traefik must be able to
  reach the proxies on one. The other must reach Mailcow IMAPS on 993
  and HTTPS on 443 **without granting implicit SMTP relay access**.
  Check this before attaching a new service. The installer cannot verify
  your mail server’s relay policy. It does not modify Mailcow or Traefik.
- Arrange access to register an OAuth client in Mailcow. Use a trusted
  terminal, host and browser. Anyone with Docker access can read the
  installed secrets.

## Start legacy source setup

For a remote server, forward the local setup port when opening your SSH
session. Use the same port at both ends.

```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 operator@server.example.org
```

Use one of these image sources. Both require a matching checkout on the
Docker host. Run the commands from the repository root.

**Published image** — Follow the [digest and revision checks](../../rust/packaging/README.md#verify-the-image-digest).
With `PIN` set to that digest reference, confirm that the checkout matches
the pulled image before saving the pin.

```sh
test "$(git rev-parse HEAD)" = "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$PIN")" &&
  printf '%s\n' "$PIN" > ponsonby-image.id
```

Stop on any mismatch. For scripts and templates, use an unmodified checkout.

**Local build** — Build the image and record its immutable local ID.

```sh
docker build --platform linux/amd64 --target installed \
  --tag ponsonby:first-install -f rust/packaging/reader.Dockerfile .
docker image inspect --format '{{.Id}}' ponsonby:first-install > ponsonby-image.id
```

On the Docker host, run the installer from the repository root. Replace
the names and networks. Choose a new directory under a trusted existing
parent that you can write to.

```sh
python3 -I -B Scripts/install \
  --directory "$HOME/ponsonby" --project ponsonby \
  --image "$(cat ponsonby-image.id)" \
  --mcp mcp.example.org --issuer login.example.org \
  --proxy-network traefik-apps --mail-network mail-client
```

The example uses the private aliases `dovecot-mailcow` and `nginx-mailcow`
and the `websecure` Traefik entry point. Use `--imaps`, `--https`,
`--entrypoint` or `--resolver` to match your network. Use `--help` for
all system options. No mailbox settings go on the command line.

### Supply the installation key

By default, setup generates the installation key and stores it in a
dedicated Docker volume. To keep the key separately, add
`--installation-key-file /absolute/path/to/grant.key` to `Scripts/install`.
Use the same reviewed checkout and image for this option.

Provide exactly 32 random bytes from your trusted host or secret manager.
Keep an independent private copy for recovery. Put the file outside the
installation directory and its backup trees. Use a regular file with one
link, owner UID 62070 and mode `0400` or `0600`. The operator must be able
to inspect its metadata, and the Docker daemon must be able to mount it.
Keep the path and its parent directories free of symlinks. For example,
on a standard Linux Docker host you can create an unused file as follows.

```sh
key_dir=/srv/ponsonby-secrets
sudo sh -ec '
  set -C
  umask 077
  mkdir -m 0700 "$1"
  openssl rand 32 > "$1/grant.key"
  chmod 0400 "$1/grant.key"
  chown 62070:62070 "$1/grant.key"
  chmod 0711 "$1"
' sh "$key_dir"
```

The argument carries only a path. Setup and Compose mount the file
read-only for enrollment, the reader and the offline owner commands.
The generated project stores the mount location. It has no managed key
volume. You can enable account calendars during this setup. The installer
checks that calendar storage is separate from the enrollment directories,
including the managed key directory if one is present.
Keep the original bytes available before restarting the reader.
See [external key recovery](../../rust/packaging/README.md#recover-an-external-key-installation)
for backup and restart instructions.

### Add event delivery during setup

Use the same verified image for the reader and event delivery. Pass
`--event-network ponsonby-events` with the name of an existing dedicated
Docker bridge. Start with an empty local bridge that you manage separately
from the installation. Keep the bridge exclusive to the event service. On
the host, verify that it has DNS and outbound HTTPS access and cannot reach
Mailcow, the ingress network, the Docker API or other private services.
The installer checks the bridge identity, local scope and container
membership. Check the host's routing and firewall policy separately.

The generated Compose file includes the event service when you supply
`--event-network`. It uses the same pinned image as the reader. The event
service has no published port. Its only volume is the reader's event socket
directory, which the reader mounts read-only while remaining off the network.
The socket and local control directories use temporary memory-backed storage.
After setup, [subscribe to notifications](../notifications.md) per mailbox
or [test a single event](../event-trial.md). Omit the flag for the four-service installation.

### Complete enrollment

1. Open [the setup page](http://127.0.0.1:8766/) in your local browser.
   Type the code from the terminal into the page. Keep the terminal open.
   You have 15 minutes from launch to complete the form and provider checks.
   Keep the page private. Do not publish this port through a reverse proxy.
2. Register an OAuth client in Mailcow with the exact redirect URI on the
   page, such as `https://login.example.org/callback`. Enter the public
   Mailcow certificate name, client ID and client secret on the setup page.
3. For calendars and tasks, verify unlimited DAV history on Mailcow
   before confirming it. Choose the installation time zone. The wizard
   prepares the calendar stores. Mailbox owners choose their own folders,
   calendars and permissions when connecting an assistant.
4. Save the **second** client ID and secret for your assistant in a
   password manager. Check the callback address supplied by your assistant.
   Keep the default for the standard ChatGPT callback. Other clients
   need the exact registered HTTPS callback. Use a lowercase host and the
   original path, including its case. Omit the default port, dot segments,
   query and fragment.
5. Choose **Verify and start Ponsonby**. The launcher first checks
   Mailcow HTTPS and IMAPS certificate trust using temporary storage. It
   saves the enrollment and starts the reader, two public proxies and
   optional event service after verification. Keep the generated Compose
   file and volumes.

## Connect and check

A healthy stack can still have a public routing error. With `ponsonby-setup`,
wait for both public checks to pass. If you ran the legacy `Scripts/install`
from source, verify the public routes yourself.

Add the MCP URL, such as `https://mcp.example.org/mcp`, in your assistant.
Choose OAuth and enter the assistant client ID and secret you saved.
Sign in through Mailcow and review **Allow access** for the account shown.
Enter a dedicated app password for IMAP and, if needed, CalDAV on
the Ponsonby HTTPS sign-in page. Ponsonby checks it against the signed-in
mailbox before saving it with your consent. The same account can reuse its
saved credential on reconnect. Choose **Check folders and calendars** for
additional choices. Checking does not grant access. Review the permissions
again and select **Allow access**. The first connection checks the public
routes and the Mailcow OAuth client registration.

The server stores each verified account and app password encrypted in the
sessions volume. IMAP checks whether the credential works. It cannot tell
whether you entered your primary password, so use a dedicated app password.
Revoke that password in Mailcow to block further reads. A client disconnect
can withdraw a session while leaving the saved password available for a
future sign-in. On reconnect, leave **Change app password** closed to
reuse it. [Change a saved password](permissions.md#change-an-app-password)
only when you intend to disconnect the other sessions for that mailbox.

On installations upgraded from a single mailbox, keep the original
credential mount and configuration intact for installation verification.
After activation the original mailbox follows the same sign-in and app
password steps as every other mailbox. Its previous grants do not transfer.

Before upgrading, stop the services and back up the complete installation,
including the sessions volume. An older version may not understand the
replacement record. For rollback, stop the services and restore the complete
pre-upgrade backup with its matching image. This restores earlier approvals
and sessions. It cannot restore a password revoked in Mailcow.

Ponsonby stores up to 4,096 accounts and permits up to 256 sessions
across the installation. Run separate connections for separate mailboxes.
Each access token represents exactly one mailbox and its approved choices.

If you enabled listing, try asking the assistant to list the newest
message in a dedicated test inbox. Its model provider can receive the
returned fields. On the host, check the services and saved ceiling with

```sh
cd "$HOME/ponsonby"
docker compose ps
docker compose run --rm --no-deps owner doctor-local
```

## Trust and recovery

The one-time code authorizes setup of this installation by its Docker
operator. It confers no Mailcow administrator role. The separate holder
sign-in and consent are required before the assistant can read mail.
The temporary page binds only to IPv4 loopback. It stops accepting input
after setup, expiry or five rejected codes. An activation started before
expiry can finish. Use one tab and the latest form. Submit the OAuth
registration through the setup page. Copy the assistant secret before
starting, since the wizard will not display it after activation.

For an existing rc.1 deployment, follow the [in-place upgrade](../../rust/packaging/README.md#enable-more-mailboxes-on-an-rc1-installation)
instead. Keep the original OAuth registration and volumes.

The launcher refuses an existing directory, project containers or project
volumes. It uses the pinned image for isolated initialization and the
running services. Containers never receive the Docker socket. The
reader has no Docker network. A separate relay forwards the two Mailcow
connections. Setup verifies the relay’s network before enrollment. It starts
the public proxies with empty socket volumes to check their network connections
before starting the reader. Until then, the proxies cannot serve requests.
Leave Docker networks unchanged during setup. Protect the private
Docker volumes, any external key file, the host, swap and backups as
you protect the mailbox.

Ponsonby checks the registration in temporary storage before it contacts
Mailcow. If initialization fails, check the exact OAuth callback, client
settings and image version. This leaves all remaining connection attempts
available. If a check fails, the page identifies the step that stopped.
For a local setup error, check Docker, the installed image and the inbox
settings. For a Mailcow connection error, check the server name, certificate
chain and private network. You can correct the form after the first two
failed checks. The third ends the session.
If the browser disconnects, check the installer terminal for the outcome.
After three failed checks, expiry, interruption or a startup failure,
inspect the project with `docker compose ps --all` if the directory exists.
Preserve any existing state. A partial activation may have running services.
The installer never deletes volumes or reopens a completed enrollment.
Resolve routing or service problems before starting a second project.
Keep the setup code, credentials, OAuth URLs and logs out of support reports.
The older private-image upgrade launcher does not support this public layout.

## Reproduce the checks

Use the [workspace build](../../README.md#build-and-test) first. From the
repository root on an isolated Linux AMD64 test host, run

```sh
python3 -I -B tests/check_setup_browser.py
python3 -I -B tests/check_enrollment.py "$PWD/rust/target/release/ponsonby-stage"
stage="$PWD/rust/target/release/ponsonby-stage"
python3 -B tests/check_advanced_enrollment.py "$stage"
python3 -I -B tests/installed_upgrade/mailbox_consent.py --candidate "$stage" --previous "$PREVIOUS_STAGE"
python3 -I -B tests/installed_upgrade/account_calendar.py --candidate "$stage"
python3 -I -B tests/check_first_stack.py --docker --image "$(cat ponsonby-image.id)"
```

Set `PREVIOUS_STAGE` to the absolute path of the separate rc.3
`ponsonby-stage` binary before running the checks above. Use a non-root
account. The native tests exercise synthetic peers and the Docker suite
checks the extra task mounts on an isolated project.

To repeat the two-mailbox test, run
`cargo test --locked --release -p ponsonby-mcp --test http_session accounts::`
from `rust/`. It uses two fictional Mailcow profiles and TLS test peers on
one server. It checks that matching message numbers never give either
account access to the other’s inbox, including after a restart and refresh.

The browser suite uses loopback requests with a simulated backend. The
native tests invoke the Rust owner commands on disposable state. The
calendar rehearsal checks the storage receipt against the initialized
stores before saving the policy. It covers equivalent JSON formatting and
checks that an invalid receipt stops setup before mailbox-owner activation.

The Docker test uses the selected image and fictional data on isolated
networks. It checks that an unreachable mail server leaves the persistent
volumes empty. A separate startup check installs a fictional server
enrollment and runs the local doctor using the isolated networks.
The suite exercises event delivery on a new install and adds and removes
it on an existing one. It checks the reader’s network isolation, the socket
mounts, the original volumes and the unaffected services.
