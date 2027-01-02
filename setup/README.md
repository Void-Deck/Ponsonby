# Install or upgrade Ponsonby over SSH

Use this guide on Linux AMD64. The installer includes
the exact Docker image address and Compose templates. With the development
installer, the operator completes enrollment in the terminal. The server
needs no browser, Go compiler or source checkout.
Already running Ponsonby? Choose [a wizard installation](#upgrade-a-wizard-installation)
or [an existing direct installation](#upgrade-an-existing-direct-installation).

## Prepare the host

Use a trusted account with access to local Docker at `/var/run/docker.sock`.
Install the system-wide Docker Compose plugin with `up --wait`. Both the
launcher and setup require Python 3.11 or newer as `python3`. The launcher
also needs curl. Setup uses OpenSSL.
Anyone with Docker access can read installed secrets.

The v0.3.2 wizard checks for missing tools before asking for settings.
On Debian and Ubuntu it can install OpenSSL. A downloaded installer can
also offer the system Python package on Debian 12 or later and Ubuntu
24.04 or later. If your server offers a version older than 3.11, choose
**No** and install a supported version first.
The wizard also checks the encryption tools when
you [choose an upgrade backup](#make-an-encrypted-upgrade-backup).

**Install packages** lets APT refresh the server’s package lists and
install the named packages and required dependencies. The default is **No**.
Your server’s package settings can cause services to restart. If downtime
would be a problem, choose **No** and install the tools during maintenance.
You need root access or permission to run those commands with `sudo -n`.
If your account needs a password, authenticate with `sudo -v` in the same
terminal before starting, or ask an administrator to install the tools.
The wizard checks again and continues under your account. Packages stay
installed if you cancel later. Setup never installs Docker or Compose.
If setup times out or you interrupt it, check whether any package commands
are still running and verify the package state before you try again.

On other systems, install the tools first. Agent commands and offline
recovery never offer or install packages.

For a new installation, [review the HTTPS options](#review-https-options)
before preparing the Traefik route.

1. Point two separate public names at Traefik, one for the assistant and one for
   sign-in. The installer checks both names from the Docker host. They must
   resolve only to public addresses, including when you use separate internal DNS.
   Check Traefik’s [HTTPS and privacy settings](../deploy/first_install/README.md#before-you-start).
2. Have two different Docker networks ready. Traefik must reach Ponsonby
   on one. The other must reach Mailcow on ports 993 and 443. If Mailcow runs
   elsewhere, arrange a private route from that network to both servers.
   Check that Mailcow requires sign-in to send mail from this network.
3. For optional [notifications](../deploy/first_install/README.md#add-event-delivery-during-setup),
   prepare a third, empty network with DNS and public HTTPS access only.
   Verify the firewall yourself. A network name alone cannot prove isolation.

Setup leaves your existing networks, Traefik and Mailcow configuration in place.
You will need access to register a sign-in client in Mailcow.

## Review HTTPS options

Run `./ponsonby-setup inspect` on the Docker host. The interactive setup
also reviews the observations before starting services. The check reads
local addresses and TCP listeners with `ip` and `ss` when those tools are
available. It also checks running Docker services and their published ports.
Docker and host networking stay as they were.

In the JSON, `ingress.addresses` lists observed non-loopback addresses.
`ingress.listeners` lists TCP 80 and 443 bindings by address and port.
`0.0.0.0` and `::` are wildcard addresses for their respective families.
`*` is a wildcard for which the observation gives no address family.
`addressStatus` and `listenerStatus` can be `unavailable`. A known Docker
binding can still appear when the host listener check is unavailable.
Proxy names and listener owners are hints. Confirm the actual routes,
address availability and firewall policy with the host operator.

If Mailcow or another service already uses either port, leave that service
in place. Check which address is bound. A separate address may be usable
if the binding leaves it free. Treat wildcard bindings as potential
conflicts until the host operator confirms the intended address is free.
Ask whether an existing proxy can serve both names.

`ingress.recommendation` may suggest Traefik, reusing another proxy,
standalone HTTPS or checking the host further. The installer supports
Traefik only, as shown in `ingress.supportedModes`. Proceed when you
have a Traefik route for both names. Otherwise pause setup.

A [Caddy or Nginx route plan](#plan-routes-for-an-existing-proxy) is available
for review in a terminal or by an agent. [Standalone HTTPS](https://github.com/Void-Deck/Ponsonby/issues/75)
still needs trusted certificate issuance, renewal, durable certificate storage
and conflict handling. Use standard TCP 443 for hosted clients and OAuth.

### Plan routes for an existing proxy

Use an installer that lists `proxy plan` in its help. Run it in a terminal on
the Docker host, or use the same command with an agent. The proxy must be a
running Caddy or Nginx container that already publishes TCP 443 to its own
port 443 on a non-loopback address. Keep the proxy attached to its
existing non-internal Docker bridge for that publication. Docker's built-in
`bridge` is acceptable for this connection. For the two private upstreams,
use a separate user-defined Docker bridge created with `--internal`. Leave
traffic between containers enabled on this bridge. Only the proxy may
already be attached to it. Keep the proxy and these frontends off the
separate Mailcow and event bridges.

Save the `config` object from `inspect` in `settings.json`. Fill in the same
fresh project, folder, names and checked Mailcow settings used for
[planning an installation](#instructions-for-an-installation-agent).
For this command set `proxyNetwork` to the dedicated internal bridge.
Leave the Traefik entry point and resolver at their defaults.

```sh
./ponsonby-setup proxy plan --config settings.json --proxy caddy --proxy-container edge
```

For Nginx change `--proxy` to `nginx`. Replace `edge` with the exact
container name. The command reads Docker and DNS without changing the
host. A successful JSON response has `status: "planned"`. Read
`httpsBindings` for the proxy's observed Docker bindings, `compose` for
the upstream network layout, and `proxyConfig` for the two HTTPS virtual
hosts. To read the configuration as plain text, save the JSON to a file
and run `jq -er .proxyConfig proxy-plan.json` if jq is available.

Docker bindings and DNS answers do not prove that traffic reaches the
intended proxy or that the certificates match. The layout connects only
the MCP and sign-in frontends to the internal bridge. It publishes no
upstream host ports. The virtual hosts forward the public MCP, discovery
and OAuth routes, and leave private enrollment and administration offline.
The Compose section shows the complete desired network attachments and
Traefik labels for these two frontends. Use it to review the layout.
Passing it as a second Compose file may retain old network attachments
and labels. Keep guided setup and upgrades on the supported Traefik route.

- **Caddy 2.8 or newer.** The sites skip access logging. In your existing
  global logging options, set `exclude http.log http.handlers.reverse_proxy`
  on the default runtime logger and any additional loggers. Leave debug off.
  Check Caddy's certificate and HTTP redirect behavior against your
  existing ports. Preserve the other sites' routing and certificates.
  [Caddy logging options](https://caddyserver.com/docs/caddyfile/options#log)
- **Nginx.** Use the existing HTTPS listen addresses and substitute the
  real certificate and key paths. The sites disable access and error
  logging, upstream retries, request buffering and response caching.
  Keep request logging off at the default host and other layers that
  might handle these names. Check that no inherited location or error
  handler overrides these controls.
  [Nginx proxy directives](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)

Keep OAuth queries, headers and bodies out of logs, tracing and capture at
each forwarding layer.
Before giving any assistant credentials, verify trusted TLS on both public names,
the anonymous MCP challenge, both discovery documents and Mailcow sign-in. The
command performs no enrollment and does not issue installation approval.

## Check an existing installation

These controls are in development for 0.4. Use a downloaded build that
lists the command you need in `--help`.

Run `./ponsonby-setup` in a private terminal on the Docker host. If
`$HOME/ponsonby/compose.yaml` exists, the installer opens **Manage Ponsonby**.
Otherwise it starts the setup guide. To open only the menu for a specific
installation, run `./ponsonby-setup manage --directory /srv/ponsonby`.
Add `--plain` for numbered prompts. Choose **Done** to exit after a check.

| Menu choice | Agent command | What it does |
| --- | --- | --- |
| System status | `./ponsonby-setup status` | Checks local services and compares the running image with this installer’s image. |
| Run diagnostics | `./ponsonby-setup doctor` | Checks public HTTPS and, when enabled, the private submission route. Then checks the installation again. |
| Check for updates | `./ponsonby-setup check-updates` | Checks the installation and looks up Ponsonby’s current stable release on GitHub. |
| Backup verification and recovery | `upgrade verify-backup`, `restore plan` and `restore apply`, or `recover plan` and `recover apply` | [Verify the backup or review the exact offline recovery plan](#use-the-recovery-menu). |
| Restart services | `restart plan`, then `restart apply` | [Restart the reviewed containers in place](#restart-the-installed-services). |
| Upgrade existing installation | `upgrade plan`, then `upgrade apply` | [Review the plan and approve the exact upgrade](#upgrade-with-an-agent). |
| Start a new installation | `inspect`, `plan`, then `apply` | Prepare a separate installation and follow the setup instructions. |
| Create an encrypted backup | `backup plan`, then `backup apply` | [Back up the existing installation without upgrading](#back-up-without-upgrading). |
| Server settings | `./ponsonby-setup settings show` | [Inspect the running installation](#view-server-settings) without making changes. |
| ChatGPT passkey tests | `upgrade plan` and `upgrade apply` with `--chat-passkeys on` or `off` | [Review the exact card address](#chatgpt-passkey-tests) and change the setting. |
| Approved sending | `upgrade plan` and `upgrade apply` with `--submission-host HOST` or `off` | [Review the private Mailcow route](#approved-sending) and allow mailbox owners to opt in. |

### Approved sending

The development installer opens **Your connections** at the root of the
HTTPS sign-in site on new installations and upgrades. The direct link
is `/authorize?view=connections`. Each mailbox owner signs in with Mailcow.
Sending stays **off** until you enable it for this installation and each
owner [enrolls a passkey and grants access](../deploy/first_install/permissions.md#review-a-send-request).
The ChatGPT passkey test setting is independent.

The next guided image upgrade asks **Enable sending emails with passkey
approval?** if you have never chosen. **Keep sending off** is the default.
The installer remembers your choice after a successful upgrade. To change it
later, even on the same image, choose **Manage Ponsonby → Approved sending**.

Use a private route that the mail relay can reach. The reader stays off the
network. Setup does not attach any service to a new network.

- If both IMAP and HTTPS already use the same private IPv4 address, setup
  checks it against the gateway of the exact Docker mail bridge. When the
  gateway matches, setup offers it for submission. This works with a
  host proxy that passes encrypted connections to Mailcow on port 465.
  Other numeric addresses are refused.
- Otherwise, setup can suggest `postfix-mailcow` when exactly one running
  service has that alias on the installation’s mail network. You can also
  specify another private DNS name.

Before approving a route, confirm that Mailcow requires SMTP authentication
and does not let clients on that network relay mail without signing in.
Setup connects through the mail relay’s network before stopping services
for an upgrade with sending enabled. It verifies the certificate against the
enrolled Mailcow name and reads the SMTP greeting over TLS on port 465.
After an upgrade starts the services, setup checks the running relay’s
private submission socket. Run `doctor` to repeat this check. Older
images without the submission checker can report an unknown result.
Neither check sends a password or email. Neither can verify a mailbox’s
SMTP permission or the server’s relay policy.

To repair a saved route, choose **Manage Ponsonby → Approved sending**.
Review the current server and the suggested gateway, or enter another
private server name. If the saved gateway no longer matches the bridge,
setup asks for a replacement. A plan that cannot confirm the requested
gateway stops with `reason` set to `submissionGateway`.
Review the Sent copy choice again. The installer
keeps the existing approval volumes. An upgrade without an explicit
route choice never changes the destination automatically.

For example, to review a private DNS route, run

```sh
./ponsonby-setup upgrade --directory /srv/ponsonby --submission-host postfix-mailcow
```

For a gateway, pass the exact IPv4 address from
`submissionDiscovery.suggestedHost` instead of the example name. If the
preflight fails, correct the route or choose to disable sending. If the
new relay fails after startup, follow the recovery instructions in the
error and keep the backup. Do not submit a message to check a route.

Only add `--provider-does-not-file-sent` if Mailcow never files a copy on
this route. This offers owners a separate choice to save a private copy,
including Bcc. With an explicit host, omitting that flag turns off the offer.
Use `--submission-host off` to save a decision to keep sending off or
to stop new approvals and retain both stores. A message already submitted
may still arrive.

An agent passes the same options to [upgrade plan and apply](#upgrade-with-an-agent).
Omit both options in agent mode to preserve the installed setting.
`submissionDiscovery.choiceRequired` says whether the wizard would ask
without explicit options. This flag describes the current installation
even when you specify a host. Agent upgrades never require an answer.
`submissionDiscovery.suggestedHost` is empty when no suggestion is
available. A suggestion never enables sending. Check `connectionsUrl`,
`approvedSending.host`, `approvedSending.enabled` and
`approvedSending.providerDoesNotFileSent`. Enabling, changing or disabling a
route requires an encrypted backup. Review a fresh plan with both backup
options before applying it.
A changed host or filing choice invalidates the previous approval.

**Protect both approval volumes separately.** On first activation, setup
creates `ponsonby-approval-state-PROJECT` and `ponsonby-approval-anchor-PROJECT`
as separate external Docker volumes. Only the reader mounts them. They
remain on the host when sending is off. Avoid volume pruning. Docker keeps
both on the same host by default. If you cannot protect the anchor outside
state snapshots and rollback, leave sending off.

Installer backups exclude both volumes. Follow the
[stopped backup and recovery steps](../deploy/first_install/approved-sending.md#stop-back-up-and-recover)
for the approval history. Preserve the current anchor independently.
An offline restore can turn sending off. It cannot turn it back on or
change the submission destination of an active installation. A backup
from before setup created the volumes does not record their identity.
After restoring such a backup, leave sending off. Keep both named
volumes, their Docker creation records and labels, the last verified
Compose file and your separate encrypted approval history backup.
The installer cannot reattach an unrecorded pair or replace a missing
volume. Do not delete the volumes to get past this check.

For a managed project, the two named volumes serve the same roles as
the state and anchor directories in the manual guide. With all services
stopped, verify the volume names, matching store and claim labels,
creation records and reader ownership against the known installation.
Back up the state volume separately and preserve the current anchor
outside the backup. If a host is lost or the pair cannot be verified,
keep sending disabled. Automatic recovery on a replacement host does
not support this layout.

### ChatGPT passkey tests

This optional setting lets someone create a test passkey on your Ponsonby
sign-in site and use it in the [chat compatibility card](../deploy/first_install/permissions.md#use-the-website-test-key-in-chat).
It starts **off**. The standalone browser test works either way.

Setup calculates the exact ChatGPT card address from your full public MCP
URL. For an existing direct installation it checks the running MCP address.
You never have to type the card address. Compare the sign-in site and the
calculated address with the card before enabling it. If they differ,
leave it off and check the URL used to connect the app.

**This trusts that address for the entire sign-in site.** A supporting
browser may accept passkey requests from code running at that address for
any mailbox on the site. Enable it only if you trust that address. The
fictional test needs device verification and can’t send mail. Some chat
clients still block verification.

- During guided setup choose **Edit ChatGPT passkey tests** on **Review
  setup**. Changing either public name clears the choice. For a scripted
  install, set `chatPasskeys` to `true` in the configuration before planning.
- For an installed project choose **Manage Ponsonby → ChatGPT passkey
  tests**. Review the address, image and backup before applying. Changing
  the setting uses the upgrade procedure, with downtime even on the same
  image. Use the installer for the image you intend to run.
- With an agent, follow [Upgrade with an agent](#upgrade-with-an-agent).
  Add `--chat-passkeys on` to both plan and apply. Review `chatPasskeys.issuer`,
  `chatPasskeys.origin` and `chatPasskeys.enabled` with the operator before
  applying. Use `off` in both steps to withdraw trust. Omitting the flag
  preserves the installed choice. An offline restore brings back the
  archived choice. Check the recovery warnings before proceeding.

The supported Traefik setup adds only `GET /.well-known/webauthn` on the
sign-in site for this option. Setup checks the public HTTPS response for exactly the
approved address before reporting success. When you turn the setting off,
the upgrade checks for HTTP 404 at that address on the sign-in site.
Leave it off when planning Caddy or Nginx routes.

### Read local status and run diagnostics

Use the same account that owns the installation. Both checks support
wizard installations and [compatible direct installations](#which-direct-projects-can-use-the-installer).
They leave containers, files and grants in place. For direct installations
they ask the running MCP proxy to confirm its public address locally.
If a service restarts during the HTTPS checks, diagnostics fail. Wait
until the services are healthy and run the check again. Neither check
signs in to a mailbox or tests notification delivery.

For an agent, pass the full directory path or omit it for `$HOME/ponsonby`.
Neither check needs a terminal, input or an approval code.

```sh
./ponsonby-setup status --directory /srv/ponsonby </dev/null
./ponsonby-setup doctor --directory /srv/ponsonby </dev/null
```

Read the exit code and the single JSON object on standard output.

- Exit 0 means `status` is `healthy`. The `services` list includes
  `event-delivery` when enabled. The `route` field is `unchecked` for
  local status and `verified` for successful diagnostics.
- `matchesInstaller` compares `currentImage` with `installerImage` exactly.
  A difference says nothing about which is newer. The check never looks
  up a release, pulls an image or starts an upgrade.
- On failure, expect a nonzero exit and `status` set to `error` with a
  `message`. When known, `check` identifies `installation`, `docker`,
  `services`, `submission` or `route`. When present, `role` names the
  affected service. Stop and review the cause before making changes.
- For `submission`, check `stage` for `dns`, `tcp`, `tls`, `greeting` or
  `unknown`. If the socket closed without a clear reason, a separate
  check in the relay’s network can help identify the failed step. It
  cannot turn a failed socket check into a pass. Older images without
  the diagnostic command cannot confirm the active route.

### View server settings

Choose **Server settings** in the menu or run the same check over SSH.

```sh
./ponsonby-setup settings show --directory /srv/ponsonby </dev/null
```

The installer checks the local Compose files, running services and storage.
On success the command exits 0 and prints one JSON object.

- `status` is `verified`. The `layout` is `wizard` or `direct`.
- `eventDelivery` is true when the event delivery service is enabled.
- `calendarStorage` is true when both calendar state volumes are present.

These settings do not establish calendar eligibility, mailbox permissions
or active subscriptions. The check leaves mailbox data and settings alone.
If verification fails, the command exits nonzero and returns `status` set
to `error` with a message. It omits the unverified settings.

### Check for a stable release

Choose **Check for updates** to look up the stable release. Setup first
verifies the local installation, then reads public release metadata directly
from `api.github.com` without signing in. GitHub sees the server’s IP address.
The request includes no installation details. Use **System status** to do
only the local check.

```sh
./ponsonby-setup check-updates --directory /srv/ponsonby </dev/null
```

Omit `--directory` for `$HOME/ponsonby`. The command emits a single JSON
object and needs no terminal, input or approval code.

- Exit 0 sets `status` to `checked`. `releaseTag` and `releaseURL` identify
  the stable release for which GitHub lists both installer assets.
  `currentImage`, `installerImage` and `matchesInstaller` give the same
  exact comparison as local status. The metadata carries no image digest
  for the release. Use the link to review the release and select an installer.
  An image difference alone does not establish whether an upgrade is available.
- Exit 1 sets `status` to `error` with a `message`. When `check` is
  `release`, no stable release was verified. Follow the message and try
  again, or inspect the [Ponsonby releases page](https://github.com/Void-Deck/Ponsonby/releases).
  Local verification failures use the same fields as `status`.

The check skips asset downloads and leaves the installation unchanged.
When you choose a release, [verify its installer](#download-a-release-over-ssh)
and [review the upgrade plan](#upgrade-with-an-agent) before applying it.

### Back up without upgrading

Use **Manage Ponsonby → Create an encrypted backup** in a private terminal.
Before downtime, the installer encrypts and decrypts a small random sample
and checks the recovery key and destination again.
The installer stops the existing services briefly to copy the files together.
It checks the encrypted archive against the stopped installation, starts
the same containers and checks the public HTTPS routes. It then reopens
the saved file and verifies its identity and checksum.

Prepare a [separate recovery identity](#make-an-encrypted-upgrade-backup).
Choose a new backup filename in a private directory outside the installation.
Keep the key separate from the archive. Review the image, services, destination
and public recovery key before choosing **Create backup**. Cancel is the default.

An agent can use the same operation over SSH. Set `INSTALL`, `ARCHIVE` and
`IDENTITY` to absolute paths on the Docker host. Supply the path to the key
file. Keep its contents out of commands, logs and chat.

```sh
./ponsonby-setup backup plan --directory "$INSTALL" \
  --backup-file "$ARCHIVE" --recovery-identity "$IDENTITY" </dev/null
```

Check for exit 0 and a single JSON object with `status` equal to `ready`.
Show the operator the `services`, `currentImage`, `downtime` and
`encryptedBackup` details. The latter includes the destination and the
public recipient. After approval, use the exact `approval` value for
`APPROVAL` with the same paths.

```sh
./ponsonby-setup backup apply --directory "$INSTALL" \
  --backup-file "$ARCHIVE" --recovery-identity "$IDENTITY" \
  --approve "$APPROVAL" </dev/null
```

Exit 0 with `status` equal to `backedUp` and `route` equal to `verified`
confirms completion. Keep the returned `backupDigest` (SHA-256) in a trusted
record separate from the archive. Use `upgrade verify-backup` for a later check.

On a nonzero exit, read the error message. After an interruption, check
the original containers and verify any new archive before continuing.
Keep the previous backup. Never repeat the operation automatically or
overwrite a destination. This operation preserves the installed image,
Compose files and existing access settings.

### Restart the installed services

Use **Manage Ponsonby → Restart services** in a private terminal. Review the
service names, installed image and downtime. Choose **Restart these services**
only when the interruption is acceptable. Cancel is the default.

An agent can review and apply the same operation without a terminal.

```sh
./ponsonby-setup restart plan --directory "$INSTALL"
./ponsonby-setup restart apply --directory "$INSTALL" --approve "$APPROVAL"
```

Set `INSTALL` to the absolute path of the selected private installation.
Each command returns one JSON object. Check the exit status first. A successful
plan reports `status` as `ready`, the sorted `services`, `currentImage`,
`downtime` set to true and an `approval` digest. Show the plan to the operator
and use that digest as `APPROVAL` only after approval.

Setup checks the project, Docker engine, original containers, networks,
volume identities and start times. Apply checks public HTTPS and rechecks
the reviewed state before stopping services. It starts those same containers
in dependency order. It keeps the Compose files, images and volumes in place.
Healthy services with new start times and a successful public route check
produce `status` of `restarted` with `route` of `verified` and exit zero.

On failure, expect a nonzero exit and an error message. If the installation
changed before the restart, review a fresh plan. If the connection dropped
or a stop or start could have occurred, check the original containers on
the Docker host. Keep the original volumes and configuration. Run `status`
and `doctor` to check health and routing before taking further action.
Never repeat the restart automatically.

## Start with one command

In a private SSH terminal on the prepared host, run this command as the
account that will manage Ponsonby. It starts the **latest stable release**
listed by GitHub. Development builds require an explicit `--development` option.

```sh
curl -qfsS https://void-deck.github.io/Ponsonby/install.sh | sh
```

Answer the prompts in the same terminal. The [launcher](install.sh) runs
with your account’s permissions. Use this command only if you trust the
project site and GitHub Releases. You can also [review the files first](#download-a-release-over-ssh)
or [check the launcher download in a script](#check-the-launcher-download).

The script requires curl and Python 3.11 or newer. It checks for Linux AMD64,
uses a private temporary folder and removes the downloads when setup exits.
If the host blocks execution in `/tmp`, choose an executable directory you
control with `export TMPDIR="$HOME"` before starting.

The launcher prints the selected version and checks the sizes and SHA-256
digests of both release files against GitHub. It also compares the installer
with `SHA256SUMS`. These checks detect mismatched files. Both files and the
metadata come from GitHub. For an independent comparison, pass
`--sha256` with the installer digest you already trust.

With the development installer, [finish in your SSH terminal](#finish-in-your-ssh-terminal).
For v0.3.2, [finish in your own browser](https://github.com/Void-Deck/Ponsonby/blob/v0.3.2/setup/README.md#finish-in-your-own-browser).
For a wizard project at `$HOME/ponsonby`, choose **Upgrade existing installation**.
For other directories, [start an upgrade with the installation path](#upgrade-to-v032-over-ssh).

To request **only v0.3.2**, use the following command. If the release or its
assets are missing, setup stops. Wait for publication or use the manual
instructions if GitHub limits API requests.

```sh
curl -qfsS https://void-deck.github.io/Ponsonby/install.sh | sh -s -- --release v0.3.2
```

### Upgrade to v0.3.2 over SSH

**From v0.3.1**, approved connections stay active. To see the new
folder and permission controls, start a new connection from the assistant.
Existing sessions keep their own permissions.

**From an earlier version**, all mailbox owners must reconnect once.
Review this change before scheduling downtime. Every active Mailcow mailbox can sign in through the
existing OAuth registration. Only its owner can approve access to that
mailbox. Upgrade stops before making changes if you decline server-wide
sign-in. No folder names or permissions are needed from the operator.

Keep the previous image and a verified backup of the stopped installation.
The installer checks both enrollments and activates mailbox-owner access
before starting the new image. First activation invalidates old sessions, refresh
tokens, unused codes and incomplete approvals. Running activation again
preserves connections made since the first successful activation.

Run this from outside the installation on the Docker host as the installation
owner. Replace `/srv/ponsonby` with the absolute path to the directory that
contains your active Compose file.

```sh
curl -qfsS https://void-deck.github.io/Ponsonby/install.sh | sh -s -- --release v0.3.2 -- upgrade --directory /srv/ponsonby
```

Check the target image before approving. The wizard can install an older
image if you request it. Review the instructions for your
[wizard project](#upgrade-a-wizard-installation) or
[direct Compose project](#upgrade-an-existing-direct-installation).
For customized layouts, use the [manual upgrade procedure](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).

### Check the launcher download

The short command pipes the launcher straight to the shell. If curl fails
or returns an empty file, the shell can still report success. To start the
wizard only after a successful, nonempty download, use this form.

```sh
(setup=$(curl -qfsS https://void-deck.github.io/Ponsonby/install.sh) && [ -n "$setup" ] && sh -c "$setup")
```

For automation, [pin the version and installer checksum](#run-an-installer-command).
To try an unreleased change, [choose a development build](#download-the-development-build).

### Run an installer command

Use `--` to separate launcher options from installer arguments. For example,
an agent can inspect the host without starting the wizard. Supply the exact
tag and installer checksum from the operator. The `sh` after
`"$setup"` supplies the shell command name so the launcher receives all
of its arguments.

```bash
(
  setup=$(curl -qfsS https://void-deck.github.io/Ponsonby/install.sh) &&
    [ -n "$setup" ] &&
    sh -c "$setup" sh --release "${VERSION:?Set the release tag}" \
      --sha256 "${EXPECTED_SHA256:?Set the installer checksum}" -- inspect
)
```

Check the exit status and the expected JSON result. For the next step,
replace `inspect` with `plan --config settings.json` or
`upgrade plan --directory "$HOME/ponsonby"`. Use a settings file because
the launcher gives agent commands an empty input stream. Keep the same tag
and checksum for every step.
For v0.3.2, follow the [released agent instructions](https://github.com/Void-Deck/Ponsonby/blob/v0.3.2/setup/README.md#instructions-for-an-installation-agent).
The [terminal enrollment instructions](#instructions-for-an-installation-agent)
use a matching development build. Only that build accepts `--limits-file`.
For offline recovery keep a verified local installer.

## Download a release over SSH

Find `v0.3.2` in [GitHub Releases](https://github.com/Void-Deck/Ponsonby/releases).
Wait until **Assets** lists both `ponsonby-setup` and `SHA256SUMS`. The
installer uses the verified Docker image for that release. You do not need
a GitHub login or Go. Releases through `v0.1.0-rc.3` have no installer.

Run these commands on your Linux AMD64 host. To install another release,
change `VERSION` to its exact tag first. The commands download both files
into a private directory and verify the checksum. Stop if any command fails.

```sh
VERSION='v0.3.2'
URL="https://github.com/Void-Deck/Ponsonby/releases/download/$VERSION"
mkdir -m 700 ponsonby-download &&
  cd ponsonby-download &&
  curl -fsSL --proto '=https' "$URL/ponsonby-setup" -o ponsonby-setup &&
  curl -fsSL --proto '=https' "$URL/SHA256SUMS" -o SHA256SUMS &&
  printf '%s  ponsonby-setup\n' "$(sha256sum ponsonby-setup | cut -d' ' -f1)" | cmp - SHA256SUMS &&
  chmod 700 ponsonby-setup
```

The checksum detects a damaged download. To verify the file independently,
compare it with the checksum in the **Publish the versioned installer**
job summary for the trusted commit. Run `./ponsonby-setup` in the download
directory and [finish in your own browser](https://github.com/Void-Deck/Ponsonby/blob/v0.3.2/setup/README.md#finish-in-your-own-browser).

## Download the development build

### Upgrade directly on the server

To try the latest successful development build, open a private terminal
on the Linux AMD64 Docker host as the installation owner. Run this from
outside the installation and replace `/srv/ponsonby-direct` with its absolute path.

```sh
(setup=$(curl -qfsS https://void-deck.github.io/Ponsonby/install.sh) && [ -n "$setup" ] && sh -c "$setup" sh --development -- upgrade --directory /srv/ponsonby-direct)
```

The launcher prints the source commit and installer checksum. The wizard
checks the installation before asking about the backup. For a compatible
[direct installation](#upgrade-an-existing-direct-installation), review the
settings and approve adoption once. Save the [recovery key](#make-an-encrypted-upgrade-backup)
off the server before approving the upgrade. Check the target image each
time. Setup does not prevent a downgrade.

No GitHub sign-in, browser, or second computer is required for the download.
With `--development`, the launcher looks at the ten most recent successful
publications on `main` and skips release-only runs. A newer commit may still
be building. GitHub provides the build identity, ZIP size and SHA-256.
The server contacts [nightly.link](https://nightly.link/) for that public
ZIP. This third-party service sees the download request and the server’s IP.
The launcher verifies the bytes against GitHub before opening the ZIP,
then checks the installer against `SHA256SUMS`. To restrict the installer
to a checksum you already trust, add `--sha256 HASH` before `--`.

If the selected download has expired or verification fails, setup stops
without trying another build. The default command still uses stable releases.
Use the manual option below to keep a copy for recovery or avoid the relay.

### Download from GitHub yourself

Choose a successful [Publish Docker image run](https://github.com/Void-Deck/Ponsonby/actions/workflows/publish-image.yml)
for the intended main commit. Use the **Package the development installer**
summary to get the installer checksum. Download that run’s matching
`ponsonby-setup-linux-amd64-<commit>-<attempt>` archive. GitHub’s download
page requires sign-in. Development archives expire after seven days. You can
download on your computer and copy the files to the server over SSH.
For older runs or an expired download, [build from trusted source](#build-from-source).

### Run a downloaded installer from your computer

For a guided upgrade, extract the download on your own computer. From
the folder containing `ponsonby-setup`, run the following command in a
private terminal. Replace `operator@server`, the checksum from the run
summary and the installation path. Use an SSH account you already trust
that manages the project. Your computer needs curl, OpenSSH and Python
3.9 or newer. The [host requirements](#prepare-the-host) still apply.

```sh
(setup=$(curl -qfsS https://void-deck.github.io/Ponsonby/install.sh) && [ -n "$setup" ] && sh -c "$setup" sh --ssh operator@server --installer ./ponsonby-setup --sha256 'paste the 64 lowercase digits here' -- upgrade --directory /srv/ponsonby-direct)
```

The launcher verifies a private copy of the installer before connecting.
It uses one SSH connection to transfer it and another to check the
checksum on the server and open the upgrade wizard. You may need to
authenticate twice. The server needs no GitHub login. Check the target
image and the [backup choices](#make-an-encrypted-upgrade-backup)
before approving anything. For a direct installation, check the
[project settings](#upgrade-an-existing-direct-installation) as well.

The server needs an executable home folder. The launcher prints the temporary
path before connecting. Setup removes its temporary installer on exit.
If the connection fails during transfer or between sessions, check the
printed staging path and remove only that temporary installer and its
empty folder. Check the installation before trying an interrupted upgrade
again. Keep your local download for recovery.

### Verify a copy on the server instead

In a new private directory on the Docker host, extract the two files.
Replace the example value below with the 64 characters from the trusted
run summary. Verify the binary against that separate copy before starting.

```sh
EXPECTED_SHA256='paste the checksum from the run summary here'
printf '%s  ponsonby-setup\n' "$EXPECTED_SHA256" | sha256sum --check - &&
  chmod 700 ponsonby-setup
```

## Upgrade an existing direct installation

Already running Ponsonby behind your own HTTPS proxy? Check the running
installation first. You can keep the project, proxy address, networks,
mailboxes and storage without repeating browser setup.

Use the [v0.3.2 upgrade command](#upgrade-to-v032-over-ssh)
or [download the v0.3.2 installer](#download-a-release-over-ssh).
The v0.2.1 installer cannot do this. The guided upgrade starts with a
read-only check. To inspect the plan separately, run the following command
from a separate folder on the Docker host as the installation owner.
Choose the actual installation path.

```sh
INSTALL="$HOME/ponsonby-direct"
./ponsonby-setup upgrade plan --directory "$INSTALL"
```

This read-only check compares the saved files with the public Compose
recipe and the running services. It reads the registered addresses through
the local MCP proxy. It leaves the image, files and services alone.
Keep the output private. Check the project, images, service list and the
`direct` section against your records. It shows the Compose files in order,
the fixed IP, both public addresses, network names and volume names.
If the status is `current`, there is nothing to install or approve.

If you downloaded the installer yourself, start the same wizard during a maintenance window.

```sh
./ponsonby-setup upgrade --directory "$INSTALL"
```

Choose an [encrypted backup](#make-an-encrypted-upgrade-backup). Review
the settings and confirm server-wide sign-in if prompted. In the development
installer, an active installation skips that question. Choose **Adopt this
installation** once, then **Upgrade now**. Confirmations default to **No**.
Setup rechecks the plan and the public
routes, stops the services and verifies a backup before switching images.
It replaces the old layout comments and upgrade receipt with an
`x-ponsonby-guided` record in `compose.yaml`. This ties future upgrades to
the same directory, Docker engine, settings, routes, networks and volumes.
The event image changes with the other images. Other event settings,
the fixed address and any address override stay in place.

**For an agent**, include the same backup options in both commands.
Review the exact plan with the operator. Use the approval value from
that plan only. Add `--adopt` to `upgrade apply` only with separate
permission when `direct.adoptionRequired` is true. Separately, follow the
[sign-in decision in the plan](#upgrade-with-an-agent). The example assumes
server-wide sign-in is already active and the plan reports `false`.

```sh
./ponsonby-setup upgrade plan --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"
# After upgrade and adoption approval, for the first upgrade only
./ponsonby-setup upgrade apply --directory "$INSTALL" --approve "$APPROVAL" --adopt \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"
```

For [later upgrades](#upgrade-with-an-agent), omit `--adopt`. Keep the
old image and backup. Check both public routes and each mailbox's alerts.
The [notification storage change](../deploy/notifications.md#upgrading-notification-storage-from-02)
requires the stopped backup to roll back to 0.2.

### Which direct projects can use the installer?

- Use the generated JSON `compose.yaml` with one pinned public server image
  for all services. The older two-line Ponsonby header is supported. Keep
  the private directory at mode `0700` and files at `0600`. An inactive
  `compose.previous.yaml` can stay beside the active files.
- Keep the fixed private MCP IPv4 address in the base file or an address-only
  `compose.override.yaml`. The addresses must agree if both set it.
  A separate notification service must use the published
  `compose.direct-events.yaml` and a matching `.env` with only `COMPOSE_FILE`,
  `PONSONBY_EVENT_IMAGE` and `PONSONBY_EVENT_NETWORK`. List the base file
  first, any override next and the event file last, separated by colons.
- Keep the original local named volumes with their Compose project and
  volume labels. Use Docker Compose with `config --hash` and a local Linux
  filesystem that supports atomic directory exchange. Setup switches the
  complete file set together. Run from outside the project and leave the
  folder and services alone during the upgrade.

For other layouts, including custom key mounts, follow the
[manual upgrade guide](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).
Never remove an override or relabel a volume to make the check pass.
If interrupted, keep any adjacent `.ponsonby-switch-…` folder private.
Compare the active files, running images and backup before continuing.
Use [same-host restore](#restore-a-verified-encrypted-backup) only if the
original volumes and file inventory still match. A new database or a changed
draft ledger can prevent automatic restore. Keep services offline for
[manual recovery](#recover-a-stopped-installation) in that case.
Replacement-host recovery is limited to wizard installations.

## Upgrade a wizard installation

Use the **new version's installer** on the same host and as the same operator.
[Start the v0.3.2 upgrade over SSH](#upgrade-to-v032-over-ssh) or
[try a development build](#upgrade-directly-on-the-server).
For a manual download, verify the [release](#download-a-release-over-ssh) or
[development build](#download-from-github-yourself) in a separate private folder.
Keep the previous image on the host. Choose a newer build deliberately.
The installer targets the image in that download. It does not check version order.

**Upgrading from 0.2 with notifications?** The [first notification save](../deploy/notifications.md#upgrading-notification-storage-from-02)
converts the store to SQLite. To roll back after conversion, restore the
matching stopped backup with its keys. Keep the backup even if the new
reader starts successfully.

Run `./ponsonby-setup` and select **Upgrade existing installation** if the
wizard installed the project in `$HOME/ponsonby`. For another location, run

```sh
./ponsonby-setup upgrade --directory "$HOME/my-ponsonby"
```

Append `--plain` for simple prompts. If the image and requested settings
already match and mailbox-owner sign-in is active, setup leaves everything
running. Otherwise, choose **Encrypted backup (recommended)**
to let setup prepare the recovery key and backup location. You can also
[use your own key](#make-an-encrypted-upgrade-backup). **Cancel** is the
default. **Unencrypted backup folder** stores readable private keys and
mailbox access. The installer never falls back to this option automatically.

Review the folder, project, services, installed image, target and backup
location. The development installer checks whether server-wide sign-in
is active. If so, it shows that sign-in stays active and skips the extra
question, including when you change only the ChatGPT passkey setting.
The v0.3.2 installer still asks on every upgrade.

When prompted, choose **Confirm server-wide sign-in** only if all active
Mailcow mailboxes may sign in. **No** cancels. Approve the upgrade
separately with **Upgrade now** during a maintenance window.
No browser, mailbox credentials or one-time code are needed.

Use this only for a healthy installation with the original wizard layout and
local named volumes. Keep the private installation directory unchanged with
only its original `compose.yaml`. Upgrades need Docker Compose with `config --hash`
to check that each service still matches the saved settings. Restoring an
earlier file alone does not undo changes to running containers.

For [direct installations](#upgrade-an-existing-direct-installation), check compatibility first.
For other deployments, custom restart policies or resource limits,
or when Compose cannot confirm a match, use the
[manual upgrade guide](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).
Use that guide if the installation path contains a comma. Compose also uses
commas to separate file names, so setup cannot confirm which files it loaded.
Do not remove an override to pass the check.

### Upgrade with an agent

Give the agent the verified build and absolute installation path. Follow the
[download and checksum steps](#instructions-for-an-installation-agent) only.
No terminal interaction is needed for these commands.

```sh
INSTALL="$HOME/ponsonby"
./ponsonby-setup upgrade plan --directory "$INSTALL"
```

The read-only command prints one JSON object. A `current` result requires
both the requested image and verified mailbox-owner activation. If the
image matches but activation is missing, follow the offline steps below.
On `current`, stop. On `ready`,
show the operator `project`, `directory`, `services`, `currentImage`, `image`,
`backupParent`, `downtime` and `warnings`. Obtain approval for those exact
changes. Set `APPROVAL` to the returned `approval` value only for that plan.
The value detects changes. It does not grant permission.
Read `requiresServerWideSignInConfirmation` on every `ready` plan.

- `false` means server-wide sign-in stays active. Use the command below.
  Existing scripts that supply the flag still work.
- `true` requires separate operator confirmation that every active Mailcow
  mailbox may sign in. Only after confirmation, append
  `--confirm-server-wide-sign-in` to the apply command.
- If the value is missing or invalid, stop. Check the installer and plan again.

```sh
./ponsonby-setup upgrade apply --directory "$INSTALL" --approve "$APPROVAL"
```

Read one JSON object per line. A changed project or target requires a fresh
plan. Do not retry automatically. Keep the path from `backedUp` private.
Report success only on `verified` **and** exit zero. On `error`, missing output
or a lost SSH connection, inspect the service state before taking further action.

If a running service differs from the approved settings, an error can identify the
`service` and the failed `check`. It omits the service's settings.
Between `preparing` and `stopping`, a failed check includes `preflight` with
one of `image`, `existingRoute`, `submission`, `installation`, `backupDirectory` or
`encryptedBackup`. Check the image, public addresses, running installation,
or space and permissions beside it. For `encryptedBackup`, check the
recovery identity, age tools and destination. The upgrade has not stopped
services at this point. A `submission` preflight failure leaves the original
settings in place and writes no backup. Check the private server name, the
certificate and the greeting on port 465. When available, the `submission`
field reports `dns`, `tcp`, `tls`, `greeting` or `unknown`. Review a fresh plan with the corrected route
or choose to leave sending off.

After downtime begins, an error includes the failed `stage`, the private
`backup` path and a `recovery` result. A path alone does not prove the backup
is complete. The sending choice is part of the installed Compose files.
If startup or public verification fails after replacement, the new files
can already contain the approved choice. Restoring the previous files
restores their previous choice subject to the recovery restrictions above.

| Recovery result | Next step |
| --- | --- |
| `originalVerified` | The original services passed the checks. Resolve the reported issue before trying again. |
| `checkOriginal` | The installer could not verify recovery of the original installation. Inspect the failed check below. |
| `stopped` | Keep the project stopped. Check the backup and the activation result before retrying or recovering. |
| `isolated` | Verify public access and notifications are stopped. Review the backup before recovery. |
| `isolateNow` | Immediately isolate public access and notifications. The installer could not confirm shutdown. |

For `checkOriginal`, read `recoveryCheck` to find where verification stopped.
The separate `stage` field still identifies the original upgrade failure.

| Recovery check | What to inspect |
| --- | --- |
| `configuration` | Compare the installation files with the reviewed plan. |
| `stopped` | Check that the original containers stopped and their storage and network identities still match. |
| `restart` | Check startup and health for the original services. |
| `installation` | Compare the running installation with its state before the upgrade. |
| `discovery` | Check the public sign-in endpoints, HTTPS certificate and routing. |

#### When a public sign-in check fails

Development builds report the first failed check in the upgrade error. Look
for `preflight=existingRoute` before downtime, `stage=discovery` on the new
installation or `recoveryCheck=discovery` while checking the original services.
Keep following the recovery instructions above. A failed check during recovery
leaves the original failure in `stage`.

- `routeCheck` identifies the assistant challenge (`mcp-challenge`), protected
  resource (`resource-metadata`) or sign-in server (`issuer-metadata`).
  A check of the website passkey setting can report `passkey-associated`
  or `passkey-withdrawn`. After installing the new home page,
  `connections` checks the exact redirect to **Your connections**.
  `holder-passkeys` checks whether the passkey page requires a signed-in
  owner or is absent as configured. `send-review` checks the public
  review page without using a message link or opening any draft.
  The original services must pass OAuth discovery before an upgrade.
  A broken optional page cannot prevent its own removal.
- `routeOutcome` describes what failed. For example, `http-status` with
  `routeHttpStatus=502` means the server returned HTTP 502. Check the proxy
  and upstream service. `invalid-metadata` with HTTP 200 means the response
  did not match the expected settings.
- `routeHttpStatus` appears only when the installer observed a status code.
  A connection failure or timeout can happen before a reply. `unknown` means
  the installer could not classify the failure.

These fields come from the original check. The installer does not repeat the
upgrade to collect them. Keep the rest of the receipt private because it can
include the backup location.

### Make an encrypted upgrade backup

Both encrypted options need [age](https://age-encryption.org/) and
`age-keygen` on the Docker host. The v0.3.2 wizard shows missing tools
before you choose a backup. On [supported hosts](#prepare-the-host), select
either encrypted option and choose **Install packages** to get both tools
from the `age` package. This does not approve the upgrade. If you decline,
installation fails or either tool is still missing, setup stops before
preparing keys or applying the upgrade. For agent upgrades, install both tools
from a trusted source first.

**Let setup prepare the backup.** In the v0.3.2 installer, choose
**Encrypted backup (recommended)**. Setup creates a private folder for
`before.age` and a new, separate recovery key file in your home folder.
It shows both paths and the public recipient. Copy the key file to protected
storage off the server before approving. Never paste the key into a prompt
or chat. Anyone who has both files can read the backup.

Declining before the upgrade removes the unused key and empty folder if
they are unchanged. Once you approve, setup keeps the key even if the
upgrade fails. Keep the verified archive, its displayed SHA-256 checksum
and the previous image. Store the checksum separately from the archive.
Check that you can recover the key from its separate storage before
removing the copy on the server.

**Use your own key.** Choose **Encrypted age archive (use my key)** for
an existing key or a custom destination. Enter the two absolute file paths
on the Docker host. The wizard hides both entries and shows the destination
and public recipient for review. Agent upgrades always use explicit paths
for encryption.

Use a dedicated native X25519 age identity, separate from the installation key.
Create it in a private location with `age-keygen -o FILE` on older releases,
or `age-keygen -pq=false -o FILE` on releases that default to hybrid keys.
Keep the recovery identity in separate trusted storage. For the upgrade,
make the identity available to the installer in an operator-owned file with
mode `0600` or `0400`. Keep the identity and its contents out of agent logs.

Choose an unused absolute path for the archive outside the installation.
Use a folder owned by the operator with mode `0700`. For an agent upgrade,
supply both options when planning and applying the upgrade. The example
assumes the plan reports `requiresServerWideSignInConfirmation: false`.
[Check the sign-in decision](#upgrade-with-an-agent) before applying it.

```sh
./ponsonby-setup upgrade plan --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"

./ponsonby-setup upgrade apply --directory "$INSTALL" --approve "$APPROVAL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"
```

Before applying, show the operator `encryptedBackup.destination` and
`encryptedBackup.recipient` along with the rest of the plan. The recipient is
the public age key. The approval hash covers the destination and recipient.
The installer checks them before stopping services. It creates a private
staging file and checks that the file system supports writing, syncing
and linking it. The destination must still be unused. Keep enough free
space for the whole archive. If the encrypted backup preflight fails, check the destination,
the age programs and the separate identity before reviewing a fresh plan.

Setup writes an age-encrypted tar without making a readable archive on disk.
The tar contains the active Compose files (including any override, separate
event file and its `.env` for direct projects) and the durable volume trees
at its root. Setup verifies decryption and compares the archived volumes
against a second read of the stopped installation before changing the image.
It saves the new archive with mode `0600` and preserves existing archives.
Keep the archive and previous image, and keep another accessible copy of the
recovery identity separately. If backup creation stops, retain the previous
verified backup and check the service state before trying again. An interrupted
write can leave a hidden `.ponsonby-backup-…` ciphertext file. The path of a
failed backup or a hidden file does not establish that it is usable.

You can verify the encrypted archive on a recovery host with the installer,
age, and the separate identity. This command does not need Docker or access to
the original installation. Keep the archive file private with mode `0600`.

```sh
./ponsonby-setup upgrade verify-backup \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"
```

Use an archive from your trusted backup storage. `verified` and exit zero
confirm decryption and the expected archive structure. Review the safeguards
below before using the contents for offline recovery. Choose
[original host restore](#restore-a-verified-encrypted-backup) or
[replacement host recovery](#recover-after-losing-the-original-host).

### During the upgrade

Leave the files, Docker project and networks alone until the command exits.
Setup verifies the target and existing public routes before downtime.
If you choose an unencrypted backup, setup creates a private
`ponsonby-backup-…` folder beside the installation. Each service must exit successfully. If Docker forces
a service to quit or reports an out-of-memory kill, setup stops before
copying data or switching images. Inspect the original services before
restarting them. An empty backup folder is unusable.

Allow space for the previous Compose file and an uncompressed
copy of all persistent volumes. Setup compares the archive with a second read
of the stopped volumes. Temporary sockets are excluded.

Both images must accept the stopped enrollment and agree on the inbox
permissions and sign-in addresses. Setup updates the image for each service, including the owner commands
and optional event delivery. On first adoption it also records the approved
direct settings. It checks
service health, storage, the anonymous MCP challenge and both discovery
documents. This does not sign in to Mailcow or verify delivery to an assistant.
[Reconnect each mailbox and check its alerts](../deploy/notifications.md#after-an-upgrade-adds-tools).

On a fresh install and during upgrades, mailbox-owner activation gives
the helper write access only to sessions. A mailbox-owner status check
uses read-only mounts. Both mount only the enrollment volumes and the
configured installation key. Offline enrollment inspection also mounts
the calendar volumes read-only when configured.

The development installer checks the installed sign-in state when planning
and again when applying. Published images from rc.2 through v0.3.0 lack
the status command and always require confirmation. The installer uses
the target image to check the stored state before downtime and again
after verifying the stopped backup. It stops on a failed check or a
mismatch. It writes to the session ledger only for an approved first
activation, before changing the Compose files. For an older custom build
that cannot report its state, use the [manual upgrade guide](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).

If the installer stops at `mailboxOwners` or `compose`, keep the project
stopped. The ledger may have changed even if Compose still shows the old
image. Never start the older image on that database.

Verify the stopped backup, keys, volumes and **all** image pins. If you can
complete the approved switch, use the backup that setup already verified.
Resume at **step 3** of the [offline upgrade](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).
Skip the old image's checks in step 2. They can reject the converted database.
Keep the original project settings and switch all image references to the
approved target while offline. Repeat activation and run the owner checks
with the target image before starting services. Repeating activation preserves
newer sessions.
Otherwise keep the project offline and [recover the matching backup](#recover-a-stopped-installation).
Never substitute just the previous Compose files or just the session store.

### Keep access to existing drafts

Version 0.2.1 encrypts the saved draft destination for each account.
The first time Ponsonby verifies an existing destination, it converts
that record in place. Open a saved draft to exercise the upgrade for
that mailbox. Choose the same verified folder and approve opening drafts
again to use the original reference and revision.
An unused destination can stay in the old format until the next check.

Keep your stopped backup. A 0.2.0 reader cannot use a converted record.
Before rolling back, isolate the services and recover the matching
destination records from that backup. Keep the original draft ledgers
in place. Stop if you cannot match the records to the ledgers, or if
the recorded choices have changed since the backup.

This protection applies to account history. After activation, each owner
chooses their own folders during sign-in. Older configuration files and
backups can still contain folder names and previous destination records.
Keep the volumes and backups private.

### Use the recovery menu

In the operator menu, choose **Backup verification and recovery**. You can
also open the recovery menu on a host with no existing installation.
Use a verified installer that supports the `recovery` command.

```sh
./ponsonby-setup recovery
sudo ./ponsonby-setup recovery
```

Use the first command as the account that owns the backup to check an existing
archive. Use the second from the installation account for offline restore or
replacement recovery. The menu runs in a private terminal. Add `--plain` for
simple prompts. Enter absolute paths to the archive and separate recovery
identity file. Keep the key in its file. Backup verification needs no Docker
access and checks decryption and archive structure.

For **Restore on the original host**, prepare the stopped installation using
the [offline restore steps](#restore-a-verified-encrypted-backup). The menu uses
the selected installation directory or asks for its absolute path when opened
directly. Review both image pins, the changed-file counts for the original
volumes, the archive checksum and warnings. Keep the displayed plan approval
privately in case you need the documented CLI procedure to finish an
interrupted restore.

For **Recover on a replacement host**, follow the
[replacement host preparation](#recover-after-losing-the-original-host).
Supply the empty target directory and the archive checksum from your independent
record. Review the selected directory, project, archived image and warnings.

Both write actions default to **Cancel** and check the same plan again when
you approve it. They leave services offline for review before any restart.
Follow the recovery instructions for your operation if completion is uncertain.
The CLI commands in these sections return JSON and exit status for automation.

### Recover after losing the original host

Use `recover` for an unchanged wizard installation on a **new, empty
Docker host**. If the original volumes are still available, use
[restore on the original host](#restore-a-verified-encrypted-backup).
If you mounted an external installation key, follow the
[external key recovery procedure](../rust/packaging/README.md#recover-an-external-key-installation).
For other customized Compose installations, prepare and test a separate
recovery plan that covers all storage, settings and keys. Keep a protected
copy of the managed installation key if your installation uses one.

**Check the draft history constraint before relying on this path.**
An archive with a draft ledger, selection database or related SQLite
files cannot prove the identity of the original files on a new disk.
Planning stops at `archive` with reason `ledger`. Do not remove those
files from a backup or try to use copied ledgers as originals.

Before losing the original host, verify the encrypted backup. Save
`sha256sum "$BACKUP"` in an independent trusted record along with the
project name, original image digest, network names and required routes.
Keep the recovery identity separately. The backup contains the version
**before** the upgrade. Protect its exact image and installer too.
A replacement must never reconnect while the original could still run.

1. Arrange a trusted Linux AMD64 host with rootful local Docker, no user
   namespace remapping and no containers, even stopped ones. Keep the
   Docker storage path under root control. Install the system tools
   specified for [offline restore](#restore-a-verified-encrypted-backup).
   Reserve space for the restored data and a private copy of the encrypted
   file. The archive and durable data must each fit within 4 GiB.
2. Block incoming traffic and outgoing delivery. Isolate the original
   installation. Stop any automation that could start services. Recreate
   the external bridge networks with their original names and isolation.
   Preload the verified archived image by digest. Use a verified public
   installer with `recover` support. It restores the image in the archive
   even if the installer normally installs a newer version.
3. Use the installation account. Create a new empty private directory
   with mode `0700`. Keep the backup and recovery identity outside it.
   Set `BACKUP_SHA256` to the 64 lowercase hexadecimal characters from
   your **independent** record. Do not take it from the file you just
   received. Anyone who knows the public recipient can encrypt a new file.

```sh
sudo ./ponsonby-setup recover plan --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY" \
  --backup-sha256 "$BACKUP_SHA256"
```

Require exit zero and `ready`. Check `directory`, `project`, `image`,
`backupDigest` and `warnings`. Plan leaves Docker unchanged. Review
which approvals, revoked sessions and pending deliveries the backup could
restore. If you cannot reconcile them, keep the installation isolated.
Give the agent the plan's `approval` value only for this exact recovery.

```sh
sudo ./ponsonby-setup recover apply --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY" \
  --backup-sha256 "$BACKUP_SHA256" --approve "$APPROVAL"
```

Apply checks the archive, engine, networks, image and directory again.
It creates fresh local volumes and checks their ownership, permissions
and contents before installing `compose.yaml`. Require exit zero and
`recovered` with the same project, image, directory and backup digest.
All services remain stopped. With public access still isolated, verify
enrollment, inbox permissions and local health using the owner commands
before any restart. Review restored sessions and delivery state again.
Check each mailbox connection and its subscriptions after a controlled
restart. Restoring Ponsonby cannot undo changes in Mailcow.

On failure, share only the `stage` and `reason` codes. If interrupted
after writing begins, keep the host offline. Preserve the private
`.ponsonby-recovering` marker if present, the files and any new volumes.
The marker records the attempt and its Docker volume label. Treat these
resources as incomplete. Investigate before trying again on clean
storage. The command neither removes existing resources nor resumes
a partial replacement.

### Restore a verified encrypted backup

Use a trusted archive from the original wizard or supported direct installation. Use its
independently recorded checksum or obtain it directly from trusted backup
storage. Anyone with the public age recipient can encrypt an archive for
that identity. Decryption alone does not establish who made the backup.

Use the original Linux AMD64 server with rootful Docker and the original
local named volumes. Docker user namespace remapping is unsupported.
Keep both the current and archived images locally available. Use system
installations of Python 3.11 or newer at `/usr/bin/python3`, Docker,
OpenSSL, age and age-keygen. Install both age tools as root in
`/usr/bin`, `/bin` or `/usr/local/bin`. Keep the programs and their parent
directories owned by root and protected against writes by other users.
If restore stops at `tools`, check the installed files and every directory
in their resolved paths. Run the verified installer with `sudo` from the
account that owns the installation, backup and recovery identity.

Isolate public access and stop notifications first. From the original
installation directory, run `docker compose down` without `--volumes`.
Confirm no containers reference the project's volumes. Keep administrator
access exclusive throughout recovery. Prevent any service or automation
from recreating containers or touching the volumes until recovery and
access review are complete.

Before restoring, save a separate protected recovery copy of the **current**
stopped state. Review approvals, revocations, credential changes, active
sessions and pending deliveries since the backup. Decide what must be revoked
or reconciled before anyone can reconnect. If you cannot determine what
changed, keep the installation isolated and stop. The restore can reinstate
old permissions, sessions or delivery state.

```sh
sudo ./ponsonby-setup restore plan --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY"
```

The command reads the complete archive and original volumes. It prints one
JSON object with `status` set to `ready` if it can proceed. Compare
`backupDigest` with the trusted checksum, and review `directory`, `project`,
`currentImage`, `image`, the per-volume changed-file counts in `changes`,
and `warnings`. Use the plan's `approval` only after the operator approves
this exact rollback. Keep the archive, recovery identity and plan private.

```sh
sudo ./ponsonby-setup restore apply --directory "$INSTALL" \
  --backup-file "$BACKUP" --recovery-identity "$RECOVERY_IDENTITY" \
  --approve "$APPROVAL"
```

Apply verifies the archive and current state again before writing. It
overwrites the changed existing files in place and saves the original
Compose configuration last. It streams decrypted contents without saving
a plaintext tar. The archive and original durable data must each fit
within 4 GiB. Allow space in `/tmp` for a private copy of the ciphertext.

If a restore check fails, the error includes a `stage` and a short
`reason`. Share only these codes when asking for help. Keep the setup
output and any paths private.

The command requires matching volume paths, types, owners and modes.
The installation key and local enrollment configuration must be unchanged.
Use the [manual recovery guide below](#recover-a-stopped-installation) for missing
or additional files. The command refuses links and never writes a draft
ledger or its SQLite sidecars. The archive contains no ledger inode
receipt. Confirm these are the original ledger files before applying.
A byte match cannot establish their identity.

Success requires `restored` and exit zero. The project stays offline.
Verify enrollment and grants before restarting. Reconcile pending alerts
and check account permissions with each mailbox holder. After a deliberate
restart, confirm access to a previously saved draft with its owner.

If apply is interrupted, keep the project offline. Keep both the
`.ponsonby-restore-preparing-…` file and the `.ponsonby-restoring`
file if present. The volume contents can be incomplete. If you
can confirm the installation stayed offline and untouched after the
interruption, run the same apply command with the same archive and approval
to finish. Setup checks the recorded progress and the original files
before resuming an incomplete write. Both complete states must fit the
4 GiB data limit. Allow room for both states during recovery, since some
files can grow before others shrink. If setup refuses to proceed or another
process had access, retain the archive, volumes and marker and handle
recovery offline.

If the connection drops after setup removes the progress file, you might
miss the final receipt. Keep services down. If the installation contains
only the expected project files, run `restore plan` again with the same trusted archive
and recovery identity. Verify the original project, directory and
`backupDigest`. Both image fields must match the archive's expected image,
and every count in `changes` must be zero. This check confirms the current
state, even if you cannot confirm the previous command's exit status.
Continue with the access and delivery review above. If any check fails,
keep the installation offline and investigate before approving another plan.

### Recover a stopped installation

Keep the previous image and verified backup. The backup contains private keys
and mailbox access. For an age archive, [verify it before recovery](#make-an-encrypted-upgrade-backup).
Its decrypted tar includes the active Compose files and the volume roles at the root.
Handle the decrypted contents only in a trusted offline environment and keep
them out of shared or ordinary temporary storage.

An unencrypted upgrade backup stores plaintext files in a private folder.
Restrict access to the entire folder and use encrypted storage for any copies.
Keep the means to decrypt those copies separately. To check a folder backup,
run this in the private backup directory. Check the active files against
your original plan first. A separate event file always needs its matching
`.env`. The check reconstructs the entire checksum list, in order.

```sh
(
  set -eu
  set -- compose.yaml
  if [ -f compose.override.yaml ]; then set -- "$@" compose.override.yaml; fi
  if [ -f compose.direct-events.yaml ] || [ -f .env ]; then
    set -- "$@" compose.direct-events.yaml .env
  fi
  actual="$(sha256sum "$@" state.tar)"
  printf '%s\n' "$actual" | cmp - SHA256SUMS
)
```

Stop on any error, including missing files. Never restore an incomplete
backup. The archive paths start with the volume role, for
example `sessions/` and `key/`. The original Compose file maps roles to volumes.

**Keep the original volumes and draft history files.** Ponsonby ties each
`outbox-ledger.sqlite` to its original file identity (inode). This includes
draft history under `sessions/account-outboxes`. Replacing a file with a
byte-for-byte copy can make its drafts inaccessible. The checksums verify
the backup contents. They cannot recover lost file identities.

If a check fails during backup or enrollment verification, setup tries to
restart the original containers only if the stopped project still matches.
From the final sign-in check onward, a failure leaves the project stopped or isolates
public access and event delivery. A termination request during activation
lets the offline writer exit and stops the switch before Compose changes.
Verify that both public access and event delivery are isolated. An upgrade never
restores an older snapshot automatically. Only an explicitly approved
offline restore can reinstate earlier access.

If a step fails or SSH disconnects, confirm the upgrade has exited. In the
installation folder, compare `docker compose ps --all` with
`docker compose config --images` and the reviewed plan. If the running images
and saved settings differ, keep access isolated and check which image last
had write access. Review any intervening revocations, approvals and deliveries
before [offline recovery](../rust/packaging/README.md#upgrade-a-direct-rc3-installation).
With all services stopped, check that the original draft ledgers still exist
and record their device and inode numbers. If a ledger is missing or has
been replaced, stop and retain the volumes for recovery. Do not recreate it.
Restore all active files from the same backup. Keep `compose.yaml`, any
`compose.override.yaml`, and any `compose.direct-events.yaml` with its
matching `.env` together. Preserve the original file order, modes and
ownership. Leave the inactive `compose.previous.yaml` alone. From the
installation folder, compare `docker compose --profile owner config --images`
with the original image pin. Stop if any service, including the owner or
notification service, uses another image.

Restore each durable role's complete contents to its original volume. Preserve numeric owners and modes. Write ledger
contents into the original files in place. Do not unlink or rename over them.
Compare device and inode numbers again before restarting. Do not mix old
and new session or anchor files.

Verify the original enrollment and grants before restarting. Those checks
do not open drafts. After restart, have the mailbox holder confirm access
to a previously saved draft. A restore cannot undo mail or calendar changes
made while the new version was running.

## Finish in your SSH terminal

Run `./ponsonby-setup` in a private SSH terminal on the Docker host.
Use the arrow keys and Enter, or start with `./ponsonby-setup --plain` for
numbered choices. Press Ctrl+C or choose **Cancel setup** before installation.

1. Enter both public names without `https://`. Review the Mailcow location,
   Docker networks and relay safety. Setup checks public DNS during planning
   and again before starting services. If a name fails to resolve or returns
   a private address, correct it and review the plan again.
2. Enter the Mailcow certificate name and the callback supplied by your
   assistant. Keep the default for ChatGPT. Leave tasks and appointments off
   unless you have verified that Mailcow keeps CalDAV history without a
   cutoff. If you verified it, confirm that setting and choose a time zone.
   Every active Mailcow mailbox can sign in. Each mailbox holder chooses
   [what to allow](../deploy/first_install/permissions.md).
   Choose an unused assistant credentials file in an existing private
   directory. For example, first run `mktemp -d "$HOME/ponsonby-oauth.XXXXXXXX"`
   and use `assistant.json` inside the directory it prints.
3. At **Review setup**, check both public addresses, the two OAuth
   callbacks, Docker services, storage and server settings. Register the
   Mailcow client separately with the exact **Mailcow callback** shown,
   for example `https://login.example.org/callback`. Use the assistant
   callback for the assistant registration. Choose **Approve and install**
   and enter the Mailcow OAuth client ID and secret when prompted. The
   installer hides both entries. Use a terminal without input recording.
4. Wait for both public checks to pass. Retrieve the assistant client ID
   and secret from the private file in your own trusted session and save
   them in a password manager. Keep this file outside source checkouts,
   shared locations and transcripts. [Connect your assistant](../deploy/first_install/README.md#connect-and-check)
   using the MCP URL printed by setup.

The operator finishes in SSH without signing in to Ponsonby. Each mailbox
holder signs in through Mailcow and approves their own access when
connecting an assistant. Setup checks the private Mailcow routes and
public OAuth discovery without starting a mailbox session.

If settings or approval are refused before installation, correct the
problem and review a new plan. If setup began creating resources, keep
any new folder, Compose file, Docker volumes and private credentials file.
Check their state before trying again. If services started but a public
check failed, keep the installation and fix DNS, certificates or Traefik.

## Instructions for an installation agent

For an existing wizard installation, use only step 1 below, then switch to
[the agent upgrade commands](#upgrade-with-an-agent).

For a new installation, use the development build for the terminal steps
below. With v0.3.2, use the [v0.3.2 agent instructions](https://github.com/Void-Deck/Ponsonby/blob/v0.3.2/setup/README.md#instructions-for-an-installation-agent).

Give the agent this guide, the exact release tag and trusted installer
checksum. For a development build, give the run ID and exact artifact name
instead of a release tag. Use a trusted account. The agent needs Docker access.
Keep the Mailcow registration, assistant credentials and mailbox data out of
agent commands, environment variables, logs and chat.

1. For a release, use [the SSH download commands](#download-a-release-over-ssh)
   and compare `sha256sum ponsonby-setup` with the supplied checksum.
   Stop on a mismatch. Continue with step 2 without starting the guided setup.

   For a development build, download the specified artifact into a fresh
   private directory. With an already authenticated GitHub CLI, run the following there.
   Obtain `EXPECTED_SHA256` from the trusted run summary separately.
   Stop on a mismatch. If the host has no GitHub access, ask the operator
   to transfer the files over SSH.

   ```sh
   umask 077
   gh run download "$RUN_ID" --repo Void-Deck/Ponsonby --name "$ARTIFACT" &&
     printf '%s  ponsonby-setup\n' "$EXPECTED_SHA256" | sha256sum --check - &&
     chmod 700 ponsonby-setup
   ```

2. Run `./ponsonby-setup inspect`. Read its JSON locally. Discuss the
   [HTTPS observations and recommendation](#review-https-options) with
   the operator. Continue only with a configured Traefik route. Save
   the `config` object in `settings.json`, fill in `missing` values, and
   review warnings. Confirm the chosen network safety with the operator. Never
   infer those answers. Only use the fields in `config`. Example after confirmation
   for a local Mailcow server with notifications off follows.

   ```json
   {
     "location": "local",
     "mcp": "mcp.example.org",
     "issuer": "login.example.org",
     "proxyNetwork": "traefik-apps",
     "mailNetwork": "mail-client",
     "relayChecked": true
   }
   ```

   For `remote`, supply `imaps` and `https` as full host names. For notifications
   add `eventNetwork` and confirm `eventsChecked`. Optional overrides are
   `directory` (default `$HOME/ponsonby`), `project` (`ponsonby`), `entrypoint`
   (`websecure`) and `resolver` (empty). Use a new directory under a trusted parent.

3. Ask the operator to provide a private installation limits file. Put it
   in an existing directory owned by the installation account with mode
   `0700`. The file must be a regular file owned by that account with one
   link and mode `0400` or `0600`. This example leaves tasks and appointments off.

   ```json
   {
     "mailcow": "mail.example.org",
     "history_unlimited": false,
     "zone": "UTC"
   }
   ```

   `mailcow` is the Mailcow certificate name. Set `redirect` if the assistant
   uses a different exact HTTPS callback from ChatGPT. Set `history_unlimited`
   to true only after verifying that CalDAV history has no cutoff. It defaults
   to false. The optional IANA time zone `zone` defaults to `UTC`.
   Every active Mailcow mailbox can sign in and approve its own access.
   Omit mailbox permissions and folder names. Setup rejects unknown fields.

   Run `./ponsonby-setup plan --config settings.json --limits-file "$private/limits.json"`,
   using the absolute path to the operator’s directory. Both inspect and plan
   leave Docker unchanged. Review the public names, exact callbacks, services,
   storage, image, server settings and warnings with the operator. Resolve any
   errors and get approval for this exact plan. The `approval` value binds
   the checks and settings to the apply command.

4. Have the operator register the client separately in Mailcow using
   the exact `mailcowCallback` from the plan. In their own trusted SSH
   session or secret manager, have them create an owner-only registration
   file under the same file and directory rules as the limits file. The
   JSON has exactly two string keys, `client_id` and `client_secret`. The
   agent receives only the path. It must not read, copy or log the file
   itself. Choose a new file in the private directory for the generated
   assistant credentials. `APPROVAL` is the reviewed plan’s approval hash.

   ```sh
   ./ponsonby-setup apply --config settings.json --limits-file "$private/limits.json" \
     --registration-file "$private/registration.json" --approve "$APPROVAL" \
     --credentials-file "$private/assistant.json"
   ```

   Both commands accepting `--config` also accept `-` for piped settings
   when run directly. The installer never prints either client’s credentials.
   Only the operator opens `assistant.json` through their private channel
   and moves the client ID and secret into their password manager.
   Remove the temporary registration file when it is no longer needed.

5. `installed` means the stack started. Wait for `verified` and exit zero
   before reporting successful public checks. Use the reported `mcp` URL
   with OAuth when [connecting an assistant](../deploy/first_install/README.md#connect-and-check).
   On an error or interruption, preserve any installation files, volumes
   and private credential file. If the plan went stale, review a fresh
   plan before retrying.

Earlier automation can still explicitly use the legacy `apply --code-file`
form with its matching plan. Use the terminal flow above for new automation.


## Build from source

Use the Go version in [go.mod](go.mod), Python 3.11+ and a trusted
checkout matching the [verified image](../rust/packaging/README.md#verify-the-image-digest).
From the repository root, set `PIN` to the complete package address including
`@sha256:` and its digest. Use a new output path.

```sh
GOOS=linux GOARCH=amd64 python3 -I -B Scripts/build-setup --image "$PIN" --output ./ponsonby-setup
```

On Linux AMD64, run `python3 -I -B tests/check_setup_bundle.py ./ponsonby-setup`
to check the embedded files. Run `python3 -I -B tests/check_setup_cli.py ./ponsonby-setup`
for simulated Docker checks. With age and age-keygen v1.4.0 on your path,
run `go -C setup test -mod=readonly ./...` to check package approval, guided backup preparation and
`python3 -I -B tests/check_upgrade_backup.py ./ponsonby-setup` to test
offline verification with disposable identities and archives.
Use `./ponsonby-setup --licenses` for notices.
The [Compose checks](../tests/check_first_stack.py) exercise actual Docker
when invoked with `--docker` and a local `--image` ID.

## What the SSH rehearsal covers

The [First installation job](../.github/workflows/verify.yml) runs the
[SSH rehearsal](../tests/ssh_install/rehearse.py) on a disposable
GitHub-hosted Linux machine. It covers guided installation over SSH
and agent commands with explicit addresses for a remote mail server.
The tests use fictional credentials.

The upgrade rehearsal uses distinct local image IDs, checks the private backup
and inspects the original storage after switching. It verifies that an
activated installation can upgrade without repeating sign-in confirmation.
It exercises both the
four-service setup and the optional notification service. The first uses
an ordinary backup folder, then guided encrypted upgrades with an existing
key and a newly generated key. The second uses the agent commands to
create an encrypted backup. The job decrypts the archives independently.
It also verifies that
changed service settings block the plan and that the original containers
restart when a target refuses the existing enrollment. It does not pull a
new release or restore production data.

After the event-enabled upgrade, the rehearsal takes down the services
and restores the encrypted backup to the original volumes. It compares
the saved files and two fictional draft ledger identities. It also tries
a damaged archive, a stale approval and a volume with writes blocked.
The project must stay offline throughout the restore.

The direct project rehearsal uses a fixed address, a separate event file,
calendar storage and two fictional mailbox connections. It plans with the
address in the base file, then adds a matching address override. It checks
cancellation, a refused target, the first approved switch, a second upgrade
and an offline restore on the same volumes.

With `--recover-after-host-loss`, the SSH rehearsal removes the original
fixture. It starts two fresh Docker engines in turn on the disposable
runner, each with its own ID, empty storage and an isolated network.
On the first engine it interrupts recovery after Docker creates the first
volume. It checks that the marker and the volume stay intact, Compose
is absent and both recovery commands refuse to use the partial installation.

On the second engine it checks the archive digest and separate identity,
occupied targets, unproven draft files, the entire recovered volume inventory
and the original Compose file. It checks that recovery started no services.
Only then does the test start a separate network-isolated reader.
It renews the two fictional clients established before backup. Each
can reopen its own message and must be denied the other's reference.
Local TLS peers stand in for Mailcow.

After enrollment, the rehearsal checks the anonymous MCP challenge and
both OAuth discovery documents over HTTPS. Each probe sends its result
on standard output so SSH warnings cannot obscure it. A failed check
reports the operation, a short reason and the HTTP status when available.
If the result is missing or invalid, the report says so. It omits raw
SSH output, response bodies and credentials.

Run `python3 -I -B tests/ssh_install/check_public_probe.py` from the
repository root to exercise these failures with fictional responses.
This check runs without Docker or an SSH server.

The full rehearsal runs Docker Compose services behind Traefik. Temporary HTTPS
and IMAP servers stand in for Mailcow. A copy of the candidate image trusts
the temporary test certificate authority. The original image and runner
trust store stay unchanged. For each installation, the job checks both
mail connections, the running services and HTTPS discovery. It cannot
confirm your DNS, Mailcow account or assistant subscription.
Follow the [connection steps](../deploy/first_install/README.md#connect-and-check)
on your own installation.
