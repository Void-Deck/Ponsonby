# Ponsonby

Ponsonby is a self-hosted Model Context Protocol (MCP) server for Mailcow.
Connect an AI assistant to one or more mailboxes. Each mailbox holder chooses
what it can read, change and monitor. Ponsonby uses IMAP for mail
and CalDAV for tasks and appointments in SOGo.

**Version 0.3.2 puts folders first.** On **Allow access**, choose
**Check folders and calendars**. Open each mail folder to choose what
the app can read and search. For drafts, choose an existing folder or
create **Ponsonby Drafts**, then allow saving, reopening or both.
Saving a draft never sends mail.

[Visit the project site](https://void-deck.github.io/Ponsonby/) to explore fictional examples of
mail, task and calendar permissions without connecting an account.

## Set up a server

[Prepare a Linux AMD64 server](setup/README.md#prepare-the-host) with Docker
Compose, Traefik and a private route to Mailcow. The command needs curl
and Python 3.11 or newer. In a private SSH terminal, start the wizard for
the **latest stable release**.

```sh
curl -qfsS https://void-deck.github.io/Ponsonby/install.sh | sh
```

This runs the [launcher](setup/install.sh) from the project site with your
account’s permissions. It checks the installer against the release checksums
before opening it. For scripts, use the [checked download](setup/README.md#check-the-launcher-download).
For v0.3.2, wait for both `ponsonby-setup` and `SHA256SUMS` on
[GitHub Releases](https://github.com/Void-Deck/Ponsonby/releases).

With v0.3.2, [finish setup in your own browser](https://github.com/Void-Deck/Ponsonby/blob/v0.3.2/setup/README.md#finish-in-your-own-browser).
The server needs no browser.

**In development.** Finish [in your SSH terminal](setup/README.md#finish-in-your-ssh-terminal)
or [delegate installation to an agent](setup/README.md#instructions-for-an-installation-agent).
The operator can supply the Mailcow registration privately. Each mailbox
holder signs in and approves access separately.

### Upgrade an existing installation

**From 0.3.1**, approved mailbox connections stay active. Reconnect
only to review or change access. **From 0.2 or 0.3.0**, each mailbox
must reconnect after the first activation of mailbox-owner sign-in.

Before continuing, confirm that every
active Mailcow mailbox may sign in. Each owner must separately authorize
their assistant. Back up the stopped installation before activation.

Use the v0.3.2 installer on the Docker host. It checks
[wizard installations](setup/README.md#upgrade-a-wizard-installation)
and [supported direct Compose projects](setup/README.md#upgrade-an-existing-direct-installation)
while services are running. From outside the project, replace
`/srv/ponsonby` with your installation’s absolute path.

```sh
curl -qfsS https://void-deck.github.io/Ponsonby/install.sh | sh -s -- --release v0.3.2 -- upgrade --directory /srv/ponsonby
```

1. Choose [an encrypted backup](setup/README.md#make-an-encrypted-upgrade-backup).
   The wizard can prepare the recovery key and offer to install the encryption
   tools on Debian and Ubuntu. Store the key separately off the server.
2. Review the services and target image. Confirm server-wide sign-in.
   Approve adoption separately for a supported direct project. Choose
   **Upgrade now** during a maintenance window. Keep the previous image
   and verified backup.
3. On first activation, reconnect every mailbox from its assistant. Verify an existing draft
   using the same destination. [Check each subscription](#receive-notifications)
   in the conversation where you want alerts.
   The first notification save [converts the store to SQLite](deploy/notifications.md#upgrading-notification-storage-from-02).
   Rolling back requires the matching backup of the stopped installation and its keys.

For custom layouts, keep your overrides and follow the [manual upgrade guide](rust/packaging/README.md#upgrade-a-direct-rc3-installation).

[Restore on the original host](setup/README.md#restore-a-verified-encrypted-backup)
when possible. [Recovery on a replacement host](setup/README.md#recover-after-losing-the-original-host)
requires a wizard installation, an empty Docker host and an archive without
draft ledgers, selection databases or their related SQLite files.
To [store the installation key separately](rust/packaging/README.md#adopt-an-external-key-for-an-existing-installation),
upgrade and verify with the existing key first.

### Other ways to get started

- **Existing installation** — With a 0.4 installer, [check for a stable release](setup/README.md#check-for-a-stable-release).
  [Upgrade a wizard installation](setup/README.md#upgrade-a-wizard-installation)
  over SSH, [run a downloaded installer from your computer](setup/README.md#run-a-downloaded-installer-from-your-computer)
  or [review a plan with an agent](setup/README.md#upgrade-with-an-agent).
  An [rc.1 installation](rust/packaging/README.md#enable-more-mailboxes-on-an-rc1-installation)
  needs a one-time activation to accept other mailboxes.
- **Build from source** — [Set up a server from a checkout](deploy/first_install/README.md).
- **Try it locally** — [Run the tests](#build-and-test) with fictional data
  and local servers. Keep real mailbox credentials out of the tests.

## Connect a mailbox

Open the Ponsonby sign-in address in a browser to manage your mailbox.
On managed development builds the home page opens **Your connections**.
On earlier versions, append `/authorize?view=connections` to the same address.
Keep the separate `/mcp` address for your assistant.

One installation serves several Mailcow accounts. Sign in with Mailcow and
enter a dedicated app password on Ponsonby’s HTTPS page. On **Allow access**,
choose [permissions for this mailbox](deploy/first_install/permissions.md).
Search mail, update read status, save drafts,
manage tasks and appointments, or [subscribe to notifications](#receive-notifications).
Sending mail is off by default. The development build supports
[approved sending on managed installations](setup/README.md#approved-sending)
and [manual direct installations](deploy/first_install/approved-sending.md). The assistant can ask for review. Only the mailbox
holder can [approve the exact message](deploy/first_install/permissions.md#review-a-send-request)
with a passkey in the browser.

[Check your existing connections](deploy/first_install/permissions.md#check-your-existing-connections)
to see how many sessions your mailbox has and how many can renew.
The development version also shows each session’s permissions, renewal and
notifications. You can disconnect one session without affecting your other connections.

On a development build, you can also
[check whether the chat allows passkeys](deploy/first_install/permissions.md#check-chat-compatibility)
in the existing app. Opening the card never prompts for a passkey. On a
supported client, you can create a test passkey and try approving a
fictional email. The card cannot open or send mail.

## Build and test

On Linux x86-64, install rustup, a C compiler, a linker, Git, the OpenSSL
command and mktemp. The tests need Unix sockets and a free loopback port
8080. Use a fresh checkout or extract each archive into a new directory.
The archive uses fixed timestamps for reproducibility.
Cargo can reuse stale objects if different snapshots share a build directory.
Start in the project directory containing `rust/` with an empty build
directory for this snapshot. Check any custom Cargo build settings first.

```sh
cd rust
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_BUILD_BUILD_DIR="$CARGO_TARGET_DIR"
rustup toolchain install --no-self-update
cargo fetch --locked
cargo build --frozen --release --workspace --all-targets --all-features
cargo test --frozen --release --workspace --all-targets --all-features
cargo test --frozen --release --workspace --doc --all-features
```

`rustup toolchain install` downloads the pinned toolchain.
`cargo fetch --locked` downloads the dependencies. Cargo uses the locked local copies for the build
and tests. You do not need a mail server, Docker or a model API key.

Run the [direct Compose contract](rust/packaging/README.md#check-the-direct-compose-layout)
separately when checking the direct deployment recipes.

## Docker image

The installer uses the image digest verified for its release. To pull the
Linux AMD64 image separately, run this command once the release files are
available. No GitHub sign-in is required.

```sh
docker pull --platform linux/amd64 ghcr.io/void-deck/ponsonby-server:v0.3.2
```

For [development builds and rollback](rust/packaging/README.md#development-images),
match the commit, image digest and installer from the same successful
**Publish Docker image** run. Development builds do not create releases.

On Linux x86-64, follow the [image build guide](rust/packaging/README.md)
to build and test the application container locally. The image checks run
without mailbox credentials. They do not set up a live installation.

## Receive notifications

With the optional delivery service enabled, a compatible assistant can subscribe to
[new mail, task changes, appointment changes and reminders](deploy/notifications.md).
Each mailbox holder chooses which alerts to allow. Ask the assistant to
subscribe on each connection. After an upgrade, start in the same chat.

> Check `get_notification_status` for each mailbox. Tell me which alerts
> are registered, whether monitoring is ready and when to renew. Leave
> subscriptions and connections unchanged.

[Check the results](deploy/notifications.md#check-whether-alerts-are-set-up)
before subscribing again. A different chat can report missing alerts.
To verify delivery, leave the subscribed chat idle and send a fictional
message to a subscribed inbox.

## What stays private

Self-hosting gives the operator control over the service and its credentials.
A connected client and its model provider can receive the content returned by a
tool. A subject, a sender or a calendar location can identify someone even if
you withhold message bodies. Review permissions before connecting a client.

Mailcow keeps the messages, draft versions, tasks and appointments.
Ponsonby keeps local records so it can check permissions, find the right
item after a restart and resume a delivery. These include mailbox and
folder identifiers, consent choices, revision fingerprints and delivery
progress. Ponsonby encrypts [saved draft destinations](setup/README.md#keep-access-to-existing-drafts)
on first use. It also encrypts each notification subscription in SQLite.
Someone who can read the database can still see opaque subscription IDs,
row counts, sizes and which rows changed between copies.
Protect the data volumes and their backups like the server.

See [what the installed privacy checks cover](tests/installed_upgrade/README.md#inspect-private-data-on-a-disposable-installation)
and [how to protect an upgrade backup](setup/README.md#make-an-encrypted-upgrade-backup).

See the [contribution guide](CONTRIBUTING.md) and
[private reporting instructions](SECURITY.md).

## Source guides

| Component | Source root and guide |
| --- | --- |
| Guided installation and upgrades | [`setup/`](setup/README.md) |
| First-time setup from source | [`deploy/first_install/`](deploy/first_install/README.md) |
| Ponsonby Rust workspace | [`rust/`](rust/README.md) |
| Project site | [`site/`](site/README.md) |

## License

The Rust workspace uses GNU AGPL version 3 only (`AGPL-3.0-only`).
See the [full license](LICENSE), the [original MIT notice](LICENSES/MIT.txt)
for reused work and the [dependency inventory](rust/DEPENDENCIES.md).
