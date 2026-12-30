# Ponsonby

Ponsonby connects an AI assistant to mail, tasks and appointments through the
Model Context Protocol (MCP). It uses IMAP for mail and CalDAV for tasks and
appointments. The mailbox holder chooses which tools and fields to share.

[Visit the project site](https://void-deck.github.io/Ponsonby/) to explore fictional examples of
mail, task and calendar permissions without connecting an account.

## Set up a server

On a Linux AMD64 server, [prepare Docker Compose, Traefik and the Mailcow network](setup/README.md#prepare-the-host).
Open an SSH terminal and start the wizard for the **latest stable release**.

```sh
(setup=$(curl -qfsS https://void-deck.github.io/Ponsonby/install.sh) && [ -n "$setup" ] && sh -c "$setup")
```

This runs the [launcher](setup/install.sh) from the project site. It checks
the installer against the release checksums before opening it. To choose a
version or inspect the download first, see the [setup guide](setup/README.md#start-with-one-command).
For v0.3.0, wait for both `ponsonby-setup` and `SHA256SUMS` on
[GitHub Releases](https://github.com/Void-Deck/Ponsonby/releases).

[Finish setup in your own browser](setup/README.md#finish-in-your-own-browser).
The server needs no browser. You can also [delegate host setup to an agent](setup/README.md#instructions-for-an-installation-agent)
and enter credentials yourself.

### Upgrading from 0.2

To try the [latest development build](setup/README.md#download-the-development-build),
run one command on the Docker host. The launcher checks the download before
opening the upgrade wizard. You don't need a GitHub account on the server.

Keep the previous image, a verified backup of the stopped installation
and the keys needed to restore it. Keep any external key separate from the backup.
The first notification save [converts the store to SQLite](deploy/notifications.md#upgrading-notification-storage-from-02).
An older reader needs the matching backup to resume delivery.

- **Wizard and supported direct installations** can [encrypt the upgrade backup with age](setup/README.md#make-an-encrypted-upgrade-backup).
  On Debian and Ubuntu, the development wizard can install the encryption tools with your approval.
  It can also prepare the recovery key and backup location for you.
  Keep the recovery identity separately. You can [restore on the original host](setup/README.md#restore-a-verified-encrypted-backup).
  [Recovery on a replacement host](setup/README.md#recover-after-losing-the-original-host)
  requires a wizard installation, an empty Docker host and an archive without draft ledgers,
  selection databases or their related SQLite files.
- **External installation keys** use a [manual procedure](rust/packaging/README.md#adopt-an-external-key-for-an-existing-installation).
  Upgrade and verify the new version with the existing key before changing where you keep it.

### Other ways to get started

- **Existing installation** — [Upgrade a wizard installation](setup/README.md#upgrade-a-wizard-installation)
  over SSH, [run a downloaded installer from your computer](setup/README.md#run-a-downloaded-installer-from-your-computer)
  or [review a plan with an agent](setup/README.md#upgrade-with-an-agent).
  If you already use the public direct Compose files, [check your running
  installation](setup/README.md#upgrade-an-existing-direct-installation) with
  a development installer before changing anything.
  For other deployments, review [the manual upgrade and rollback steps](rust/packaging/README.md#upgrade-a-direct-rc3-installation)
  before changing the image. An [rc.1 installation](rust/packaging/README.md#enable-more-mailboxes-on-an-rc1-installation)
  needs a one-time activation to accept other mailboxes.
- **Build from source** — [Set up a server from a checkout](deploy/first_install/README.md).
- **Try it locally** — [Run the tests](#build-and-test) with fictional data
  and local servers. Keep real mailbox credentials out of the tests.

## Connect a mailbox

One installation serves several Mailcow accounts. Sign in with Mailcow and
enter a dedicated app password on Ponsonby’s HTTPS page. On **Allow access**,
choose [permissions for this mailbox](deploy/first_install/permissions.md)
within the operator’s limits. Search mail, update read status, save drafts,
manage tasks and appointments, or [subscribe to notifications](#receive-notifications).
Sending mail stays disabled.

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

## Docker image

The installer uses the image digest verified for its release. To pull the
Linux AMD64 image separately, run this command once the release files are
available. No GitHub sign-in is required.

```sh
docker pull --platform linux/amd64 ghcr.io/void-deck/ponsonby-server:v0.3.0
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
subscribe on each connection and check its registrations after reconnecting.
You can also run a [one-time fictional test](deploy/event-trial.md).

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
