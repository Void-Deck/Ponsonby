# Ponsonby

Ponsonby connects an AI assistant to mail, tasks and appointments through the
Model Context Protocol (MCP). It uses IMAP for mail and CalDAV for tasks and
appointments. The mailbox holder chooses which tools and fields to share.

[Visit the project site](https://void-deck.github.io/Ponsonby/) to explore fictional examples of
mail, task and calendar permissions without connecting an account.

## Set up a server

This is a **source preview** of 0.2. The server reports the package version
to MCP clients. Use the source commit and image digest to identify an exact build.

- **New installation** — [Install over SSH](setup/README.md) with the guided
  installer, or [set up from source](deploy/first_install/README.md).
  Choose a release with both installer files or use a development build.
  Both use Linux AMD64, Docker Compose, Traefik and a private network to Mailcow.
  An [installation agent](setup/README.md#instructions-for-an-installation-agent)
  can prepare the host while you keep credentials in your browser.
- **Existing installation** — [Upgrade a wizard installation](setup/README.md#upgrade-a-wizard-installation)
  over SSH or [review a plan with an agent](setup/README.md#upgrade-with-an-agent).
  For older or customized deployments, review [the manual upgrade and rollback steps](rust/packaging/README.md#development-images)
  before changing the image. An [rc.1 installation](rust/packaging/README.md#enable-more-mailboxes-on-an-rc1-installation)
  needs a one-time activation to accept other mailboxes.
- **Try it locally** — [Run the tests](#build-and-test) with fictional data
  and local servers. Keep real mailbox credentials out of the tests.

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

To test the latest mailbox permissions, choose a successful **Publish
Docker image** run for the intended `main` commit. Use the digest in its
summary. [Development builds and rollback](rust/packaging/README.md#development-images)
explain how to verify the download. Use that run’s setup download or check out
the same commit for the source installer and guides. Development builds do not create releases.

For the earlier Linux AMD64 preview, pull rc.3 without signing in to GitHub.

```sh
docker pull --platform linux/amd64 ghcr.io/void-deck/ponsonby-server:v0.1.0-rc.3
```

[rc.3](https://github.com/Void-Deck/Ponsonby/releases/tag/v0.1.0-rc.3)
supports new multi-mailbox installations and the rc.1 migration. It predates
expanded per-mailbox permissions and notifications.

On Linux x86-64, follow the [image build guide](rust/packaging/README.md)
to build and test the application container locally. The image checks run
without mailbox credentials. They do not set up a live installation.

## Receive notifications

On development builds, a connected assistant can subscribe to
[new mail, task changes, appointment changes and reminders](deploy/notifications.md).
Each mailbox holder chooses what to allow. The optional delivery service
also supports a [one-time fictional test](deploy/event-trial.md).

## What stays private

Self-hosting gives the operator control over the service and its credentials.
A connected client and its model provider can receive the content returned by a
tool. A subject, a sender or a calendar location can identify someone even if
you withhold message bodies. Review permissions before connecting a client.

See the [contribution guide](CONTRIBUTING.md) and
[private reporting instructions](SECURITY.md).

## Source guides

| Component | Source root and guide |
| --- | --- |
| First-time setup | [`deploy/first_install/`](deploy/first_install/README.md) |
| Ponsonby Rust workspace | [`rust/`](rust/README.md) |
| Project site | [`site/`](site/README.md) |

## License

The Rust workspace uses GNU AGPL version 3 only (`AGPL-3.0-only`).
See the [full license](LICENSE), the [original MIT notice](LICENSES/MIT.txt)
for reused work and the [dependency inventory](rust/DEPENDENCIES.md).
