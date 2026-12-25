# Ponsonby

Ponsonby connects an AI assistant to mail, tasks and appointments through the
Model Context Protocol (MCP). It uses IMAP for mail and CalDAV for tasks and
appointments. The mailbox holder chooses which tools and fields to share.

[Visit the project site](https://void-deck.github.io/Ponsonby/) to explore fictional examples of
mail, task and calendar permissions without connecting an account.

## What you can try

Build the Rust workspace, run the tests with fictional data and inspect how
Ponsonby enforces permissions. The test programs use local servers. Keep real
mailbox credentials out of the tests.

This is a **source preview**. You can also [download the Docker image](#docker-image).
For a new direct HTTPS installation, use a verified development image or
build this checkout. Follow the [first-time setup guide](deploy/first_install/README.md).
The earlier `v0.1.0-rc.1` image predates this setup flow.
One installation can connect several Mailcow accounts. Each holder signs in
through Mailcow and chooses permissions on **Allow access**. The current
source supports inbox search, read status changes, private folders, drafts,
tasks and appointments within the operator’s limits. These expanded choices
are development work toward 1.0. The published rc.3 image predates them.

Enter a dedicated app password only on Ponsonby’s HTTPS consent page.
See [permissions for each mailbox](deploy/first_install/permissions.md)
for setup, privacy and existing installations.
It requires Linux AMD64, Docker Compose, Traefik and a private network to Mailcow.

Already running the single-mailbox release? [Upgrade rc.1 in place](rust/packaging/README.md#enable-more-mailboxes-on-an-rc1-installation)
to keep the enrolled mailbox and its existing grants. The operator enables
additional sign-ins once. Each user approves access to their own mailbox.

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
cover rc.3 servers migrated from a single mailbox. Development builds
do not create releases.

For the earlier Linux AMD64 preview, pull rc.3 without signing in to GitHub.

```sh
docker pull --platform linux/amd64 ghcr.io/void-deck/ponsonby-server:v0.1.0-rc.3
```

[rc.3](https://github.com/Void-Deck/Ponsonby/releases/tag/v0.1.0-rc.3)
supports new multi-mailbox installations and the rc.1 migration.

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
