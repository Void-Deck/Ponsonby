# Ponsonby

Ponsonby connects an AI assistant to mail, tasks and appointments through the
Model Context Protocol (MCP). It uses IMAP for mail and CalDAV for tasks and
appointments. The mailbox holder chooses which tools and fields to share.

[Preview the project site](site/README.md) to explore fictional examples of
mail, task and calendar permissions without connecting an account.

## What you can try

Build the Rust workspace, run the tests with fictional data and inspect how
Ponsonby enforces permissions. The test programs use local servers. Keep real
mailbox credentials out of the tests.

This is a **source preview**. The container and upgrade launcher source is
included. The launcher upgrades an existing, enrolled project using the
private Ponsonby image. A first-time setup flow and public container images
are still pending.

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

On Linux x86-64, follow the [image build guide](rust/packaging/README.md)
to build and test the application container locally. The image checks run
without mailbox credentials. They do not set up a live installation.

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
| Ponsonby Rust workspace | [`rust/`](rust/README.md) |
| Project site | [`site/`](site/README.md) |

## License

The Rust workspace uses GNU AGPL version 3 only (`AGPL-3.0-only`).
See the [full license](LICENSE), the [original MIT notice](LICENSES/MIT.txt)
for reused work and the [dependency inventory](rust/DEPENDENCIES.md).
