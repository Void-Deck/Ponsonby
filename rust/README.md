# Rust workspace

Start with `mcp/src/lib.rs` for the library modules. The HTTP adapter is in
`mcp/src/http`. The signed tool handlers in `mcp/src/stored_session` check
current access. The IMAP and CalDAV clients contact the configured services.
Tests in `mcp/tests` use synthetic identities, local peers and controlled
operation sequences.

For a short first run after fetching dependencies, use
`cargo test --frozen --release --test task_reader` from this directory.
The test exercises saved-task visibility and field comparisons.

## Replay consent and renewal

From this directory, run the mailbox journeys in isolation with

```sh
cargo test --frozen --release --test http_session journey -- --test-threads=1
```

The tests advance a clock through the ten-minute access and 30-day inactivity
boundaries. They exercise the HTTP handlers and SQLite with fictional
identities and local peers. The same-time cases run a fixed sequence of
refresh, reuse and revocation requests, then replay it with fresh storage.
The interactive journeys also check opt-in and unchecked approvals on
both mailbox paths, including the expiry challenge, renewal with the
original scope, and rejection of cross-mailbox references after rotation.
For both forms of renewable consent, the journeys exercise two successful
calls on each mailbox, restart and expiry at each independent deadline.
A second session for the same mailbox expires despite refresh, discovery
and unsuccessful calls. The clock controls request order and time.
These tests do not cover every thread interleaving. Ports and credentials
can differ between runs.

Use the [installed service checks](../tests/installed_upgrade/README.md#reconnect-and-renew-access-on-the-installed-service)
to test the submitted permissions and the resulting MCP calls.

The installed reader reports [live OAuth outcomes](../deploy/first_install/permissions.md#diagnose-renewal)
to a temporary local watch. See `mcp/src/http/diagnostics.rs` for the
event vocabulary and `mcp/src/http/diagnostics/watch.rs` for the receiver.
The observer does not read the session database.

## Dependency review

Keep the reviewed toolchain, dependency versions and lockfile together.
See [the dependency inventory](DEPENDENCIES.md) for resolved features,
build hooks and license metadata. A dependency change should identify why the
existing libraries are insufficient, who maintains the replacement, what
data it processes, and how to verify the change. Check transitive features,
native libraries and build scripts as well as the direct crate.
First-party Rust forbids unsafe code.
