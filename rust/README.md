# Rust workspace

Start with `mcp/src/lib.rs` for the library modules. The HTTP adapter is in
`mcp/src/http`. The signed tool handlers in `mcp/src/stored_session` check
current access. The IMAP and CalDAV clients contact the configured services.
Tests in `mcp/tests` use synthetic identities, local peers and controlled
operation sequences.

For a short first run after fetching dependencies, use
`cargo test --frozen --release --test task_reader` from this directory.
The test exercises saved-task visibility and field comparisons.

## Dependency review

Keep the reviewed toolchain, dependency versions and lockfile together.
See [the dependency inventory](DEPENDENCIES.md) for resolved features,
build hooks and license metadata. A dependency change should identify why the
existing libraries are insufficient, who maintains the replacement, what
data it processes, and how to verify the change. Check transitive features,
native libraries and build scripts as well as the direct crate.
First-party Rust forbids unsafe code.
