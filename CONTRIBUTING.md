# Contributing to Ponsonby

Start with the build in `README.md`. Open a pull request against `main`
with a focused change. Explain what a mailbox holder would notice, the
contract you relied on, how to reproduce the result and what remains untested.
A small failing example with fictional data is useful even without a patch.

Keep personal information out of issues, fixtures and logs. This includes
addresses, message text, task names, event locations, tokens and authorization
links. Follow `SECURITY.md` for anything that could expose someone’s data.

## Track changes

Use a GitHub issue for each feature or fix. Describe the expected result
and how to verify it. Link the implementation PR with `Closes #123` when
merging it completes the issue. Use `Related to #123` for partial work.
Leave the broader issue open until its remaining checks pass. Follow the
private reporting process in `SECURITY.md` for suspected vulnerabilities.

## Before submitting

Run the build and both test commands in `README.md`. From `rust/`, also run

```sh
cargo fmt --all --check
cargo clippy --frozen --release --workspace --all-targets --all-features -- -D warnings
```

Use a regression test that someone can repeat with a local peer or controlled
inputs. For access changes, cover denial and revocation as well as success.
For changes to consent or renewal, exercise the [rendered choices and
resulting permissions](tests/installed_upgrade/README.md#reconnect-and-renew-access-on-the-installed-service).
Use the [mailbox journeys](rust/README.md#replay-consent-and-renewal) for
deadlines and operations whose order affects access.
For writes, include the case where the provider might have saved the change
before the connection failed. Avoid recording actual provider traffic.

Identify the independent test author and the public contract used to write
the tests when claiming independent coverage. A maintainer can arrange
independent testing and review before accepting a contribution. Passing
checks alone cannot authorize publication or deployment.

Keep existing notices intact. Contributions to the Rust workspace are
under the project’s AGPL-3.0-only license.

## Reading CI results

A newer revision of a pull request supersedes its earlier source checks.
The site and published-upgrade workflows also cancel older PR runs when
triggered for the same PR. Manual retries of older PR revisions run
separately. Pushes to main keep their own verification.

[Source verification](.github/workflows/verify.yml) runs mailbox consent,
calendar delivery and recovery, change origins, and reminders on separate
runners. Each group checks the same native executable against its build
checksum. Keep journeys that need the same loopback ports sequential
within one runner. The tool review rehearsal builds its modified catalogue
separately. The [packaging checks](rust/packaging/README.md#build-and-check-the-image)
exercise the executable from the container.

## Adding an MCP tool

Append one line per new tool in the form `tool_name | What this tool can do and which permission it uses.` to
[`tool_additions.txt`](rust/mcp/src/session_ledger/tool_additions.txt).
Keep the initial catalog fixed. Mark retired entries with a single `-` in place of the summary. Never remove or reuse a name.
Discovery and dispatch both require registered names. A change to the
set of additions requires a fresh approval on each connection. Documentation,
tool ordering and temporary changes in availability leave the set unchanged.

Describe the new capability on **Allow access**. Any new permission must
start unchecked. Use the installed [two-mailbox rehearsal](tests/installed_upgrade/README.md#check-tool-review-across-an-upgrade)
to verify the previous connection cannot refresh around the review.
The CI fixture treats search as a new tool in a disposable build only.
