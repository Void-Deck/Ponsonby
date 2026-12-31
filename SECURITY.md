# Report a security issue

Use **Security → Report a vulnerability** in the repository to send a
private report. If you cannot see this option, ask a maintainer for a private
reporting channel without describing the issue in public. Keep security
details out of public issues, pull requests and discussions.

Include the source revision, component, expected behavior and a minimal
reproduction with fictional accounts and content. Explain which permissions
were granted, which action succeeded unexpectedly, and whether withdrawing
access stopped it.

Leave out credentials, headers, cookies, full URLs, message identifiers,
mailbox data, task descriptions and calendar entries. Avoid raw logs,
screenshots and network captures. If a credential was exposed, revoke it
at its issuer before proceeding.

## Maintainer triage

Review the private GitHub security queues when alerts arrive and before
each release. Record the owner, revision or image digest, affected component,
decision and follow-up in the private record. Use the reporting route above
for suspected exposures. Keep public checks to status and coverage.

- **Actionable finding.** Verify the affected version, data flow and shipped
  configuration. Contain exposure first. Track the fix privately and verify it
  on the replacement revision or image before closing the finding.
- **Maintenance notice.** Record the upgrade path and review date. A public
  maintenance task may cover routine upkeep without exposing security details.
- **Scanner failure.** Mark coverage unknown. Record the failed stage and
  restore the tool, permissions or data feed. Retry the same input before
  declaring the check clean.

For a false positive, explain the data flow in the dismissal comment. Use
**Used in tests** for deliberate fixture behavior after verifying the build
boundary. Revisit the decision if the input or packaging changes.

### Check coverage

1. Match Dependabot's dependency graph to `rust/Cargo.lock`, `setup/go.mod`
   and workflow actions. Separate [Rust target dependencies](rust/DEPENDENCIES.md)
   from build tools and test fixtures. Compare the shipped setup binary with
   `go version -m`. Check the runtime and any native code bundled into binaries.
2. Resolve each shipped image by digest and platform. Check its installed
   source package versions against the distribution's security tracker for
   that release. Include bundled SQLite separately. Record fixes available
   for the distribution and any unresolved matches for private review.
3. Confirm CodeQL uploaded analyses for the expected languages and revision.
   Check pull request, default branch push and scheduled runs separately.
   Check secret scanning and push protection settings. An empty alert queue
   alone cannot establish that the history scan finished.

### Check Git history privately

Use a fresh, complete clone with all branch heads and tags. Record the
reviewed refs and commit IDs privately. Run the following block as a separate
`sh` script at the clone root. Set `GITLEAKS` to the absolute path of a
trusted [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
binary after verifying the release archive checksum. Use Git 2.31 or newer on
`PATH`. Keep the output in the operator's private terminal.

```sh
scan_history() {
    [ "$(git rev-parse --is-shallow-repository)" = false ] || return 2
    git rev-parse --verify HEAD >/dev/null || return 2
    case "$GITLEAKS" in /*) ;; *) return 2 ;; esac
    version=$("$GITLEAKS" version) || return 2
    [ "$version" = 8.30.1 ] || return 2
    env -i PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GITLEAKS_CONFIG_TOML='[extend]
useDefault = true' \
        "$GITLEAKS" git --log-opts='--all --root --diff-merges=first-parent' \
        --ignore-gitleaks-allow --gitleaks-ignore-path=/dev/null \
        --redact=100 --exit-code=42 .
}
status=0
scan_history >/dev/null 2>&1 || status=$?
case "$status" in
    0)  echo 'No matches' ;;
    42) echo 'Private review required'
        exit 42 ;;
    *)  echo 'Scan unavailable'
        exit 2 ;;
esac
```

This checks committed changes against the default rules. It cannot attest
to GitHub's own scans. For a match, investigate locally under private access.
To verify the procedure, use a disposable repository without remotes.
Confirm a clean commit returns 0. Add a fictional detector fixture and expect
42, including after a later commit deletes it. Point `GITLEAKS` at a missing
file and expect 2. Only the status line should appear in each case.
