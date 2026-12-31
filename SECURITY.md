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
3. Verify the [managed checks](#verify-the-managed-checks) for the
   revision under review. Keep any missing evidence open in the private
   record.
4. Check [Git history locally](#check-git-history-privately) for a second
   signal that does not depend on GitHub's scan history.

### Verify the managed checks

Use the repository's **Security** and **Actions** views from a private
maintainer session. Record each run URL, trigger, commit, time and result.
Keep alert contents, job logs and notification details out of public reports.

- **Code scanning.** Check the configured languages in CodeQL default setup.
  Expect Rust, Go, Python, C/C++, GitHub Actions and JavaScript/TypeScript.
  Check pull requests, pushes to `main` and the weekly run separately.
  Select the run named `Scheduled` on `main` for the weekly check. A setup
  run or push at the same commit does not demonstrate scheduled coverage.
  Match the [uploaded analyses](https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository)
  to the run's commit, language categories and time window. Check for errors
  and partial coverage. Record any missing or ambiguous result as unknown.
- **Secret scanning.** Confirm secret scanning and push protection are on
  and the private alert queue is accessible. Check the
  [scan history](https://docs.github.com/en/rest/secret-scanning/secret-scanning#get-secret-scanning-scan-history-for-a-repository)
  for processing of both history and new commits. If access is unavailable,
  record that limitation. An empty queue does not establish completion.
  Confirm that a maintainer received the private notification when a real
  alert is available. Never push a test credential to a public branch.
- **Private reporting.** Verify that the repository accepts private
  vulnerability reports. Confirm the intended maintainer can access the
  reporting channel. Record notification delivery separately from access
  to the channel.
- **Permissions and logs.** Review the effective token permissions in each
  managed job's setup log. Compare them with the job's purpose, including
  security event uploads. Check checkout credential handling and cleanup.
  Repository workflow defaults alone do not describe GitHub-managed jobs.
  Inspect the logs privately for source excerpts, findings, credentials and
  signed download parameters. Do not open or copy signed links. Escalate
  unexpected access or output privately. Record any service-side permissions
  that could not be checked.

### Check Git history privately

Use a fresh, complete clone with all branch heads and tags. Record the
reviewed refs and commit IDs privately. Use Git 2.31 or newer. Verify the
release archive checksum for [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
Set `GITLEAKS` to the absolute path of that executable and export it.
In a private terminal, save the absolute path to the
[history check](Scripts/check-secret-history) from the trusted clone root.
The script scans the repository in your current working directory.

```sh
export GITLEAKS
history_check="$PWD/Scripts/check-secret-history"
sh "$history_check"
```

The script uses the default rules for committed changes across all local
refs. It suppresses scanner output and reports one status line. Exit 0
means no matches, 42 requires private review, and 2 means the check was
unavailable. Investigate matches only under private access. This check
cannot attest to GitHub's own scans.

In the same terminal, change to a disposable Git repository without
remotes. Keep the script in the trusted clone. Run `sh "$history_check"`
from the disposable repository after each step. Only the status line
should appear.

1. Commit `fictional.conf` containing `api_key = "example"`. Expect exit 0.
2. Replace the example with a fictional value. In Python, use
   `random.SystemRandom().sample(string.ascii_letters + string.digits, 40)`
   and join the characters without separators. Write the quoted assignment
   directly to the file without printing it. Commit the file and expect exit 42.
3. Delete the file and commit the deletion. Expect exit 42 again, including
   when you switch to a branch created from the clean commit.
4. Set `GITLEAKS` to a missing executable and expect exit 2.
