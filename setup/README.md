# Install Ponsonby over SSH

Use this guide for a **new Linux AMD64 installation**. The installer includes
the exact Docker image address, Compose templates and a private setup page.
The server needs no browser, Go compiler or source checkout.
Already running Ponsonby? Follow the [upgrade guide](../rust/packaging/README.md#development-images).

## Prepare the host

Use a trusted account with access to local Docker at `/var/run/docker.sock`.
Install Python 3.11 or newer as `python3`, OpenSSL and the system-wide Docker
Compose plugin with `up --wait`. Anyone with Docker access can read installed secrets.

1. Point two separate public names at Traefik, one for the assistant and one for
   sign-in. The installer checks both names from the Docker host. They must
   resolve only to public addresses, including when you use separate internal DNS.
   Check Traefik’s [HTTPS and privacy settings](../deploy/first_install/README.md#before-you-start).
2. Have two different Docker networks ready. Traefik must reach Ponsonby
   on one. The other must reach Mailcow on ports 993 and 443. If Mailcow runs
   elsewhere, arrange a private route from that network to both servers.
   Check that Mailcow requires sign-in to send mail from this network.
3. For optional [notifications](../deploy/first_install/README.md#add-event-delivery-during-setup),
   prepare a third, empty network with DNS and public HTTPS access only.
   Verify the firewall yourself. A network name alone cannot prove isolation.

Setup leaves your existing networks, Traefik and Mailcow configuration in place.
You will need access to register a sign-in client in Mailcow.

## Download a release over SSH

Choose a [release](https://github.com/Void-Deck/Ponsonby/releases) that lists
both `ponsonby-setup` and `SHA256SUMS`. The installer uses that version’s
verified Docker image. You do not need a GitHub login or Go. Releases through
`v0.1.0-rc.3` have no installer. If neither file is available yet, use
[a development build](#download-the-development-build) or
[build from source](#build-from-source).

On your Linux AMD64 host, replace `vX.Y.Z` below with the exact release
tag. The commands download both files into a private directory, verify the
checksum and leave the installer ready to run. Stop if any command fails.

```sh
VERSION='vX.Y.Z'
URL="https://github.com/Void-Deck/Ponsonby/releases/download/$VERSION"
mkdir -m 700 ponsonby-download &&
  cd ponsonby-download &&
  curl -fsSL --proto '=https' "$URL/ponsonby-setup" -o ponsonby-setup &&
  curl -fsSL --proto '=https' "$URL/SHA256SUMS" -o SHA256SUMS &&
  printf '%s  ponsonby-setup\n' "$(sha256sum ponsonby-setup | cut -d' ' -f1)" | cmp - SHA256SUMS &&
  chmod 700 ponsonby-setup
```

The checksum detects a damaged download. To verify the file independently,
compare it with the checksum in the **Publish the versioned installer**
job summary for the trusted commit. Run `./ponsonby-setup` in the download
directory and [finish in your own browser](#finish-in-your-own-browser).

## Download the development build

Choose a successful [Publish Docker image run](https://github.com/Void-Deck/Ponsonby/actions/workflows/publish-image.yml)
for the intended main commit. Use the **Package the development installer**
summary to get the installer checksum. Download that run’s matching
`ponsonby-setup-linux-amd64-<commit>-<attempt>` archive. These development
downloads require GitHub sign-in and expire after seven days. You can
download on your computer and copy the files to the server over SSH.
For older runs or an expired download, [build from trusted source](#build-from-source).

In a new private directory on the Docker host, extract the two files.
Replace the example value below with the 64 characters from the trusted
run summary. Verify the binary against that separate copy before starting.

```sh
EXPECTED_SHA256='paste the checksum from the run summary here'
printf '%s  ponsonby-setup\n' "$EXPECTED_SHA256" | sha256sum --check - &&
  chmod 700 ponsonby-setup && ./ponsonby-setup
```

## Finish in your own browser

Run `./ponsonby-setup` in a terminal for guided setup. The step count follows
the options available on this host. Use the arrow keys and Enter to choose.
Press Ctrl+C to cancel before browser setup. For simple prompts, use
`./ponsonby-setup --plain`. Setup uses simple prompts automatically on very small
terminals or when a compact menu cannot fit a network name.

Enter both public names without `https://`. Check the Mailcow location and
network names beside the mail safety question. Verify the mail policy yourself.
Scroll up at **Review setup** to check all the settings. Choose an edit option
to correct an answer, or **Edit advanced settings** to change the folder,
project name or Traefik settings. Choose **Continue to browser setup** when ready.

1. Leave the installer running. Give it the SSH nickname or `user@host` you
   use from your computer. If setup missed your SSH connection, choose
   **Edit browser connection** at review. Leave this blank for an existing tunnel.
2. Run the displayed command in a second terminal on **your computer**.
   For example, `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 operator@server.example.org`.
   If the forward fails, check the destination and port. Use only your own
   verified tunnel. Keep port 8766 private and off Traefik.
3. Open [the setup page](http://127.0.0.1:8766/). Enter the one-time code
   from the first terminal. [Complete enrollment](../deploy/first_install/README.md#complete-enrollment)
   within 15 minutes. Enter credentials and choose which permissions
   mailbox holders can grant in the browser.
4. After you submit the page, setup checks the image and Mailcow connections,
   starts the services and checks both public addresses. Close the tunnel
   with Ctrl+C. [Connect your assistant](../deploy/first_install/README.md#connect-and-check)
   using the address the installer prints. The public checks do not sign
   in to a mailbox or test your assistant. Each mailbox needs its own consent.
   [Subscribe to alerts](../deploy/notifications.md) separately for each mailbox.

If you cancel or the code expires before submitting, restart for a new code.
If you already submitted, keep any new folder, Compose file and Docker volumes.
Check their state before retrying. A failed public check after installation
means you should check DNS, certificates and Traefik. Keep the installation.

## Instructions for an installation agent

Give the agent this guide, the exact release tag and trusted installer
checksum. For a development build, give the run ID and exact artifact name
instead of a release tag. Keep setup codes, browser credentials, logs and mailbox
data out of chat. Use a trusted account. The agent needs Docker access.

1. For a release, use [the SSH download commands](#download-a-release-over-ssh)
   and compare `sha256sum ponsonby-setup` with the supplied checksum.
   Stop on a mismatch. Continue with step 2 without starting the guided setup.

   For a development build, download the specified artifact into a fresh
   private directory. With an already authenticated GitHub CLI, run the following there.
   Obtain `EXPECTED_SHA256` from the trusted run summary separately.
   Stop on a mismatch. If the host has no GitHub access, ask the operator
   to transfer the files over SSH.

   ```sh
   umask 077
   gh run download "$RUN_ID" --repo Void-Deck/Ponsonby --name "$ARTIFACT" &&
     printf '%s  ponsonby-setup\n' "$EXPECTED_SHA256" | sha256sum --check - &&
     chmod 700 ponsonby-setup
   ```

2. Run `./ponsonby-setup inspect`. Read its JSON locally. Save only the
   `config` object in `settings.json`, fill in `missing` values, and review
   warnings. Confirm the chosen network safety with the operator. Never
   infer those answers. Only use the fields in `config`. Example after confirmation
   for a local Mailcow server with notifications off follows.

   ```json
   {
     "location": "local",
     "mcp": "mcp.example.org",
     "issuer": "login.example.org",
     "proxyNetwork": "traefik-apps",
     "mailNetwork": "mail-client",
     "relayChecked": true,
     "ssh": "operator@server.example.org"
   }
   ```

   For `remote`, supply `imaps` and `https` as full host names. For notifications
   add `eventNetwork` and confirm `eventsChecked`. Optional overrides are
   `directory` (default `$HOME/ponsonby`), `project` (`ponsonby`), `entrypoint`
   (`websecure`) and `resolver` (empty). Use a new directory under a trusted parent.

3. Run `./ponsonby-setup plan --config settings.json`. Both inspect and plan
   leave Docker unchanged. Show the operator the proposed services, storage,
   public names, networks, image and warnings. Resolve any errors and get
   approval for this exact plan. The `approval` value links the two steps.
   Knowing the value does not authorize installation.

4. Set `APPROVAL` to the reviewed plan’s value. Use a private directory
   the operator can access through a separate session as the same host user.

   ```sh
   private="$(mktemp -d "$HOME/ponsonby-code.XXXXXXXX")" &&
     printf 'Operator code file: %s/code\n' "$private" >&2 &&
     ./ponsonby-setup apply --config settings.json --approve "$APPROVAL" --code-file "$private/code"
   ```

   Both commands accepting `--config` also accept `-` for piped JSON.
   Read one JSON result per line. On `waiting`, leave the process running.
   Give the operator the path, `forward` command if present, `url` and
   `expiresInSeconds`. **Never read or relay the code.** The operator reads
   the private file directly in their own SSH session and completes the
   browser steps. The installer removes the file on normal exit or cancellation.
   Remove the empty private directory afterwards.

5. `installed` means the stack started. Wait for `verified` and exit zero
   before reporting successful public checks. On `error` or interrupted
   output, stop and preserve any created resources. If the plan went stale,
   review a fresh plan before retrying. Check for a leftover code file after
   a forced termination.

## Build from source

Use the Go version in [go.mod](go.mod), Python 3.11+ and a trusted
checkout matching the [verified development image](../rust/packaging/README.md#development-images).
From the repository root, set `PIN` to the complete package address including
`@sha256:` and its digest. Use a new output path.

```sh
GOOS=linux GOARCH=amd64 python3 -I -B Scripts/build-setup --image "$PIN" --output ./ponsonby-setup
```

On Linux AMD64, run `python3 -I -B tests/check_setup_cli.py ./ponsonby-setup`
for simulated Docker checks. Use `./ponsonby-setup --licenses` for notices.
The [Compose checks](../tests/check_first_stack.py) exercise actual Docker
when invoked with `--docker` and a local `--image` ID.

## What the SSH rehearsal covers

The [First installation job](../.github/workflows/verify.yml) runs the
[SSH rehearsal](../tests/ssh_install/rehearse.py) on a disposable
GitHub-hosted Linux machine. It separates the browser and installer on
different virtual networks. The operator starts setup over SSH, then opens
a second connection to reach the setup page. The job also exercises the
agent commands with explicit addresses for a remote mail server.

The browser submits the form once. A click can finish before the next
page loads, so the rehearsal waits for the confirmation within the same
155-second limit. Run `python3 -I -B tests/ssh_install/check_confirmation.py`
from the repository root on Linux or macOS. The check uses a simulated
clock for navigation and a local server for slow replies. It needs neither
Docker nor a browser.

The test runs real Docker Compose services behind Traefik. Temporary HTTPS
and IMAP servers stand in for Mailcow. A copy of the candidate image trusts
the temporary test certificate authority. The original image and runner
trust store stay unchanged. For each installation, the job checks both
mail connections, the running services and HTTPS discovery. It cannot
confirm your DNS, Mailcow account or assistant subscription.
Follow the [connection steps](../deploy/first_install/README.md#connect-and-check)
on your own installation.
