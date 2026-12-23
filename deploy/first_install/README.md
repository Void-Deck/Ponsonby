# Connect your first Mailcow inbox

This preview sets up one mailbox on a **new** Linux AMD64 Docker host or
in a new project on an existing host. It offers message listing and reading
text. It leaves read-state changes, sending, drafts, search, tasks and
appointments disabled. It does not update an existing installation.

## Before you start

- Use a trusted checkout of the public repository containing `Scripts/install`.
  The image alone does not include the host launcher. You need Python 3.11
  or newer, OpenSSL, access to the local Docker socket at
  `/var/run/docker.sock` and a system-wide Docker Compose plugin with
  `up --wait`. The installer pulls the public
  [Linux AMD64 image](https://github.com/Void-Deck/Ponsonby/releases/tag/v0.1.0-rc.1)
  by digest. It needs no registry login.
- Point two dedicated DNS names at Traefik. Use its Docker provider with
  support for per-router access log and tracing controls. Have HTTPS
  certificates in place or specify an existing certificate resolver.
  Check that upstream proxies and observability tools omit OAuth queries,
  headers and bodies.
- Identify two different Docker bridge networks. Traefik must be able to
  reach the proxies on one. The other must reach Mailcow IMAPS on 993
  and HTTPS on 443 **without granting implicit SMTP relay access**.
  Check this before attaching a new service. The installer cannot verify
  your mail server’s relay policy. It does not modify Mailcow or Traefik.
- Arrange access to register an OAuth client in Mailcow and obtain a
  dedicated IMAP app password for the mailbox. Use a trusted terminal,
  host and browser. Anyone with Docker access can read the installed secrets.

## Start setup

For a remote server, forward the local setup port when opening your SSH
session. Use the same port at both ends.

```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 operator@server.example.org
```

On the Docker host, run this from the repository root. Replace the two
names and networks. Choose a new directory under a trusted existing
parent that you can write to.

```sh
python3 -I -B Scripts/install \
  --directory "$HOME/ponsonby" --project ponsonby \
  --mcp mcp.example.org --issuer login.example.org \
  --proxy-network traefik-apps --mail-network mail-client
```

The example uses the private aliases `dovecot-mailcow` and `nginx-mailcow`
and the `websecure` Traefik entry point. Use `--imaps`, `--https`,
`--entrypoint` or `--resolver` to match your network. Use `--help` for
all system options. No mailbox settings go on the command line.

1. Open [the setup page](http://127.0.0.1:8766/) in your local browser.
   Type the code from the terminal into the page. Keep the terminal open.
   You have 15 minutes from launch to complete the form and provider checks.
   Keep the page private. Do not publish this port through a reverse proxy.
2. Register an OAuth client in Mailcow with the exact redirect URI on the
   page, such as `https://login.example.org/callback`. Enter the public
   Mailcow certificate name, client ID and client secret on the setup page.
3. Enter the lowercase mailbox login and its IMAP app password. Choose
   what the holder may approve. Both inbox options start off. Listing
   includes sender, subject, receipt time, read state and references.
   Reading includes text derived from HTML. Opening a message requires a
   reference, so usually enable listing if you want to read messages.
4. Save the **second** client ID and secret for your assistant in a
   password manager. Check the callback address supplied by your assistant.
   Keep the default for the standard ChatGPT callback. Other clients
   need an exact HTTPS callback with a path and no query or fragment.
5. Choose **Verify and start Ponsonby**. The launcher first checks
   Mailcow HTTPS trust and the IMAP login using temporary storage. It
   saves the enrollment and starts the reader and two public proxies
   only after verification. Keep the generated Compose file and volumes.

## Connect and check

Add the MCP URL, such as `https://mcp.example.org/mcp`, in your assistant.
Choose OAuth and enter the assistant client ID and secret you saved.
Complete the Mailcow sign-in as the enrolled mailbox holder. Review
**Allow access**. Connecting for the first time tests the public routes
and the upstream OAuth client registration. Healthy containers alone
cannot establish that either works.

If you enabled listing, try asking the assistant to list the newest
message in a dedicated test inbox. Its model provider can receive the
returned fields. On the host, check the services and saved ceiling with

```sh
cd "$HOME/ponsonby"
docker compose ps
docker compose run --rm --no-deps owner doctor-local
```

## Trust and recovery

The one-time code authorizes setup of this installation by its Docker
operator. It confers no Mailcow administrator role. The separate holder
sign-in and consent are required before the assistant can read mail.
The temporary page binds only to IPv4 loopback. It stops accepting input
after setup, expiry or five rejected codes. An activation started before
expiry can finish. Use one tab and the latest form. Submit
credentials only through that page. Copy the assistant secret before
starting, since the wizard will not display it after activation.

The launcher refuses an existing directory, project containers or project
volumes. It uses the pinned image for isolated initialization and the
four running services. Containers never receive the Docker socket. The
reader has no Docker network. A separate relay forwards the two Mailcow
connections. Secret files live in private Docker volumes. Protect those
volumes, the host, swap and backups as you protect the mailbox.

A failed provider check lets you correct the form within the session.
If the browser disconnects, check the installer terminal for the outcome.
After three failed checks, expiry, interruption or a startup failure,
inspect the project with `docker compose ps --all` if the directory exists.
Preserve any existing state. A partial activation may have running services.
The installer never deletes volumes or reopens a completed enrollment.
Resolve routing or service problems before starting a second project.
Keep the setup code, credentials, OAuth URLs and logs out of support reports.
The older private-image upgrade launcher does not support this public layout.

## Reproduce the checks

Use the [workspace build](../../README.md#build-and-test) first. From the
repository root on an isolated Linux AMD64 test host, run

```sh
python3 -I -B tests/check_setup_browser.py
python3 -I -B tests/check_enrollment.py "$PWD/rust/target/release/ponsonby-stage"
python3 -I -B tests/check_first_stack.py --docker
```

The browser suite uses loopback requests with a simulated backend. The
native test invokes the Rust owner commands on disposable state. The
Docker test uses the published image and fictional data on isolated
networks. It checks that an unreachable mail server leaves the persistent
volumes empty. A separate startup check installs a fictional enrollment
and runs the local doctor without a live Mailcow account or public ingress.
