# Ponsonby application image

The [installed target](reader.Dockerfile) packages the Rust reader, the
Mailcow relay, the HTTP proxies and the owner commands in one Linux AMD64
image. The [Compose layout](compose.direct.yaml) assigns each service its
own command, user, mounts and network access.

[Event delivery](../../deploy/notifications.md) adds an optional fifth
service to a direct deployment. It uses the reader image, a dedicated
outbound network and a private socket. Keep the configured service on
the same image as the reader when upgrading. The legacy private launcher
does not manage this additional service.

[`Scripts/package-direct-installer`](../../Scripts/package-direct-installer)
still builds the legacy launcher. Both installers use the same
[public HTTPS checks](../../deploy/public_route.py) and
[address override parser](../../deploy/mcp_address_override.py). The legacy
launcher bundles its own Docker project checks and recovery code.

## Check custom commands before upgrading

The image built from this checkout rejects two private commands. Check
custom entrypoints, scheduled jobs and upgrade scripts for either one.

- Replace `ponsonby-stage serve` with the installed reader in the
  [Compose layout](compose.direct.yaml). Its `serve-installed` command
  requires an enrolled installation and a CA bundle. The reader creates
  the MCP and sign-in sockets at the supplied paths. The Mailcow link
  directory must already contain the relay's `imaps.sock` and `https.sock`.
  A settings file alone is insufficient.
- `ponsonby-stage verify-installed` has no standalone replacement.
  Use the [installer upgrade checks](../../README.md#upgrade-an-existing-installation)
  for upgrades. If a script needs a separate enrollment check, keep the
  current image until you have replaced that check.

Both commands exit with status 1, write nothing to standard output and
report `Invalid private service arguments.` on standard error. Installed
startup and calendar enrollment checks remain in place.

## Build and check the image

Use a clean checkout on Linux x86-64 with Python 3.11+, Git, Bash, Docker Engine with
Buildx, jq, GNU diffutils and GNU coreutils. From the repository root, run

```sh
bash Scripts/build-image
```

The script checks the Docker server and selected Buildx builder before
building. Both must support Linux AMD64. Even a local build uses jq for
metadata and cmp for the proxy receipt. The staged image jobs require
Skopeo for export and OpenSSL for their test certificates.

The installer jobs check the Go toolchain in
`setup/`, its Linux AMD64 target, OpenSSL and the checksum tool before
packaging. The versioned installer job also checks the GitHub CLI, Skopeo
and HTTPS support in curl. Each job checks Python before first use.

The [build script](../../Scripts/build-image) sends the required files from
the current Git commit to Docker. Uncommitted changes are excluded. The build
downloads pinned base images and locked dependencies, then compiles offline.
The resulting local tag is `ponsonby:git-<full commit SHA>`.

The [image check](../../tests/check_image.sh) verifies image metadata, the
binaries, trust roots and license files. It runs with a read-only filesystem,
no external network and no mailbox data. An unenrolled server must refuse to
start. The proxy must listen and stop cleanly on a termination signal.
The [retired command check](../../tests/check_retired_commands.py) runs
both forms of `serve` and `verify-installed` against the same image ID.
It checks the exit status, exact output and unchanged temporary files
and socket paths. To repeat it against a native release build, run
`python3 -I -B tests/check_retired_commands.py --binary rust/target/release/ponsonby-stage`.

The [source workflow](../../.github/workflows/verify.yml) builds the installed
candidate once on GitHub-hosted Linux. Building and testing need no registry
login or live mailbox. The installation, runtime and packaging jobs load that
same image and verify its Docker image ID and source revision before use.

Jobs use artifacts from their own workflow run. They expire after one day.
If a partial rerun needs an expired artifact, rerun the full workflow. The
[publisher](../../.github/workflows/publish-image.yml) always builds from
a fresh checkout. The [release workflow](../../.github/workflows/image.yml)
passes only a version name.

## Check the direct Compose layout

The **Verify Rust** job runs the direct Compose contract with the official
standalone Docker Compose 5.8.1 executable. The contract renders the base
recipe, calendar overlay and private address override, then checks that
omitting each required input fails. This check uses fictional settings
and needs no Docker daemon.

On Linux x86-64, install curl and GNU coreutils and
[fetch the locked Rust dependencies](../../README.md#build-and-test).
Run this block from the repository root with Bash. The download helper
checks the pinned SHA-256 before making Compose executable.

```bash
(
    set -e
    scratch="$(mktemp -d)"
    trap 'rm -rf -- "$scratch"' EXIT
    bash Scripts/download-test-compose "$scratch/compose"
    export PONSONBY_COMPOSE="$scratch/compose/docker-compose"
    cd rust
    cargo test --frozen --release --all-features -p ponsonby-mcp --test direct_package \
        direct_package_preserves_installed_state_and_route_boundaries -- --exact --ignored
)
```

Expect one passing test with that name. An absent or unusable
`PONSONBY_COMPOSE` fails the selected test. The regular workspace test
command skips it so the workspace can run without Compose.

The [packaging job](../../.github/workflows/verify.yml) also checks the
rendered direct service roles against the smoke-tested image. For a local
check, [build the image](#build-and-check-the-image) from a clean checkout
and run this block from the repository root.

```bash
(
    set -e
    scratch="$(mktemp -d)"
    trap 'rm -rf -- "$scratch"' EXIT
    bash Scripts/download-test-compose "$scratch/compose"
    image_id="$(docker image inspect --format '{{.Id}}' "ponsonby:git-$(git rev-parse HEAD)")"
    PONSONBY_COMPOSE="$scratch/compose/docker-compose" \
        python3 -I -B tests/check_direct_image.py "$image_id"
)
```

The [standalone proxy recipe](socket-proxy.Dockerfile) assembles separate
images from staged Linux AMD64 binaries. The published application image
and direct Compose services use the installed target of
[`reader.Dockerfile`](reader.Dockerfile). The standalone recipe remains
available while external use is unresolved. Its dedicated CLI test checks
the declared commands. CI builds and runs the proxy from the installed
application image.

## Installed runtime

The installed Linux AMD64 image uses Debian 13 (Trixie) slim. We selected
it in [#153](https://github.com/Void-Deck/Ponsonby/issues/153) for its
longer support window after checking installation, upgrade and rollback
from v0.3.2. The [Dockerfile](reader.Dockerfile) pins the AMD64 manifest.
The Rust build stage and the standalone proxy image still use Bookworm.

[Development builds](../../.github/workflows/publish-image.yml) use the
installed runtime after verification on main. A release and a deployment
are separate decisions. Existing installations keep their pinned image
until the operator upgrades them.

### Compare the installed runtimes

The [Linux qualification job](../../.github/workflows/verify.yml) compares
the shared Debian 13 candidate with a separate control image. The control
replaces only the runtime base with the Debian 12 pin from v0.3.2.
Both builds use the current Rust toolchain, application
source, dependency locks and packaging steps. The staged manifest digest
identifies the local export. Neither build publishes an image.

To [compare two local builds](../../tests/compare_runtimes.sh), pass their
full Docker image IDs in release order.

```sh
bash tests/compare_runtimes.sh "$bookworm_id" "$trixie_id"
```

The check compares the three executables and trust bundle byte for byte.
It reports native libraries and hashes the sorted installed package names
and versions. Each inventory line has a package name, a tab, the binary
version and a newline. Use the C locale for sorting.

The [SSH rehearsal](../../tests/ssh_install/rehearse.py) uses the published
v0.3.2 server and matching installer source for the starting installation.
Both images receive the same temporary test CA. The rehearsal upgrades
the event-enabled installation, restores the encrypted backup while stopped
and starts the original image again. Run it only on the disposable hosted
runner described in the workflow. The service checks cover health and
the event trial lifecycle. The separate notification journeys use local
peers. These checks do not establish delivery to an external webhook.

## Limits

Use the [first-time setup guide](../../deploy/first_install/README.md) to
build the server image from this checkout and prepare a new installation.
The launcher renders a direct HTTPS Compose project for Traefik. Each
mailbox holder signs in through Mailcow and chooses access to their own
mailbox during OAuth consent. The published v0.1.0-rc.1 image predates this setup.

For an unchanged wizard installation, [use the new version's installer](../../setup/README.md#upgrade-a-wizard-installation).
For a generated direct project, [check whether setup can upgrade it](../../setup/README.md#upgrade-an-existing-direct-installation).
The older private launcher expects a digest from the private package. A local image ID is not a registry manifest digest.

## Check a separately stored installation key

For a stopped direct Compose installation, the `verify-installation-key`
owner command checks whether a separately stored copy of the existing key
can authenticate the installation's grant and sign-in stores. The check
verifies compatibility and leaves startup, storage and backups as they
were. Use a verified owner image that includes the command.

Keep the copy outside the installation and its backups. The file must
contain the exact 32 raw bytes of the existing `grant.key`. A new key
cannot authenticate the existing installation. In the owner container the file
must be a regular file with one link, owned by the owner UID (62070 in the
standard Compose layout) and mode 0400 or 0600. Keep the host copy private and
mount it read-only. Use an absolute path with no symlinks in the container,
outside `/var/lib/ponsonby`. The check rejects a second mount of the same
managed file by comparing file identities. It cannot establish where the
host keeps separate copies or who controls that storage.

Save the following temporary Compose overlay as `key-check.compose.yaml`.
`PONSONBY_KEY_CHECK_FILE` is the absolute path to the copy on the Docker
host. Keep key contents out of environment variables and command arguments.

```yaml
services:
  owner:
    volumes:
      - type: bind
        source: ${PONSONBY_KEY_CHECK_FILE:?Set the path to the key copy}
        target: /run/secrets/ponsonby-installation-key
        read_only: true
        bind:
          create_host_path: false
```

Stop the installation with its usual Compose options. Use the same project
name, project files and environment options for the check. Add the overlay
last. For an installation with one `compose.yaml` file, run

```sh
docker compose -f compose.yaml -f key-check.compose.yaml run --rm --no-deps owner \
  verify-installation-key /run/secrets/ponsonby-installation-key
```

Success prints `{"status":"installation-key-verified"}`. A missing,
unreadable, malformed or incorrect copy causes refusal. The check uses
only the supplied file. Remove the temporary overlay from the Compose
command when restarting with the original configuration. Keep the
managed key and its backup for recovery. Host and Docker administrators
can still access keys that a running container can read.

## Adopt an external key for an existing installation

Use the same data volumes, project name and domain names throughout.
Use an image that includes both storage-switch commands. Stop all project
services cleanly, including event delivery if installed, and keep them
stopped until the offline checks pass. Save the previous Compose files,
image pin and a verified stopped backup. Keep previous backups containing
a managed key in private recovery storage separate from project backups.

Make a distinct, privately held copy of the exact current key. On a standard
direct Compose installation you can use the following offline transfer.
Set `KEY_VOLUME` to the verified name of the original key volume and
`PIN` to the verified image reference used for the switch. Confirm the
volume already exists before running the copy. Use a dedicated destination
outside all project and backup directories. Leave the original volume in place.

```sh
set -eu
key_dir=/srv/ponsonby-secrets
docker volume inspect "$KEY_VOLUME" >/dev/null
sudo mkdir -m 0700 "$key_dir"
sudo chown 62070:62070 "$key_dir"
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --log-driver none --user 62070:62070 \
  --mount "type=volume,source=$KEY_VOLUME,target=/source,readonly,volume-nocopy" \
  --mount "type=bind,source=$key_dir,target=/destination" \
  --entrypoint /bin/sh "$PIN" -ec '
    set -C
    umask 077
    test "$(wc -c </source/grant.key)" -eq 32
    test ! -e /destination/grant.key
    test ! -L /destination/grant.key
    cat /source/grant.key >/destination/grant.key
    chmod 0400 /destination/grant.key'
sudo chown root:root "$key_dir"
sudo chmod 0711 "$key_dir"
export PONSONBY_KEY_CHECK_FILE="$key_dir/grant.key"
```

Stop on any error. The copy command writes directly to the destination
and leaves a partial destination private if interrupted. Check and verify
the result before proceeding. Never send either file to an agent.

1. Run the [offline verification](#check-a-separately-stored-installation-key)
   with `key-check.compose.yaml`. Require
   `{"status":"installation-key-verified"}` and exit zero.
2. Add a temporary `key-switch.compose.yaml` overlay. It gives only the
   offline owner container write access to the existing config volume.
   If your project uses a different volume alias, use that alias in
   place of `config`.

   ```yaml
   services:
     owner:
       volumes:
         - type: volume
           source: config
           target: /var/lib/ponsonby/config
           read_only: false
           volume:
             nocopy: true
   ```

   ```sh
   docker compose -f compose.yaml -f key-check.compose.yaml -f key-switch.compose.yaml \
     run --rm --no-deps owner adopt-installation-key
   ```

   Require `{"status":"installation-key-adopted"}` and exit zero. This
   changes only which source the enrollment uses. Mailbox permissions,
   sessions, pending grant changes, drafts and alert registrations stay in
   place. Both adoption and rollback preserve the existing `config.json`
   permissions (`0400` or `0600`). If the command is interrupted, keep the
   installation stopped and verify access with the external mount before
   continuing.
3. In the active Compose files, replace the `/var/lib/ponsonby/key`
   volume mount in **both** `ponsonby` and `owner` with the read-only bind
   at `/run/secrets/ponsonby-installation-key` from step 1. Set its source
   to the private absolute path and retain `create_host_path: false`.
   Remove the unused `key` volume declaration from the active Compose
   files without removing the Docker volume. Keep the normal config
   mount read-only and stop using the temporary overlays. Run
   `docker compose run --rm --no-deps owner verify-upgrade` with the
   saved active configuration. Require exit zero and the usual verified
   receipt before running `docker compose up -d --wait`. Check both
   existing mailbox connections and any configured event delivery.

### Upgrade an installation that already uses an external key

Use the same project, Compose files, environment and overrides throughout.
Change the application image separately from switching key storage. If
you are starting on v0.2.1, upgrade to a version with the external key
commands while still using the managed key. Verify that version first,
then [adopt the original key](#adopt-an-external-key-for-an-existing-installation).

1. Pull the new Linux AMD64 image by its verified digest. Keep the old
   image available. Record the original image, project and volume names,
   mailbox permissions and active notifications. Keep these records private.
2. Block new connections. Stop the services cleanly. Check for a forced
   shutdown or unfinished calendar operations before proceeding. Keep
   the volumes in place. [Back up the stopped project](#recover-an-external-key-installation)
   and check the backup contents against the active Compose configuration.
   A retired key volume may still have the project label. Enumerate the
   active durable volumes explicitly. Exclude bind mounts, transient
   sockets and every copy of the installation key.
3. Update the image for every service, including the owner command and
   event delivery if enabled. Keep the external key path and read-only
   mounts unchanged. Before starting, run the following commands.

   ```sh
   docker compose run --rm --no-deps owner verify-upgrade
   docker compose run --rm --no-deps owner inbox-access --status
   docker compose run --rm --no-deps owner doctor-local
   ```

4. Require successful checks and the original permissions. Run
   `docker compose up -d --wait`. Check both existing connections before
   reconnecting. Reopen a saved draft with its holder and compare
   `get_notification_status` with the previous registrations.
   Repeat the checks after recreating the services. If a tool change
   requires new consent, review the change with the holder.
5. If a check fails, keep the application offline. Before reverting the
   image, account for any storage migrations, revocations and pending
   deliveries. Keep the original draft ledger files in place. A copy has
   a different file identity. Rolling back a key source is a separate
   operation from reverting an image or restoring saved state.

### Recover an external key installation

Back up the stopped project's Compose settings and durable volumes
without the external key or any retired managed key volume. Keep the
key and its verified recovery copy separately. Use the manual upgrade
and recovery procedures for this layout. Guided upgrades refuse custom key mounts.

When the key is missing, unreadable, malformed or does not authenticate
the existing stores, the reader refuses to start. Put the exact original
bytes back at the configured source. Keep the project offline until
`owner verify-upgrade` succeeds. Recreate the reader container after
restoring or replacing the host file. A running file bind can hold the
original inode after a host-side rename. Keep the source path protected
against writes and symlinks. Host and Docker administrators can still
read the mounted file and a privileged host can access process memory.

To roll back an adoption, keep the services stopped and restore the
original Compose mounts with the original managed key volume. Keep the
new image temporarily. Use the config overlay without the key-check overlay.

```sh
docker compose -f compose.yaml -f key-switch.compose.yaml \
  run --rm --no-deps owner use-managed-installation-key
```

Require `{"status":"installation-key-managed"}` and exit zero. The command
authenticates the retained key before changing the source. Drop the
overlay and run the ordinary offline owner checks before restarting.
A fresh installation with an external key has no managed key to roll
back to. Use the separate recovery copy for it.

## Enable more mailboxes on an rc.1 installation

Use this procedure for an existing direct HTTPS installation with one
enrolled mailbox. The operator must first confirm that every active
Mailcow mailbox may sign in through the existing registration. If that
change is unacceptable, stop before upgrading.

Version 0.3.2 uses one connection flow for every mailbox. The upgrade
retains installation identity, credentials, draft ledgers and task state.
It retires every old session, unused code and pending browser approval.
Each mailbox owner reconnects and approves their own permissions.
A change of image alone does not perform the migration.

### Upgrade and verify

Use the current Compose directory, project name, environment and overrides
for every command below. Stop on any error. Keep credentials and snapshots
private. Skip the first-install wizard.

1. Obtain the new Linux AMD64 image before the maintenance window. Keep
   the installed image available for rollback. Confirm the running image,
   project and volume names. Stop all project services and compare the
   stopped installation with your recorded permissions.

   ```sh
   docker compose stop
   docker compose run --rm --no-deps owner verify-upgrade
   docker compose run --rm --no-deps owner inbox-access --status
   ```

2. Take a consistent private backup of the Compose files, settings and
   all data volumes, including the entire `sessions` volume. Verify the
   backup before proceeding. Keep the original volumes in place. The
   grant anchor checks filesystem identities. Never run `down -v`.
3. Set all application services and the owner profile to the same
   verified image. Check `docker compose --profile owner config --images`
   and confirm the resolved mounts still use the same volumes and paths.
   Keep the networks, proxy addresses, keys and registration unchanged.
   The reader service named `ponsonby` runs the one-time command with its
   normal writable session mount and no Docker network. The diagnostic
   `owner` service keeps its read-only mounts.

   ```sh
   docker compose run --rm --no-deps owner verify-upgrade
   docker compose run --rm --no-deps ponsonby owner-installed /var/lib/ponsonby activate-mailbox-owners
   docker compose run --rm --no-deps owner verify-upgrade
   docker compose run --rm --no-deps owner inbox-access --status
   docker compose run --rm --no-deps owner doctor-local
   ```

4. Require `{"status":"mailbox-owners-active"}`, both verification receipts,
   the unchanged inbox revision and permissions, and a successful doctor.
   Repeating activation preserves connections made since the first activation.
   A failed or interrupted command may have committed before it could
   report success. Keep the services stopped and verify again.
5. Run `docker compose up -d` and `docker compose ps`. Check the anonymous
   MCP challenge and OAuth discovery on the original URLs. Reconnect the original mailbox first. Follow [Connect and check](../../deploy/first_install/README.md#connect-and-check)
   in a separate client connection for each additional mailbox.

### Offline rollback

Before reopening traffic, stop all services, restore the previous Compose
files and image pin, and follow the [same-host recovery procedure](../../setup/README.md#recover-a-stopped-installation).
Keep original draft ledger files in place. Never overwrite a draft ledger
with a copy. Compare the restored file list
and checksums with the offline backup. Keep all other original volumes,
including the grant and anchor files, in place. Verify the previous
`owner verify-upgrade`, permissions and doctor results before restarting.
The older image cannot read the expanded ledger. Once clients have used the
new server, restoring an old session snapshot could revive revoked access
and discard new approvals. Keep the system offline and reconcile those
changes before recovery.

### Rehearse without a real mailbox

To check both published images, use the [rc.1 to rc.3 rehearsal](../../tests/installed_upgrade/README.md).
It signs in a fictional mailbox on rc.1 and tests its access token, refresh
token and message reference after migration and after offline rollback.
It also checks that a second mailbox can connect only after activation
and cannot read the first mailbox's messages. The
[GitHub-hosted workflow](../../.github/workflows/upgrade.yml) pins both
public image digests and runs with read-only repository access.

To check a local build, use the shorter enrollment test below.

Run as a non-root Docker user on Linux AMD64 after building the candidate.
The test initializes fictional storage with the published rc.1 image,
sets nonempty grants, migrates twice and restores the offline backup.
It also checks refusal of invalid inputs. The test containers have no
network access.

```sh
previous=ghcr.io/void-deck/ponsonby-server@sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949
docker pull --platform linux/amd64 "$previous"
candidate="$(docker image inspect --format '{{.Id}}' "ponsonby:git-$(git rev-parse HEAD)")"
python3 -I -B tests/check_migration.py --docker --previous "$previous" --candidate "$candidate"
```

## Development images

After **Rust source** succeeds on an upstream push to `main`, the
[publisher](https://github.com/Void-Deck/Ponsonby/actions/workflows/publish-image.yml)
builds a Linux AMD64 image from that exact commit. It checks that the commit
is still current before login and again before upload. The only new tag is
`ghcr.io/void-deck/ponsonby-server:dev-<full commit SHA>`. There is no
Git tag, GitHub Release, moving `latest` tag or automatic deployment.

## Verify the image digest

For a release, match the Git tag and commit to the
[publishing run](https://github.com/Void-Deck/Ponsonby/actions/workflows/publish-image.yml)
that followed the release. For a development build, use the run for the
corresponding push to `main`.

Choose the successful publishing job for your commit. A skipped job publishes
nothing. Check for the anonymous pull confirmation and copy the complete
`ghcr.io/void-deck/ponsonby-server@sha256:…` line from the summary.
An interrupted upload or failed readback needs investigation even if the tag
exists. Keep your previous image and digest available locally. Set `PIN`
to the copied digest reference before running the commands.

```sh
docker pull --platform linux/amd64 "$PIN"
docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$PIN"
```

Confirm `linux/amd64` and the full expected commit before using that pin.
For a new installation, check out the same commit and follow
[first-time setup](../../deploy/first_install/README.md).

### Upgrade a direct rc.3 installation

For unchanged wizard installations, use [guided or agent upgrades](../../setup/README.md#upgrade-a-wizard-installation).
For a generated direct project, [check compatibility](../../setup/README.md#upgrade-an-existing-direct-installation)
with the v0.3.2 installer. Use the following procedure
for other layouts or when the check cannot verify your installation.

The [upgrade rehearsals](../../tests/installed_upgrade/README.md) cover both
ways to reach rc.3. A server configured for several mailboxes from the start
has a different session layout from a server that enabled additional mailboxes
later. Keep the existing layout in either case.

1. Review [mailbox sign-in and storage](../../deploy/first_install/permissions.md#existing-installations).
   Get explicit operator approval to allow every active Mailcow mailbox
   to sign in before proceeding. All existing clients must reconnect.
   Use the original Compose directory, project name, environment and overrides
   for every command. Keep the networks, registration and volumes. Skip the
   setup wizard, the private-image launcher and the rc.1 activation command.
2. Stop the services. Back up the Compose files, configuration and all
   active durable volumes, including sessions, outboxes, grants, anchors
   and tasks. Include the installation key volume only if Ponsonby still
   manages the key. For an [external key](#recover-an-external-key-installation),
   keep the key and any retired key volume separate from this backup.
   Verify the backup and, if applicable, the separate key copy.
   Keep the rollback image.
   Run these checks before and after changing the pin. Keep the results private.

   ```sh
   docker compose run --rm --no-deps owner verify-upgrade
   docker compose run --rm --no-deps owner inbox-access --status
   docker compose run --rm --no-deps owner inbox-read-state status
   docker compose run --rm --no-deps owner doctor-local
   ```

3. Change only the application image references in the installed project.
   Check `docker compose --profile owner config --images` for the same
   digest on all installed services and the owner profile. Stop on any unexpected
   change to mounts, permissions or identities.
4. With services still stopped, use the confirmed image in the existing
   Compose project. Run the following command only after the operator
   approves server-wide sign-in. It needs write access to sessions only.

   ```sh
   docker compose run --rm --no-deps ponsonby owner-installed /var/lib/ponsonby activate-mailbox-owners
   ```

   Require `{"status":"mailbox-owners-active"}`. If the command fails or
   its reply is lost, keep the stack offline. Confirm the image, volumes
   and backup. Repeat the same command to verify or finish activation.
   If it still fails, keep the installation isolated for offline recovery.
   Never start an older reader on the upgraded database.
5. Repeat the owner checks, then run `docker compose up -d --wait`. Verify
   the anonymous MCP challenge and both OAuth discovery documents.
   Reconnect every mailbox, choose **Check folders and calendars** and
   verify a known draft reference with its owner. Check [alert subscriptions](../../deploy/notifications.md#after-an-upgrade-adds-tools)
   in the intended conversation. Use fictional data to verify isolation.
   For [renewable access](../../deploy/first_install/permissions.md#how-long-a-connection-lasts),
   confirm the challenge and protected resource metadata offer `offline_access`.
   If offered, select **Keep this mailbox connected** on the final
   review for each test mailbox. Check for refresh token issuance with
   the private watch, then repeat a permitted read after ten minutes
   without signing in again. Confirm a rotation occurred.

**Rollback requires the stopped backup.** If you are upgrading from 0.2,
the first [notification save](../../deploy/notifications.md#upgrading-notification-storage-from-02)
converts the store to SQLite. Changing the image back leaves the converted
store unreadable by the older reader. A larger approval can upgrade the
session database beyond what rc.3 can read. Earlier builds can also reject
saved permission suggestions or sessions with an inactivity deadline even
when the database schema version stays the same. Stop the services, isolate
client access and restore matching files and volume contents in place, preserving
ownership and modes. Keep each original `outbox-ledger.sqlite` file. Replacing
it can break access to saved drafts even if the contents match.
See [draft history and file identity](../../setup/README.md#recover-a-stopped-installation).
If the installation uses an external key, follow the
[external key recovery steps](#recover-an-external-key-installation)
to verify the original key separately before restarting.
Restore all active Compose files from the same backup, including any
override and the event file with its matching `.env`. Confirm the old image
on every service with `docker compose --profile owner config --images`.
Verify the baseline
again before reopening access. Reconcile later revocations and approvals first.
Restoring local state cannot undo changes already made in Mailcow.

### What the build tests

Pull requests run read-only checks. The Docker check and the development
publisher each test their own staged image. Both run
[`Scripts/check-image-upgrade`](../../Scripts/check-image-upgrade) with its
local image ID as the only argument. The script extracts the packaged
executables from pinned rc.3 and the candidate. It runs them on the Linux
runner with disposable mail and calendar providers. Separate rehearsals open
a migrated two-mailbox fixture and a fresh server-wide rc.3 enrollment.
Both check that the new tool requires fresh approval on each mailbox.
They check access after review, expand permissions on the candidate and
restore a stopped backup on rc.3. The fresh enrollment also checks that
rc.3 accepts the original credentials and can renew them after restoration.
A separate [inbox rehearsal](../../tests/installed_upgrade/README.md)
starts two mailbox subscriptions on v0.2.1 and interrupts a delivery.
It checks that v0.2.1 retries the pending event after a restart. The
candidate requires fresh approval and registration because the available
tools changed. It must leave the old delivery silent and retry a new
interrupted delivery after a restart. The script pins the old image by
digest and checks its source revision before use.

These tests use disposable directories. They do not exercise a live
Mailcow server or restore production Docker volumes.
The publishing job compares the remote manifest by tag and digest with its
tested export, then pulls by digest without credentials into an empty
directory and compares the downloaded manifest with the original.
The publisher builds and uploads its own image on one runner. It never
uses an image from source verification. Never overwrite a mismatched tag.

## Diagnose a failed publication

The image and installer publishers report the phase, operation and observed
command result on standard error. For example, an installer upload can report
`phase=write operation=asset-upload asset=ponsonby-setup exit=28 cause=timeout outcome=unresolved`.
An exit of zero with a failure means the command completed but its response
failed validation. A signal, launch failure, deadline or output limit can
stop the check before a usable response arrives. The scripts omit raw command
output and report `cause=unknown` when they cannot establish a safe explanation.

If you see `outcome=unresolved`, an upload started and delivery remains
unverified. Inspect the exact tag and digest or both installer assets before
considering another run. A failed command may already have stored the bytes.
The scripts never repeat the write automatically. Stop on a mismatch.
After the required readbacks succeed, a local cleanup or summary failure
still stops the job. It does not mark the verified write as unresolved.

Exercise the publication and recovery paths offline with
`python3 -I -B tests/check_publish_image.py` and
`python3 -I -B tests/check_publish_setup.py` from the repository root.

## Versioned images

To release an approved commit, a maintainer publishes a GitHub Release in
the upstream repository. Use a tag such as `v1.2.3` or `v1.2.3-rc.1` at
the current tip of `main`. A tag push alone does not publish an image.
The release event runs a read-only job. Its run title carries the tag.
The [publishing workflow](../../.github/workflows/publish-image.yml) runs
from the default branch after that job succeeds. For a version tag, it
requires a release run for this repository at the current `main` commit. It checks out that
commit independently, rebuilds and tests the image, then stages its
platform manifest on the same runner. Only the publishing job has
permission to write packages. The registry token is passed only to the
publication step.

The [publisher](../../Scripts/publish-image) verifies the published
GitHub Release, its tag and `main` before login and again before a new
upload. It publishes to `ghcr.io/void-deck/ponsonby-server` under the
exact version tag. It does not move `latest`. It compares the remote
manifest bytes by tag and by digest with the tested export. A matching
tag can be verified again. A different manifest or an uncertain registry
response stops the job. Check the remote version and digest before
retrying. Rebuilding the same source can produce different image bytes.
Only this workflow should write those tags.

### Versioned installer

After the mailbox upgrade rehearsal, manifest checks and anonymous image
pull pass, **Publish the versioned installer** builds the Linux AMD64
installer from the same commit and verified image digest. Only that release
job can write repository contents. Development runs continue to produce
temporary installer downloads.

The [installer publisher](../../Scripts/publish-setup) checks the current
branch, tag, published release and image digest before each upload. It adds
`ponsonby-setup` and `SHA256SUMS` to the published release and verifies both
[public downloads](../../setup/README.md#download-a-release-over-ssh)
without credentials. Keep the release editable until both files are present
and verified. An image may be available before its installer.

If the upload result is uncertain, inspect the release first. While the
approved commit is still current, rerun only the failed installer job.
It reuses existing files only after verifying their exact bytes. Stop on
conflicting files or an incomplete upload record. Never delete or overwrite
an asset to make a retry pass. Announce the release only after verifying both
downloads and the image. Record the image digest and installer checksum.

### First release

Confirm that the new package name belongs to this project and that the
repository can create packages. If the package already exists, check this
repository's read and write access. A new GHCR package starts private by
default. A denied lookup or unrecognized registry response stops publication.
Resolve access with the package owner before retrying. Do not repurpose the
older package used for upgrades.

Check the job summary for the verified digest. Record it in the release
notes with a link to the source commit. Before announcing availability,
obtain separate approval for public visibility on the new package and
verify an anonymous pull by digest.
