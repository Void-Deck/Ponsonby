# Rehearse the rc.1 to rc.3 upgrade and rollback

The [upgrade workflow](../../.github/workflows/upgrade.yml) pins both
released images and the rc.3 checkout that supplies the fixtures. Run
locally on Ubuntu 24.04 AMD64 with Python 3.12, OpenSSL, and a non-root
account with identity-mapped Docker access at `/var/run/docker.sock`.
Use a separate clean public rc.3 checkout for `--public-source`.

Run from the repository root that contains this harness.

```sh
public_source=/path/to/public-rc3-checkout
previous_ref=ghcr.io/void-deck/ponsonby-server@sha256:86c0bdd2af11a3755fb1672fb881948e34bb328a21124f23250e92e41b1cd949
candidate_ref=ghcr.io/void-deck/ponsonby-server@sha256:9d4217aa0527396a2753504859aed7eaea51af7c2372c5847dffcc5c65ae6eeb
test "$(git -C "$public_source" rev-parse HEAD)" = 98b09625b79a7421c63dde481b01d49f37a7413c
docker pull --platform linux/amd64 "$previous_ref"
docker pull --platform linux/amd64 "$candidate_ref"
python3 -I -B tests/installed_upgrade/rehearse.py \
  --public-source "$public_source" \
  --previous "$(docker image inspect --format '{{.Id}}' "$previous_ref")" \
  --previous-ref "$previous_ref" --previous-revision d663179c98643007a9a7bf773c8454d4fc96f2b7 \
  --candidate "$(docker image inspect --format '{{.Id}}' "$candidate_ref")" \
  --candidate-ref "$candidate_ref" --candidate-revision 98b09625b79a7421c63dde481b01d49f37a7413c
```

The harness verifies each local image ID, registry digest, platform and
source revision label. The containers have no network or published ports.
The harness serves synthetic Mailcow HTTPS and IMAP through Unix sockets.
All generated state is temporary. Use `--scratch-root` to select a short
path if the default `/tmp` is unsuitable.

The rc.1 image issues an OAuth session before the harness stops the
reader and backs up the complete sessions directory. The same bearer
and message reference work on rc.3 before and after multi-mailbox
activation, then on rc.1 after restoring the complete backup. The
original refresh token issues a successor that can read the same
reference after activation and again after rollback. The test checks
the grant revision and permissions throughout. The second mailbox is
refused before activation. After activation it can list its own inbox
and can read its earlier message reference only after granting body
access. Both mailboxes are denied access to each other's references.
Both sessions for the second mailbox are rejected after rollback.

For supplementary native evidence, use `--native` and pass the absolute
paths of the compiled stage executables as `--previous` and `--candidate`.
Keep `--public-source` on the same rc.3 checkout. Native mode exercises
the same protocol and storage assertions without testing the containers.
