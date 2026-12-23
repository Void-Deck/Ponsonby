# Ponsonby application image

The [installed target](reader.Dockerfile) packages the Rust reader, the
Mailcow relay, the HTTP proxies and the owner commands in one Linux AMD64
image. The [Compose layout](compose.direct.yaml) assigns each service its
own command, user, mounts and network access.

## Build and check the image

Use a clean checkout on Linux x86-64 with Git, Bash, Docker Engine with
Buildx, jq and GNU coreutils. From the repository root, run

```sh
bash Scripts/build-image
```

The [build script](../../Scripts/build-image) sends the required files from
the current Git commit to Docker. Uncommitted changes are excluded. The build
downloads pinned base images and locked dependencies, then compiles offline.
The resulting local tag is `ponsonby:git-<full commit SHA>`.

The [image check](../../tests/check_image.sh) verifies image metadata, the
binaries, trust roots and license files. It runs with a read-only filesystem,
no external network and no mailbox data. An unenrolled server must refuse to
start. The proxy must listen and stop cleanly on a termination signal.

The [image workflow](../../.github/workflows/image.yml) runs the build on
GitHub-hosted Linux. Building and testing need no registry login or live mailbox.

## Limits

Use the [first-time setup guide](../../deploy/first_install/README.md) to
build the server image from this checkout and prepare a new installation.
The launcher renders a direct HTTPS Compose project for Traefik. Each
mailbox holder signs in through Mailcow and grants read-only access to
their own inbox. The published v0.1.0-rc.1 image predates this setup.

The existing upgrade launcher expects an enrolled installation and a verified
digest from the private package. A local image ID is not a registry manifest digest.

## Versioned images

Pull requests and pushes to `main` only build and test. They also exercise
the local registry export using Skopeo and run the publisher against
offline command doubles. No image moves between jobs.

To release an approved commit, a maintainer publishes a GitHub Release in
the upstream repository. Use a tag such as `v1.2.3` or `v1.2.3-rc.1` at
the current tip of `main`. A tag push alone does not publish an image.
The release event runs a read-only job. Its run title carries the tag.
The [publishing workflow](../../.github/workflows/publish-image.yml) runs
from the default branch after that job succeeds. It accepts only a release
run for this repository at the current `main` commit. It checks out that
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
