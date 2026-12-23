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

The [image workflow](../../.github/workflows/image.yml) runs the same command
on GitHub-hosted Linux. It does not need a registry login or a live server.

## Limits

This is a build preview. Starting the image by itself will not enroll a
mailbox or create a new installation. The existing upgrade launcher and
Compose layouts expect an enrolled installation and a verified digest from
the private package. A local image ID is not a registry manifest digest.
