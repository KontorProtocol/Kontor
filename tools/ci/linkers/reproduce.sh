#!/usr/bin/env bash
set -euo pipefail

variant=${1:?}
base=${2:?}
image=$(jq -er .image tools/build.json)
driver=/build/.build-cache/probe
mkdir -p .build-cache/cargo "$base/results"
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/build" -w /build \
    "$image" bash tools/ci/linkers/prepare.sh "$variant" "$driver"
# The pinned container mounts this Cargo home on every invocation. Only
# native build scripts and proc macros should see this driver.
printf '[target.aarch64-unknown-linux-gnu]\nlinker = "%s/cc"\n' "$driver" \
    > .build-cache/cargo/config.toml
for phase in cold warm; do
    sample="$base/results/$phase"
    mkdir -p "$sample"
    : > .build-cache/probe/links
    start=$(date +%s)
    tools/kontor build --check --runtime docker
    echo $(( $(date +%s) - start )) > "$sample/seconds"
    cp .build-cache/probe/links "$sample/links"
done
test -s "$base/results/cold/links"
