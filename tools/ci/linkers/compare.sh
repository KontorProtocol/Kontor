#!/usr/bin/env bash
set -euo pipefail

base=${1:?absolute path to downloaded artifacts}
results="$base/comparison"
mkdir -p "$results"
reference=
for phase in cold warm; do
    for variant in control lld; do
        cell="$variant-$phase"
        dir="$results/$cell"
        mkdir -p "$dir"
        for job in x64-control arm-"$variant" mac-"$variant"; do
            tar -xf "$base/bench-$job/$phase/reports.tar" -C "$dir"
        done
        tools/kontor compare-node --directory "$dir" --profiles release \
            --output "$results/$cell.json" --upstream-status success
        digest=$(jq -er '.observations_sha256 | select(length == 64)' "$results/$cell.json")
        if [[ -z $reference ]]; then reference=$digest; fi
        if [[ $digest != "$reference" ]]; then
            echo "Execution observations changed for $cell" >&2
            exit 1
        fi
    done
done
