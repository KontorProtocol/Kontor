#!/usr/bin/env bash
set -euo pipefail

variant=${1:?}
base=${2:?absolute output path}
host=$(rustc -vV | sed -n 's/^host: //p')
driver="$base/driver"
out="$base/build"
mkdir -p "$base/results"
bash tools/ci/linkers/prepare.sh "$variant" "$driver"
key=$(echo "$host" | tr '[:lower:]-' '[:upper:]_')
export "CARGO_TARGET_${key}_LINKER=$driver/cc"
args=()
if [[ $host = *linux* ]]; then args+=(--offline); fi

for phase in cold warm; do
    # A completely fresh Cargo hit would measure no final link. A timestamp
    # change recompiles the bin while keeping every inventoried byte intact.
    if [[ $phase = warm ]]; then touch core/indexer/src/main.rs; fi
    sample="$base/results/$phase"
    mkdir -p "$sample"
    : > "$driver/links"
    start=$(date +%s)
    tools/kontor qualify-node --output "$out" --profile release ${args[@]+"${args[@]}"}
    echo $(( $(date +%s) - start )) > "$sample/seconds"
    cp "$driver/links" "$sample/links"
    cd "$out"
    # Preserve cold evidence before the warm build overwrites the reports.
    find "$host/release" -name target -prune -o -type f \
        \( -name '*.json' -o -name '*.log' -o -name '*.rs' \) -print > "$sample/files"
    tar -cf "$sample/reports.tar" -T "$sample/files"
    cd - >/dev/null
done
