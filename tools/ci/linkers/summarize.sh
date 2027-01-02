#!/usr/bin/env bash
set -euo pipefail

base=${1:?absolute path to samples}
name=${2:?platform and variant}
echo '| Sample | Wall (s) | Rust links | Sum of link times (s) | Largest link RSS (MiB) | Node backend |'
echo '|---|---:|---:|---:|---:|---|'
for phase in cold warm; do
    dir="$base/$phase"
    backend=n/a
    if [[ $name != repro-* ]]; then
        test -s "$dir/links"
        record=$(grep '/managed-node/node/linker-record.json$' "$dir/files")
        backend=$(tar -xOf "$dir/reports.tar" "$record" | jq -er .backend.path)
        case "$name/${backend##*/}" in
            mac-control/ld|arm-control/*ld.bfd|x64-control/ld.lld|*-lld/rust-lld) ;;
            *) echo "Unexpected backend for $name: $backend" >&2; exit 1 ;;
        esac
        backend=${backend##*/}
    fi
    awk -v name="$name $phase" -v wall="$(cat "$dir/seconds")" -v backend="$backend" '
        {sum += $1; if ($2 > peak) peak = $2}
        END {printf "| %s | %s | %d | %.2f | %.1f | %s |\n", name,wall,NR,sum,peak/1024,backend}
    ' "$dir/links"
done
