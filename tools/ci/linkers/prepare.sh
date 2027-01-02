#!/usr/bin/env bash
set -euo pipefail

variant=${1:?control or lld}
dir=${2:?absolute path within benchmark job}
host=$(rustc -vV | sed -n 's/^host: //p')
bin="$(rustc --print sysroot)/lib/rustlib/$host/bin"
mkdir -p "$dir"
flags=()
case "$variant/$host" in
    control/*) ;;
    lld/aarch64-unknown-linux-gnu)
        # GCC uses the same search prefix for -print-prog-name=ld and the
        # actual link, so the existing node provenance records rust-lld.
        ln -s "$bin/rust-lld" "$dir/ld"
        flags+=("-DOPTION=\"-B$dir/\"")
        ;;
    lld/aarch64-apple-darwin)
        ln -s "$bin/rust-lld" "$dir/ld64.lld"
        flags+=("-DOPTION=\"-fuse-ld=$dir/ld64.lld\"")
        ;;
    *) echo "unsupported benchmark: $variant/$host" >&2; exit 1 ;;
esac
cc -O2 -Wall -Wextra -Werror "-DLOG_PATH=\"$dir/links\"" \
    ${flags[@]+"${flags[@]}"} "$(dirname "$0")/driver.c" -o "$dir/cc"
printf 'int main(void) { return 0; }\n' | "$dir/cc" -x c - -o "$dir/probe"
"$dir/probe"
: > "$dir/links"
