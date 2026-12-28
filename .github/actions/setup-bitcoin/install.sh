#!/usr/bin/env bash
set -euo pipefail

version=v31.1
platform="$RUNNER_OS-$RUNNER_ARCH"
case "$platform" in
  Linux-ARM64) digest=d598ec665f0e0accb16038c434530c0aa05c736e564952efb8214df27d291a19 ;;
  Linux-X64)   digest=4a70892dd156cf222e65303c0ea2872fa04ef967077e4c454913f25c475e8b49 ;;
  macOS-ARM64) digest=589422b7f2d73c3f23a51082dfaa26aaa862e0ae3439c94c66472c7880d9d1c4 ;;
  *) echo "Unsupported Bitcoin runner $platform" >&2; exit 1 ;;
esac

dir=$(mktemp -d "$RUNNER_TEMP/bitcoin.XXXXXXXX")
cd "$dir"
curl --fail --silent --show-error --location --retry 3 --output bitcoin.zip \
  "https://github.com/KontorProtocol/Kontor/releases/download/bitcoin-$version/bitcoin-$platform.zip"
printf '%s  bitcoin.zip\n' "$digest" | shasum -a 256 --check
unzip -q bitcoin.zip bitcoind bitcoin-cli -d bin
chmod +x bin/bitcoind bin/bitcoin-cli
bin/bitcoind --version
echo "$dir/bin" >> "$GITHUB_PATH"
