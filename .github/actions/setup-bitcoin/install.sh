#!/usr/bin/env bash
set -euo pipefail

version=v32.1
platform="$RUNNER_OS-$RUNNER_ARCH"
case "$platform" in
  Linux-ARM64) digest=b1f71c48a325914f1322ba9465501f8a998b4b84c14e7f97cc6d48f245aac48c ;;
  Linux-X64)   digest=35ea47952814a48235759fa46727ec48d8b922a54de51580e4da7dab589f9db8 ;;
  macOS-ARM64) digest=b3aefb2919e55205be9631e9360eea1c2dbd132c290e8dd739db6c0fd267f809 ;;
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
