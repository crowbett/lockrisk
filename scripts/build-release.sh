#!/usr/bin/env bash
# Build release binaries and checksums into dist/. Usage: scripts/build-release.sh v0.1.0
set -euo pipefail
version=${1:?usage: build-release.sh VERSION}
cd "$(dirname "$0")/.."
rm -rf dist && mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*} arch=${target#*/}
  out="dist/lockrisk_${os}_${arch}"
  [ "$os" = windows ] && out="$out.exe"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$out" ./cmd/lockrisk
done
cd dist
if command -v sha256sum >/dev/null; then sha256sum lockrisk_* > checksums.txt; else shasum -a 256 lockrisk_* > checksums.txt; fi
cat checksums.txt
