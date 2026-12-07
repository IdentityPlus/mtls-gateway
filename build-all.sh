#!/bin/sh
# Builds the gateway for every supported Linux architecture, with checksums in bin/SHA256SUMS.
set -e
cd "$(dirname "$0")"

for arch in amd64 arm64 arm; do
    GOARCH=$arch sh build.sh
done

(cd bin && find . -name mtls-gw -path "*/linux/*" | sort | xargs sha256sum > SHA256SUMS)
echo "checksums in bin/SHA256SUMS"
