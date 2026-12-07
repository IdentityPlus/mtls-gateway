#!/bin/sh
# Builds the gateway as a static binary (pure Go, no C library: it runs on any Linux distribution
# and version) into bin/<architecture>/linux/mtls-gw.
#
# The gateway is Linux only (it runs openresty and certbot). Cross-compile with GOARCH:
#   sh build.sh                    ->  bin/x86_64/linux/mtls-gw (on an x86_64 machine)
#   GOARCH=arm64 sh build.sh       ->  bin/arm64/linux/mtls-gw
#   GOARCH=arm   sh build.sh       ->  bin/arm32/linux/mtls-gw
set -e
cd "$(dirname "$0")"

export GOOS=linux
export CGO_ENABLED=0

# folder names: the usual names where Go's differ
case "$(go env GOARCH)" in
    amd64) arch="x86_64" ;;
    386)   arch="x86" ;;
    arm)   arch="arm32" ;;   # Go's "arm" is 32-bit ARM; 64-bit is arm64
    *)     arch="$(go env GOARCH)" ;;
esac

target="bin/$arch/linux"
mkdir -p "$target"
go build -C src -trimpath -ldflags="-s -w" -o "../$target/mtls-gw" .
echo "built $target/mtls-gw"
