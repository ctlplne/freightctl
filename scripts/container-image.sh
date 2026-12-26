#!/bin/sh
# Build the freightctl container image locally from the reproducible release
# binary. It never pushes, tags only what you name, and leaves nothing behind
# but the image.
#
#   sh scripts/container-image.sh <arch: amd64|arm64> <tag>
#
# The binary is cross-compiled with exactly the release flags (see
# scripts/qualify-repro-builds.py), then wrapped by deploy/container/
# Containerfile on its pinned distroless base.
set -eu
cd "$(dirname "$0")/.."
[ "$#" -eq 2 ] || { echo "usage: sh scripts/container-image.sh <amd64|arm64> <tag>" >&2; exit 2; }
arch=$1
tag=$2
case "$arch" in amd64|arm64) ;; *) echo "arch must be amd64 or arm64" >&2; exit 2 ;; esac
case "$tag" in *[!A-Za-z0-9._:/-]*|'') echo "unsafe tag" >&2; exit 2 ;; esac
rm -rf .cache/container-context
mkdir -p .cache/container-context/state/.private
# The image keeps these two modes whatever umask you build under.
chmod 755 .cache/container-context/state
chmod 700 .cache/container-context/state/.private
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 sh scripts/go.sh build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= \
  -o ".cache/container-context/freightctl-linux-$arch" ./cmd/freightctl
cp deploy/container/Containerfile LICENSE THIRD_PARTY_NOTICES.txt .cache/container-context/
docker build --quiet --platform "linux/$arch" --build-arg "TARGETARCH=$arch" -f .cache/container-context/Containerfile -t "$tag" .cache/container-context
rm -rf .cache/container-context
