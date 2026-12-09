#!/bin/sh
# Build nylon (and optionally nylon-lb) directly on an x86_64 OpenWrt device.
#
# Requirements:
#   - OpenWrt 25.12.x (x86_64), ~3 GB free disk on the root filesystem
#   - >=2 GB free RAM for cmd/nylon; nylon-lb wants more (use swap or
#     BUILD_LB=0 on small systems)
#   - internet access; CGO is disabled, so no gcc/musl-dev is needed
#
# Usage:
#   BUILD_LB=1 sh openwrt/build-on-device.sh
#   PREFIX=/opt BUILD_LB=0 sh openwrt/build-on-device.sh
#
# Environment overrides: GO_VERSION, REPO_URL, REPO_REF, PREFIX, BUILD_LB
set -eu

GO_VERSION="${GO_VERSION:-1.26.3}"
REPO_URL="${REPO_URL:-https://github.com/RTechSn/nylon.git}"
REPO_REF="${REPO_REF:-openwrt_x86_64}"
PREFIX="${PREFIX:-/opt}"
BUILD_LB="${BUILD_LB:-1}"

GO_TARBALL_URL="https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"

msg() { printf '[nylon-build] %s\n' "$*"; }

# --- fetch helper (busybox wget supports https via ca-bundle) ---------------
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fL "$1" -o "$2"
    else
        wget -O "$2" "$1"
    fi
}

# --- package dependencies ----------------------------------------------------
if command -v opkg >/dev/null 2>&1; then
    msg "installing opkg packages: git, git-http, ca-bundle, kmod-tun"
    opkg update
    # git-http provides git-remote-http(s); the minimal OpenWrt 'git' package
    # does NOT include it (error: "git: 'remote-https' is not a git command")
    opkg install git git-http ca-bundle kmod-tun
elif command -v apk >/dev/null 2>&1; then
    apk add git ca-certificates
else
    msg "WARNING: not an opkg/apk system, assuming git and CA certs are present"
fi

# --- Go toolchain --------------------------------------------------------------
if [ ! -x "$PREFIX/go/bin/go" ]; then
    msg "downloading Go $GO_VERSION"
    mkdir -p "$PREFIX"
    fetch "$GO_TARBALL_URL" /tmp/go.tgz
    ( cd "$PREFIX" && tar -xzf /tmp/go.tgz )
    rm -f /tmp/go.tgz
else
    msg "Go toolchain already present at $PREFIX/go"
fi

GOROOT="$PREFIX/go"
PATH="$GOROOT/bin:$PATH"
export GOROOT PATH
export GOTOOLCHAIN=local   # go.mod pins go 1.26.3; never auto-download toolchains
export CGO_ENABLED=0       # pure Go build: static binary, no libc dependency

# --- sources --------------------------------------------------------------------
SRC="$PREFIX/nylon-src"
REPO_PATH=$(printf '%s' "$REPO_URL" | sed -e 's#https://github.com/##' -e 's#\.git$##')

download_tarball() {
    # git-free fallback: a plain branch archive from GitHub
    fetch "https://codeload.github.com/${REPO_PATH}/tar.gz/refs/heads/${REPO_REF}" /tmp/nylon-src.tgz
    ( cd "$PREFIX" && tar -xzf /tmp/nylon-src.tgz )
    rm -rf "$SRC"
    mv "$PREFIX/nylon-${REPO_REF}" "$SRC"
    msg "note: tarball checkout has no git metadata; the binary version will be 'dev'"
}

if [ ! -d "$SRC" ]; then
    msg "cloning $REPO_URL branch $REPO_REF"
    if ! git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$SRC"; then
        msg "git clone failed — falling back to a plain tarball download"
        download_tarball
    fi
elif [ -d "$SRC/.git" ]; then
    msg "updating existing clone at $SRC"
    git -C "$SRC" fetch --depth 1 origin "$REPO_REF"
    git -C "$SRC" checkout FETCH_HEAD
else
    msg "existing tarball checkout at $SRC — refreshing from $REPO_REF"
    download_tarball
fi

# --- build ------------------------------------------------------------------------
cd "$SRC"
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS="-s -w -X github.com/encodeous/nylon/internal/buildinfo.Version=${VERSION}"

msg "building cmd/nylon -> /usr/bin/nylon"
go build -trimpath -ldflags "$LDFLAGS" -o /tmp/nylon ./cmd/nylon

if [ "$BUILD_LB" = "1" ]; then
    msg "building cmd/nylon-lb -> /usr/bin/nylon-lb (memory heavy)"
    go build -trimpath -ldflags "$LDFLAGS" -o /tmp/nylon-lb ./cmd/nylon-lb
fi

# --- install -----------------------------------------------------------------------
cp /tmp/nylon /usr/bin/nylon && chmod 0755 /usr/bin/nylon
[ "$BUILD_LB" = "1" ] && { cp /tmp/nylon-lb /usr/bin/nylon-lb && chmod 0755 /usr/bin/nylon-lb; }

msg "done. $(nylon version 2>/dev/null || echo 'nylon installed') in /usr/bin"
msg "next steps: install the service and config — see openwrt/README.md"
msg "  cp $SRC/openwrt/nylon.init  /etc/init.d/nylon && chmod +x /etc/init.d/nylon"
msg "  cp $SRC/openwrt/nylon.config /etc/config/nylon"
