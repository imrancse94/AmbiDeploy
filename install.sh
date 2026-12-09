#!/bin/sh
# AmbiDeploy bootstrap: downloads a release binary, checks it against the
# release checksums, and runs the installer. All installation logic is in the
# Rust binary (`ambideploy install`); this script only fetches it.
#
#   curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh
#
# Installer options go after `sh -s --`, for example:
#
#   curl -fsSL .../install.sh | sudo sh -s -- --domain deploy.example.com
#
# On small servers add `--lite` (Docker Engine only, prebuilt images only).
# AMBIDEPLOY_VERSION=v0.2.3 pins a release (default: the latest release).
# `--install-docker` is always passed: Docker, Compose, Buildx and Git are
# installed from official repositories only if missing.

set -eu

REPO="https://github.com/imrancse94/AmbiDeploy"

fail() {
    echo "ambideploy-install: $*" >&2
    exit 1
}

main() {
    [ "$(uname -s)" = "Linux" ] || fail "Linux is required (this is $(uname -s))."

    case "$(uname -m)" in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) fail "unsupported CPU architecture $(uname -m) (amd64 and arm64 are supported)." ;;
    esac

    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || fail "run as root, or install sudo."
        sudo=sudo
    else
        sudo=
    fi

    for tool in curl tar sha256sum; do
        command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is required."
    done

    version="${AMBIDEPLOY_VERSION:-}"
    if [ -n "$version" ]; then
        base="$REPO/releases/download/$version"
    else
        base="$REPO/releases/latest/download"
    fi

    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT INT TERM

    tarball="ambideploy-linux-$arch.tar.gz"
    echo "Downloading $tarball (${version:-latest release})..."
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$tarball" "$base/$tarball" \
        || fail "download failed: $base/$tarball"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/checksums.sha256" "$base/checksums.sha256" \
        || fail "download failed: $base/checksums.sha256"

    echo "Verifying checksum..."
    (cd "$tmp" && grep " $tarball\$" checksums.sha256 | sha256sum -c -) \
        || fail "checksum mismatch for $tarball; nothing was installed."

    tar -xzf "$tmp/$tarball" -C "$tmp" ./ambideploy \
        || fail "the release archive has no ambideploy binary."

    # Hardened servers mount /tmp (and sometimes /var/tmp) with noexec: run
    # the binary from the first directory where it actually executes.
    bin=
    for dir in "$tmp" /var/tmp /root /opt; do
        [ -d "$dir" ] || continue
        if [ "$dir" = "$tmp" ]; then
            run="$tmp"
        else
            run="$($sudo mktemp -d "$dir/ambideploy-install.XXXXXX" 2>/dev/null)" || continue
            $sudo cp "$tmp/ambideploy" "$run/ambideploy"
            extra="$run"
            trap 'rm -rf "$tmp"; $sudo rm -rf "$extra"' EXIT INT TERM
        fi
        if $sudo "$run/ambideploy" version >/dev/null 2>&1; then
            bin="$run/ambideploy"
            break
        fi
        [ "$run" = "$tmp" ] || $sudo rm -rf "$run"
    done
    [ -n "$bin" ] || fail "cannot execute the downloaded binary in $tmp, /var/tmp, /root or /opt (mounted noexec?)."

    # stdin is this script when piped from curl: keep the installer and the
    # package managers it runs from reading it.
    $sudo "$bin" install --install-docker "$@" </dev/null
}

# Defined first and called last, so a partial download never runs.
main "$@"
