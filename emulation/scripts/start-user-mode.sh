#!/bin/bash
# start-user-mode.sh — Run a single binary via QEMU user-mode
#
# Usage: start-user-mode.sh <arch> <rootfs_path> <binary_path> [args...]
#
# Uses QEMU's -L flag to set the library search root (no chroot needed),
# so the rootfs can be mounted read-only.

set -euo pipefail

if [ $# -lt 3 ]; then
    echo "Usage: start-user-mode.sh <arch> <rootfs_path> <binary_path> [args...]" >&2
    exit 1
fi

ARCH="$1"
ROOTFS="$2"
BINARY="$3"
shift 3

if [ -z "$ARCH" ] || [ -z "$ROOTFS" ] || [ -z "$BINARY" ]; then
    echo "Usage: start-user-mode.sh <arch> <rootfs_path> <binary_path> [args...]" >&2
    exit 1
fi

# Map architecture to QEMU binary name
case "$ARCH" in
    arm|armhf|armel)
        QEMU_BIN="qemu-arm-static"
        ;;
    aarch64|arm64)
        QEMU_BIN="qemu-aarch64-static"
        ;;
    mips|mipsbe)
        QEMU_BIN="qemu-mips-static"
        ;;
    mipsel|mipsle)
        QEMU_BIN="qemu-mipsel-static"
        ;;
    x86|i386|i686)
        QEMU_BIN="qemu-i386-static"
        ;;
    x86_64|amd64)
        QEMU_BIN="qemu-x86_64-static"
        ;;
    *)
        echo "Unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

QEMU_PATH=$(command -v "$QEMU_BIN" 2>/dev/null || true)
if [ -z "$QEMU_PATH" ]; then
    echo "QEMU binary not found: $QEMU_BIN" >&2
    exit 1
fi

REAL_ROOT=$(realpath -m -- "$ROOTFS")
if [ ! -d "$REAL_ROOT" ]; then
    echo "Rootfs directory not found: $ROOTFS" >&2
    exit 1
fi

# Prevent path traversal outside rootfs (lexical check allows firmware-internal symlinks)
CANDIDATE="${REAL_ROOT}/${BINARY#/}"
NORM_BINARY=$(realpath -m -s -- "$CANDIDATE")
case "$NORM_BINARY" in
    "${REAL_ROOT}"/*) ;;
    *)
        echo "Path traversal detected in binary path: $BINARY" >&2
        exit 1
        ;;
esac

if [ ! -f "$NORM_BINARY" ] && [ ! -L "$NORM_BINARY" ]; then
    echo "Binary not found: $NORM_BINARY" >&2
    exit 1
fi

exec "$QEMU_PATH" -L "$REAL_ROOT" "$NORM_BINARY" "$@"
