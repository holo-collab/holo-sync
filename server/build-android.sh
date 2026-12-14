#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles holo-sync-server for Android ARM64 (Termux / Android 8+ API 26).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$HOME/Android/Sdk/ndk/28.2.13676358}}"
API="${ANDROID_API:-26}"

if [ ! -d "$NDK_DIR" ]; then
    echo "Android NDK not found at $NDK_DIR (set ANDROID_NDK_HOME)" >&2
    exit 1
fi

TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${API}-clang"
export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"

cd "$SCRIPT_DIR"
cargo build --release --target aarch64-linux-android

OUT_DIR="$REPO_ROOT/dist"
mkdir -p "$OUT_DIR"
cp "$SCRIPT_DIR/target/aarch64-linux-android/release/holo-sync-server" "$OUT_DIR/holo-sync-server-android-arm64"
chmod +x "$OUT_DIR/holo-sync-server-android-arm64"
echo "Built $OUT_DIR/holo-sync-server-android-arm64 ($(du -h "$OUT_DIR/holo-sync-server-android-arm64" | cut -f1))"
