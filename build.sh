#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SDK_ROOT="${AZO_SDK_ROOT:-${AZO_HOME:-$HOME/.local/share/azo-rs}/sdk}"
if [ ! -d "$SDK_ROOT/azo-plugin-sdk" ] && [ -d "$SCRIPT_DIR/../azo-rs/sdk/azo-plugin-sdk" ]; then
    SDK_ROOT="$SCRIPT_DIR/../azo-rs/sdk"
fi
CARGO_PATCH_ARGS=(
    --config "patch.crates-io.azo-plugin-sdk.path=\"$SDK_ROOT/azo-plugin-sdk\""
    --config "patch.crates-io.azo-driver-sdk.path=\"$SDK_ROOT/azo-driver-sdk\""
)

cargo build "${CARGO_PATCH_ARGS[@]}" -p ssh-placement-wasm --target wasm32-unknown-unknown --release
rm -f "$SCRIPT_DIR/ssh_placement.wasm"
cp target/wasm32-unknown-unknown/release/ssh_placement_wasm.wasm "$SCRIPT_DIR/ssh_placement.wasm"

cargo build "${CARGO_PATCH_ARGS[@]}" -p ssh-placement-driver --bin azo-ssh-placement-driver --release
mkdir -p "$SCRIPT_DIR/bin"
# Remove existing binary before copying so macOS arm64 does not SIGKILL (137)
# on an overwritten Mach-O inode with a cached kernel code signature.
rm -f "$SCRIPT_DIR/bin/azo-ssh-placement-driver"
cp target/release/azo-ssh-placement-driver "$SCRIPT_DIR/bin/azo-ssh-placement-driver"

ls -lh "$SCRIPT_DIR/ssh_placement.wasm" "$SCRIPT_DIR/bin/azo-ssh-placement-driver"
