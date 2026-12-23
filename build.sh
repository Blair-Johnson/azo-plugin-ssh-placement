#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

cargo build -p ssh-placement-wasm --target wasm32-unknown-unknown --release
rm -f "$SCRIPT_DIR/ssh_placement.wasm"
cp target/wasm32-unknown-unknown/release/ssh_placement_wasm.wasm "$SCRIPT_DIR/ssh_placement.wasm"

cargo build -p ssh-placement-driver --bin azo-ssh-placement-driver --release
mkdir -p "$SCRIPT_DIR/bin"
# Remove existing binary before copying so macOS arm64 does not SIGKILL (137)
# on an overwritten Mach-O inode with a cached kernel code signature.
rm -f "$SCRIPT_DIR/bin/azo-ssh-placement-driver"
cp target/release/azo-ssh-placement-driver "$SCRIPT_DIR/bin/azo-ssh-placement-driver"

ls -lh "$SCRIPT_DIR/ssh_placement.wasm" "$SCRIPT_DIR/bin/azo-ssh-placement-driver"
