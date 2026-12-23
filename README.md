# `azo-plugin-ssh-placement`

Reference SSH remote session placement, saved session catalog, and live session discovery plugin for `azo-rs` (exercising all PR 1–5 extensibility seams end-to-end).

## Capabilities

- **Placement (`ssh` / `ssh:<user@host>`):** Spawns managed subagent sessions on a remote SSH host (`azo --server --managed-child`), forwards Unix control sockets via `ssh -N -L`, supports `yield` + `message_session` steering, explicit `cancel_session`, nested local-on-remote subagent trees, reload survival (`CloseReason::Reload` + `reconcile` + `adopt_op`), and parent `Leave` suspend + `--resume` restoration (`ParentSuspendLeave` + `Restore` + durable `ms.meta.last_result` recovery).
- **Host-bound authenticated loopback proxy (`LiveRegistryOp`):** Reserves a host-minted `LocalSecret` (`0600` lease `plug-*`), opens an `ssh -N -L` TCP forward + constant-time Bearer-authenticated loopback WebSocket proxy, and refreshes the proxy across in-process `/reload`.
- **Saved session catalog (`ssh` provider):** Lists (`AZOCKPT1` binary checkpoint decoder), resolves, deletes (`/session delete ssh:<id>`), and revives (`/session load ssh:<id>`) saved sessions on the remote host.
- **Live session discovery (`ssh` provider):** Lists remote live sessions (`control:refresh_live_sessions` -> `core.live_sessions` without leaking loopback URLs) and prepares authenticated local proxy leases on demand (`control:prepare_attach` -> `core.attach { session_id, instance_id }`).

## Build & Verify

```bash
./build.sh
azo plugin check .
cargo test --test ssh_placement_e2e -- --test-threads=1
```

## Using with `bjohnson@fomalhaut.local`

1. Authorize key-based SSH login (non-interactive `BatchMode=yes`):
   ```bash
   ssh-copy-id bjohnson@fomalhaut.local
   ssh -o BatchMode=yes bjohnson@fomalhaut.local 'which azo && azo --version'
   ```
2. Install the plugin and configure `ssh-placement.json` (in `<azo-local-root>/plugins/configs/azo-plugin-ssh-placement/ssh-placement.json` or via `AZO_SSH_PLACEMENT_CONFIG`):
   ```json
   {
     "target": "bjohnson@fomalhaut.local",
     "ssh_bin": "ssh",
     "ssh_args": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"],
     "remote_azo_bin": "azo",
     "local_shim_mode": false
   }
   ```
3. Launch `azo --plugin /Users/bjohnson361/repos/azo-plugin-ssh-placement` and spawn subagents with `placement: "ssh"` (or set `sessions.default_durable_placement = "ssh"`).
