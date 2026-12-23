# `azo-plugin-ssh-placement`

SSH remote session placement, saved session catalog, and live session discovery plugin for `azo-rs`.

## Capabilities

- **Placement (`ssh` / `ssh:<user@host>`):** Spawns managed subagent sessions on a remote SSH host (`azo --server --managed-child`), forwards Unix control sockets via `ssh -N -L`, supports `yield` + `message_session` steering, explicit `cancel_session`, nested local-on-remote subagent trees, reload survival (`CloseReason::Reload` + `reconcile` + `adopt_op`), parent foreground/background lifecycle sync, and parent `Leave` suspend + `--resume` restoration.
- **Reverse-tunneled parent LLM proxy (`ssh_placement.llm_mode`):** Optionally tunnels LLM inference from remote subagents back through the parent host (`parent_proxy`, `hybrid`, or `remote_native`) without copying local API keys to the remote host, while exposing remote host model profiles alongside `parent/*` profiles in `/model`.
- **Host-bound authenticated loopback proxy (`LiveRegistryOp`):** Reserves a host-minted `LocalSecret` (`0600` lease `plug-*`), opens an `ssh -N -L` TCP forward + constant-time Bearer-authenticated loopback WebSocket proxy, and refreshes the proxy across in-process `/reload`.
- **Saved session catalog (`ssh` provider):** Lists, resolves, deletes (`/session delete ssh:<id>`), and revives (`/session load ssh:<id>`) saved sessions on the remote host.
- **Live session discovery (`ssh` provider):** Lists remote live sessions in `/attach` and prepares authenticated local proxy leases on demand.

## Build & Verify

```bash
./build.sh
azo plugin check .
cargo test --test ssh_placement_e2e -- --test-threads=1
```

## Setup

1. Authorize key-based SSH login to your remote host (non-interactive `BatchMode=yes`) and verify `azo` is installed there:
   ```bash
   ssh-copy-id user@remote-host
   ssh -o BatchMode=yes user@remote-host 'which azo && azo --version'
   ```
2. Install the plugin:
   ```bash
   azo plugin install /path/to/azo-plugin-ssh-placement
   ```
3. Configure your default target in `/config` → **Plugins** (`ssh_placement.target = "user@remote-host"`, plus optional `ssh_placement.remote_workdir`, `ssh_placement.remote_azo_bin`, and `ssh_placement.llm_mode`), or in `<azo-local-root>/plugins/configs/azo-plugin-ssh-placement/ssh-placement.json` (or via `AZO_SSH_PLACEMENT_CONFIG`):
   ```json
   {
     "target": "user@remote-host",
     "ssh_bin": "ssh",
     "ssh_args": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"],
     "remote_azo_bin": "azo",
     "local_shim_mode": false
   }
   ```
4. Spawn subagents with `placement: "ssh"` (or `placement: "ssh:user@remote-host"`), or set the default placement in `/config` → **RLM subagents** (`agent_zoo.rlm.default_placement = "ssh"`).
