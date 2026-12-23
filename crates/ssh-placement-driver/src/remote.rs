#![forbid(unsafe_code)]

//! Remote host operations over real SSH (or isolated local-shim mode for automated E2E tests):
//! - Launching `azo --server --managed-child <spec.json>` and `azo --server --resume <id>`
//! - Reading remote `ReadyFilePayload` & `0600` live registry auth tokens
//! - Listing/resolving/deleting saved sessions in remote `FsCheckpointStore`
//! - Listing/resolving live sessions in remote `FsLiveRegistry`
//! - Creating SSH `-L` forwards for Unix control sockets and loopback WebSockets

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshConfig {
    #[serde(default = "default_target")]
    pub target: String,
    #[serde(default = "default_ssh_bin")]
    pub ssh_bin: String,
    #[serde(default = "default_ssh_args")]
    pub ssh_args: Vec<String>,
    #[serde(default = "default_remote_azo_bin")]
    pub remote_azo_bin: String,
    #[serde(default)]
    pub remote_azo_home: String,
    #[serde(default)]
    pub remote_workdir: String,
    #[serde(default)]
    pub remote_project: String,
    #[serde(default)]
    pub remote_extra_args: Vec<String>,
    #[serde(default)]
    pub remote_env: BTreeMap<String, String>,
    #[serde(default)]
    pub local_shim_mode: bool,
}

fn default_target() -> String {
    String::new()
}

fn default_ssh_bin() -> String {
    String::from("ssh")
}

fn default_ssh_args() -> Vec<String> {
    vec![
        String::from("-o"),
        String::from("BatchMode=yes"),
        String::from("-o"),
        String::from("ConnectTimeout=10"),
    ]
}

fn default_remote_azo_bin() -> String {
    String::from("azo")
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            target: default_target(),
            ssh_bin: default_ssh_bin(),
            ssh_args: default_ssh_args(),
            remote_azo_bin: default_remote_azo_bin(),
            remote_azo_home: String::new(),
            remote_workdir: String::new(),
            remote_project: String::new(),
            remote_extra_args: Vec::new(),
            remote_env: BTreeMap::new(),
            local_shim_mode: false,
        }
    }
}

impl SshConfig {
    pub fn load(config_dir: &Path) -> Self {
        let mut candidates = Vec::new();
        if let Ok(env_path) = std::env::var("AZO_SSH_PLACEMENT_CONFIG")
            && !env_path.trim().is_empty()
        {
            candidates.push(PathBuf::from(env_path));
        }
        if !config_dir.as_os_str().is_empty() {
            candidates.push(config_dir.join("ssh-placement.json"));
        }
        candidates.push(PathBuf::from("ssh-placement.json"));

        for path in candidates {
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(cfg) = serde_json::from_str::<SshConfig>(&raw)
            {
                return cfg;
            }
        }
        Self::default()
    }

    fn effective_project<'a>(&'a self, fallback: &'a str) -> &'a str {
        if !self.remote_project.trim().is_empty() {
            self.remote_project.trim()
        } else if !fallback.trim().is_empty() {
            fallback.trim()
        } else {
            "default"
        }
    }

    fn effective_azo_home(&self, local_fallback_root: &Path) -> PathBuf {
        if !self.remote_azo_home.trim().is_empty() {
            PathBuf::from(self.remote_azo_home.trim())
        } else if self.local_shim_mode {
            local_fallback_root.join("ssh-remote-sim-home")
        } else {
            PathBuf::from("$HOME/.local/share/azo")
        }
    }

    fn effective_workdir(&self, remote_home: &Path) -> PathBuf {
        if !self.remote_workdir.trim().is_empty() {
            PathBuf::from(self.remote_workdir.trim())
        } else if self.local_shim_mode {
            remote_home.join("workdir")
        } else {
            PathBuf::from("$HOME")
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Framed `u64` big-endian length-prefixed JSON wire write matching `azo-session-subprocess`.
pub async fn write_ctrl_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &Value,
) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("encode ctrl frame: {e}"))?;
    let len_be = (payload.len() as u64).to_be_bytes();
    writer
        .write_all(&len_be)
        .await
        .map_err(|e| format!("write ctrl len: {e}"))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| format!("write ctrl payload: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush ctrl frame: {e}"))
}

/// Framed `u64` big-endian length-prefixed JSON wire read matching `azo-session-subprocess`.
pub async fn read_ctrl_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Value>, String> {
    let mut len_buf = [0u8; 8];
    let mut read = 0usize;
    while read < 8 {
        let n = reader
            .read(&mut len_buf[read..])
            .await
            .map_err(|e| format!("read ctrl len: {e}"))?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(String::from("truncated ctrl frame length header"));
        }
        read += n;
    }
    let len = usize::try_from(u64::from_be_bytes(len_buf))
        .map_err(|_| String::from("ctrl frame length exceeds usize"))?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("read ctrl payload: {e}"))?;
    let val = serde_json::from_slice(&buf).map_err(|e| format!("decode ctrl frame: {e}"))?;
    Ok(Some(val))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteChildReady {
    pub session_id: String,
    pub remote_ctrl_sock: String,
    pub remote_ws_url: String,
    pub remote_auth_token: Option<String>,
    pub remote_instance_id: String,
    pub title: String,
    pub session_kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteSavedEntry {
    pub session_id: String,
    pub title: String,
    pub description: String,
    pub parent_session_id: String,
    pub branch_point_item_id: String,
    pub kind: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteLiveEntry {
    pub session_id: String,
    pub instance_id: String,
    pub title: String,
    pub description: String,
    pub kind: String,
    pub parent_session_id: String,
    pub status: String,
    pub lifecycle: String,
    pub lifecycle_holder: String,
    pub websocket_url: String,
    pub auth_token: Option<String>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Convert `DurableSessionInit` JSON (`{ "kind": "fresh"|"fork"|"restore", ... }`) to
/// `SessionInit` JSON by adding `"persistence": {"kind": "durable"}`.
fn durable_init_to_session_init(init: &Value, child_session_id: &str) -> Value {
    let mut out = init.clone();
    if let Some(map) = out.as_object_mut() {
        map.insert(String::from("persistence"), json!({ "kind": "durable" }));
        if map
            .get("session_id")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            map.insert(String::from("session_id"), json!(child_session_id));
        }
    }
    out
}

/// Compute a short (`< 60` byte) private `0700` directory under `/tmp` for Unix control sockets
/// so macOS/Linux `sun_path` (<= 96 bytes) is never exceeded even with deep `AZO_HOME` paths.
pub fn short_sock_dir(tag: &str) -> Result<PathBuf, String> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in tag.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let dir = PathBuf::from(format!("/tmp/azo-ssh-{hash:016x}"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("create short sock dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn short_sock_name(prefix: &str, id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{prefix}-{hash:016x}.sock")
}

/// Sanitize a string for safe use as a single path component.
pub fn safe_component(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        String::from("session")
    } else {
        cleaned
    }
}

/// Decode the first 5 length-prefixed UTF-8 strings (`title`, `description`, `parent_session_id`,
/// `branch_point_item_id`, `kind`) from a binary `l3.frontend.meta` slice.
fn decode_frontend_meta_prefix(bytes: &[u8]) -> Option<(String, String, String, String, String)> {
    let mut pos = 0usize;
    let mut read_str = || -> Option<String> {
        let len_bytes: [u8; 4] = bytes.get(pos..pos + 4)?.try_into().ok()?;
        pos += 4;
        let len = u32::from_le_bytes(len_bytes) as usize;
        let slice = bytes.get(pos..pos + len)?;
        pos += len;
        String::from_utf8(slice.to_vec()).ok()
    };
    Some((
        read_str()?,
        read_str()?,
        read_str()?,
        read_str()?,
        read_str()?,
    ))
}

fn read_live_record_file(path: &Path) -> Option<RemoteLiveEntry> {
    let raw = std::fs::read_to_string(path).ok()?;
    let env: Value = serde_json::from_str(&raw).ok()?;
    let v = env.get("value")?;
    let meta = v.get("metadata").and_then(Value::as_object);
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let ms = |k: &str| {
        v.get(k)
            .and_then(Value::as_f64)
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|f| (f * 1000.0) as u64)
            .unwrap_or(0)
    };
    let mstr = |k: &str| {
        meta.and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    Some(RemoteLiveEntry {
        session_id: s("session_id"),
        instance_id: s("instance_id"),
        title: s("title"),
        description: s("description"),
        kind: {
            let k = s("kind");
            if k.is_empty() {
                String::from("default")
            } else {
                k
            }
        },
        parent_session_id: mstr("parent_session_id"),
        status: s("status"),
        lifecycle: mstr("lifecycle"),
        lifecycle_holder: mstr("lifecycle_holder"),
        websocket_url: s("websocket_url"),
        auth_token: v
            .get("auth_token")
            .and_then(Value::as_str)
            .map(String::from),
        started_at_ms: ms("started_at"),
        updated_at_ms: ms("updated_at"),
    })
}

fn read_local_shim_live_records(coord_dir: &Path) -> Vec<RemoteLiveEntry> {
    let live_dir = coord_dir.join("records").join("live");
    let Ok(rd) = std::fs::read_dir(&live_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json")
            && let Some(rec) = read_live_record_file(&p)
        {
            out.push(rec);
        }
    }
    out
}

struct DecodedCkptHeader {
    seq: u64,
    session_id: String,
    frontend_meta_bytes: Option<Vec<u8>>,
    ms_meta_bytes: Option<Vec<u8>>,
}

fn decode_ckpt_file(path: &Path, blobs_dir: &Path) -> Option<DecodedCkptHeader> {
    let raw = std::fs::read(path).ok()?;
    if raw == b"AZOTOMB1" || raw.len() < 8 + 2 + 2 + 8 + 8 + 4 + 32 {
        return None;
    }
    let body = &raw[..raw.len() - 32];
    if &body[..8] != b"AZOCKPT1" {
        return None;
    }
    let mut pos = 8usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let out = body.get(*pos..end)?;
        *pos = end;
        Some(out)
    };
    let read_u8 = |pos: &mut usize| -> Option<u8> { Some(take(pos, 1)?[0]) };
    let read_u16 = |pos: &mut usize| -> Option<u16> {
        Some(u16::from_le_bytes(take(pos, 2)?.try_into().ok()?))
    };
    let read_u32 = |pos: &mut usize| -> Option<u32> {
        Some(u32::from_le_bytes(take(pos, 4)?.try_into().ok()?))
    };
    let read_u64 = |pos: &mut usize| -> Option<u64> {
        Some(u64::from_le_bytes(take(pos, 8)?.try_into().ok()?))
    };
    let read_str = |pos: &mut usize| -> Option<String> {
        let n = read_u32(pos)? as usize;
        String::from_utf8(take(pos, n)?.to_vec()).ok()
    };

    let _ver = read_u16(&mut pos)?;
    let flags = read_u16(&mut pos)?;
    let has_reconcile_meta = (flags & 1) != 0;
    let seq = read_u64(&mut pos)?;
    let _gen = read_u64(&mut pos)?;
    let session_id = read_str(&mut pos)?;
    let ops_len = read_u32(&mut pos)? as usize;
    for _ in 0..ops_len {
        let _op_gen = read_u64(&mut pos)?;
        let _op_seq = read_u64(&mut pos)?;
        let _owner = read_str(&mut pos)?;
        let _effect_id = read_str(&mut pos)?;
        let _cancelling = read_u8(&mut pos)?;
        if has_reconcile_meta {
            let tag = read_u8(&mut pos)?;
            if tag == 1 {
                let mlen = read_u32(&mut pos)? as usize;
                let _ = take(&mut pos, mlen)?;
            }
        }
    }
    let slices_len = read_u32(&mut pos)? as usize;
    let mut frontend_meta_bytes = None;
    let mut ms_meta_bytes = None;
    for _ in 0..slices_len {
        let slice_id = read_str(&mut pos)?;
        let _schema_ver = read_u32(&mut pos)?;
        let kind = read_u8(&mut pos)?;
        let want = slice_id == "l3.frontend.meta" || slice_id == "ms.meta";
        let fetched = match kind {
            0 => {
                let blen = read_u32(&mut pos)? as usize;
                let bytes = take(&mut pos, blen)?;
                if want { Some(bytes.to_vec()) } else { None }
            }
            1 => {
                let digest = take(&mut pos, 32)?;
                let _raw_len = read_u64(&mut pos)?;
                if want {
                    let mut hex = String::with_capacity(64);
                    for b in digest {
                        hex.push_str(&format!("{b:02x}"));
                    }
                    let bp = blobs_dir.join(&hex[..2]).join(&hex);
                    std::fs::read(&bp).ok()
                } else {
                    None
                }
            }
            _ => return None,
        };
        if slice_id == "l3.frontend.meta" {
            frontend_meta_bytes = fetched;
        } else if slice_id == "ms.meta" {
            ms_meta_bytes = fetched;
        }
    }
    Some(DecodedCkptHeader {
        seq,
        session_id,
        frontend_meta_bytes,
        ms_meta_bytes,
    })
}

/// Decode `ms.meta` binary slice to extract `last_result` (`(owner_parent_id, owner_op_id_wire, output)`).
fn decode_published_result_from_ms_meta(bytes: &[u8]) -> Option<(String, String, Option<Vec<u8>>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let out = bytes.get(*pos..end)?;
        *pos = end;
        Some(out)
    };
    let read_u8 = |pos: &mut usize| -> Option<u8> { Some(take(pos, 1)?[0]) };
    let read_u32 = |pos: &mut usize| -> Option<u32> {
        Some(u32::from_le_bytes(take(pos, 4)?.try_into().ok()?))
    };
    let read_u64 = |pos: &mut usize| -> Option<u64> {
        Some(u64::from_le_bytes(take(pos, 8)?.try_into().ok()?))
    };
    let read_bytes = |pos: &mut usize| -> Option<Vec<u8>> {
        let n = read_u32(pos)? as usize;
        Some(take(pos, n)?.to_vec())
    };
    let read_str = |pos: &mut usize| -> Option<String> {
        String::from_utf8(read_bytes(pos)?).ok()
    };

    // pipeline_id
    let _pipeline_id = read_str(&mut pos)?;
    // params: BTreeMap<Id, WireBytes>
    let p_len = read_u32(&mut pos)? as usize;
    for _ in 0..p_len {
        let _k = read_str(&mut pos)?;
        let _v = read_bytes(&mut pos)?;
    }
    // created_by: Option<String>
    if read_u8(&mut pos)? == 1 {
        let _cb = read_str(&mut pos)?;
    }
    // labels: BTreeMap<Id, String>
    let l_len = read_u32(&mut pos)? as usize;
    for _ in 0..l_len {
        let _k = read_str(&mut pos)?;
        let _v = read_str(&mut pos)?;
    }
    // active_owner: Option<OwnerBinding>
    if read_u8(&mut pos)? == 1 {
        let _pid = read_str(&mut pos)?;
        let _g = read_u64(&mut pos)?;
        let _s = read_u64(&mut pos)?;
    }
    // last_result: Option<PublishedResult>
    if read_u8(&mut pos)? != 1 {
        return None;
    }
    if read_u8(&mut pos)? != 1 {
        return None;
    }
    let owner_parent_id = read_str(&mut pos)?;
    let op_gen = read_u64(&mut pos)?;
    let op_seq = read_u64(&mut pos)?;
    let output = if read_u8(&mut pos)? == 1 {
        Some(read_bytes(&mut pos)?)
    } else {
        None
    };
    Some((owner_parent_id, format!("{op_gen}:{op_seq}"), output))
}

/// Inspect the remote child's durable checkpoint (`ms.meta.last_result`) for a published result
/// matching `owner` ("result-before-stop" recovery when a fast child finishes before `AttachRun`
/// connects or while the parent is offline).
pub async fn read_remote_published_result(
    cfg: &SshConfig,
    local_root: &Path,
    project: &str,
    session_id: &str,
    owner: &Value,
) -> Option<Value> {
    let want_parent = owner.get("parent_id").and_then(Value::as_str)?;
    let want_op = owner.get("op_id").and_then(Value::as_str)?;
    let remote_project = cfg.effective_project(project);

    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        let store_root = remote_home
            .join("projects")
            .join(remote_project)
            .join("sessions");
        let sessions_dir = store_root.join("sessions");
        let blobs_dir = store_root.join("blobs");
        let rd = std::fs::read_dir(&sessions_dir).ok()?;
        for entry in rd.flatten() {
            let cdir = entry.path().join("commits");
            let Ok(crd) = std::fs::read_dir(&cdir) else {
                continue;
            };
            let mut latest: Option<(u64, DecodedCkptHeader)> = None;
            for ce in crd.flatten() {
                if ce.path().extension().and_then(|e| e.to_str()) != Some("ckpt") {
                    continue;
                }
                if let Some(dec) = decode_ckpt_file(&ce.path(), &blobs_dir)
                    && dec.session_id == session_id
                    && latest.as_ref().is_none_or(|(best, _)| dec.seq >= *best)
                {
                    let seq = dec.seq;
                    latest = Some((seq, dec));
                }
            }
            if let Some((_, dec)) = latest
                && let Some(meta_bytes) = dec.ms_meta_bytes
                && let Some((op_parent, op_wire, output)) =
                    decode_published_result_from_ms_meta(&meta_bytes)
                && op_parent == want_parent
                && op_wire == want_op
            {
                let mut obj = serde_json::Map::new();
                obj.insert(String::from("session_id"), json!(session_id));
                if let Some(out_bytes) = output {
                    let b64 = base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        out_bytes,
                    );
                    obj.insert(String::from("output_base64"), json!(b64));
                }
                obj.insert(String::from("persisted"), json!(true));
                obj.insert(String::from("published_result"), json!(true));
                return Some(Value::Object(obj));
            }
        }
        return None;
    }

    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
python3 - "$RHOME" {proj} {sid} {parent} {op_id} <<'PYEOF'
import base64, glob, json, os, struct, sys
rhome, proj, want_sid, want_parent, want_op = sys.argv[1:6]
sroot = os.path.join(rhome, "projects", proj, "sessions")
sdir = os.path.join(sroot, "sessions")
bdir = os.path.join(sroot, "blobs")

def decode_ckpt_ms_meta(path):
    raw = open(path, "rb").read()
    if raw == b"AZOTOMB1" or len(raw) < 64 or raw[:8] != b"AZOCKPT1":
        return None
    body = raw[:-32]
    pos = 8
    _ver, flags = struct.unpack_from("<HH", body, pos); pos += 4
    has_meta = (flags & 1) != 0
    seq, _gen = struct.unpack_from("<QQ", body, pos); pos += 16
    (slen,) = struct.unpack_from("<I", body, pos); pos += 4
    sid = body[pos:pos+slen].decode("utf-8"); pos += slen
    if sid != want_sid:
        return None
    (ops_len,) = struct.unpack_from("<I", body, pos); pos += 4
    for _ in range(ops_len):
        pos += 16
        (n,) = struct.unpack_from("<I", body, pos); pos += 4 + n
        (n,) = struct.unpack_from("<I", body, pos); pos += 4 + n
        pos += 1
        if has_meta:
            tag = body[pos]; pos += 1
            if tag == 1:
                (mlen,) = struct.unpack_from("<I", body, pos); pos += 4 + mlen
    (slices_len,) = struct.unpack_from("<I", body, pos); pos += 4
    ms_meta = None
    for _ in range(slices_len):
        (n,) = struct.unpack_from("<I", body, pos); pos += 4
        slice_id = body[pos:pos+n].decode("utf-8"); pos += n
        pos += 4
        kind = body[pos]; pos += 1
        if kind == 0:
            (blen,) = struct.unpack_from("<I", body, pos); pos += 4
            if slice_id == "ms.meta":
                ms_meta = body[pos:pos+blen]
            pos += blen
        elif kind == 1:
            dg = body[pos:pos+32].hex(); pos += 40
            if slice_id == "ms.meta":
                bp = os.path.join(bdir, dg[:2], dg)
                if os.path.isfile(bp):
                    ms_meta = open(bp, "rb").read()
        else:
            return None
    return seq, ms_meta

def decode_last_result(buf):
    pos = 0
    def rbytes():
        nonlocal pos
        (n,) = struct.unpack_from("<I", buf, pos); pos += 4
        b = buf[pos:pos+n]; pos += n
        return b
    def rstr():
        return rbytes().decode("utf-8")
    rstr()
    (plen,) = struct.unpack_from("<I", buf, pos); pos += 4
    for _ in range(plen):
        rstr(); rbytes()
    if buf[pos] == 1:
        pos += 1; rstr()
    else:
        pos += 1
    (llen,) = struct.unpack_from("<I", buf, pos); pos += 4
    for _ in range(llen):
        rstr(); rstr()
    if buf[pos] == 1:
        pos += 1; rstr(); pos += 16
    else:
        pos += 1
    if buf[pos] != 1:
        return None
    pos += 1
    if buf[pos] != 1:
        return None
    pos += 1
    pid = rstr()
    g, s = struct.unpack_from("<QQ", buf, pos); pos += 16
    out_b = None
    if buf[pos] == 1:
        pos += 1; out_b = rbytes()
    else:
        pos += 1
    return pid, f"{{g}}:{{s}}", out_b

best = None
if os.path.isdir(sdir):
    for d in os.listdir(sdir):
        for cf in glob.glob(os.path.join(sdir, d, "commits", "*.ckpt")):
            try:
                dec = decode_ckpt_ms_meta(cf)
                if dec and (best is None or dec[0] >= best[0]):
                    best = dec
            except Exception:
                pass
if best and best[1]:
    try:
        res = decode_last_result(best[1])
        if res and res[0] == want_parent and res[1] == want_op:
            obj = {{"session_id": want_sid, "persisted": True, "published_result": True}}
            if res[2] is not None:
                obj["output_base64"] = base64.b64encode(res[2]).decode("ascii")
            print(json.dumps(obj))
            sys.exit(0)
    except Exception:
        pass
print("null")
PYEOF
"#,
        proj = shell_quote(remote_project),
        sid = shell_quote(session_id),
        parent = shell_quote(want_parent),
        op_id = shell_quote(want_op),
    );
    let out = run_ssh_command(cfg, &cfg.target, &script).await.ok()?;
    let val: Value = serde_json::from_str(out.trim()).ok()?;
    if val.is_object() { Some(val) } else { None }
}

fn read_local_shim_saved_sessions(state_root: &Path, project: &str) -> Vec<RemoteSavedEntry> {
    let store_root = state_root.join("projects").join(project).join("sessions");
    let sessions_dir = store_root.join("sessions");
    let blobs_dir = store_root.join("blobs");
    let Ok(rd) = std::fs::read_dir(&sessions_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let sdir = entry.path();
        if !sdir.is_dir() {
            continue;
        }
        let commits_dir = sdir.join("commits");
        let Ok(crd) = std::fs::read_dir(&commits_dir) else {
            continue;
        };
        let mut latest: Option<(u64, PathBuf, DecodedCkptHeader)> = None;
        let mut earliest_ms = u64::MAX;
        for ce in crd.flatten() {
            let cp = ce.path();
            if cp.extension().and_then(|e| e.to_str()) != Some("ckpt") {
                continue;
            }
            let Some(decoded) = decode_ckpt_file(&cp, &blobs_dir) else {
                continue;
            };
            let ts = std::fs::metadata(&cp)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if ts > 0 && ts < earliest_ms {
                earliest_ms = ts;
            }
            if latest.as_ref().is_none_or(|(best, _, _)| decoded.seq >= *best) {
                let seq = decoded.seq;
                latest = Some((seq, cp, decoded));
            }
        }
        let Some((_, commit_path, decoded)) = latest else {
            continue;
        };
        if decoded.session_id.trim().is_empty() {
            continue;
        }
        let updated_at_ms = std::fs::metadata(&commit_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let created_at_ms = if earliest_ms == u64::MAX {
            updated_at_ms
        } else {
            earliest_ms
        };

        let mut title = String::new();
        let mut description = String::new();
        let mut parent_session_id = String::new();
        let mut branch_point_item_id = String::new();
        let mut kind = String::from("default");

        if let Some(bytes) = decoded.frontend_meta_bytes
            && let Some((t, d, p, bp, k)) = decode_frontend_meta_prefix(&bytes)
        {
            title = t;
            description = d;
            parent_session_id = p;
            branch_point_item_id = bp;
            if !k.trim().is_empty() {
                kind = k;
            }
        }

        out.push(RemoteSavedEntry {
            session_id: decoded.session_id,
            title,
            description,
            parent_session_id,
            branch_point_item_id,
            kind,
            created_at_ms,
            updated_at_ms,
        });
    }
    out.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
    out
}

/// Ephemeral LLM reverse-proxy config layered via `--config` when spawning a remote child.
#[derive(Clone, Debug)]
pub struct ChildLlmProxyLaunch {
    pub config_json: Option<Value>,
    pub token: Option<String>,
    pub remote_port: Option<u16>,
    /// Explicit `llm.profile` override applied via `ms.managed.start` bootstrap:
    /// `Some(Some("parent/..."))` selects a proxied profile; `Some(None)` clears inherited
    /// parent profile so the remote host uses its own `default_model` (`remote_native` mode).
    pub bootstrap_llm_profile: Option<Option<String>>,
    /// In `hybrid` mode: `(native_profile_id, api, parent_proxy_profile_id)`.
    pub hybrid_fallback: Option<(String, String, String)>,
}

fn managed_start_llm_profile_envelope(profile: Option<&str>) -> Value {
    let setting_val = match profile {
        Some(p) => json!({ "type": "str", "v": p }),
        None => Value::Null,
    };
    let payload = json!({
        "epoch": 1,
        "session_settings": {
            "llm.profile": setting_val,
        }
    });
    let payload_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        serde_json::to_vec(&payload).unwrap_or_default(),
    );
    json!({
        "kind": "ms.managed.start",
        "payload_base64": payload_b64,
    })
}

fn remote_local_shim_has_native_profile(remote_home: &Path, profile_id: &str) -> bool {
    let models_yaml = remote_home.join("config").join("models.yaml");
    let Ok(raw) = std::fs::read_to_string(&models_yaml) else {
        return false;
    };
    let needle = format!("  {profile_id}:");
    raw.lines().any(|l| l.starts_with(&needle))
}

/// Launch a managed child `azo --server --managed-child <spec.json>` on the remote host
/// (or isolated local shim directory) and return its readiness details.
#[allow(clippy::too_many_arguments)]
pub async fn launch_remote_managed_child(
    cfg: &SshConfig,
    target_override: Option<&str>,
    workdir_override: Option<&str>,
    local_root: &Path,
    project: &str,
    parent_session_id: &str,
    child_session_id: &str,
    owner: &Value,
    init: &Value,
    bootstrap: &Value,
    initial_lifecycle: Option<&str>,
    llm_proxy: Option<&ChildLlmProxyLaunch>,
) -> Result<RemoteChildReady, String> {
    let effective_lifecycle = match initial_lifecycle.map(str::trim) {
        Some("background") => "background",
        _ => "foreground",
    };
    let remote_project = cfg.effective_project(project);
    let session_init = durable_init_to_session_init(init, child_session_id);

    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        let remote_local = remote_home.join("local");
        let remote_coord = remote_home.join("live");
        let remote_workdir = workdir_override
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg.effective_workdir(&remote_home));
        let run_dir = remote_home
            .join("ssh-runtime")
            .join(safe_component(child_session_id));
        std::fs::create_dir_all(&run_dir)
            .map_err(|e| format!("create remote run dir: {e}"))?;
        std::fs::create_dir_all(&remote_workdir)
            .map_err(|e| format!("create remote workdir: {e}"))?;
        std::fs::create_dir_all(&remote_local)
            .map_err(|e| format!("create remote local dir: {e}"))?;
        std::fs::create_dir_all(&remote_coord)
            .map_err(|e| format!("create remote coord dir: {e}"))?;

        let spec_path = run_dir.join("launch-spec.json");
        let sock_dir = short_sock_dir(&remote_home.to_string_lossy())?;
        let ctrl_sock_path = sock_dir.join(short_sock_name("c", child_session_id));
        let ready_path = run_dir.join("ready.json");
        let _ = std::fs::remove_file(&ready_path);
        let _ = std::fs::remove_file(&ctrl_sock_path);

        let mut effective_bootstrap = bootstrap.clone();
        if let Some(lp) = llm_proxy {
            let chosen_profile: Option<Option<String>> = if let Some(ref explicit) =
                lp.bootstrap_llm_profile
            {
                Some(explicit.clone())
            } else if let Some((ref native_id, _, ref namespaced_id)) = lp.hybrid_fallback
                && !remote_local_shim_has_native_profile(&remote_home, native_id)
            {
                Some(Some(namespaced_id.clone()))
            } else {
                None
            };
            if let Some(prof_opt) = chosen_profile
                && let Some(arr) = effective_bootstrap.as_array_mut()
            {
                arr.push(managed_start_llm_profile_envelope(prof_opt.as_deref()));
            }
        }

        let spec = json!({
            "session_id": child_session_id,
            "init": session_init,
            "created_by": parent_session_id,
            "active_owner": owner,
            "bootstrap": effective_bootstrap,
            "cancel_immediately": false,
            "control_socket_path": ctrl_sock_path,
            "ready_file_path": ready_path,
            "lifecycle_locked": true,
            "owned_by_parent": true,
            "initial_lifecycle": effective_lifecycle,
            "initial_lifecycle_holder": "",
            "tree_depth": 1,
        });
        let spec_bytes =
            serde_json::to_vec_pretty(&spec).map_err(|e| format!("encode launch spec: {e}"))?;
        write_private_file(&spec_path, &spec_bytes)?;

        let stdout_log = std::fs::File::create(run_dir.join("child.stdout.log"))
            .map_err(|e| format!("create child stdout log: {e}"))?;
        let stderr_log = std::fs::File::create(run_dir.join("child.stderr.log"))
            .map_err(|e| format!("create child stderr log: {e}"))?;

        let proxy_cfg_path = if let Some(lp) = llm_proxy
            && let (Some(cfg_val), Some(tok)) = (&lp.config_json, &lp.token)
        {
            let p = run_dir.join("proxy-models.json");
            let bytes = serde_json::to_vec_pretty(cfg_val)
                .map_err(|e| format!("encode proxy-models.json: {e}"))?;
            write_private_file(&p, &bytes)?;
            Some((p, tok.clone()))
        } else {
            None
        };

        let mut cmd = Command::new(&cfg.remote_azo_bin);
        cmd.arg("--server")
            .arg("--managed-child")
            .arg(&spec_path)
            .arg("--state-root")
            .arg(&remote_home)
            .arg("--local-state-root")
            .arg(&remote_local)
            .arg("--store-root")
            .arg(&remote_coord)
            .arg("--project")
            .arg(remote_project)
            .arg("--cwd")
            .arg(&remote_workdir)
            .arg("--ws")
            .arg("127.0.0.1:0");
        if let Some((ref cfg_path, ref tok)) = proxy_cfg_path {
            cmd.arg("--config")
                .arg(cfg_path)
                .env(crate::llm_proxy::PROXY_TOKEN_ENV_VAR, tok);
        }
        cmd.args(&cfg.remote_extra_args)
            .env("AZO_HOME", &remote_home)
            .env_remove("AZO_TUI_WS_BACKEND_CMD")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
        for (k, v) in &cfg.remote_env {
            cmd.env(k, v);
        }
        #[cfg(unix)]
        {
            // Isolate simulated remote host process in its own process group so parent
            // IpcDriver process-group reaping during `/reload` or shutdown does not SIGKILL it.
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn remote azo '{}': {e}", cfg.remote_azo_bin))?;

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if ready_path.is_file() {
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                let stderr_text =
                    std::fs::read_to_string(run_dir.join("child.stderr.log")).unwrap_or_default();
                return Err(format!(
                    "remote azo child exited before ready ({status}): {stderr_text}"
                ));
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                let stderr_text =
                    std::fs::read_to_string(run_dir.join("child.stderr.log")).unwrap_or_default();
                return Err(format!(
                    "timed out waiting for remote azo child ready.json: {stderr_text}"
                ));
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        let raw_ready = std::fs::read_to_string(&ready_path)
            .map_err(|e| format!("read ready.json: {e}"))?;
        let ready_val: Value =
            serde_json::from_str(&raw_ready).map_err(|e| format!("parse ready.json: {e}"))?;
        let ws_url = ready_val
            .get("websocket_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let instance_id = ready_val
            .get("instance_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        // Read remote auth_token & title from remote FsLiveRegistry record.
        let live_rec = read_local_shim_live_records(&remote_coord)
            .into_iter()
            .find(|r| r.instance_id == instance_id || r.session_id == child_session_id);
        let remote_auth_token = live_rec.as_ref().and_then(|r| r.auth_token.clone());
        let title = live_rec
            .as_ref()
            .map(|r| r.title.clone())
            .unwrap_or_default();
        let session_kind = live_rec
            .as_ref()
            .map(|r| r.kind.clone())
            .unwrap_or_else(|| String::from("subagent"));

        return Ok(RemoteChildReady {
            session_id: child_session_id.to_string(),
            remote_ctrl_sock: ctrl_sock_path.to_string_lossy().into_owned(),
            remote_ws_url: ws_url,
            remote_auth_token,
            remote_instance_id: instance_id,
            title,
            session_kind,
        });
    }

    // Real SSH mode (`ssh <ssh_args> <target> sh -c ...`)
    let target = target_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.target.as_str())
        .trim();
    if target.is_empty() {
        return Err(String::from(
            "no SSH target configured (set ssh_placement.target in /config -> Plugins, ssh-placement.json, or pass placement_params.target / placement='ssh:user@host')",
        ));
    }
    let safe_sid = safe_component(child_session_id);
    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let remote_wd_expr = if let Some(wd) = workdir_override.filter(|s| !s.trim().is_empty()) {
        shell_quote(wd)
    } else if !cfg.remote_workdir.trim().is_empty() {
        shell_quote(cfg.remote_workdir.trim())
    } else {
        String::from("\"$HOME\"")
    };

    let mut effective_bootstrap = bootstrap.clone();
    if let Some(lp) = llm_proxy
        && let Some(ref prof_opt) = lp.bootstrap_llm_profile
        && let Some(arr) = effective_bootstrap.as_array_mut()
    {
        arr.push(managed_start_llm_profile_envelope(prof_opt.as_deref()));
    }

    let spec_template = json!({
        "session_id": child_session_id,
        "init": session_init,
        "created_by": parent_session_id,
        "active_owner": owner,
        "bootstrap": effective_bootstrap,
        "cancel_immediately": false,
        "control_socket_path": "__CTRL_SOCK__",
        "ready_file_path": "__READY_FILE__",
        "lifecycle_locked": true,
        "owned_by_parent": true,
        "initial_lifecycle": effective_lifecycle,
        "initial_lifecycle_holder": "",
        "tree_depth": 1,
    });
    let spec_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        serde_json::to_vec(&spec_template).map_err(|e| format!("encode spec: {e}"))?,
    );

    let mut env_prefix = String::new();
    for (k, v) in &cfg.remote_env {
        env_prefix.push_str(&format!("{k}={} ", shell_quote(v)));
    }
    let mut proxy_setup_block = String::new();
    let mut proxy_cli_arg = String::new();
    if let Some(lp) = llm_proxy
        && let (Some(cfg_val), Some(tok), Some(rport)) =
            (&lp.config_json, &lp.token, lp.remote_port)
    {
        let cfg_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(cfg_val)
                .map_err(|e| format!("encode proxy config: {e}"))?,
        );
        let hybrid_b64 = match &lp.hybrid_fallback {
            Some((native_id, api, namespaced_id)) => base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                serde_json::to_vec(&json!({
                    "native_id": native_id,
                    "api": api,
                    "namespaced_id": namespaced_id,
                }))
                .map_err(|e| format!("encode hybrid fallback: {e}"))?,
            ),
            None => String::new(),
        };
        env_prefix.push_str(&format!(
            "{}={} ",
            crate::llm_proxy::PROXY_TOKEN_ENV_VAR,
            shell_quote(tok)
        ));
        proxy_cli_arg = String::from(" --config \"$RDIR/proxy-models.json\"");
        proxy_setup_block = format!(
            r#"PROXY_CFG="$RDIR/proxy-models.json"
rm -f "$PROXY_CFG"
python3 - "$PROXY_CFG" "$SPEC" "$RHOME" "{cfg_b64}" "{hybrid_b64}" "{rport}" <<'PYEOF'
import base64, json, os, socket, sys, time
out_path, spec_path, rhome, cfg_b64, hybrid_b64, rport = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
cfg = json.loads(base64.b64decode(cfg_b64))
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f)
if hybrid_b64:
    hb = json.loads(base64.b64decode(hybrid_b64))
    pid = hb["native_id"]
    api = (hb.get("api") or "").strip()
    namespaced = hb["namespaced_id"]
    models_yaml = os.path.join(rhome, "config", "models.yaml")
    has_profile = False
    try:
        with open(models_yaml, "r", encoding="utf-8", errors="ignore") as f:
            needle = f"  {{pid}}:"
            has_profile = any(line.startswith(needle) for line in f)
    except OSError:
        pass
    has_key = True
    if api in ("anthropic", "anthropic_messages"):
        has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    elif api in ("gemini", "google", "google_genai"):
        has_key = bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
    elif api in ("openai", "openai_responses", "openai_compat", "chat_completions"):
        has_key = bool(os.environ.get("OPENAI_API_KEY"))
    if not (has_profile and has_key):
        spec = json.load(open(spec_path))
        ms_payload = json.dumps({{"epoch": 1, "session_settings": {{"llm.profile": {{"type": "str", "v": namespaced}}}}}}).encode()
        spec.setdefault("bootstrap", []).append({{"kind": "ms.managed.start", "payload_base64": base64.b64encode(ms_payload).decode()}})
        fd2 = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd2, "w") as f2:
            json.dump(spec, f2)
deadline = time.monotonic() + 3.0
while time.monotonic() < deadline:
    try:
        s = socket.create_connection(("127.0.0.1", rport), 0.2)
        s.close()
        break
    except OSError:
        time.sleep(0.05)
PYEOF
"#,
        );
    }
    let extra_args: String = cfg
        .remote_extra_args
        .iter()
        .map(|a| format!(" {}", shell_quote(a)))
        .collect();

    let sock_fname = short_sock_name("c", child_session_id);
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
RWD={remote_wd_expr}
COORD="$RHOME/projects/{proj_raw}/coordination"
RDIR="$RHOME/ssh-runtime/{safe_sid}"
SDIR="/tmp/azo-ssh-$(id -u)"
mkdir -p "$RDIR" "$SDIR" "$RHOME/local" "$COORD" "$RWD"
chmod 700 "$RDIR" "$SDIR"
CTRL="$SDIR/{sock_fname}"
READY="$RDIR/ready.json"
SPEC="$RDIR/launch-spec.json"
rm -f "$CTRL" "$READY" "$SPEC"
python3 - "$SPEC" "$CTRL" "$READY" <<'PYEOF'
import base64, json, os, sys
spec = json.loads(base64.b64decode("{spec_b64}"))
spec["control_socket_path"] = sys.argv[2]
spec["ready_file_path"] = sys.argv[3]
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(spec, f)
PYEOF
{proxy_setup_block}{env_prefix}AZO_HOME="$RHOME" nohup {azo_bin} --server --managed-child "$SPEC" \
  --state-root "$RHOME" --local-state-root "$RHOME/local" --store-root "$COORD" \
  --project {proj} --cwd "$RWD" --ws 127.0.0.1:0{proxy_cli_arg}{extra_args} \
  </dev/null >"$RDIR/child.stdout.log" 2>"$RDIR/child.stderr.log" &
CPID=$!
i=0
while [ ! -f "$READY" ]; do
  if ! kill -0 "$CPID" 2>/dev/null; then
    echo "REMOTE_CHILD_EXITED:" >&2
    cat "$RDIR/child.stderr.log" >&2
    exit 1
  fi
  i=$((i+1))
  if [ "$i" -gt 400 ]; then
    echo "REMOTE_CHILD_TIMEOUT" >&2
    exit 1
  fi
  sleep 0.05
done
python3 - "$READY" "$COORD/records/live" <<'PYEOF'
import glob, json, os, sys
ready = json.load(open(sys.argv[1]))
iid = ready.get("instance_id") or ""
sid = ready.get("session_id") or ""
tok = None
title = ""
kind = "subagent"
for p in glob.glob(os.path.join(sys.argv[2], "*.json")):
    try:
        v = json.load(open(p)).get("value", {{}})
        if v.get("instance_id") == iid or v.get("session_id") == sid:
            tok = v.get("auth_token")
            title = v.get("title") or ""
            kind = v.get("kind") or "subagent"
            break
    except Exception:
        pass
print(json.dumps({{
    "session_id": sid,
    "pid": ready.get("pid", 0),
    "remote_ctrl_sock": ready.get("control_socket_path", ""),
    "remote_ws_url": ready.get("websocket_url", ""),
    "remote_auth_token": tok,
    "remote_instance_id": iid,
    "title": title,
    "session_kind": kind,
}}))
PYEOF
"#,
        azo_bin = shell_quote(&cfg.remote_azo_bin),
        proj = shell_quote(remote_project),
        proj_raw = safe_component(remote_project),
    );

    let out = run_ssh_command(cfg, target, &script).await?;
    let ready: RemoteChildReady = serde_json::from_str(out.trim())
        .map_err(|e| format!("parse remote ssh ready JSON: {e} (raw: {out})"))?;
    Ok(ready)
}

async fn run_ssh_command(cfg: &SshConfig, target: &str, script: &str) -> Result<String, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err(String::from(
            "no SSH target configured (set ssh_placement.target in /config -> Plugins or ssh-placement.json)",
        ));
    }
    let mut child = Command::new(&cfg.ssh_bin)
        .args(&cfg.ssh_args)
        .arg(target)
        .arg("sh -s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ssh '{}': {e}", cfg.ssh_bin))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|e| format!("write ssh stdin: {e}"))?;
        let _ = stdin.shutdown().await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("wait ssh '{}': {e}", cfg.ssh_bin))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ssh command on '{target}' failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Start an `ssh -N -L <local_sock>:<remote_sock> <target>` forward and wait for `<local_sock>`.
pub async fn start_ssh_unix_forward(
    cfg: &SshConfig,
    target: &str,
    local_sock: &Path,
    remote_sock: &str,
) -> Result<Child, String> {
    let _ = std::fs::remove_file(local_sock);
    let forward_spec = format!("{}:{remote_sock}", local_sock.display());
    let mut child = Command::new(&cfg.ssh_bin)
        .args(&cfg.ssh_args)
        .arg("-N")
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-L")
        .arg(&forward_spec)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ssh unix forward: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    while !local_sock.exists() {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!("ssh unix forward exited early ({st})"));
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            return Err(String::from("timed out waiting for ssh unix forward socket"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(child)
}

/// Start an `ssh -N -L 127.0.0.1:<local_port>:127.0.0.1:<remote_port> <target>` forward.
pub async fn start_ssh_tcp_forward(
    cfg: &SshConfig,
    target: &str,
    remote_ws_url: &str,
) -> Result<(String, Child), String> {
    let rest = remote_ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("expected ws:// remote URL, got '{remote_ws_url}'"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/session"),
    };
    let remote_port: u16 = authority
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .ok_or_else(|| format!("cannot parse remote ws port from '{remote_ws_url}'"))?;

    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("allocate local tunnel port: {e}"))?;
    let local_port = probe
        .local_addr()
        .map_err(|e| format!("local tunnel port addr: {e}"))?
        .port();
    drop(probe);

    let forward_spec = format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}");
    let mut child = Command::new(&cfg.ssh_bin)
        .args(&cfg.ssh_args)
        .arg("-N")
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-L")
        .arg(&forward_spec)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ssh tcp forward: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .is_ok()
        {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!("ssh tcp forward exited early ({st})"));
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            return Err(String::from("timed out waiting for ssh tcp forward"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    Ok((format!("ws://127.0.0.1:{local_port}{path}"), child))
}

/// Allocate an ephemeral loopback port on the remote SSH host.
pub async fn pick_remote_free_port(cfg: &SshConfig, target: &str) -> Result<u16, String> {
    let out = run_ssh_command(
        cfg,
        target,
        "python3 -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\",0)); print(s.getsockname()[1]); s.close()'",
    )
    .await?;
    out.trim()
        .parse::<u16>()
        .map_err(|e| format!("parse remote free port '{}': {e}", out.trim()))
}

/// Start an `ssh -N -R 127.0.0.1:<remote_port>:127.0.0.1:<local_port> <target>` reverse tunnel.
pub async fn start_ssh_reverse_tcp_forward(
    cfg: &SshConfig,
    target: &str,
    remote_port: u16,
    local_port: u16,
) -> Result<Child, String> {
    let forward_spec = format!("127.0.0.1:{remote_port}:127.0.0.1:{local_port}");
    let mut child = Command::new(&cfg.ssh_bin)
        .args(&cfg.ssh_args)
        .arg("-N")
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-R")
        .arg(&forward_spec)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ssh reverse tcp forward: {e}"))?;

    // Brief early-exit check (the remote launch script also waits for the port to bind).
    tokio::time::sleep(Duration::from_millis(120)).await;
    if let Ok(Some(st)) = child.try_wait() {
        return Err(format!("ssh reverse tcp forward exited early ({st})"));
    }
    Ok(child)
}

pub async fn list_remote_saved_sessions(
    cfg: &SshConfig,
    local_root: &Path,
    project: &str,
) -> Result<Vec<RemoteSavedEntry>, String> {
    let remote_project = cfg.effective_project(project);
    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        return Ok(read_local_shim_saved_sessions(&remote_home, remote_project));
    }
    if cfg.target.trim().is_empty() {
        return Ok(Vec::new());
    }
    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
python3 - "$RHOME" {proj} <<'PYEOF'
import glob, json, os, struct, sys
rhome, proj = sys.argv[1], sys.argv[2]
sroot = os.path.join(rhome, "projects", proj, "sessions")
sdir = os.path.join(sroot, "sessions")
bdir = os.path.join(sroot, "blobs")

def decode_ckpt(path):
    raw = open(path, "rb").read()
    if raw == b"AZOTOMB1" or len(raw) < 64 or raw[:8] != b"AZOCKPT1":
        return None
    body = raw[:-32]
    pos = 8
    ver, flags = struct.unpack_from("<HH", body, pos); pos += 4
    has_meta = (flags & 1) != 0
    seq, _gen = struct.unpack_from("<QQ", body, pos); pos += 16
    (slen,) = struct.unpack_from("<I", body, pos); pos += 4
    sid = body[pos:pos+slen].decode("utf-8"); pos += slen
    (ops_len,) = struct.unpack_from("<I", body, pos); pos += 4
    for _ in range(ops_len):
        pos += 16
        (n,) = struct.unpack_from("<I", body, pos); pos += 4 + n
        (n,) = struct.unpack_from("<I", body, pos); pos += 4 + n
        pos += 1
        if has_meta:
            tag = body[pos]; pos += 1
            if tag == 1:
                (mlen,) = struct.unpack_from("<I", body, pos); pos += 4 + mlen
    (slices_len,) = struct.unpack_from("<I", body, pos); pos += 4
    meta_raw = None
    for _ in range(slices_len):
        (n,) = struct.unpack_from("<I", body, pos); pos += 4
        slice_id = body[pos:pos+n].decode("utf-8"); pos += n
        pos += 4
        kind = body[pos]; pos += 1
        if kind == 0:
            (blen,) = struct.unpack_from("<I", body, pos); pos += 4
            if slice_id == "l3.frontend.meta":
                meta_raw = body[pos:pos+blen]
            pos += blen
        elif kind == 1:
            dg = body[pos:pos+32].hex(); pos += 40
            if slice_id == "l3.frontend.meta":
                bp = os.path.join(bdir, dg[:2], dg)
                if os.path.isfile(bp):
                    meta_raw = open(bp, "rb").read()
        else:
            return None
    return seq, sid, meta_raw

out = []
if os.path.isdir(sdir):
    for d in os.listdir(sdir):
        cdir = os.path.join(sdir, d, "commits")
        if not os.path.isdir(cdir):
            continue
        best = None
        earliest = None
        for cf in glob.glob(os.path.join(cdir, "*.ckpt")):
            try:
                dec = decode_ckpt(cf)
                if not dec:
                    continue
                seq, sid, meta_raw = dec
                ts = int(os.path.getmtime(cf) * 1000)
                if earliest is None or ts < earliest:
                    earliest = ts
                if best is None or seq >= best[0]:
                    best = (seq, ts, sid, meta_raw)
            except Exception:
                pass
        if not best:
            continue
        _, updated, sid, raw = best
        if not sid:
            continue
        title, desc, parent, bp, kind = "", "", "", "", "default"
        if raw:
            try:
                pos = 0
                vals = []
                for _ in range(5):
                    (n,) = struct.unpack_from("<I", raw, pos); pos += 4
                    vals.append(raw[pos:pos+n].decode("utf-8")); pos += n
                title, desc, parent, bp, k = vals
                if k.strip():
                    kind = k
            except Exception:
                pass
        out.append({{
            "session_id": sid, "title": title, "description": desc,
            "parent_session_id": parent, "branch_point_item_id": bp, "kind": kind,
            "created_at_ms": earliest or updated, "updated_at_ms": updated,
        }})
out.sort(key=lambda x: x["updated_at_ms"], reverse=True)
print(json.dumps(out))
PYEOF
"#,
        proj = shell_quote(remote_project),
    );
    let out = run_ssh_command(cfg, &cfg.target, &script).await?;
    serde_json::from_str(out.trim()).map_err(|e| format!("parse remote saved sessions: {e}"))
}

pub async fn list_remote_live_sessions(
    cfg: &SshConfig,
    local_root: &Path,
    project: &str,
) -> Result<Vec<RemoteLiveEntry>, String> {
    let remote_project = cfg.effective_project(project);
    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        let coord = remote_home.join("live");
        return Ok(read_local_shim_live_records(&coord)
            .into_iter()
            .filter(|r| !r.status.eq_ignore_ascii_case("stopped"))
            .collect());
    }
    if cfg.target.trim().is_empty() {
        return Ok(Vec::new());
    }
    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let proj_safe = safe_component(remote_project);
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
python3 - "$RHOME/projects/{proj_safe}/coordination/records/live" <<'PYEOF'
import glob, json, os, sys
out = []
if os.path.isdir(sys.argv[1]):
    for p in glob.glob(os.path.join(sys.argv[1], "*.json")):
        try:
            v = json.load(open(p)).get("value", {{}})
            st = (v.get("status") or "").lower()
            if st == "stopped":
                continue
            pid = v.get("pid")
            if isinstance(pid, int) and pid > 0:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    continue
                except PermissionError:
                    pass
            md = v.get("metadata") or {{}}
            out.append({{
                "session_id": v.get("session_id") or "",
                "instance_id": v.get("instance_id") or "",
                "title": v.get("title") or "",
                "description": v.get("description") or "",
                "kind": v.get("kind") or "default",
                "parent_session_id": md.get("parent_session_id") or "",
                "status": v.get("status") or "running",
                "lifecycle": md.get("lifecycle") or "",
                "lifecycle_holder": md.get("lifecycle_holder") or "",
                "websocket_url": v.get("websocket_url") or "",
                "auth_token": v.get("auth_token"),
                "started_at_ms": int((v.get("started_at") or 0) * 1000),
                "updated_at_ms": int((v.get("updated_at") or 0) * 1000),
            }})
        except Exception:
            pass
print(json.dumps(out))
PYEOF
"#
    );
    let out = run_ssh_command(cfg, &cfg.target, &script).await?;
    serde_json::from_str(out.trim()).map_err(|e| format!("parse remote live sessions: {e}"))
}

pub async fn delete_remote_saved_session(
    cfg: &SshConfig,
    local_root: &Path,
    project: &str,
    session_id: &str,
) -> Result<(), String> {
    let remote_project = cfg.effective_project(project);
    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        let store_root = remote_home
            .join("projects")
            .join(remote_project)
            .join("sessions");
        let sessions_dir = store_root.join("sessions");
        let blobs_dir = store_root.join("blobs");
        if let Ok(rd) = std::fs::read_dir(&sessions_dir) {
            for entry in rd.flatten() {
                let cdir = entry.path().join("commits");
                if let Ok(crd) = std::fs::read_dir(&cdir) {
                    for ce in crd.flatten() {
                        if let Some(dec) = decode_ckpt_file(&ce.path(), &blobs_dir)
                            && dec.session_id == session_id
                        {
                            std::fs::remove_dir_all(entry.path())
                                .map_err(|e| format!("delete remote session dir: {e}"))?;
                            return Ok(());
                        }
                    }
                }
            }
        }
        return Err(format!("remote session '{session_id}' not found"));
    }
    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
python3 - "$RHOME" {proj} {sid} <<'PYEOF'
import glob, os, shutil, struct, sys
rhome, proj, target_sid = sys.argv[1], sys.argv[2], sys.argv[3]
sdir = os.path.join(rhome, "projects", proj, "sessions", "sessions")
if os.path.isdir(sdir):
    for d in os.listdir(sdir):
        full = os.path.join(sdir, d)
        for cf in glob.glob(os.path.join(full, "commits", "*.ckpt")):
            try:
                raw = open(cf, "rb").read()
                if len(raw) >= 64 and raw[:8] == b"AZOCKPT1":
                    (slen,) = struct.unpack_from("<I", raw, 28)
                    sid = raw[32:32+slen].decode("utf-8")
                    if sid == target_sid:
                        shutil.rmtree(full)
                        sys.exit(0)
            except Exception:
                pass
sys.stderr.write(f"remote session '{{target_sid}}' not found\n")
sys.exit(1)
PYEOF
"#,
        proj = shell_quote(remote_project),
        sid = shell_quote(session_id),
    );
    let _ = run_ssh_command(cfg, &cfg.target, &script).await?;
    Ok(())
}

/// Ensure a saved remote session is live (`azo --server --resume <session_id>`) and return its
/// live endpoint + remote auth token.
pub async fn revive_remote_saved_session(
    cfg: &SshConfig,
    local_root: &Path,
    project: &str,
    session_id: &str,
) -> Result<RemoteLiveEntry, String> {
    let existing = list_remote_live_sessions(cfg, local_root, project).await?;
    if let Some(live) = existing
        .into_iter()
        .find(|r| r.session_id == session_id && !r.websocket_url.is_empty())
    {
        return Ok(live);
    }

    let remote_project = cfg.effective_project(project);
    if cfg.local_shim_mode {
        let remote_home = cfg.effective_azo_home(local_root);
        let remote_local = remote_home.join("local");
        let remote_coord = remote_home.join("live");
        let remote_workdir = cfg.effective_workdir(&remote_home);
        std::fs::create_dir_all(&remote_local).ok();
        std::fs::create_dir_all(&remote_coord).ok();
        std::fs::create_dir_all(&remote_workdir).ok();
        let run_dir = remote_home
            .join("ssh-revive")
            .join(safe_component(session_id));
        std::fs::create_dir_all(&run_dir).ok();
        let stdout_log = std::fs::File::create(run_dir.join("revive.stdout.log"))
            .map_err(|e| format!("create revive stdout log: {e}"))?;
        let stderr_log = std::fs::File::create(run_dir.join("revive.stderr.log"))
            .map_err(|e| format!("create revive stderr log: {e}"))?;

        let mut cmd = Command::new(&cfg.remote_azo_bin);
        cmd.arg("--server")
            .arg("--resume")
            .arg(session_id)
            .arg("--lifecycle")
            .arg("background")
            .arg("--state-root")
            .arg(&remote_home)
            .arg("--local-state-root")
            .arg(&remote_local)
            .arg("--store-root")
            .arg(&remote_coord)
            .arg("--project")
            .arg(remote_project)
            .arg("--cwd")
            .arg(&remote_workdir)
            .arg("--ws")
            .arg("127.0.0.1:0")
            .args(&cfg.remote_extra_args)
            .env("AZO_HOME", &remote_home)
            .env_remove("AZO_TUI_WS_BACKEND_CMD")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
        for (k, v) in &cfg.remote_env {
            cmd.env(k, v);
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn remote revive azo: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(live) = read_local_shim_live_records(&remote_coord)
                .into_iter()
                .find(|r| {
                    r.session_id == session_id
                        && !r.status.eq_ignore_ascii_case("stopped")
                        && !r.websocket_url.is_empty()
                })
            {
                return Ok(live);
            }
            if let Ok(Some(st)) = child.try_wait() {
                let err = std::fs::read_to_string(run_dir.join("revive.stderr.log"))
                    .unwrap_or_default();
                return Err(format!("remote revive exited early ({st}): {err}"));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        return Err(format!(
            "timed out waiting for revived remote session '{session_id}'"
        ));
    }

    let remote_home_expr = if cfg.remote_azo_home.trim().is_empty() {
        String::from("\"$HOME/.local/share/azo-rs\"")
    } else {
        shell_quote(cfg.remote_azo_home.trim())
    };
    let remote_wd_expr = if !cfg.remote_workdir.trim().is_empty() {
        shell_quote(cfg.remote_workdir.trim())
    } else {
        String::from("\"$HOME\"")
    };
    let mut env_prefix = String::new();
    for (k, v) in &cfg.remote_env {
        env_prefix.push_str(&format!("{k}={} ", shell_quote(v)));
    }
    let extra_args: String = cfg
        .remote_extra_args
        .iter()
        .map(|a| format!(" {}", shell_quote(a)))
        .collect();
    let script = format!(
        r#"set -eu
RHOME={remote_home_expr}
RWD={remote_wd_expr}
COORD="$RHOME/projects/{proj_raw}/coordination"
mkdir -p "$RHOME/local" "$COORD" "$RWD"
{env_prefix}AZO_HOME="$RHOME" nohup {azo_bin} --server --resume {sid} --lifecycle background \
  --state-root "$RHOME" --local-state-root "$RHOME/local" --store-root "$COORD" \
  --project {proj} --cwd "$RWD" --ws 127.0.0.1:0{extra_args} \
  </dev/null >/dev/null 2>&1 &
"#,
        azo_bin = shell_quote(&cfg.remote_azo_bin),
        sid = shell_quote(session_id),
        proj = shell_quote(remote_project),
        proj_raw = safe_component(remote_project),
    );
    let _ = run_ssh_command(cfg, &cfg.target, &script).await?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(list) = list_remote_live_sessions(cfg, local_root, project).await
            && let Some(live) = list
                .into_iter()
                .find(|r| r.session_id == session_id && !r.websocket_url.is_empty())
        {
            return Ok(live);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!(
        "timed out waiting for revived remote session '{session_id}' over SSH"
    ))
}

#[cfg(unix)]
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open private file '{}': {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write private file '{}': {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync private file '{}': {e}", path.display()))
}

#[cfg(not(unix))]
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("write '{}': {e}", path.display()))
}
