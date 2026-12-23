#![forbid(unsafe_code)]
#![cfg(unix)]

//! Full-binary end-to-end stress tests for `azo-plugin-ssh-placement` exercising PRs 1–7 of
//! `azo-rs`:
//! 1. Remote SSH subagent spawn (`placement = "ssh"`), `WIRE_KIND_LOCAL_CWD_INIT`, host-bound
//!    authenticated dumb-forwarder WS proxy lease (`LiveRegistryOp::Reserve` -> `Publish` ->
//!    `Retire`) with `expected_hello_instance_id`, 401 auth rejection on wrong/missing token,
//!    `core.live_sessions` + idempotent `prepare_attach`, steering via `message_session`
//!    (`PlacedSessionSendStart`), multi-provider saved session catalog (`ssh` + `local`), and
//!    `/session load ssh:<id>` -> `Revive` -> `core.attach` + idempotent `prepare_attach`.
//! 2. Survivable op reconciliation across parent `/reload` (`reconcile_meta["session_id"]` +
//!    `driver/reconcile` + `azo-driver-sdk::adopt_op`) and `LiveRegistryOp::Rotate` lease refresh.
//! 3. Parent `Terminate` shutdown tearing down owned remote child and retiring local lease.
//! 4. Nested local-on-remote grandchild subagent spawned inside a remote SSH subagent.
//! 5. Parent `Leave` shutdown (`ParentSuspendLeave`) + `--resume` restoring the remote child.
//! 6. Explicit subagent cancellation (`cancel_session`) stopping remote child & retiring lease.
//! 7. Real SSH mode (`local_shim_mode: false` via mock SSH wrapper), remote catalog delete, and
//!    local catalog delete with `SessionCatalogReplyBody::NotFound` on clean misses.
//! 8. `ValidateSetting` accepting `sessions.default_durable_placement = "ssh"` for omitted
//!    placement launches.
//! 9. `ReloadGuard` refusing mode switches lacking placement handlers while a remote child runs.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn azo_bin() -> String {
    std::env::var("AZO_TEST_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| String::from("azo"))
}

fn plugin_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("ssh-placement-driver lives under <plugin>/crates/ssh-placement-driver")
        .to_path_buf()
}

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let p = PathBuf::from("/tmp").join(format!(
            "azo-ssh-e2e-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(c)
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------
// Mock OpenAI-compatible HTTP server (streaming SSE responses)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MockToolCall {
    id: String,
    name: String,
    arguments_json: String,
}

#[derive(Clone, Debug)]
enum MockTurn {
    Text(String),
    ToolCalls(Vec<MockToolCall>),
}

type TurnHandler = Arc<
    dyn Fn(Value) -> Pin<Box<dyn Future<Output = MockTurn> + Send>> + Send + Sync,
>;

async fn start_mock_llm(handler: TurnHandler) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _ = handle_mock_http(stream, h).await;
            });
        }
    });
    format!("http://{addr}/v1")
}

async fn handle_mock_http(mut stream: TcpStream, handler: TurnHandler) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_len: usize = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body: Value =
        serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap_or(Value::Null);
    let turn = handler(body).await;

    let sse_body = match turn {
        MockTurn::Text(text) => {
            let chunk1 = json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "content": text },
                    "finish_reason": null
                }]
            });
            let chunk2 = json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {},
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
            });
            format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
        }
        MockTurn::ToolCalls(calls) => {
            let tc_json: Vec<Value> = calls
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    json!({
                        "index": i,
                        "id": c.id,
                        "type": "function",
                        "function": { "name": c.name, "arguments": c.arguments_json }
                    })
                })
                .collect();
            let chunk1 = json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "tool_calls": tc_json },
                    "finish_reason": null
                }]
            });
            let chunk2 = json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {},
                    "finish_reason": "tool_calls"
                }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
            });
            format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
        }
    };

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        sse_body.len(),
        sse_body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers for azo server, WS client, and FsLiveRegistry inspection
// ---------------------------------------------------------------------------

struct EnvFixture {
    _guard: DirGuard,
    parent_home: PathBuf,
    parent_coord: PathBuf,
    parent_workdir: PathBuf,
    _remote_home: PathBuf,
    remote_coord: PathBuf,
    remote_workdir: PathBuf,
    plugin_cfg_path: PathBuf,
}

impl EnvFixture {
    fn new(tag: &str, mock_url: &str) -> Self {
        let guard = DirGuard::new(tag);
        let root = guard.path().to_path_buf();
        let parent_home = root.join("parent-home");
        let parent_coord = root.join("parent-live");
        let parent_workdir = root.join("parent-work");
        let remote_home = root.join("remote-home");
        let remote_coord = remote_home.join("live");
        let remote_workdir = remote_home.join("work");
        for d in [
            &parent_home,
            &parent_coord,
            &parent_workdir,
            &remote_home,
            &remote_coord,
            &remote_workdir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let plugin_cfg_path = root.join("ssh-placement-test.json");
        let cfg = json!({
            "target": "mockuser@mockhost.example",
            "ssh_bin": "ssh",
            "ssh_args": ["-o", "BatchMode=yes"],
            "remote_azo_bin": azo_bin(),
            "remote_azo_home": remote_home,
            "remote_workdir": remote_workdir,
            "remote_project": "ssh-e2e-proj",
            "remote_extra_args": [
                "--no-plugins",
                "--no-tmux",
                "--api", "openai_compat",
                "--model", "mock-gpt",
                "--endpoint", mock_url
            ],
            "remote_env": {
                "OPENAI_API_KEY": "test-key"
            },
            "local_shim_mode": true
        });
        fs::write(&plugin_cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        Self {
            _guard: guard,
            parent_home,
            parent_coord,
            parent_workdir,
            _remote_home: remote_home,
            remote_coord,
            remote_workdir,
            plugin_cfg_path,
        }
    }

    fn spawn_parent(&self, mock_url: &str, ready_name: &str) -> (ChildGuard, PathBuf) {
        self.spawn_parent_with_args(mock_url, ready_name, &[])
    }

    fn spawn_parent_with_args(
        &self,
        mock_url: &str,
        ready_name: &str,
        extra_args: &[&str],
    ) -> (ChildGuard, PathBuf) {
        let ready_file = self._guard.path().join(ready_name);
        let _ = fs::remove_file(&ready_file);
        let stderr_log =
            fs::File::create(self._guard.path().join(format!("{ready_name}.stderr.log"))).unwrap();
        let mut cmd = Command::new(azo_bin());
        cmd.arg("--server")
            .arg("--no-tmux")
            .arg("--plugin")
            .arg(plugin_dir())
            .arg("--state-root")
            .arg(&self.parent_home)
            .arg("--store-root")
            .arg(&self.parent_coord)
            .arg("--project")
            .arg("ssh-e2e-proj")
            .arg("--cwd")
            .arg(&self.parent_workdir)
            .arg("--ws")
            .arg("127.0.0.1:0")
            .arg("--ready-file")
            .arg(&ready_file)
            .arg("--api")
            .arg("openai_compat")
            .arg("--model")
            .arg("mock-gpt")
            .arg("--endpoint")
            .arg(mock_url)
            .args(extra_args)
            .env("AZO_HOME", &self.parent_home)
            .env("AZO_SSH_PLACEMENT_CONFIG", &self.plugin_cfg_path)
            .env("OPENAI_API_KEY", "test-key")
            .env_remove("AZO_WIRE_LIVE_OWNER_PID")
            .env_remove("AZO_TUI_LIVE_SESSION_SCOPE")
            .env_remove("AZO_TUI_LIFECYCLE_HOLDER")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log));
        let child = cmd.spawn().expect("spawn parent azo server");
        (ChildGuard::new(child), ready_file)
    }

    /// Create a fixture with `local_shim_mode: false` using a real executable mock `ssh`
    /// wrapper script that executes remote shell commands via `/bin/sh -c` and forwards
    /// `-N -L` Unix-socket & TCP tunnels in Python!
    fn new_real_ssh_mock(tag: &str, mock_url: &str) -> Self {
        let mut fx = Self::new(tag, mock_url);
        fx.remote_coord = fx
            ._remote_home
            .join("projects")
            .join("ssh-e2e-proj")
            .join("coordination");
        fs::create_dir_all(&fx.remote_coord).unwrap();
        let ssh_wrapper = fx._guard.path().join("mock-ssh.py");
        let script = r#"#!/usr/bin/env python3
import os, select, socket, subprocess, sys, threading

args = sys.argv[1:]
forward_spec = None
no_cmd = False
i = 0
positional = []
while i < len(args):
    a = args[i]
    if a == "-N":
        no_cmd = True
        i += 1
    elif a == "-L":
        forward_spec = args[i + 1]
        i += 2
    elif a in ("-o", "-p", "-i", "-l", "-F"):
        i += 2
    elif a.startswith("-"):
        i += 1
    else:
        positional.extend(args[i:])
        break

if no_cmd and forward_spec:
    def pipe(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except Exception:
            pass
        finally:
            try: b.shutdown(socket.SHUT_WR)
            except Exception: pass

    parts = forward_spec.split(":")
    if len(parts) == 2 and parts[0].startswith("/"):
        local_sock, remote_sock = parts[0], parts[1]
        try: os.unlink(local_sock)
        except FileNotFoundError: pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(local_sock)
        srv.listen(32)
        while True:
            cli, _ = srv.accept()
            up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                up.connect(remote_sock)
            except Exception:
                cli.close()
                up.close()
                continue
            threading.Thread(target=pipe, args=(cli, up), daemon=True).start()
            threading.Thread(target=pipe, args=(up, cli), daemon=True).start()
    elif len(parts) == 4:
        lhost, lport, rhost, rport = parts[0], int(parts[1]), parts[2], int(parts[3])
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((lhost, lport))
        srv.listen(32)
        while True:
            cli, _ = srv.accept()
            up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                up.connect((rhost, rport))
            except Exception:
                cli.close()
                up.close()
                continue
            threading.Thread(target=pipe, args=(cli, up), daemon=True).start()
            threading.Thread(target=pipe, args=(up, cli), daemon=True).start()
    sys.exit(2)

# Remote command execution: positional = [target, remote_cmd...] (supports `sh -s` reading stdin!)
remote_cmd = " ".join(positional[1:])
proc = subprocess.run(["/bin/sh", "-c", remote_cmd], stdin=sys.stdin, start_new_session=True)
sys.exit(proc.returncode)
"#;
        fs::write(&ssh_wrapper, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ssh_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg = json!({
            "target": "mockuser@mockhost.example",
            "ssh_bin": ssh_wrapper,
            "ssh_args": ["-o", "BatchMode=yes"],
            "remote_azo_bin": azo_bin(),
            "remote_azo_home": fx._remote_home,
            "remote_workdir": fx.remote_workdir,
            "remote_project": "ssh-e2e-proj",
            "remote_extra_args": [
                "--no-plugins",
                "--no-tmux",
                "--api", "openai_compat",
                "--model", "mock-gpt",
                "--endpoint", mock_url
            ],
            "remote_env": {
                "OPENAI_API_KEY": "test-key"
            },
            "local_shim_mode": false
        });
        fs::write(&fx.plugin_cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        fx
    }
}

async fn wait_ready_file(path: &Path, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
        {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let stderr = fs::read_to_string(path.with_extension("json.stderr.log"))
        .or_else(|_| fs::read_to_string(format!("{}.stderr.log", path.display())))
        .unwrap_or_default();
    panic!(
        "timed out waiting for ready file '{}'; stderr:\n{}",
        path.display(),
        stderr
    );
}

fn read_live_records(coord_dir: &Path) -> Vec<Value> {
    let live_dir = coord_dir.join("records").join("live");
    let Ok(rd) = fs::read_dir(&live_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        if e.path().extension().and_then(|x| x.to_str()) == Some("json")
            && let Ok(raw) = fs::read_to_string(e.path())
            && let Ok(env) = serde_json::from_str::<Value>(&raw)
            && let Some(val) = env.get("value")
        {
            out.push(val.clone());
        }
    }
    out
}

async fn wait_live_record<F>(coord_dir: &Path, timeout: Duration, desc: &str, mut pred: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(rec) = read_live_records(coord_dir).into_iter().find(&mut pred) {
            return rec;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let cur = read_live_records(coord_dir);
    panic!("timed out waiting for live record ({desc}); current records: {cur:?}");
}

async fn connect_ws(ws_url: &str, auth_token: Option<&str>) -> (WsStream, Value) {
    let mut req = ws_url.into_client_request().expect("ws client request");
    if let Some(tok) = auth_token {
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
    }
    let (mut ws, _) = connect_async(req).await.expect("connect ws");
    let hello = match tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("hello timeout")
        .expect("ws stream open")
        .expect("hello frame")
    {
        Message::Text(t) => serde_json::from_str::<Value>(&t).expect("hello json"),
        other => panic!("expected text hello, got {other:?}"),
    };
    assert_eq!(hello["type"], "hello");
    (ws, hello)
}

async fn subscribe_all(ws: &mut WsStream) {
    ws.send(Message::Text(
        json!({
            "type": "subscribe",
            "render_channels": ["user"],
            "state_keys": [
                "core.meta",
                "core.sessions",
                "core.session_catalog",
                "core.live_sessions",
                "core.status",
                "core.commands",
                "core.capabilities",
                "core.inspector",
                "core.attach"
            ],
            "state_prefixes": ["ui."],
            "event_streams": ["core.transcript", "core"],
            "plugin_settings_v1": true,
            "state_cursor": 0,
            "event_cursor": 0,
            "transcript_hydration": {
                "mode": "chunked-v1",
                "max_frame_bytes": 1_048_576,
                "force_snapshot": true
            }
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send subscribe");
}

async fn send_user_text(ws: &mut WsStream, text: &str) {
    ws.send(Message::Text(
        json!({
            "type": "send",
            "channel": "user_text",
            "payload": { "text": text, "attachments": [] }
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send user_text");
}

async fn send_slash_command(ws: &mut WsStream, raw: &str) {
    ws.send(Message::Text(
        json!({
            "type": "send",
            "channel": "slash_command",
            "payload": { "raw": raw }
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send slash_command");
}

async fn send_control(ws: &mut WsStream, payload: Value) {
    ws.send(Message::Text(
        json!({
            "type": "send",
            "channel": "control",
            "payload": payload
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send control");
}

async fn wait_ws_frame<F>(ws: &mut WsStream, timeout: Duration, desc: &str, mut pred: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                if let Ok(v) = serde_json::from_str::<Value>(&t) {
                    if pred(&v) {
                        return v;
                    }
                    if seen.len() < 40 {
                        seen.push(v);
                    }
                }
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                panic!("ws closed while waiting for ({desc}); last frames: {seen:?}");
            }
            Ok(Some(Err(e))) => {
                panic!("ws error while waiting for ({desc}): {e}");
            }
            Err(_) => break,
            _ => {}
        }
    }
    panic!("timed out waiting for ws frame ({desc}); saw {} frames: {seen:?}", seen.len());
}

fn assert_no_collect_faults(ready_path: &Path) {
    let stderr_path = PathBuf::from(format!("{}.stderr.log", ready_path.display()));
    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        !stderr.contains("[azo-shell] collect query")
            && !stderr.contains("CollectRequiredReloadTags fault"),
        "expected ZERO Collect query faults in parent stderr ('{}'), found:\n{}",
        stderr_path.display(),
        stderr
    );
}

fn is_subagent_prompt(body: &Value) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("You are a subagent"))
}

fn extract_sub_job_id(text: &str) -> Option<String> {
    let idx = text.find("sub_")?;
    let rest = &text[idx..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    let cand = &rest[..end];
    if cand.len() > 4 {
        Some(cand.to_string())
    } else {
        None
    }
}

// =========================================================================
// Test 1 + Test 2: Spawn -> Proxy Auth & Attach -> Live Discovery &
// prepare_attach -> Steer -> Complete -> Lease Retire -> Saved Catalog List
// -> /session load ssh:<id> Revive -> Live Attach!
// =========================================================================

#[tokio::test]
async fn e2e_ssh_subagent_full_lifecycle_proxy_live_discovery_and_saved_revive() {
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);
    let child_saw_turn1 = Arc::new(AtomicBool::new(false));
    let child_saw_turn1_h = Arc::clone(&child_saw_turn1);
    let remote_sub_workdir_slot: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let remote_sub_workdir_h = Arc::clone(&remote_sub_workdir_slot);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let gate = Arc::clone(&child_gate_h);
        let saw1 = Arc::clone(&child_saw_turn1_h);
        let sub_wd = remote_sub_workdir_h.lock().unwrap().clone();
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                if txt.contains("STEER_PHASE_2") {
                    return MockTurn::ToolCalls(vec![MockToolCall {
                        id: String::from("call_child_fin_2"),
                        name: String::from("finish"),
                        arguments_json: json!({ "summary": "REMOTE_STEERED_DONE" }).to_string(),
                    }]);
                }
                if txt.contains("call_child_fin_1") {
                    return MockTurn::Text(String::from("Yielded phase 1 on remote host."));
                }
                saw1.store(true, Ordering::SeqCst);
                gate.notified().await;
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_child_fin_1"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "REMOTE_PHASE_1_YIELDED" }).to_string(),
                }]);
            }

            // Parent turns:
            if txt.contains("REMOTE_STEERED_DONE") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_REMOTE_STEERED_DONE"));
            }
            if txt.contains("call_parent_steer") {
                return MockTurn::Text(String::from("Steered remote SSH subagent, waiting..."));
            }
            if txt.contains("REMOTE_PHASE_1_YIELDED")
                && let Some(jid) = extract_sub_job_id(&txt)
            {
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_parent_steer"),
                    name: String::from("message_session"),
                    arguments_json: json!({
                        "session_id": jid,
                        "message": "STEER_PHASE_2",
                        "params": { "lifecycle": "terminate" }
                    })
                    .to_string(),
                }]);
            }
            if txt.contains("call_parent_launch") {
                return MockTurn::Text(String::from("Spawned remote SSH subagent, waiting..."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_parent_launch"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Run phase 1 on remote SSH host",
                    "params": {
                        "placement": "ssh",
                        "placement_params": { "workdir": sub_wd },
                        "lifecycle": "yield"
                    }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("full-lifecycle", &mock_url);
    let custom_remote_wd = fx.remote_workdir.join("experiment-42");
    fs::create_dir_all(&custom_remote_wd).unwrap();
    *remote_sub_workdir_slot.lock().unwrap() = custom_remote_wd.to_string_lossy().into_owned();

    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _hello) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;

    // 1. Verify parent advertises PR 4 live discovery capabilities!
    let caps = wait_ws_frame(&mut pws, Duration::from_secs(10), "core.capabilities", |v| {
        v["type"] == "state" && v["key"] == "core.capabilities"
    })
    .await;
    let caps_arr = caps["value"].as_array().expect("capabilities array");
    assert!(
        caps_arr.iter().any(|c| c == "control:refresh_live_sessions"),
        "missing control:refresh_live_sessions in {caps_arr:?}"
    );
    assert!(
        caps_arr.iter().any(|c| c == "control:prepare_attach"),
        "missing control:prepare_attach in {caps_arr:?}"
    );

    // 2. Ask parent to launch remote SSH subagent!
    send_user_text(&mut pws, "Launch remote SSH subagent now").await;

    // 3. Wait for remote child live record in REMOTE coord dir!
    let remote_child_rec = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child running",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    let child_sid = remote_child_rec["session_id"].as_str().unwrap().to_string();
    let remote_child_iid = remote_child_rec["instance_id"].as_str().unwrap().to_string();
    let remote_child_tok = remote_child_rec["auth_token"].as_str().map(String::from);

    // 4. Wait for host-bound local proxy lease (`plug-...`) in PARENT coord dir!
    let local_proxy_lease = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "parent local proxy lease for remote child",
        |r| {
            r["session_id"].as_str() == Some(child_sid.as_str())
                && r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-"))
                && r["status"].as_str() == Some("running")
        },
    )
    .await;
    let proxy_ws_url = local_proxy_lease["websocket_url"].as_str().unwrap().to_string();
    let proxy_tok = local_proxy_lease["auth_token"]
        .as_str()
        .expect("host-minted LocalSecret auth_token")
        .to_string();
    let proxy_iid = local_proxy_lease["instance_id"].as_str().unwrap().to_string();
    assert_ne!(
        Some(proxy_tok.as_str()),
        remote_child_tok.as_deref(),
        "local proxy must use host-minted LocalSecret distinct from remote child token"
    );

    // 5. Verify local authenticated proxy REJECTS unauthenticated / wrong-token clients!
    let no_auth_res = connect_async(proxy_ws_url.as_str()).await;
    assert!(
        no_auth_res.is_err(),
        "proxy must reject unauthenticated WS connection"
    );
    let mut bad_req = proxy_ws_url.as_str().into_client_request().unwrap();
    bad_req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_static("Bearer wrong-secret-token"),
    );
    assert!(
        connect_async(bad_req).await.is_err(),
        "proxy must reject wrong bearer token"
    );

    // 6. Verify local authenticated proxy ACCEPTS host-minted LocalSecret and relays remote child
    //    as a dumb forwarder (`expected_hello_instance_id` matches upstream `hello["instance_id"]`)!
    assert_eq!(
        local_proxy_lease["metadata"]["expected_hello_instance_id"].as_str(),
        Some(remote_child_iid.as_str()),
        "local proxy lease must publish expected_hello_instance_id = remote child instance_id: {local_proxy_lease}"
    );
    let (child_ws, child_hello) = connect_ws(&proxy_ws_url, Some(&proxy_tok)).await;
    assert_eq!(child_hello["session_id"].as_str(), Some(child_sid.as_str()));
    assert_eq!(
        child_hello["instance_id"].as_str(),
        Some(remote_child_iid.as_str()),
        "dumb-forwarder proxy must preserve upstream hello.instance_id verbatim"
    );
    drop(child_ws);

    // 7. Exercise `control:refresh_live_sessions` -> `core.live_sessions`!
    send_control(&mut pws, json!({ "type": "refresh_live_sessions" })).await;
    let live_state = wait_ws_frame(&mut pws, Duration::from_secs(10), "core.live_sessions ready", |v| {
        v["type"] == "state"
            && v["key"] == "core.live_sessions"
            && v["value"]["status"] == "ready"
            && v["value"]["entries"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|e| e["session_id"] == child_sid))
    })
    .await;
    let entry = live_state["value"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["session_id"] == child_sid)
        .unwrap();
    assert_eq!(entry["provider"], "ssh");
    assert_eq!(entry["requires_prepare_attach"], true);
    assert!(
        entry.get("websocket_url").is_none() || entry["websocket_url"].is_null(),
        "remote ListLive must not leak loopback websocket_url"
    );

    // 8. Exercise idempotent `control:prepare_attach` while run is active -> MUST reuse `proxy_iid`!
    send_control(
        &mut pws,
        json!({
            "type": "prepare_attach",
            "provider": "ssh",
            "session_id": child_sid,
            "instance_id": remote_child_iid
        }),
    )
    .await;
    let attach_state = wait_ws_frame(&mut pws, Duration::from_secs(10), "core.attach from prepare_attach", |v| {
        v["type"] == "state"
            && v["key"] == "core.attach"
            && v["value"]["session_id"] == child_sid
            && v["value"]["instance_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("plug-"))
    })
    .await;
    let prepared_iid = attach_state["value"]["instance_id"].as_str().unwrap().to_string();
    assert_eq!(
        prepared_iid, proxy_iid,
        "PrepareAttach for an active owned run must reuse its existing proxy lease instead of duplicating"
    );
    let prepared_rec = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(10),
        "prepared_attach local lease",
        |r| r["instance_id"].as_str() == Some(prepared_iid.as_str()),
    )
    .await;
    let (p_attach_ws, p_attach_hello) = connect_ws(
        prepared_rec["websocket_url"].as_str().unwrap(),
        prepared_rec["auth_token"].as_str(),
    )
    .await;
    assert_eq!(p_attach_hello["session_id"].as_str(), Some(child_sid.as_str()));
    assert_eq!(
        p_attach_hello["instance_id"].as_str(),
        Some(remote_child_iid.as_str())
    );
    drop(p_attach_ws);

    // 9. Release remote child gate -> phase 1 yields -> parent steers with message_session -> phase 2 terminates!
    while !child_saw_turn1.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child_gate.notify_waiters();
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(25),
        "parent confirms steered remote completion",
        |v| v.to_string().contains("PARENT_CONFIRMS_REMOTE_STEERED_DONE"),
    )
    .await;

    // 10. Verify local proxy lease was retired when the run finished!
    wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(10),
        "local proxy lease retired",
        |r| r["instance_id"].as_str() == Some(proxy_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;

    // 11. Wait for remote child to retire to stopped (saved on remote disk).
    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(10),
        "remote child stopped",
        |r| r["instance_id"].as_str() == Some(remote_child_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;

    // 12. Exercise PR 4 multi-provider saved catalog (`control:refresh_sessions`)!
    send_control(&mut pws, json!({ "type": "refresh_sessions" })).await;
    let cat_state = wait_ws_frame(&mut pws, Duration::from_secs(10), "core.session_catalog with ssh entry", |v| {
        v["type"] == "state"
            && v["key"] == "core.session_catalog"
            && v["value"]["status"] == "ready"
            && v["value"]["entries"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|e| e["session_id"] == child_sid && e["provider"] == "ssh")
                })
    })
    .await;
    assert!(
        cat_state["value"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["provider"] == "local"),
        "catalog must merge local AND ssh saved sessions"
    );

    // 13. Exercise `/session load ssh:<child_sid>` -> Revive -> local proxy lease -> core.attach!
    send_slash_command(&mut pws, &format!("/session load ssh:{child_sid}")).await;
    let revive_attach = wait_ws_frame(
        &mut pws,
        Duration::from_secs(20),
        "core.attach from /session load ssh:<id>",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.attach"
                && v["value"]["session_id"] == child_sid
                && v["value"]["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-") && id != prepared_iid)
        },
    )
    .await;
    let revived_iid = revive_attach["value"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let revived_lease = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(10),
        "revived ssh session local proxy lease",
        |r| r["instance_id"].as_str() == Some(revived_iid.as_str()) && r["status"].as_str() == Some("running"),
    )
    .await;
    let (rev_ws, rev_hello) = connect_ws(
        revived_lease["websocket_url"].as_str().unwrap(),
        revived_lease["auth_token"].as_str(),
    )
    .await;
    assert_eq!(rev_hello["session_id"].as_str(), Some(child_sid.as_str()));
    let revived_upstream_iid = rev_hello["instance_id"]
        .as_str()
        .expect("revived upstream hello.instance_id")
        .to_string();
    assert_eq!(
        revived_lease["metadata"]["expected_hello_instance_id"].as_str(),
        Some(revived_upstream_iid.as_str()),
        "revived proxy lease must set expected_hello_instance_id to upstream hello.instance_id"
    );
    drop(rev_ws);

    // 14. Exercise idempotent `prepare_attach` on the non-run revived remote session -> MUST reuse `revived_iid`!
    send_control(
        &mut pws,
        json!({
            "type": "prepare_attach",
            "provider": "ssh",
            "session_id": child_sid,
            "instance_id": revived_upstream_iid
        }),
    )
    .await;
    let idem_attach = wait_ws_frame(
        &mut pws,
        Duration::from_secs(10),
        "idempotent prepare_attach reuses revived proxy",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.attach"
                && v["value"]["session_id"] == child_sid
        },
    )
    .await;
    assert_eq!(
        idem_attach["value"]["instance_id"].as_str(),
        Some(revived_iid.as_str()),
        "repeated PrepareAttach for same (session_id, remote_instance_id) must reuse cached active_proxies lease; proxy_iid={proxy_iid}, revived_iid={revived_iid}, revived_upstream_iid={revived_upstream_iid}, parent_records={:?}",
        read_live_records(&fx.parent_coord)
    );
    assert_no_collect_faults(&ready_path);

    // Cleanly shut down revived remote server & parent.
    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 3: Survivable Op Reconciliation Across Parent `/reload`
// =========================================================================

#[tokio::test]
async fn e2e_ssh_subagent_survives_parent_reload_via_reconcile_adopt_op() {
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);
    let child_entered = Arc::new(AtomicBool::new(false));
    let child_entered_h = Arc::clone(&child_entered);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let gate = Arc::clone(&child_gate_h);
        let entered = Arc::clone(&child_entered_h);
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                entered.store(true, Ordering::SeqCst);
                gate.notified().await;
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_child_after_reload"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "SURVIVED_RELOAD_RESULT" }).to_string(),
                }]);
            }
            if txt.contains("SURVIVED_RELOAD_RESULT") {
                return MockTurn::Text(String::from("PARENT_RECEIVED_POST_RELOAD_RESULT"));
            }
            if txt.contains("call_launch_reload") {
                return MockTurn::Text(String::from("Waiting for remote SSH subagent..."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_reload"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Hold open across parent reload",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("reload-reconcile", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch SSH subagent before reload").await;

    // Wait until remote child is actively blocked inside its LLM turn.
    let remote_child = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child running before reload",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    let child_pid = remote_child["pid"].as_u64().unwrap();
    let child_sid = remote_child["session_id"].as_str().unwrap().to_string();
    let remote_child_iid = remote_child["instance_id"].as_str().unwrap().to_string();
    let pre_reload_proxy = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "pre-reload local proxy lease",
        |r| {
            r["session_id"].as_str() == Some(child_sid.as_str())
                && r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-"))
                && r["status"].as_str() == Some("running")
        },
    )
    .await;
    let pre_reload_proxy_iid = pre_reload_proxy["instance_id"].as_str().unwrap().to_string();

    while !child_entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Trigger in-process `/reload` on parent while remote SSH subagent is running!
    send_slash_command(&mut pws, "/reload").await;
    wait_ws_frame(&mut pws, Duration::from_secs(15), "reload completed notice", |v| {
        v["type"] == "state"
            && v["key"] == "core.status"
            && v["value"]["notice"]
                .as_str()
                .is_some_and(|n| n.contains("Reloaded session"))
    })
    .await;

    // Verify a fresh post-reload local proxy lease is ROTATED on the NEW IPC driver with
    // `reload_previous_instance_id`, `expected_hello_instance_id`, and predecessor tombstone!
    let post_reload_proxy = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "post-reload rotated local proxy lease",
        |r| {
            r["session_id"].as_str() == Some(child_sid.as_str())
                && r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-") && id != pre_reload_proxy_iid)
                && r["status"].as_str() == Some("running")
        },
    )
    .await;
    let post_reload_proxy_iid = post_reload_proxy["instance_id"].as_str().unwrap().to_string();
    assert_eq!(
        post_reload_proxy["metadata"]["reload_previous_instance_id"].as_str(),
        Some(pre_reload_proxy_iid.as_str()),
        "PipelineReloaded must refresh proxy lease via Rotate stamping reload_previous_instance_id: {post_reload_proxy}"
    );
    assert_eq!(
        post_reload_proxy["metadata"]["expected_hello_instance_id"].as_str(),
        Some(remote_child_iid.as_str()),
        "rotated proxy lease must preserve expected_hello_instance_id"
    );
    let retired_pre_proxy = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(10),
        "pre-reload proxy tombstone",
        |r| {
            r["instance_id"].as_str() == Some(pre_reload_proxy_iid.as_str())
                && r["status"].as_str() == Some("stopped")
        },
    )
    .await;
    assert_eq!(
        retired_pre_proxy["metadata"]["stop_reason"].as_str(),
        Some("reload"),
        "rotated predecessor proxy must record stop_reason = reload: {retired_pre_proxy}"
    );
    assert_eq!(
        retired_pre_proxy["metadata"]["successor_instance_id"].as_str(),
        Some(post_reload_proxy_iid.as_str()),
        "rotated predecessor proxy must record successor_instance_id: {retired_pre_proxy}"
    );
    let (post_ws, post_hello) = connect_ws(
        post_reload_proxy["websocket_url"].as_str().unwrap(),
        post_reload_proxy["auth_token"].as_str(),
    )
    .await;
    assert_eq!(post_hello["session_id"].as_str(), Some(child_sid.as_str()));
    assert_eq!(
        post_hello["instance_id"].as_str(),
        Some(remote_child_iid.as_str())
    );
    drop(post_ws);
    assert_no_collect_faults(&ready_path);

    // Release remote child gate -> reconciled driver (via `adopt_op`) MUST deliver terminal outcome!
    child_gate.notify_waiters();
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(25),
        "parent received post-reload remote child result",
        |v| v.to_string().contains("PARENT_RECEIVED_POST_RELOAD_RESULT"),
    )
    .await;

    // Verify same remote child PID completed (it was NOT killed & respawned during reload).
    let remote_after = read_live_records(&fx.remote_coord);
    assert!(
        remote_after.iter().any(|r| r["pid"].as_u64() == Some(child_pid)),
        "expected original remote child PID {child_pid} to survive parent reload"
    );

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 4: Parent Terminate Tears Down Owned Remote Child & Retires Lease
// =========================================================================

#[tokio::test]
async fn e2e_ssh_parent_terminate_cancels_owned_remote_child_and_retires_lease() {
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let gate = Arc::clone(&child_gate_h);
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                gate.notified().await;
                return MockTurn::Text(String::from("never reached"));
            }
            if txt.contains("call_launch_term") {
                return MockTurn::Text(String::from("Launched long-running remote child."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_term"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Run indefinitely until parent terminates",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("terminate-teardown", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch remote child for terminate test").await;

    let remote_child = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child running",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    let remote_child_iid = remote_child["instance_id"].as_str().unwrap().to_string();
    let child_sid = remote_child["session_id"].as_str().unwrap().to_string();

    let local_lease = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "local proxy lease active",
        |r| {
            r["session_id"].as_str() == Some(child_sid.as_str())
                && r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-"))
                && r["status"].as_str() == Some("running")
        },
    )
    .await;
    let lease_iid = local_lease["instance_id"].as_str().unwrap().to_string();

    // Terminate parent!
    send_control(&mut pws, json!({ "type": "shutdown" })).await;

    // Both the remote owned child AND the parent's local proxy lease must retire to stopped!
    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(15),
        "remote child stopped after parent terminate",
        |r| r["instance_id"].as_str() == Some(remote_child_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;
    wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "local proxy lease retired after parent terminate",
        |r| r["instance_id"].as_str() == Some(lease_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;
}

// =========================================================================
// Test 5: Nested Local Subagent Spawned Inside Remote SSH Subagent
// =========================================================================

#[tokio::test]
async fn e2e_ssh_remote_child_spawns_local_grandchild_on_remote_host() {
    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                if txt.contains("GRANDCHILD_REMOTE_LOCAL_OK") {
                    return MockTurn::ToolCalls(vec![MockToolCall {
                        id: String::from("call_mid_fin"),
                        name: String::from("finish"),
                        arguments_json: json!({ "summary": "MID_PLUS_GRANDCHILD_OK" }).to_string(),
                    }]);
                }
                if txt.contains("call_mid_spawn_gc") {
                    return MockTurn::Text(String::from("Mid remote child waiting on local grandchild..."));
                }
                if txt.contains("GRANDCHILD_TASK_PROMPT") {
                    return MockTurn::ToolCalls(vec![MockToolCall {
                        id: String::from("call_gc_fin"),
                        name: String::from("finish"),
                        arguments_json: json!({ "summary": "GRANDCHILD_REMOTE_LOCAL_OK" })
                            .to_string(),
                    }]);
                }
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_mid_spawn_gc"),
                    name: String::from("launch_session"),
                    arguments_json: json!({
                        "kind": "subagent",
                        "prompt": "GRANDCHILD_TASK_PROMPT",
                        "params": { "lifecycle": "terminate" }
                    })
                    .to_string(),
                }]);
            }

            if txt.contains("MID_PLUS_GRANDCHILD_OK") {
                return MockTurn::Text(String::from("ROOT_CONFIRMS_REMOTE_SUBTREE_OK"));
            }
            if txt.contains("call_root_spawn_mid") {
                return MockTurn::Text(String::from("Root waiting on remote SSH child..."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_root_spawn_mid"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Spawn a local grandchild on the remote host",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("nested-subtree", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch nested remote SSH subtree").await;

    wait_ws_frame(
        &mut pws,
        Duration::from_secs(30),
        "root confirms remote subtree completed",
        |v| v.to_string().contains("ROOT_CONFIRMS_REMOTE_SUBTREE_OK"),
    )
    .await;

    // Verify BOTH child AND grandchild ran on the REMOTE host (2 subagent records in remote_coord,
    // 0 native local subagent records in parent_coord — only parent + plug-* proxy lease!).
    let remote_subs: Vec<_> = read_live_records(&fx.remote_coord)
        .into_iter()
        .filter(|r| r["kind"].as_str() == Some("subagent"))
        .collect();
    assert!(
        remote_subs.len() >= 2,
        "expected >=2 subagents (child + local-on-remote grandchild) in remote_coord, got {remote_subs:?}"
    );
    let parent_native_subs: Vec<_> = read_live_records(&fx.parent_coord)
        .into_iter()
        .filter(|r| {
            r["kind"].as_str() == Some("subagent")
                && !r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-"))
        })
        .collect();
    assert!(
        parent_native_subs.is_empty(),
        "grandchild must run on remote host, not local parent host; found {parent_native_subs:?}"
    );

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 6: Parent Leave Shutdown + `--resume` Resumes Suspended Remote Child
// =========================================================================

#[tokio::test]
async fn e2e_ssh_parent_shutdown_and_resume_restores_remote_subagent() {
    let allow_finish = Arc::new(AtomicBool::new(false));
    let allow_finish_h = Arc::clone(&allow_finish);
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);
    let child_entered = Arc::new(AtomicBool::new(false));
    let child_entered_h = Arc::clone(&child_entered);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let allow = Arc::clone(&allow_finish_h);
        let gate = Arc::clone(&child_gate_h);
        let entered = Arc::clone(&child_entered_h);
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                entered.store(true, Ordering::SeqCst);
                if !allow.load(Ordering::SeqCst) {
                    gate.notified().await;
                }
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_resumed_child_fin"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "RESUMED_REMOTE_CHILD_DONE" }).to_string(),
                }]);
            }
            if txt.contains("RESUMED_REMOTE_CHILD_DONE") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_RESUMED_REMOTE_CHILD"));
            }
            if txt.contains("call_launch_for_resume") {
                return MockTurn::Text(String::from("Launched remote child before quit..."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_for_resume"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Wait across parent quit and resume",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("shutdown-and-resume", &mock_url);
    let (mut parent1, ready_path1) = fx.spawn_parent(&mock_url, "parent1-ready.json");
    let ready1 = wait_ready_file(&ready_path1, Duration::from_secs(20)).await;
    let parent_sid = ready1["session_id"].as_str().unwrap().to_string();
    let parent_ws_url1 = ready1["websocket_url"].as_str().unwrap().to_string();
    let parent_iid1 = ready1["instance_id"].as_str().unwrap().to_string();
    let parent_live1 = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent1 live", |r| {
        r["instance_id"].as_str() == Some(parent_iid1.as_str())
    })
    .await;
    let parent_tok1 = parent_live1["auth_token"].as_str().map(String::from);

    let (mut pws1, _) = connect_ws(&parent_ws_url1, parent_tok1.as_deref()).await;
    subscribe_all(&mut pws1).await;
    send_user_text(&mut pws1, "Spawn remote child before parent shutdown").await;

    let remote_child1 = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child1 running",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    let child_iid1 = remote_child1["instance_id"].as_str().unwrap().to_string();
    while !child_entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Parent exits via `control: shutdown` (Leave): remote child MUST suspend & stop cleanly!
    send_control(&mut pws1, json!({ "type": "shutdown" })).await;
    drop(pws1);
    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(15),
        "remote child1 stopped on parent Leave shutdown",
        |r| r["instance_id"].as_str() == Some(child_iid1.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;
    let exit_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < exit_deadline {
        if let Ok(Some(_)) = parent1.0.try_wait() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Now allow remote child to finish and relaunch parent with `--resume <parent_sid>`!
    allow_finish.store(true, Ordering::SeqCst);
    child_gate.notify_waiters();

    let (_parent2, ready_path2) =
        fx.spawn_parent_with_args(&mock_url, "parent2-ready.json", &["--resume", &parent_sid]);
    let ready2 = wait_ready_file(&ready_path2, Duration::from_secs(20)).await;
    let parent_ws_url2 = ready2["websocket_url"].as_str().unwrap().to_string();
    let parent_iid2 = ready2["instance_id"].as_str().unwrap().to_string();
    let parent_live2 = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent2 live", |r| {
        r["instance_id"].as_str() == Some(parent_iid2.as_str())
    })
    .await;
    let parent_tok2 = parent_live2["auth_token"].as_str().map(String::from);

    let (mut pws2, _) = connect_ws(&parent_ws_url2, parent_tok2.as_deref()).await;
    subscribe_all(&mut pws2).await;

    // Parent2's `reconcile()` MUST relaunch the suspended remote child with `Restore` and
    // deliver its completed result with zero orphaned interruption!
    let frame = wait_ws_frame(
        &mut pws2,
        Duration::from_secs(25),
        "parent2 confirms resumed remote child finished",
        |v| v.to_string().contains("PARENT_CONFIRMS_RESUMED_REMOTE_CHILD"),
    )
    .await;
    assert!(
        !frame.to_string().contains("orphaned"),
        "resumed remote child must not orphan: {frame}"
    );
    send_control(&mut pws2, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 7: Explicit Subagent Cancellation (`cancel_session`) Stops Remote Child
// =========================================================================

#[tokio::test]
async fn e2e_ssh_explicit_cancel_terminates_remote_child_and_retires_lease() {
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);
    let cancel_requested = Arc::new(AtomicBool::new(false));
    let cancel_requested_h = Arc::clone(&cancel_requested);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let gate = Arc::clone(&child_gate_h);
        let cancel_flag = Arc::clone(&cancel_requested_h);
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                gate.notified().await;
                return MockTurn::Text(String::from("never reached"));
            }
            if txt.contains("CANCEL_REMOTE_NOW") && !cancel_flag.swap(true, Ordering::SeqCst) {
                if let Some(jid) = extract_sub_job_id(&txt) {
                    return MockTurn::ToolCalls(vec![MockToolCall {
                        id: String::from("call_cancel_sub"),
                        name: String::from("cancel_session"),
                        arguments_json: json!({
                            "targets": [jid],
                            "reason": "stress test explicit cancel"
                        })
                        .to_string(),
                    }]);
                }
            }
            if txt.contains("call_cancel_sub") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_CANCELLED"));
            }
            if txt.contains("call_launch_to_cancel") {
                return MockTurn::Text(String::from("Remote child launched; standing by."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_to_cancel"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Wait indefinitely until explicitly cancelled",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("explicit-cancel", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch remote child for cancel test").await;

    let remote_child = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child running before cancel",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    let remote_child_iid = remote_child["instance_id"].as_str().unwrap().to_string();
    let child_sid = remote_child["session_id"].as_str().unwrap().to_string();

    let local_lease = wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "local proxy lease running before cancel",
        |r| {
            r["session_id"].as_str() == Some(child_sid.as_str())
                && r["instance_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("plug-"))
                && r["status"].as_str() == Some("running")
        },
    )
    .await;
    let lease_iid = local_lease["instance_id"].as_str().unwrap().to_string();

    // Ask parent to explicitly cancel the running remote SSH subagent via `cancel_session`!
    send_user_text(&mut pws, "CANCEL_REMOTE_NOW").await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(20),
        "parent confirms remote subagent cancelled",
        |v| v.to_string().contains("PARENT_CONFIRMS_CANCELLED"),
    )
    .await;

    // Both the remote child AND its host-bound local proxy lease MUST stop!
    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(15),
        "remote child stopped after explicit cancel",
        |r| r["instance_id"].as_str() == Some(remote_child_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;
    wait_live_record(
        &fx.parent_coord,
        Duration::from_secs(15),
        "local proxy lease retired after explicit cancel",
        |r| r["instance_id"].as_str() == Some(lease_iid.as_str()) && r["status"].as_str() == Some("stopped"),
    )
    .await;

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 8: Real SSH Mode (`local_shim_mode: false` via Mock SSH) + Catalog Delete
// =========================================================================

#[tokio::test]
async fn e2e_ssh_real_ssh_wrapper_mode_and_saved_catalog_delete() {
    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_ssh_fin"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "REAL_SSH_PATH_OK" }).to_string(),
                }]);
            }
            if txt.contains("PERSIST_LOCAL_VICTIM") {
                return MockTurn::Text(String::from("LOCAL_VICTIM_PERSISTED"));
            }
            if txt.contains("REAL_SSH_PATH_OK") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_REAL_SSH_PATH"));
            }
            if txt.contains("call_launch_real_ssh") {
                return MockTurn::Text(String::from("Waiting on real SSH subagent..."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_real_ssh"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Run over real SSH wrapper mode",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new_real_ssh_mock("real-ssh-wrapper", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;

    // 1. Launch remote SSH subagent via real `local_shim_mode: false` SSH script + Unix `-L` tunnel!
    send_user_text(&mut pws, "Run real SSH path now").await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(25),
        "parent confirms real SSH path completed",
        |v| v.to_string().contains("PARENT_CONFIRMS_REAL_SSH_PATH"),
    )
    .await;

    let remote_child = wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(15),
        "remote child stopped in real SSH mode",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("stopped"),
    )
    .await;
    let child_sid = remote_child["session_id"].as_str().unwrap().to_string();

    // 2. Verify `/session list` over real SSH Python AZOCKPT1 decoder lists `ssh:<child_sid>`!
    send_slash_command(&mut pws, "/session list").await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(15),
        "core.session_catalog with ssh entry over real SSH",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.session_catalog"
                && v["value"]["status"] == "ready"
                && v["value"]["entries"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|e| e["provider"] == "ssh" && e["session_id"] == child_sid)
                })
        },
    )
    .await;

    // 3. Delete remote saved session via `/session delete ssh:<child_sid>`!
    send_slash_command(&mut pws, &format!("/session delete ssh:{child_sid}")).await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(15),
        "delete confirmation notice",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.status"
                && v["value"]["notice"]
                    .as_str()
                    .is_some_and(|n| n.to_ascii_lowercase().contains("deleted"))
        },
    )
    .await;

    // 4. Verify subsequent `/session list` no longer contains `child_sid`!
    send_slash_command(&mut pws, "/session list").await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(15),
        "core.session_catalog without deleted ssh entry",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.session_catalog"
                && v["value"]["status"] == "ready"
                && v["value"]["entries"].as_array().is_some_and(|arr| {
                    !arr.iter()
                        .any(|e| e["provider"] == "ssh" && e["session_id"] == child_sid)
                })
        },
    )
    .await;

    // 5. Verify `/session delete <local-id>` SUCCEEDS while the SSH plugin is mounted!
    //    (Proves SSH plugin emits `SessionCatalogReplyBody::NotFound` on clean misses so WP 6's
    //     fail-closed `DeleteResolve` lets deleting a local saved session succeed!)
    let (mut victim_proc, victim_ready_path) =
        fx.spawn_parent_with_args(&mock_url, "victim-local-ready.json", &["--no-plugins"]);
    let victim_ready = wait_ready_file(&victim_ready_path, Duration::from_secs(20)).await;
    let victim_sid = victim_ready["session_id"].as_str().unwrap().to_string();
    let victim_ws_url = victim_ready["websocket_url"].as_str().unwrap().to_string();
    let victim_iid = victim_ready["instance_id"].as_str().unwrap().to_string();
    let victim_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "victim live", |r| {
        r["instance_id"].as_str() == Some(victim_iid.as_str())
    })
    .await;
    let (mut vws, _) = connect_ws(&victim_ws_url, victim_live["auth_token"].as_str()).await;
    subscribe_all(&mut vws).await;
    send_user_text(&mut vws, "PERSIST_LOCAL_VICTIM").await;
    wait_ws_frame(
        &mut vws,
        Duration::from_secs(15),
        "victim session persists reply",
        |v| v.to_string().contains("LOCAL_VICTIM_PERSISTED"),
    )
    .await;
    send_control(&mut vws, json!({ "type": "shutdown" })).await;
    drop(vws);
    wait_live_record(&fx.parent_coord, Duration::from_secs(10), "victim stopped", |r| {
        r["instance_id"].as_str() == Some(victim_iid.as_str()) && r["status"].as_str() == Some("stopped")
    })
    .await;
    let _ = victim_proc.0.wait();

    send_slash_command(&mut pws, &format!("/session delete {victim_sid}")).await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(15),
        "local session delete succeeds with ssh plugin mounted",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.status"
                && v["value"]["notice"]
                    .as_str()
                    .is_some_and(|n| n.to_ascii_lowercase().contains("deleted") && n.contains(&victim_sid))
        },
    )
    .await;
    assert_no_collect_faults(&ready_path);

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 10: ValidateSetting accepts `sessions.default_durable_placement = "ssh"`
//          and routes omitted-placement `launch_session` to remote SSH host!
// =========================================================================

#[tokio::test]
async fn e2e_ssh_validate_setting_default_durable_placement_routes_to_ssh() {
    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_def_fin"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "DEFAULT_SSH_PLACEMENT_OK" }).to_string(),
                }]);
            }
            if txt.contains("DEFAULT_SSH_PLACEMENT_OK") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_DEFAULT_SSH"));
            }
            if txt.contains("call_launch_default") {
                return MockTurn::Text(String::from("Launched subagent with default placement..."));
            }
            // Deliberately OMIT `placement` so `sessions.default_durable_placement = "ssh"`
            // (applied via ManagedStart `SetSetting` -> `ValidateSetting`) drives routing!
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_default"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Run using validated sessions.default_durable_placement = ssh",
                    "params": { "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("default-placement-ssh", &mock_url);

    // 1. Verify `--config-set sessions.default_durable_placement=ssh` on `default` mode with
    //    omitted `placement` in `launch_session` routes cleanly to the remote SSH host!
    let (_parent, ready_path) = fx.spawn_parent_with_args(
        &mock_url,
        "default-ssh-ready.json",
        &["--config-set", "sessions.default_durable_placement=ssh"],
    );
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let (mut pws, _) = connect_ws(&parent_ws_url, parent_live["auth_token"].as_str()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch a subagent using default durable placement").await;

    // The subagent launched with OMITTED placement MUST land on the REMOTE SSH host!
    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child spawned via default_durable_placement=ssh",
        |r| r["kind"].as_str() == Some("subagent"),
    )
    .await;
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(25),
        "parent confirms default ssh subagent finished",
        |v| v.to_string().contains("PARENT_CONFIRMS_DEFAULT_SSH"),
    )
    .await;
    assert_no_collect_faults(&ready_path);

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}

// =========================================================================
// Test 9: ReloadGuard Refuses Mode Switch Without Subagent Placement While Running
// =========================================================================

#[tokio::test]
async fn e2e_ssh_reload_guard_blocks_mode_switch_while_remote_child_runs() {
    let child_gate = Arc::new(Notify::new());
    let child_gate_h = Arc::clone(&child_gate);
    let child_entered = Arc::new(AtomicBool::new(false));
    let child_entered_h = Arc::clone(&child_entered);

    let mock_url = start_mock_llm(Arc::new(move |body: Value| {
        let gate = Arc::clone(&child_gate_h);
        let entered = Arc::clone(&child_entered_h);
        Box::pin(async move {
            let txt = body.to_string();
            if is_subagent_prompt(&body) {
                entered.store(true, Ordering::SeqCst);
                gate.notified().await;
                return MockTurn::ToolCalls(vec![MockToolCall {
                    id: String::from("call_after_guard"),
                    name: String::from("finish"),
                    arguments_json: json!({ "summary": "SURVIVED_GUARDED_MODE_REFUSAL" }).to_string(),
                }]);
            }
            if txt.contains("SURVIVED_GUARDED_MODE_REFUSAL") {
                return MockTurn::Text(String::from("PARENT_CONFIRMS_GUARDED_SURVIVAL"));
            }
            if txt.contains("call_launch_guard") {
                return MockTurn::Text(String::from("Remote child running; guard active."));
            }
            MockTurn::ToolCalls(vec![MockToolCall {
                id: String::from("call_launch_guard"),
                name: String::from("launch_session"),
                arguments_json: json!({
                    "kind": "subagent",
                    "prompt": "Stay running across refused mode switch",
                    "params": { "placement": "ssh", "lifecycle": "terminate" }
                })
                .to_string(),
            }])
        })
    }))
    .await;

    let fx = EnvFixture::new("reload-guard-refusal", &mock_url);
    let (_parent, ready_path) = fx.spawn_parent(&mock_url, "parent-ready.json");
    let ready = wait_ready_file(&ready_path, Duration::from_secs(20)).await;
    let parent_ws_url = ready["websocket_url"].as_str().unwrap().to_string();
    let parent_iid = ready["instance_id"].as_str().unwrap().to_string();
    let parent_live = wait_live_record(&fx.parent_coord, Duration::from_secs(10), "parent live", |r| {
        r["instance_id"].as_str() == Some(parent_iid.as_str())
    })
    .await;
    let parent_tok = parent_live["auth_token"].as_str().map(String::from);

    let (mut pws, _) = connect_ws(&parent_ws_url, parent_tok.as_deref()).await;
    subscribe_all(&mut pws).await;
    send_user_text(&mut pws, "Launch remote child before mode switch").await;

    wait_live_record(
        &fx.remote_coord,
        Duration::from_secs(20),
        "remote child running before mode switch",
        |r| r["kind"].as_str() == Some("subagent") && r["status"].as_str() == Some("running"),
    )
    .await;
    while !child_entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Attempt `/mode chat` while remote SSH subagent is actively running:
    // ReloadGuard MUST refuse switching to a mode lacking the subagent/placement stack!
    send_slash_command(&mut pws, "/mode chat").await;
    let refusal = wait_ws_frame(
        &mut pws,
        Duration::from_secs(15),
        "mode switch refused by reload guard",
        |v| {
            v["type"] == "state"
                && v["key"] == "core.status"
                && v["value"]["notice"].as_str().is_some_and(|n| {
                    let low = n.to_ascii_lowercase();
                    low.contains("cannot switch")
                        || low.contains("refused")
                        || low.contains("blocked")
                        || low.contains("active")
                        || low.contains("cannot reload")
                })
        },
    )
    .await;
    assert_eq!(
        refusal["value"]["operational_mode"].as_str(),
        Some("default"),
        "parent must remain in default mode after ReloadGuard refusal"
    );

    // Release remote child gate -> child MUST complete cleanly on the still-running parent!
    child_gate.notify_waiters();
    wait_ws_frame(
        &mut pws,
        Duration::from_secs(25),
        "parent confirms guarded survival",
        |v| v.to_string().contains("PARENT_CONFIRMS_GUARDED_SURVIVAL"),
    )
    .await;

    send_control(&mut pws, json!({ "type": "shutdown" })).await;
}
