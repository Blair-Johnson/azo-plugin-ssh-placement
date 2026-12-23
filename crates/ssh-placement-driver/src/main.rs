#![forbid(unsafe_code)]

//! Native async IPC driver (`azo-ssh-placement-driver`) implementing SSH remote child
//! execution, reload-survivable reconciliation (`adopt_op`), remote saved/live discovery,
//! and authenticated loopback WebSocket proxying.

mod llm_proxy;
mod proxy;
mod remote;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use azo_driver_sdk::{
    BoxFuture, CloseReason, DriverContext, IpcDriverHandler, OpContext, OpOutcome, ReconcileOp,
    ReconcileStatus, SessionError, ShutdownMode, run_driver,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::process::Child;

use crate::llm_proxy::{
    LlmProxyRoute, LlmProxyServer, ParentLlmSnapshot, build_child_proxy_config,
    generate_ephemeral_token,
};
use crate::proxy::{ProxyHandle, start_ws_proxy};
use crate::remote::{
    ChildLlmProxyLaunch, SshConfig, delete_remote_saved_session, launch_remote_managed_child,
    list_remote_live_sessions, list_remote_saved_sessions, now_unix_ms, pick_remote_free_port,
    read_ctrl_frame, read_remote_published_result, revive_remote_saved_session, safe_component,
    short_sock_dir, short_sock_name, start_ssh_reverse_tcp_forward, start_ssh_tcp_forward,
    start_ssh_unix_forward, write_ctrl_frame, write_private_file,
};

const EFF_RUN_CHILD: &str = "ssh_placement.run_child";
const EFF_SEND_CHILD: &str = "ssh_placement.send_child";
const EFF_CATALOG_OP: &str = "ssh_placement.catalog_op";
const EFF_LIVE_OP: &str = "ssh_placement.live_op";
const EFF_PREPARE_PROXY: &str = "ssh_placement.prepare_proxy";
const EFF_RETIRE_PROXY: &str = "ssh_placement.retire_proxy";
const EFF_SYNC_LIFECYCLE: &str = "ssh_placement.sync_lifecycle";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedChildHandle {
    op_id: String,
    session_id: String,
    target: String,
    remote_ctrl_sock: String,
    local_ctrl_sock: String,
    owner: Value,
    last_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    llm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    llm_remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    llm_routes: BTreeMap<String, LlmProxyRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    llm_snapshot: Option<ParentLlmSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initial_lifecycle: Option<String>,
}

#[derive(Default)]
struct DriverState {
    ctx: Option<DriverContext>,
    cfg: SshConfig,
    /// Active owned children keyed by `child_session_id`.
    children_by_session: BTreeMap<String, PersistedChildHandle>,
    /// Active SSH Unix-socket forward processes keyed by `child_session_id`.
    ctrl_tunnels: BTreeMap<String, Child>,
    /// Active SSH reverse TCP tunnel processes (`ssh -N -R`) for LLM proxying keyed by `child_session_id`.
    llm_tunnels: BTreeMap<String, Child>,
    /// Shared local authenticated streaming LLM reverse-proxy server (lazily started).
    llm_proxy: Option<Arc<LlmProxyServer>>,
    /// Active local authenticated WS proxies keyed by reserved `instance_id`.
    proxies: BTreeMap<String, ProxyHandle>,
    /// Set once `close_with_reason` starts so in-flight remote launches can honour shutdown/leave.
    closing: Option<(ShutdownMode, CloseReason)>,
}

struct SshPlacementDriver {
    state: Arc<Mutex<DriverState>>,
}

impl SshPlacementDriver {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DriverState::default())),
        }
    }

    fn handles_file_path(ctx: &DriverContext) -> PathBuf {
        ctx.local_root
            .join("ssh-placement-handles")
            .join(format!("{}.json", safe_component(&ctx.session_id)))
    }

    fn persist_handles(&self) {
        let (path, handles) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref ctx) = st.ctx else { return };
            (
                Self::handles_file_path(ctx),
                st.children_by_session.clone(),
            )
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&handles) {
            let _ = write_private_file(&path, &bytes);
        }
    }

    fn load_persisted_handles(ctx: &DriverContext) -> BTreeMap<String, PersistedChildHandle> {
        let path = Self::handles_file_path(ctx);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return BTreeMap::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn record_child_handle(&self, handle: PersistedChildHandle) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.children_by_session
                .insert(handle.session_id.clone(), handle);
        }
        self.persist_handles();
    }

    fn update_child_seq(&self, child_sid: &str, seq: u64) {
        let changed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = st.children_by_session.get_mut(child_sid)
                && seq > h.last_seq
            {
                h.last_seq = seq;
                true
            } else {
                false
            }
        };
        if changed {
            self.persist_handles();
        }
    }

    fn remove_child_handle(&self, child_sid: &str) -> (Option<Child>, Option<Child>) {
        let (ctrl_tunnel, llm_tunnel, llm_proxy) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.children_by_session.remove(child_sid);
            (
                st.ctrl_tunnels.remove(child_sid),
                st.llm_tunnels.remove(child_sid),
                st.llm_proxy.clone(),
            )
        };
        if let Some(proxy) = llm_proxy {
            proxy.revoke_child(child_sid);
        }
        self.persist_handles();
        (ctrl_tunnel, llm_tunnel)
    }

    async fn ensure_llm_proxy(&self) -> Result<Arc<LlmProxyServer>, String> {
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref srv) = st.llm_proxy {
                return Ok(Arc::clone(srv));
            }
        }
        let started = Arc::new(LlmProxyServer::start().await?);
        let winner = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref existing) = st.llm_proxy {
                Arc::clone(existing)
            } else {
                st.llm_proxy = Some(Arc::clone(&started));
                Arc::clone(&started)
            }
        };
        if !Arc::ptr_eq(&winner, &started)
            && let Ok(extra) = Arc::try_unwrap(started)
        {
            extra.shutdown().await;
        }
        Ok(winner)
    }

    async fn prepare_child_llm_proxy(
        &self,
        cfg: &SshConfig,
        effective_target: &str,
        child_sid: &str,
        snap: &ParentLlmSnapshot,
    ) -> Option<(
        ChildLlmProxyLaunch,
        Option<String>,
        Option<u16>,
        BTreeMap<String, LlmProxyRoute>,
    )> {
        if cfg
            .remote_extra_args
            .iter()
            .any(|a| a == "--endpoint" || a.starts_with("--endpoint="))
        {
            return None;
        }
        if snap.mode.trim() == "remote_native" {
            // Clear inherited parent `llm.profile` so the remote host uses its own `default_model`.
            return Some((
                ChildLlmProxyLaunch {
                    config_json: None,
                    token: None,
                    remote_port: None,
                    bootstrap_llm_profile: Some(None),
                    hybrid_fallback: None,
                },
                None,
                None,
                BTreeMap::new(),
            ));
        }
        let server = self.ensure_llm_proxy().await.ok()?;
        let local_port = server.port();
        let remote_port = if cfg.local_shim_mode {
            local_port
        } else {
            pick_remote_free_port(cfg, effective_target).await.ok()?
        };
        let built = build_child_proxy_config(snap, remote_port)?;
        let token = generate_ephemeral_token();
        server.register_child(child_sid, token.clone(), built.routes.clone());

        if !cfg.local_shim_mode {
            match start_ssh_reverse_tcp_forward(cfg, effective_target, remote_port, local_port)
                .await
            {
                Ok(tunnel) => {
                    let old_tunnel = {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.llm_tunnels.insert(child_sid.to_string(), tunnel)
                    };
                    if let Some(mut old) = old_tunnel {
                        let _ = old.kill().await;
                        let _ = old.wait().await;
                    }
                }
                Err(_) => {
                    server.revoke_child(child_sid);
                    return None;
                }
            }
        }

        let launch = ChildLlmProxyLaunch {
            config_json: Some(built.config_json),
            token: Some(token.clone()),
            remote_port: Some(remote_port),
            bootstrap_llm_profile: built.override_llm_profile.map(Some),
            hybrid_fallback: built.hybrid_fallback,
        };
        Some((launch, Some(token), Some(remote_port), built.routes))
    }

    fn find_child_by_op_or_session(
        &self,
        op_id: &str,
        session_id_hint: Option<&str>,
    ) -> Option<PersistedChildHandle> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sid) = session_id_hint
            && let Some(h) = st.children_by_session.get(sid)
        {
            return Some(h.clone());
        }
        st.children_by_session
            .values()
            .find(|h| h.op_id == op_id)
            .cloned()
    }
}

async fn send_ctrl_rpc(sock_path: &Path, req: &Value) -> Result<Value, String> {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| format!("connect ctrl socket '{}': {e}", sock_path.display()))?;
    write_ctrl_frame(&mut stream, req).await?;
    read_ctrl_frame(&mut stream)
        .await?
        .ok_or_else(|| String::from("ctrl socket closed before response"))
}

fn apply_cfg_overrides(cfg: &mut SshConfig, req: &Value) {
    let Some(ov) = req.get("cfg_overrides").and_then(Value::as_object) else {
        return;
    };
    if let Some(t) = ov
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.target = t.to_string();
    }
    if let Some(wd) = ov
        .get("remote_workdir")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.remote_workdir = wd.to_string();
    }
    if let Some(bin) = ov
        .get("remote_azo_bin")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.remote_azo_bin = bin.to_string();
    }
}

fn map_wire_terminal_to_outcome(terminal: &Value) -> OpOutcome {
    match terminal.get("kind").and_then(Value::as_str) {
        Some("completed") => match terminal.get("result") {
            Some(res) => {
                if let Some(ok_val) = res.get("Ok").or_else(|| res.get("ok")) {
                    OpOutcome::Completed(json!({ "outcome": ok_val }))
                } else if let Some(err_val) = res.get("Err").or_else(|| res.get("err")) {
                    OpOutcome::Completed(json!({ "session_error": err_val }))
                } else {
                    OpOutcome::Failed(format!("unrecognized completed result: {res}"))
                }
            }
            None => OpOutcome::Failed(String::from("missing result in completed terminal")),
        },
        Some("cancelled") => OpOutcome::Cancelled,
        Some("interrupted") => OpOutcome::Interrupted,
        Some("detached") => OpOutcome::Interrupted,
        other => OpOutcome::Failed(format!("unexpected WireRunTerminal kind: {other:?}")),
    }
}

enum StreamExit {
    Outcome(OpOutcome),
    DetachedForShutdown,
}

async fn try_recover_published_result(
    driver: &SshPlacementDriver,
    handle: &PersistedChildHandle,
) -> Option<OpOutcome> {
    let (cfg, ctx) = {
        let st = driver.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.cfg.clone(), st.ctx.clone()?)
    };
    read_remote_published_result(
        &cfg,
        &ctx.local_root,
        &ctx.project,
        &handle.session_id,
        &handle.owner,
    )
    .await
    .map(|outcome| OpOutcome::Completed(json!({ "outcome": outcome })))
}

async fn stream_attach_run(
    driver: Arc<SshPlacementDriver>,
    op: OpContext,
    handle: PersistedChildHandle,
    cancelling: bool,
) -> StreamExit {
    let sock_path = PathBuf::from(&handle.local_ctrl_sock);
    let mut stream = match UnixStream::connect(&sock_path).await {
        Ok(s) => s,
        Err(e) => {
            if let Some(outcome) = try_recover_published_result(&driver, &handle).await {
                return StreamExit::Outcome(outcome);
            }
            return StreamExit::Outcome(OpOutcome::Failed(format!(
                "connect child ctrl socket '{}': {e}",
                sock_path.display()
            )));
        }
    };
    let attach_req = json!({
        "op": "attach_run",
        "owner": handle.owner,
        "cancelling": cancelling,
        "after_seq": handle.last_seq,
    });
    if let Err(e) = write_ctrl_frame(&mut stream, &attach_req).await {
        return StreamExit::Outcome(OpOutcome::Failed(format!("write AttachRun: {e}")));
    }

    let mut cancel_sent = cancelling;
    let cancel_tok = op.cancel_token().clone();
    let shutdown_tok = op.shutdown_token().clone();

    loop {
        let frame_res = if cancel_sent {
            tokio::select! {
                _ = shutdown_tok.cancelled() => {
                    return StreamExit::DetachedForShutdown;
                }
                res = read_ctrl_frame(&mut stream) => res,
            }
        } else {
            tokio::select! {
                _ = cancel_tok.cancelled() => {
                    cancel_sent = true;
                    let cancel_req = json!({
                        "op": "cancel_run",
                        "owner": handle.owner,
                    });
                    let _ = send_ctrl_rpc(&sock_path, &cancel_req).await;
                    continue;
                }
                _ = shutdown_tok.cancelled() => {
                    return StreamExit::DetachedForShutdown;
                }
                res = read_ctrl_frame(&mut stream) => res,
            }
        };

        match frame_res {
            Ok(Some(frame)) => match frame.get("kind").and_then(Value::as_str) {
                Some("event") => {
                    if let Some(seq) = frame.get("seq").and_then(Value::as_u64) {
                        driver.update_child_seq(&handle.session_id, seq);
                        let _ = write_ctrl_frame(
                            &mut stream,
                            &json!({ "kind": "event_ack", "max_seq": seq }),
                        )
                        .await;
                    }
                    if let Some(ev) = frame.get("event") {
                        let _ = op
                            .progress(json!({
                                "kind": "session_event",
                                "event": ev,
                            }))
                            .await;
                    }
                }
                Some("terminal") => {
                    let term = frame.get("terminal").cloned().unwrap_or(Value::Null);
                    return StreamExit::Outcome(map_wire_terminal_to_outcome(&term));
                }
                Some("reloading") => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    // Re-attach once remote child finishes reload.
                    if let Ok(mut new_stream) = UnixStream::connect(&sock_path).await {
                        let latest_seq = driver
                            .find_child_by_op_or_session(op.op_id(), Some(&handle.session_id))
                            .map(|h| h.last_seq)
                            .unwrap_or(handle.last_seq);
                        let reattach = json!({
                            "op": "attach_run",
                            "owner": handle.owner,
                            "cancelling": cancel_sent,
                            "after_seq": latest_seq,
                        });
                        if write_ctrl_frame(&mut new_stream, &reattach).await.is_ok() {
                            stream = new_stream;
                            continue;
                        }
                    }
                    return StreamExit::Outcome(OpOutcome::Interrupted);
                }
                Some("error") => {
                    let err = frame.get("error").cloned().unwrap_or(Value::Null);
                    return StreamExit::Outcome(OpOutcome::Completed(json!({ "session_error": err })));
                }
                _ => {}
            },
            Ok(None) => {
                if shutdown_tok.is_cancelled() {
                    return StreamExit::DetachedForShutdown;
                }
                if !cancel_sent
                    && let Some(outcome) = try_recover_published_result(&driver, &handle).await
                {
                    return StreamExit::Outcome(outcome);
                }
                return StreamExit::Outcome(if cancel_sent {
                    OpOutcome::Cancelled
                } else {
                    OpOutcome::Interrupted
                });
            }
            Err(e) => {
                if shutdown_tok.is_cancelled() {
                    return StreamExit::DetachedForShutdown;
                }
                if !cancel_sent
                    && let Some(outcome) = try_recover_published_result(&driver, &handle).await
                {
                    return StreamExit::Outcome(outcome);
                }
                return StreamExit::Outcome(if cancel_sent {
                    OpOutcome::Cancelled
                } else {
                    OpOutcome::Failed(format!("read child ctrl stream: {e}"))
                });
            }
        }
    }
}

impl SshPlacementDriver {
    async fn handle_run_child(self: Arc<Self>, op: OpContext, req: Value) -> OpOutcome {
        let Some(child_sid) = req
            .get("child_session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return OpOutcome::Failed(String::from("missing child_session_id"));
        };
        let parent_sid = req
            .get("parent_session_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let init = req.get("init").cloned().unwrap_or(Value::Null);
        let bootstrap = req
            .get("bootstrap")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let placement_params: Value = req
            .get("placement_params_json")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let target_override = placement_params
            .get("target")
            .and_then(Value::as_str)
            .map(String::from);
        let workdir_override = placement_params
            .get("workdir")
            .and_then(Value::as_str)
            .map(String::from);

        let (mut cfg, ctx) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref ctx) = st.ctx else {
                return OpOutcome::Failed(String::from("driver not initialized"));
            };
            (st.cfg.clone(), ctx.clone())
        };
        apply_cfg_overrides(&mut cfg, &req);
        let effective_target = target_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(cfg.target.as_str())
            .to_string();

        let owner = json!({
            "parent_id": parent_sid,
            "op_id": op.op_id(),
        });

        let llm_snapshot: Option<ParentLlmSnapshot> = req
            .get("parent_llm")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let prepared_llm = match llm_snapshot.as_ref() {
            Some(snap) => {
                self.prepare_child_llm_proxy(&cfg, &effective_target, &child_sid, snap)
                    .await
            }
            None => None,
        };
        let (llm_launch_ref, llm_token, llm_remote_port, llm_routes) = match prepared_llm {
            Some((launch, tok, rport, routes)) => (Some(launch), tok, rport, routes),
            None => (None, None, None, BTreeMap::new()),
        };

        let initial_lifecycle = req
            .get("initial_lifecycle")
            .and_then(Value::as_str)
            .map(|s| {
                if s.trim() == "background" {
                    String::from("background")
                } else {
                    String::from("foreground")
                }
            })
            .unwrap_or_else(|| String::from("foreground"));

        let ready = match launch_remote_managed_child(
            &cfg,
            target_override.as_deref(),
            workdir_override.as_deref(),
            &ctx.local_root,
            &ctx.project,
            &parent_sid,
            &child_sid,
            &owner,
            &init,
            &bootstrap,
            Some(&initial_lifecycle),
            llm_launch_ref.as_ref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                let (ct, lt) = self.remove_child_handle(&child_sid);
                if let Some(mut t) = ct {
                    let _ = t.kill().await;
                    let _ = t.wait().await;
                }
                if let Some(mut t) = lt {
                    let _ = t.kill().await;
                    let _ = t.wait().await;
                }
                return OpOutcome::Failed(e);
            }
        };

        let mut handle = PersistedChildHandle {
            op_id: op.op_id().to_string(),
            session_id: child_sid.clone(),
            target: effective_target.clone(),
            remote_ctrl_sock: ready.remote_ctrl_sock.clone(),
            local_ctrl_sock: if cfg.local_shim_mode {
                ready.remote_ctrl_sock.clone()
            } else {
                String::new()
            },
            owner: owner.clone(),
            last_seq: 0,
            llm_token,
            llm_remote_port,
            llm_routes,
            llm_snapshot,
            initial_lifecycle: Some(initial_lifecycle),
        };
        let closing_now = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(st.closing, Some((ShutdownMode::Terminate, CloseReason::Shutdown))) {
                st.children_by_session
                    .insert(handle.session_id.clone(), handle.clone());
            }
            st.closing
        };
        self.persist_handles();

        if let Some((mode, CloseReason::Shutdown)) = closing_now {
            let mut temp_tunnel = None;
            let ctrl_sock = if cfg.local_shim_mode {
                Some(PathBuf::from(&ready.remote_ctrl_sock))
            } else if let Ok(dir) = short_sock_dir(&ctx.scratch_dir.to_string_lossy()) {
                let sock = dir.join(short_sock_name("c", &child_sid));
                match start_ssh_unix_forward(&cfg, &effective_target, &sock, &ready.remote_ctrl_sock)
                    .await
                {
                    Ok(t) => {
                        temp_tunnel = Some(t);
                        Some(sock)
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            if let Some(sock) = ctrl_sock {
                let req = match mode {
                    ShutdownMode::Terminate => json!({
                        "op": "cancel_run",
                        "owner": owner,
                    }),
                    ShutdownMode::Leave => json!({
                        "op": "parent_suspend_leave",
                        "owner": owner,
                        "deadline_ms": 5000,
                    }),
                };
                let _ = tokio::time::timeout(Duration::from_secs(6), send_ctrl_rpc(&sock, &req))
                    .await;
            }
            if let Some(mut t) = temp_tunnel {
                let _ = t.kill().await;
                let _ = t.wait().await;
            }
            return OpOutcome::Interrupted;
        }

        if !cfg.local_shim_mode {
            let sock = match short_sock_dir(&ctx.scratch_dir.to_string_lossy()) {
                Ok(dir) => dir.join(short_sock_name("f", &child_sid)),
                Err(e) => return OpOutcome::Failed(e),
            };
            match start_ssh_unix_forward(&cfg, &effective_target, &sock, &ready.remote_ctrl_sock)
                .await
            {
                Ok(tunnel) => {
                    let (discard_tunnel, old_tunnel) = {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closing.is_some() {
                            (Some(tunnel), None)
                        } else {
                            (None, st.ctrl_tunnels.insert(child_sid.clone(), tunnel))
                        }
                    };
                    if let Some(mut t) = discard_tunnel {
                        let _ = t.kill().await;
                        let _ = t.wait().await;
                        return OpOutcome::Interrupted;
                    }
                    if let Some(mut old) = old_tunnel {
                        let _ = old.kill().await;
                        let _ = old.wait().await;
                    }
                }
                Err(e) => return OpOutcome::Failed(e),
            }
            handle.local_ctrl_sock = sock.to_string_lossy().into_owned();
            self.record_child_handle(handle.clone());
        }

        // Notify WASM immediately so it can spin up the authenticated local WS proxy & LiveRegistry lease!
        let _ = op
            .progress(json!({
                "kind": "remote_ready",
                "session_id": ready.session_id,
                "remote_instance_id": ready.remote_instance_id,
                "remote_ws_url": ready.remote_ws_url,
                "remote_auth_token": ready.remote_auth_token,
                "title": ready.title,
                "session_kind": ready.session_kind,
            }))
            .await;

        match stream_attach_run(Arc::clone(&self), op, handle, false).await {
            StreamExit::Outcome(outcome) => {
                let (ct, lt) = self.remove_child_handle(&child_sid);
                if let Some(mut tunnel) = ct {
                    let _ = tunnel.kill().await;
                    let _ = tunnel.wait().await;
                }
                if let Some(mut tunnel) = lt {
                    let _ = tunnel.kill().await;
                    let _ = tunnel.wait().await;
                }
                outcome
            }
            StreamExit::DetachedForShutdown => {
                // Driver is closing (Reload or Leave); preserve persisted handle for reconcile!
                OpOutcome::Interrupted
            }
        }
    }

    async fn handle_send_child(self: Arc<Self>, req: Value) -> OpOutcome {
        let Some(send_req) = req.get("req") else {
            return OpOutcome::Failed(String::from("missing req in send_child"));
        };
        let parent_sid = req
            .get("parent_session_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let target = send_req
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(handle) = self.find_child_by_op_or_session("", Some(target)) else {
            return OpOutcome::Completed(json!({
                "session_error": SessionError::NotFound(target.to_string()),
            }));
        };
        let ctrl_req = json!({
            "op": "send_session",
            "caller": {
                "kind": "session",
                "sender_session_id": parent_sid,
                "sender_generation": 0,
            },
            "req": send_req,
        });
        match send_ctrl_rpc(Path::new(&handle.local_ctrl_sock), &ctrl_req).await {
            Ok(resp) => match resp.get("kind").and_then(Value::as_str) {
                Some("send_session") => match resp.get("result") {
                    Some(res) => {
                        if let Some(ok_val) = res.get("Ok").or_else(|| res.get("ok")) {
                            OpOutcome::Completed(json!({ "ack": ok_val }))
                        } else if let Some(err_val) = res.get("Err").or_else(|| res.get("err")) {
                            OpOutcome::Completed(json!({ "session_error": err_val }))
                        } else {
                            OpOutcome::Failed(format!("unexpected SendSession response: {res}"))
                        }
                    }
                    None => OpOutcome::Failed(String::from("missing result in SendSession")),
                },
                Some("error") => OpOutcome::Completed(json!({
                    "session_error": resp.get("error").cloned().unwrap_or(Value::Null)
                })),
                other => OpOutcome::Failed(format!("unexpected ctrl response kind: {other:?}")),
            },
            Err(e) => OpOutcome::Failed(e),
        }
    }

    async fn handle_catalog_op(self: Arc<Self>, req: Value) -> OpOutcome {
        let (mut cfg, ctx) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref ctx) = st.ctx else {
                return OpOutcome::Failed(String::from("driver not initialized"));
            };
            (st.cfg.clone(), ctx.clone())
        };
        apply_cfg_overrides(&mut cfg, &req);
        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        match op {
            "list" => {
                let project = req
                    .get("project")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&ctx.project);
                match list_remote_saved_sessions(&cfg, &ctx.local_root, project).await {
                    Ok(entries) => OpOutcome::Completed(json!({
                        "project": project,
                        "observed_at_ms": now_unix_ms(),
                        "entries": entries,
                    })),
                    Err(e) => OpOutcome::Completed(json!({ "error": e })),
                }
            }
            "resolve_ref" => {
                let session_ref = req
                    .get("session_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let entries = match list_remote_saved_sessions(&cfg, &ctx.local_root, &ctx.project).await {
                    Ok(e) => e,
                    Err(e) => return OpOutcome::Completed(json!({ "error": e })),
                };
                if let Some(exact) = entries.iter().find(|e| e.session_id == session_ref) {
                    return OpOutcome::Completed(json!({
                        "session_id": exact.session_id,
                        "kind": exact.kind,
                        "title": exact.title,
                        "updated_at_ms": exact.updated_at_ms,
                    }));
                }
                let matches: Vec<_> = entries
                    .iter()
                    .filter(|e| e.session_id.starts_with(session_ref))
                    .collect();
                match matches.as_slice() {
                    [one] => OpOutcome::Completed(json!({
                        "session_id": one.session_id,
                        "kind": one.kind,
                        "title": one.title,
                        "updated_at_ms": one.updated_at_ms,
                    })),
                    [] => OpOutcome::Completed(json!({ "not_found": true })),
                    _ => OpOutcome::Completed(json!({
                        "error": format!("ambiguous remote ssh session prefix '{session_ref}'")
                    })),
                }
            }
            "delete" => {
                let session_ref = req
                    .get("session_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let protected: Vec<&str> = req
                    .get("protected_session_ids")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let entries = match list_remote_saved_sessions(&cfg, &ctx.local_root, &ctx.project).await {
                    Ok(e) => e,
                    Err(e) => return OpOutcome::Completed(json!({ "error": e })),
                };
                let resolved = if let Some(exact) =
                    entries.iter().find(|e| e.session_id == session_ref)
                {
                    Ok(exact)
                } else {
                    let m: Vec<_> = entries
                        .iter()
                        .filter(|e| e.session_id.starts_with(session_ref))
                        .collect();
                    match m.as_slice() {
                        [one] => Ok(*one),
                        [] => Err(None),
                        _ => Err(Some(format!(
                            "ambiguous remote ssh session prefix '{session_ref}'"
                        ))),
                    }
                };
                let entry = match resolved {
                    Ok(e) => e,
                    Err(None) => return OpOutcome::Completed(json!({ "not_found": true })),
                    Err(Some(msg)) => return OpOutcome::Completed(json!({ "error": msg })),
                };
                if protected.contains(&entry.session_id.as_str()) {
                    return OpOutcome::Completed(json!({
                        "error": format!("cannot delete protected active session '{}'", entry.session_id)
                    }));
                }
                match delete_remote_saved_session(&cfg, &ctx.local_root, &ctx.project, &entry.session_id).await {
                    Ok(()) => OpOutcome::Completed(json!({ "session_id": entry.session_id })),
                    Err(e) => OpOutcome::Completed(json!({ "error": e })),
                }
            }
            "revive" => {
                let sid = req
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                match revive_remote_saved_session(&cfg, &ctx.local_root, &ctx.project, sid).await {
                    Ok(live) => OpOutcome::Completed(json!({
                        "session_id": live.session_id,
                        "kind": live.kind,
                        "title": live.title,
                        "remote_ws_url": live.websocket_url,
                        "remote_auth_token": live.auth_token,
                        "remote_instance_id": live.instance_id,
                    })),
                    Err(e) => OpOutcome::Completed(json!({ "error": e })),
                }
            }
            other => OpOutcome::Completed(json!({
                "error": format!("unknown ssh catalog op '{other}'")
            })),
        }
    }

    async fn handle_live_op(self: Arc<Self>, req: Value) -> OpOutcome {
        let (mut cfg, ctx) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref ctx) = st.ctx else {
                return OpOutcome::Failed(String::from("driver not initialized"));
            };
            (st.cfg.clone(), ctx.clone())
        };
        apply_cfg_overrides(&mut cfg, &req);
        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        match op {
            "list_live" => {
                let project = req
                    .get("project")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&ctx.project);
                match list_remote_live_sessions(&cfg, &ctx.local_root, project).await {
                    Ok(entries) => {
                        let wire: Vec<Value> = entries
                            .into_iter()
                            .map(|e| {
                                json!({
                                    "session_id": e.session_id,
                                    "instance_id": e.instance_id,
                                    "title": e.title,
                                    "description": e.description,
                                    "kind": e.kind,
                                    "parent_session_id": e.parent_session_id,
                                    "status": e.status,
                                    "lifecycle": e.lifecycle,
                                    "lifecycle_holder": e.lifecycle_holder,
                                    "started_at_ms": e.started_at_ms,
                                    "updated_at_ms": e.updated_at_ms,
                                })
                            })
                            .collect();
                        OpOutcome::Completed(json!({
                            "project": project,
                            "observed_at_ms": now_unix_ms(),
                            "entries": wire,
                        }))
                    }
                    Err(e) => OpOutcome::Completed(json!({ "error": e })),
                }
            }
            "prepare_attach" => {
                let sid = req
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let iid = req
                    .get("instance_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let entries = match list_remote_live_sessions(&cfg, &ctx.local_root, &ctx.project).await {
                    Ok(e) => e,
                    Err(e) => return OpOutcome::Completed(json!({ "error": e })),
                };
                let matched = entries.into_iter().find(|e| {
                    if let Some(want_iid) = iid {
                        e.instance_id == want_iid && (sid.is_empty() || e.session_id == sid)
                    } else {
                        e.session_id == sid
                    }
                });
                match matched {
                    Some(e) => OpOutcome::Completed(json!({
                        "session_id": e.session_id,
                        "kind": e.kind,
                        "title": e.title,
                        "remote_ws_url": e.websocket_url,
                        "remote_auth_token": e.auth_token,
                        "remote_instance_id": e.instance_id,
                    })),
                    None => OpOutcome::Completed(json!({
                        "error": format!("remote live session '{sid}' not found")
                    })),
                }
            }
            other => OpOutcome::Completed(json!({
                "error": format!("unknown ssh live op '{other}'")
            })),
        }
    }

    async fn handle_prepare_proxy(self: Arc<Self>, req: Value) -> OpOutcome {
        let Some(instance_id) = req
            .get("instance_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return OpOutcome::Failed(String::from("prepare_proxy missing instance_id"));
        };
        let Some(local_auth_token) = req
            .get("local_auth_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return OpOutcome::Failed(String::from("prepare_proxy missing local_auth_token"));
        };
        let Some(remote_ws_url) = req
            .get("remote_ws_url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return OpOutcome::Failed(String::from("prepare_proxy missing remote_ws_url"));
        };
        let remote_auth_token = req
            .get("remote_auth_token")
            .and_then(Value::as_str)
            .map(String::from);

        let cfg = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.cfg.clone()
        };

        let (upstream_url, tunnel_child) = if cfg.local_shim_mode {
            (remote_ws_url, None)
        } else {
            match start_ssh_tcp_forward(&cfg, &cfg.target, &remote_ws_url).await {
                Ok((url, child)) => (url, Some(child)),
                Err(e) => return OpOutcome::Failed(e),
            }
        };

        match start_ws_proxy(local_auth_token, upstream_url, remote_auth_token, tunnel_child).await {
            Ok(proxy_handle) => {
                let url = proxy_handle.websocket_url.clone();
                let previous = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.proxies.insert(instance_id, proxy_handle)
                };
                if let Some(old) = previous {
                    old.shutdown().await;
                }
                OpOutcome::Completed(json!({ "websocket_url": url }))
            }
            Err(e) => OpOutcome::Failed(e),
        }
    }

    async fn handle_sync_lifecycle(self: Arc<Self>, req: Value) -> OpOutcome {
        let Some(sid) = req.get("session_id").and_then(Value::as_str) else {
            return OpOutcome::Completed(json!({ "ok": false }));
        };
        let mode = match req.get("mode").and_then(Value::as_str).map(str::trim) {
            Some("background") => "background",
            _ => "foreground",
        };
        let handle_opt = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = st.children_by_session.get_mut(sid) {
                h.initial_lifecycle = Some(mode.to_string());
                Some(h.clone())
            } else {
                None
            }
        };
        let Some(handle) = handle_opt else {
            return OpOutcome::Completed(json!({ "ok": false }));
        };
        self.persist_handles();
        if !handle.local_ctrl_sock.is_empty() {
            let ctrl_req = json!({
                "op": "sync_parent_lifecycle",
                "owner": handle.owner,
                "mode": mode,
            });
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                send_ctrl_rpc(Path::new(&handle.local_ctrl_sock), &ctrl_req),
            )
            .await;
        }
        OpOutcome::Completed(json!({ "ok": true, "mode": mode }))
    }

    async fn handle_retire_proxy(self: Arc<Self>, req: Value) -> OpOutcome {
        if let Some(iid) = req.get("instance_id").and_then(Value::as_str) {
            let old = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.proxies.remove(iid)
            };
            if let Some(proxy) = old {
                proxy.shutdown().await;
            }
        }
        OpOutcome::Completed(json!({ "ok": true }))
    }
}

impl IpcDriverHandler for SshPlacementDriver {
    fn initialize(&self, ctx: DriverContext) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let cfg = SshConfig::load(&ctx.config_dir);
            let persisted = Self::load_persisted_handles(&ctx);
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.cfg = cfg;
            st.children_by_session = persisted;
            st.ctx = Some(ctx);
            Ok(())
        })
    }

    fn execute(&self, op: OpContext, req: Value) -> BoxFuture<'_, OpOutcome> {
        let this = Arc::new(SshPlacementDriver {
            state: Arc::clone(&self.state),
        });
        Box::pin(async move {
            match op.effect_id() {
                EFF_RUN_CHILD => this.handle_run_child(op, req).await,
                EFF_SEND_CHILD => this.handle_send_child(req).await,
                EFF_CATALOG_OP => this.handle_catalog_op(req).await,
                EFF_LIVE_OP => this.handle_live_op(req).await,
                EFF_PREPARE_PROXY => this.handle_prepare_proxy(req).await,
                EFF_RETIRE_PROXY => this.handle_retire_proxy(req).await,
                EFF_SYNC_LIFECYCLE => this.handle_sync_lifecycle(req).await,
                other => OpOutcome::Failed(format!("unsupported effect '{other}'")),
            }
        })
    }

    fn cancel_with_meta(
        &self,
        op_id: &str,
        effect_id: &str,
        reconcile_meta: Option<Value>,
    ) -> BoxFuture<'_, ()> {
        let this = Arc::new(SshPlacementDriver {
            state: Arc::clone(&self.state),
        });
        let op_id = op_id.to_string();
        let effect_id = effect_id.to_string();
        Box::pin(async move {
            if effect_id != EFF_RUN_CHILD {
                return;
            }
            let sid_hint = reconcile_meta
                .as_ref()
                .and_then(|m| m.get("session_id"))
                .and_then(Value::as_str);
            if let Some(handle) = this.find_child_by_op_or_session(&op_id, sid_hint) {
                let cancel_req = json!({
                    "op": "cancel_run",
                    "owner": handle.owner,
                });
                let _ = send_ctrl_rpc(Path::new(&handle.local_ctrl_sock), &cancel_req).await;
            }
        })
    }

    fn reconcile(
        &self,
        ops: Vec<ReconcileOp>,
        _timeout_ms: u64,
    ) -> BoxFuture<'_, Vec<(String, ReconcileStatus)>> {
        let this = Arc::new(SshPlacementDriver {
            state: Arc::clone(&self.state),
        });
        Box::pin(async move {
            let (cfg, ctx) = {
                let st = this.state.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref ctx) = st.ctx else {
                    return ops
                        .into_iter()
                        .map(|o| (o.op_id, ReconcileStatus::Terminal(OpOutcome::Interrupted)))
                        .collect();
                };
                (st.cfg.clone(), ctx.clone())
            };

            let mut results = Vec::with_capacity(ops.len());
            for rop in ops {
                if rop.effect_id != EFF_RUN_CHILD {
                    results.push((rop.op_id, ReconcileStatus::Terminal(OpOutcome::Interrupted)));
                    continue;
                }
                let sid_hint = rop
                    .reconcile_meta
                    .as_ref()
                    .and_then(|m| m.get("session_id"))
                    .and_then(Value::as_str);
                let Some(mut handle) = this.find_child_by_op_or_session(&rop.op_id, sid_hint) else {
                    results.push((rop.op_id, ReconcileStatus::Terminal(OpOutcome::Interrupted)));
                    continue;
                };

                // Re-establish SSH Unix forward in real SSH mode: a newly started driver process
                // has no live `ctrl_tunnels`, and a previously killed `ssh -N -L` leaves its stale
                // socket inode file on disk (`exists() == true` even though the forward is dead).
                if !cfg.local_shim_mode
                    && let Ok(dir) = short_sock_dir(&ctx.scratch_dir.to_string_lossy())
                {
                    let sock = dir.join(short_sock_name("r", &handle.session_id));
                    if let Ok(tunnel) =
                        start_ssh_unix_forward(&cfg, &handle.target, &sock, &handle.remote_ctrl_sock)
                            .await
                    {
                        let old_tunnel = {
                            let mut st = this.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.ctrl_tunnels.insert(handle.session_id.clone(), tunnel)
                        };
                        if let Some(mut old) = old_tunnel {
                            let _ = old.kill().await;
                            let _ = old.wait().await;
                        }
                        handle.local_ctrl_sock = sock.to_string_lossy().into_owned();
                        this.record_child_handle(handle.clone());
                    }
                }

                // Probe liveness with `CtrlRequest::Ping` (fast path for `/reload`!).
                let ping_res = send_ctrl_rpc(Path::new(&handle.local_ctrl_sock), &json!({ "op": "ping" })).await;
                let mut alive = ping_res
                    .is_ok_and(|r| r.get("kind").and_then(Value::as_str) == Some("pong"));

                if alive
                    && !handle.llm_routes.is_empty()
                    && let (Some(tok), Some(rport)) =
                        (handle.llm_token.clone(), handle.llm_remote_port)
                    && let Ok(server) = this.ensure_llm_proxy().await
                {
                    server.register_child(&handle.session_id, tok, handle.llm_routes.clone());
                    if !cfg.local_shim_mode
                        && let Ok(tunnel) = start_ssh_reverse_tcp_forward(
                            &cfg,
                            &handle.target,
                            rport,
                            server.port(),
                        )
                        .await
                    {
                        let old = {
                            let mut st = this.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.llm_tunnels.insert(handle.session_id.clone(), tunnel)
                        };
                        if let Some(mut old_t) = old {
                            let _ = old_t.kill().await;
                            let _ = old_t.wait().await;
                        }
                    }
                }

                let mut resumed_ready = None;
                if !alive {
                    // Check for durable "result-before-stop" in remote checkpoint before respawning!
                    if let Some(outcome) = try_recover_published_result(&this, &handle).await {
                        let (ct, lt) = this.remove_child_handle(&handle.session_id);
                        if let Some(mut t) = ct {
                            let _ = t.kill().await;
                            let _ = t.wait().await;
                        }
                        if let Some(mut t) = lt {
                            let _ = t.kill().await;
                            let _ = t.wait().await;
                        }
                        results.push((rop.op_id, ReconcileStatus::Terminal(outcome)));
                        continue;
                    }
                    // Remote child was cleanly suspended on parent Leave shutdown (ParentSuspendLeave);
                    // relaunch it with `Restore` so parent `--resume` continues the subagent seamlessly!
                    let restore_init = json!({
                        "kind": "restore",
                        "session_id": handle.session_id,
                    });
                    let restored_llm = match handle.llm_snapshot.as_ref() {
                        Some(snap) => {
                            this.prepare_child_llm_proxy(
                                &cfg,
                                &handle.target,
                                &handle.session_id,
                                snap,
                            )
                            .await
                        }
                        None => None,
                    };
                    let restored_llm_launch = match restored_llm {
                        Some((launch, tok, rport, routes)) => {
                            handle.llm_token = tok;
                            handle.llm_remote_port = rport;
                            handle.llm_routes = routes;
                            Some(launch)
                        }
                        None => None,
                    };
                    if let Ok(ready) = launch_remote_managed_child(
                        &cfg,
                        Some(&handle.target),
                        None,
                        &ctx.local_root,
                        &ctx.project,
                        &ctx.session_id,
                        &handle.session_id,
                        &handle.owner,
                        &restore_init,
                        &json!([]),
                        handle.initial_lifecycle.as_deref(),
                        restored_llm_launch.as_ref(),
                    )
                    .await
                    {
                        handle.remote_ctrl_sock = ready.remote_ctrl_sock.clone();
                        handle.local_ctrl_sock = if cfg.local_shim_mode {
                            ready.remote_ctrl_sock.clone()
                        } else if let Ok(dir) = short_sock_dir(&ctx.scratch_dir.to_string_lossy()) {
                            let sock = dir.join(short_sock_name("r2", &handle.session_id));
                            if let Ok(tunnel) = start_ssh_unix_forward(
                                &cfg,
                                &handle.target,
                                &sock,
                                &ready.remote_ctrl_sock,
                            )
                            .await
                            {
                                let old_tunnel = {
                                    let mut st = this.state.lock().unwrap_or_else(|e| e.into_inner());
                                    st.ctrl_tunnels.insert(handle.session_id.clone(), tunnel)
                                };
                                if let Some(mut old) = old_tunnel {
                                    let _ = old.kill().await;
                                    let _ = old.wait().await;
                                }
                                sock.to_string_lossy().into_owned()
                            } else {
                                handle.local_ctrl_sock.clone()
                            }
                        } else {
                            handle.local_ctrl_sock.clone()
                        };
                        this.record_child_handle(handle.clone());
                        resumed_ready = Some(ready);
                        alive = true;
                    }
                }

                if !alive {
                    let (ct, lt) = this.remove_child_handle(&handle.session_id);
                    if let Some(mut t) = ct {
                        let _ = t.kill().await;
                        let _ = t.wait().await;
                    }
                    if let Some(mut t) = lt {
                        let _ = t.kill().await;
                        let _ = t.wait().await;
                    }
                    results.push((rop.op_id, ReconcileStatus::Terminal(OpOutcome::Interrupted)));
                    continue;
                }

                let adopted = ctx.adopt_op(&rop.op_id, &rop.effect_id);
                if let Some(ready) = resumed_ready {
                    let _ = adopted
                        .progress(json!({
                            "kind": "remote_ready",
                            "session_id": ready.session_id,
                            "remote_instance_id": ready.remote_instance_id,
                            "remote_ws_url": ready.remote_ws_url,
                            "remote_auth_token": ready.remote_auth_token,
                            "title": ready.title,
                            "session_kind": ready.session_kind,
                        }))
                        .await;
                }
                let driver_clone = Arc::clone(&this);
                let cancelling = rop.cancelling;
                let sid_done = handle.session_id.clone();
                tokio::spawn(async move {
                    if let StreamExit::Outcome(outcome) =
                        stream_attach_run(Arc::clone(&driver_clone), adopted.clone(), handle, cancelling)
                            .await
                    {
                        let (ct, lt) = driver_clone.remove_child_handle(&sid_done);
                        if let Some(mut tunnel) = ct {
                            let _ = tunnel.kill().await;
                            let _ = tunnel.wait().await;
                        }
                        if let Some(mut tunnel) = lt {
                            let _ = tunnel.kill().await;
                            let _ = tunnel.wait().await;
                        }
                        let _ = adopted.complete(outcome);
                    }
                });
                results.push((rop.op_id, ReconcileStatus::StillActive));
            }
            results
        })
    }

    fn close_with_reason(&self, mode: ShutdownMode, reason: CloseReason) -> BoxFuture<'_, ()> {
        let this = Arc::new(SshPlacementDriver {
            state: Arc::clone(&self.state),
        });
        Box::pin(async move {
            let (cfg, ctx, children_to_stop, clear_handles, tunnels, llm_tunnels, llm_proxy, proxies) = {
                let mut st = this.state.lock().unwrap_or_else(|e| e.into_inner());
                st.closing = Some((mode, reason));
                let (children, clear) = match (reason, mode) {
                    (CloseReason::Reload | CloseReason::Fatal, _) => (Vec::new(), false),
                    (CloseReason::Shutdown, ShutdownMode::Terminate) => (
                        std::mem::take(&mut st.children_by_session)
                            .into_values()
                            .collect(),
                        true,
                    ),
                    (CloseReason::Shutdown, ShutdownMode::Leave) => (
                        st.children_by_session.values().cloned().collect(),
                        false,
                    ),
                };
                let tunnels: Vec<Child> = std::mem::take(&mut st.ctrl_tunnels)
                    .into_values()
                    .collect();
                let llm_tunnels: Vec<Child> = std::mem::take(&mut st.llm_tunnels)
                    .into_values()
                    .collect();
                let llm_proxy = st.llm_proxy.take();
                let proxies: Vec<ProxyHandle> = std::mem::take(&mut st.proxies)
                    .into_values()
                    .collect();
                (
                    st.cfg.clone(),
                    st.ctx.clone(),
                    children,
                    clear,
                    tunnels,
                    llm_tunnels,
                    llm_proxy,
                    proxies,
                )
            };

            if reason == CloseReason::Shutdown {
                for h in children_to_stop {
                    let req = match mode {
                        ShutdownMode::Terminate => json!({
                            "op": "cancel_run",
                            "owner": h.owner,
                        }),
                        ShutdownMode::Leave => json!({
                            "op": "parent_suspend_leave",
                            "owner": h.owner,
                            "deadline_ms": 5000,
                        }),
                    };
                    let mut temp_tunnel = None;
                    let sock_path = if !h.local_ctrl_sock.is_empty() {
                        Some(PathBuf::from(&h.local_ctrl_sock))
                    } else if !cfg.local_shim_mode
                        && let Some(ref c) = ctx
                        && let Ok(dir) = short_sock_dir(&c.scratch_dir.to_string_lossy())
                    {
                        let sock = dir.join(short_sock_name("c", &h.session_id));
                        match start_ssh_unix_forward(&cfg, &h.target, &sock, &h.remote_ctrl_sock)
                            .await
                        {
                            Ok(t) => {
                                temp_tunnel = Some(t);
                                Some(sock)
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    if let Some(sock) = sock_path {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(6),
                            send_ctrl_rpc(&sock, &req),
                        )
                        .await;
                    }
                    if let Some(mut t) = temp_tunnel {
                        let _ = t.kill().await;
                        let _ = t.wait().await;
                    }
                }
                if clear_handles {
                    this.persist_handles();
                }
            }
            for proxy in proxies {
                proxy.shutdown().await;
            }
            if let Some(srv) = llm_proxy
                && let Ok(owned) = Arc::try_unwrap(srv)
            {
                owned.shutdown().await;
            }
            for mut tunnel in llm_tunnels {
                let _ = tunnel.kill().await;
                let _ = tunnel.wait().await;
            }
            for mut tunnel in tunnels {
                let _ = tunnel.kill().await;
                let _ = tunnel.wait().await;
            }
        })
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run_driver(SshPlacementDriver::new()).await {
        eprintln!("azo-ssh-placement-driver fatal error: {err}");
        std::process::exit(1);
    }
}
