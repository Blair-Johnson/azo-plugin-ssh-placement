//! Pure Sans-I/O WASM plugin (`azo-plugin-ssh-placement`) implementing:
//! - Pure Model B remote placement (`ssh` / `ssh:<target>`) via `PlacedSessionRun*` & `PlacedSessionSend*`
//! - Host-bound authenticated loopback proxy leases via `l3.live_registry.op` (`Reserve` -> `Publish` -> `Retire`)
//! - Out-of-band `reconcile_meta` (`{"session_id": ...}`) on survivable `ssh_placement.run_child` ops
//! - Multi-provider saved session catalog (`ssh`: `List`, `ResolveRef`, `Delete`, `Revive`)
//! - Multi-provider live session discovery (`ssh`: `ListLive`, `PrepareAttach`)

use std::collections::{BTreeMap, BTreeSet};

use azo_plugin_sdk::catalog::{
    LiveSessionEntry, LiveSessionProviderDesc, SavedSessionSummary, SessionCatalogProviderDesc,
    add_catalog_provider_hooks, add_live_session_provider_hooks, catalog_reply_deleted,
    catalog_reply_error, catalog_reply_listed, catalog_reply_resolved, catalog_reply_revived,
    emit_catalog_reply, emit_live_reply, live_reply_attach_prepared, live_reply_error,
    live_reply_listed,
};
use azo_plugin_sdk::live_registry::{
    EFFECT_ID_LIVE_REGISTRY_OP, LiveRegistryReply, PublishLiveSpec, decode_live_registry_reply,
    encode_reserve_req, encode_retire_req,
};
use azo_plugin_sdk::sessions::{
    ComponentDesc, MSG_ID_PLACED_SESSION_RUN_FINISHED, MSG_ID_PLACED_SESSION_RUN_PROGRESS,
    MSG_ID_PLACED_SESSION_SEND_FINISHED, PlacedProviderLedger, QUERY_ID_COLLECT_REQUIRED_RELOAD_TAGS,
    QueryKindDesc, TAG_SESSION_PLACEMENT_HANDLERS, WIRE_KIND_LOCAL_CWD_INIT,
    add_placement_provider_hooks, derive_placed_session_id,
};
use azo_plugin_sdk::{
    ABI_VERSION, CONTROL_CONTINUE, CONTROL_STOP, JsonValue, UniqueId, cancel, emit_json,
    encode_base64, json_obj, json_str, json_u64, ops_json, parse_json, read_input, session_id,
    state_get_json, state_put_json, stringify_json, submit_json, submit_json_with_meta,
    write_error, write_output_json,
};

pub const PLUGIN_SLUG: &str = "azo-plugin-ssh-placement";
pub const FEATURE_ID: &str = "ssh_placement.plugin";
pub const COMP_ID: &str = "ssh_placement.provider";
pub const SLICE_STATE: &str = "ssh_placement.state";
pub const SLICE_RUNTIME: &str = "ssh_placement.runtime";

pub const PLACEMENT_SSH: &str = "ssh";
pub const PROVIDER_SSH: &str = "ssh";

pub const EFF_RUN_CHILD: &str = "ssh_placement.run_child";
pub const EFF_SEND_CHILD: &str = "ssh_placement.send_child";
pub const EFF_CATALOG_OP: &str = "ssh_placement.catalog_op";
pub const EFF_LIVE_OP: &str = "ssh_placement.live_op";
pub const EFF_PREPARE_PROXY: &str = "ssh_placement.prepare_proxy";
pub const EFF_RETIRE_PROXY: &str = "ssh_placement.retire_proxy";

struct HandlerMap {
    msg_run_start: i32,
    msg_run_cancel: i32,
    msg_send_start: i32,
    msg_send_cancel: i32,
    msg_session_started: i32,
    msg_pipeline_reloaded: i32,
    msg_session_stopping: i32,
    msg_catalog_req: i32,
    msg_catalog_cancel: i32,
    msg_live_req: i32,
    msg_live_cancel: i32,
    qry_collect_placements: i32,
    qry_prepare_placement: i32,
    qry_active_runs: i32,
    qry_active_sends: i32,
    qry_required_reload_tags: i32,
    qry_collect_catalog_providers: i32,
    qry_collect_live_providers: i32,
    io_run_child: i32,
    io_send_child: i32,
    io_catalog_op: i32,
    io_live_op: i32,
    io_prepare_proxy: i32,
    io_retire_proxy: i32,
    io_live_registry: i32,
}

fn build_component() -> (ComponentDesc, HandlerMap) {
    let mut comp = ComponentDesc::new(COMP_ID);
    let ph = add_placement_provider_hooks(&mut comp);
    let ch = add_catalog_provider_hooks(&mut comp);
    let lh = add_live_session_provider_hooks(&mut comp);
    let qry_required_reload_tags =
        comp.ensure_on_query(QueryKindDesc::Collect, QUERY_ID_COLLECT_REQUIRED_RELOAD_TAGS);

    for eff in [
        EFF_RUN_CHILD,
        EFF_SEND_CHILD,
        EFF_CATALOG_OP,
        EFF_LIVE_OP,
        EFF_PREPARE_PROXY,
        EFF_RETIRE_PROXY,
        EFFECT_ID_LIVE_REGISTRY_OP,
    ] {
        comp.ensure_emit(eff);
    }

    let io_run_child = comp.ensure_on_io(EFF_RUN_CHILD);
    let io_send_child = comp.ensure_on_io(EFF_SEND_CHILD);
    let io_catalog_op = comp.ensure_on_io(EFF_CATALOG_OP);
    let io_live_op = comp.ensure_on_io(EFF_LIVE_OP);
    let io_prepare_proxy = comp.ensure_on_io(EFF_PREPARE_PROXY);
    let io_retire_proxy = comp.ensure_on_io(EFF_RETIRE_PROXY);
    let io_live_registry = comp.ensure_on_io(EFFECT_ID_LIVE_REGISTRY_OP);

    let map = HandlerMap {
        msg_run_start: ph.msg_run_start,
        msg_run_cancel: ph.msg_run_cancel,
        msg_send_start: ph.msg_send_start,
        msg_send_cancel: ph.msg_send_cancel,
        msg_session_started: ph.msg_session_started,
        msg_pipeline_reloaded: ph.msg_pipeline_reloaded,
        msg_session_stopping: ph.msg_session_stopping,
        msg_catalog_req: ch.msg_request,
        msg_catalog_cancel: ch.msg_cancel,
        msg_live_req: lh.msg_request,
        msg_live_cancel: lh.msg_cancel,
        qry_collect_placements: ph.query_collect_placements,
        qry_prepare_placement: ph.query_prepare_placement,
        qry_active_runs: ph.query_active_runs,
        qry_active_sends: ph.query_active_sends,
        qry_required_reload_tags,
        qry_collect_catalog_providers: ch.query_collect_providers,
        qry_collect_live_providers: lh.query_collect_providers,
        io_run_child,
        io_send_child,
        io_catalog_op,
        io_live_op,
        io_prepare_proxy,
        io_retire_proxy,
        io_live_registry,
    };
    (comp, map)
}

fn build_registration_json() -> JsonValue {
    let (comp, _) = build_component();
    let feat = json_obj([
        ("id", json_str(FEATURE_ID)),
        (
            "slices",
            JsonValue::Array(vec![
                json_obj([
                    ("id", json_str(SLICE_STATE)),
                    ("durable", JsonValue::Bool(true)),
                    ("schema_version", json_u64(1)),
                    ("default", JsonValue::Object(BTreeMap::new())),
                ]),
                json_obj([
                    ("id", json_str(SLICE_RUNTIME)),
                    ("durable", JsonValue::Bool(false)),
                    ("default", JsonValue::Object(BTreeMap::new())),
                ]),
            ]),
        ),
        ("components", JsonValue::Array(vec![comp.to_json()])),
        ("requires", JsonValue::Array(Vec::new())),
        ("unique_tags", JsonValue::Array(Vec::new())),
        ("ordering", JsonValue::Array(Vec::new())),
    ]);

    json_obj([
        ("features", JsonValue::Array(vec![feat])),
        (
            "custom_effects",
            JsonValue::Array(vec![
                json_obj([("id", json_str(EFF_RUN_CHILD)), ("survivable", JsonValue::Bool(true))]),
                json_obj([("id", json_str(EFF_SEND_CHILD)), ("survivable", JsonValue::Bool(false))]),
                json_obj([("id", json_str(EFF_CATALOG_OP)), ("survivable", JsonValue::Bool(false))]),
                json_obj([("id", json_str(EFF_LIVE_OP)), ("survivable", JsonValue::Bool(false))]),
                json_obj([("id", json_str(EFF_PREPARE_PROXY)), ("survivable", JsonValue::Bool(false))]),
                json_obj([("id", json_str(EFF_RETIRE_PROXY)), ("survivable", JsonValue::Bool(false))]),
            ]),
        ),
    ])
}

// =========================================================================
// Durable & Ephemeral State
// =========================================================================

#[derive(Clone, Debug, Default)]
struct RunMeta {
    child_session_id: String,
    placement: String,
    placement_params_json: Option<String>,
    published_instance_id: Option<String>,
    remote_ws_url: Option<String>,
    remote_auth_token: Option<String>,
    remote_title: String,
    remote_kind: String,
    reserved_instance_id: Option<String>,
    reserved_auth_token: Option<String>,
    proxy_started: bool,
}

impl RunMeta {
    fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("child_session_id".into(), json_str(&self.child_session_id));
        map.insert("placement".into(), json_str(&self.placement));
        if let Some(ref p) = self.placement_params_json {
            map.insert("placement_params_json".into(), json_str(p));
        }
        if let Some(ref iid) = self.published_instance_id {
            map.insert("published_instance_id".into(), json_str(iid));
        }
        if let Some(ref u) = self.remote_ws_url {
            map.insert("remote_ws_url".into(), json_str(u));
        }
        if let Some(ref t) = self.remote_auth_token {
            map.insert("remote_auth_token".into(), json_str(t));
        }
        map.insert("remote_title".into(), json_str(&self.remote_title));
        map.insert("remote_kind".into(), json_str(&self.remote_kind));
        if let Some(ref r) = self.reserved_instance_id {
            map.insert("reserved_instance_id".into(), json_str(r));
        }
        if let Some(ref tok) = self.reserved_auth_token {
            map.insert("reserved_auth_token".into(), json_str(tok));
        }
        map.insert("proxy_started".into(), JsonValue::Bool(self.proxy_started));
        JsonValue::Object(map)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let map = v.as_object()?;
        let s = |k: &str| map.get(k).and_then(JsonValue::as_str).map(String::from);
        Some(Self {
            child_session_id: s("child_session_id")?,
            placement: s("placement").unwrap_or_else(|| String::from(PLACEMENT_SSH)),
            placement_params_json: s("placement_params_json"),
            published_instance_id: s("published_instance_id"),
            remote_ws_url: s("remote_ws_url"),
            remote_auth_token: s("remote_auth_token"),
            remote_title: s("remote_title").unwrap_or_default(),
            remote_kind: s("remote_kind").unwrap_or_else(|| String::from("subagent")),
            reserved_instance_id: s("reserved_instance_id"),
            reserved_auth_token: s("reserved_auth_token"),
            proxy_started: map
                .get("proxy_started")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        })
    }
}

#[derive(Clone, Debug, Default)]
struct DurableState {
    ledger: PlacedProviderLedger,
    run_meta: BTreeMap<UniqueId, RunMeta>,
    known_remote_sessions: BTreeSet<String>,
}

impl DurableState {
    fn load() -> Self {
        let Some(v) = state_get_json(SLICE_STATE) else {
            return Self::default();
        };
        let Some(map) = v.as_object() else {
            return Self::default();
        };
        let ledger = map
            .get("ledger")
            .and_then(|lv| PlacedProviderLedger::from_json(lv).ok())
            .unwrap_or_default();
        let mut run_meta = BTreeMap::new();
        if let Some(JsonValue::Object(rm)) = map.get("run_meta") {
            for (k, val) in rm {
                if let (Some(rid), Some(meta)) = (UniqueId::from_wire(k), RunMeta::from_json(val)) {
                    run_meta.insert(rid, meta);
                }
            }
        }
        let mut known_remote_sessions = BTreeSet::new();
        if let Some(JsonValue::Array(arr)) = map.get("known_remote_sessions") {
            for item in arr {
                if let Some(sid) = item.as_str() {
                    known_remote_sessions.insert(sid.to_string());
                }
            }
        }
        Self {
            ledger,
            run_meta,
            known_remote_sessions,
        }
    }

    fn save(&self) {
        let mut rm = BTreeMap::new();
        for (k, v) in &self.run_meta {
            rm.insert(k.to_wire(), v.to_json());
        }
        let val = json_obj([
            ("ledger", self.ledger.to_json()),
            ("run_meta", JsonValue::Object(rm)),
            (
                "known_remote_sessions",
                JsonValue::Array(
                    self.known_remote_sessions
                        .iter()
                        .map(|s| json_str(s))
                        .collect(),
                ),
            ),
        ]);
        let _ = state_put_json(SLICE_STATE, &val);
    }
}

#[derive(Clone, Debug)]
struct PendingLeaseFlow {
    flow_kind: String, // "run" | "revive" | "prepare_attach"
    run_id: Option<UniqueId>,
    request_id: Option<UniqueId>,
    session_id: String,
    session_kind: String,
    title: String,
    owned_by_parent: bool,
    remote_ws_url: Option<String>,
    remote_auth_token: Option<String>,
    reserved_instance_id: Option<String>,
    reserved_auth_token: Option<String>,
}

impl PendingLeaseFlow {
    fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("flow_kind".into(), json_str(&self.flow_kind));
        if let Some(rid) = self.run_id {
            map.insert("run_id".into(), json_str(rid.to_wire()));
        }
        if let Some(req_id) = self.request_id {
            map.insert("request_id".into(), json_str(req_id.to_wire()));
        }
        map.insert("session_id".into(), json_str(&self.session_id));
        map.insert("session_kind".into(), json_str(&self.session_kind));
        map.insert("title".into(), json_str(&self.title));
        map.insert("owned_by_parent".into(), JsonValue::Bool(self.owned_by_parent));
        if let Some(ref u) = self.remote_ws_url {
            map.insert("remote_ws_url".into(), json_str(u));
        }
        if let Some(ref t) = self.remote_auth_token {
            map.insert("remote_auth_token".into(), json_str(t));
        }
        if let Some(ref r) = self.reserved_instance_id {
            map.insert("reserved_instance_id".into(), json_str(r));
        }
        if let Some(ref tok) = self.reserved_auth_token {
            map.insert("reserved_auth_token".into(), json_str(tok));
        }
        JsonValue::Object(map)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let map = v.as_object()?;
        let s = |k: &str| map.get(k).and_then(JsonValue::as_str).map(String::from);
        Some(Self {
            flow_kind: s("flow_kind")?,
            run_id: s("run_id").and_then(|x| UniqueId::from_wire(&x)),
            request_id: s("request_id").and_then(|x| UniqueId::from_wire(&x)),
            session_id: s("session_id").unwrap_or_default(),
            session_kind: s("session_kind").unwrap_or_else(|| String::from("default")),
            title: s("title").unwrap_or_default(),
            owned_by_parent: map
                .get("owned_by_parent")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            remote_ws_url: s("remote_ws_url"),
            remote_auth_token: s("remote_auth_token"),
            reserved_instance_id: s("reserved_instance_id"),
            reserved_auth_token: s("reserved_auth_token"),
        })
    }
}

#[derive(Clone, Debug)]
struct PendingCatalogOp {
    request_id: UniqueId,
    op_kind: String, // "list" | "resolve_ref" | "delete" | "revive"
    project: String,
    session_id: String,
    session_kind: String,
}

impl PendingCatalogOp {
    fn to_json(&self) -> JsonValue {
        json_obj([
            ("request_id", json_str(self.request_id.to_wire())),
            ("op_kind", json_str(&self.op_kind)),
            ("project", json_str(&self.project)),
            ("session_id", json_str(&self.session_id)),
            ("session_kind", json_str(&self.session_kind)),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let map = v.as_object()?;
        let s = |k: &str| map.get(k).and_then(JsonValue::as_str).map(String::from);
        Some(Self {
            request_id: s("request_id").and_then(|x| UniqueId::from_wire(&x))?,
            op_kind: s("op_kind")?,
            project: s("project").unwrap_or_default(),
            session_id: s("session_id").unwrap_or_default(),
            session_kind: s("session_kind").unwrap_or_else(|| String::from("default")),
        })
    }
}

#[derive(Clone, Debug)]
struct PendingLiveOp {
    request_id: UniqueId,
    op_kind: String, // "list_live" | "prepare_attach"
    project: String,
    session_id: String,
}

impl PendingLiveOp {
    fn to_json(&self) -> JsonValue {
        json_obj([
            ("request_id", json_str(self.request_id.to_wire())),
            ("op_kind", json_str(&self.op_kind)),
            ("project", json_str(&self.project)),
            ("session_id", json_str(&self.session_id)),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let map = v.as_object()?;
        let s = |k: &str| map.get(k).and_then(JsonValue::as_str).map(String::from);
        Some(Self {
            request_id: s("request_id").and_then(|x| UniqueId::from_wire(&x))?,
            op_kind: s("op_kind")?,
            project: s("project").unwrap_or_default(),
            session_id: s("session_id").unwrap_or_default(),
        })
    }
}

#[derive(Clone, Debug, Default)]
struct RuntimeState {
    catalog_ops: BTreeMap<UniqueId, PendingCatalogOp>,
    live_ops: BTreeMap<UniqueId, PendingLiveOp>,
    reserve_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
    proxy_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
    publish_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
}

impl RuntimeState {
    fn load() -> Self {
        let Some(v) = state_get_json(SLICE_RUNTIME) else {
            return Self::default();
        };
        let Some(map) = v.as_object() else {
            return Self::default();
        };
        let mut out = Self::default();
        if let Some(JsonValue::Object(m)) = map.get("catalog_ops") {
            for (k, val) in m {
                if let (Some(op), Some(p)) = (UniqueId::from_wire(k), PendingCatalogOp::from_json(val)) {
                    out.catalog_ops.insert(op, p);
                }
            }
        }
        if let Some(JsonValue::Object(m)) = map.get("live_ops") {
            for (k, val) in m {
                if let (Some(op), Some(p)) = (UniqueId::from_wire(k), PendingLiveOp::from_json(val)) {
                    out.live_ops.insert(op, p);
                }
            }
        }
        for (field, target) in [
            ("reserve_ops", &mut out.reserve_ops),
            ("proxy_ops", &mut out.proxy_ops),
            ("publish_ops", &mut out.publish_ops),
        ] {
            if let Some(JsonValue::Object(m)) = map.get(field) {
                for (k, val) in m {
                    if let (Some(op), Some(p)) =
                        (UniqueId::from_wire(k), PendingLeaseFlow::from_json(val))
                    {
                        target.insert(op, p);
                    }
                }
            }
        }
        out
    }

    fn save(&self) {
        let encode_flows = |m: &BTreeMap<UniqueId, PendingLeaseFlow>| {
            let mut out = BTreeMap::new();
            for (k, v) in m {
                out.insert(k.to_wire(), v.to_json());
            }
            JsonValue::Object(out)
        };
        let mut co = BTreeMap::new();
        for (k, v) in &self.catalog_ops {
            co.insert(k.to_wire(), v.to_json());
        }
        let mut lo = BTreeMap::new();
        for (k, v) in &self.live_ops {
            lo.insert(k.to_wire(), v.to_json());
        }
        let val = json_obj([
            ("catalog_ops", JsonValue::Object(co)),
            ("live_ops", JsonValue::Object(lo)),
            ("reserve_ops", encode_flows(&self.reserve_ops)),
            ("proxy_ops", encode_flows(&self.proxy_ops)),
            ("publish_ops", encode_flows(&self.publish_ops)),
        ]);
        let _ = state_put_json(SLICE_RUNTIME, &val);
    }
}

fn live_op_set() -> BTreeSet<UniqueId> {
    let mut set = BTreeSet::new();
    if let Ok(JsonValue::Array(ops)) = ops_json() {
        for item in ops {
            if let Some(s) = item.get("op_id").and_then(JsonValue::as_str)
                && let Some(uid) = UniqueId::from_wire(s)
            {
                set.insert(uid);
            }
        }
    }
    set
}

fn is_ssh_placement(p: &str) -> bool {
    p == PLACEMENT_SSH || p.starts_with("ssh:")
}

fn extract_target_from_placement(placement: &str, params: &BTreeMap<String, JsonValue>) -> Option<String> {
    if let Some(t) = params
        .get("target")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(t.to_string());
    }
    if let Some(rest) = placement.strip_prefix("ssh:") {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn parse_json_object_str(raw: &str) -> Result<BTreeMap<String, JsonValue>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(BTreeMap::new());
    }
    match parse_json(trimmed.as_bytes()) {
        Ok(JsonValue::Object(m)) => Ok(m),
        Ok(_) => Err(String::from("ssh placement params must be a JSON object")),
        Err(e) => Err(format!("invalid ssh placement params JSON: {e}")),
    }
}

fn validate_ssh_target(target: &str) -> Result<(), String> {
    let t = target.trim();
    if t.is_empty() {
        return Err(String::from("ssh target must not be empty"));
    }
    if t.starts_with('-') {
        return Err(format!("invalid ssh target '{t}': cannot start with '-'"));
    }
    if t.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid ssh target '{t}': cannot contain whitespace or control characters"
        ));
    }
    Ok(())
}

// =========================================================================
// WASM ABI Entry Points
// =========================================================================

#[unsafe(no_mangle)]
pub extern "C" fn azo_abi_version() -> i32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn azo_register(input_len: i32) -> i32 {
    let _ = read_input(input_len);
    let reg = build_registration_json();
    if write_output_json(&reg) < 0 {
        return -1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn azo_on_query(comp_idx: i32, query_idx: i32, input_len: i32) -> i32 {
    if comp_idx != 0 {
        return write_error("unknown comp_idx");
    }
    let (_, hm) = build_component();
    let raw = read_input(input_len);

    if query_idx == hm.qry_collect_placements {
        let desc = json_obj([
            ("placement", json_str(PLACEMENT_SSH)),
            ("label", json_str("SSH remote host")),
            (
                "description",
                json_str("Spawn subagent on a remote host over SSH (configured in ssh-placement.json)"),
            ),
            (
                "params_hint",
                json_str("{\"target\": \"user@host\", \"workdir\": \"/remote/dir\"}"),
            ),
        ]);
        return if write_output_json(&JsonValue::Array(vec![desc])) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_prepare_placement {
        let Ok(env) = parse_json(&raw) else {
            return write_error("invalid fold envelope JSON");
        };
        let acc = env.get("acc").cloned().unwrap_or(JsonValue::Null);
        if !matches!(acc, JsonValue::Null) {
            return if write_output_json(&acc) < 0 {
                -1
            } else {
                CONTROL_CONTINUE
            };
        }
        let Some(input) = env.get("input") else {
            return if write_output_json(&acc) < 0 {
                -1
            } else {
                CONTROL_CONTINUE
            };
        };
        let placement = input
            .get("placement")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if !is_ssh_placement(placement) {
            return if write_output_json(&JsonValue::Null) < 0 {
                -1
            } else {
                CONTROL_CONTINUE
            };
        }

        let mut merged = BTreeMap::new();
        for key in ["profile_params_json", "prior_params_json", "call_params_json"] {
            if let Some(raw_str) = input.get(key).and_then(JsonValue::as_str) {
                match parse_json_object_str(raw_str) {
                    Ok(m) => {
                        for (k, v) in m {
                            merged.insert(k, v);
                        }
                    }
                    Err(e) => {
                        let out = json_obj([("err", json_str(e))]);
                        return if write_output_json(&out) < 0 {
                            -1
                        } else {
                            CONTROL_STOP
                        };
                    }
                }
            }
        }

        let target_opt = extract_target_from_placement(placement, &merged);
        if let Some(ref t) = target_opt
            && let Err(e) = validate_ssh_target(t)
        {
            let out = json_obj([("err", json_str(e))]);
            return if write_output_json(&out) < 0 {
                -1
            } else {
                CONTROL_STOP
            };
        }
        if let Some(ref t) = target_opt {
            merged.insert(String::from("target"), json_str(t));
        }

        let mut child_bootstrap = Vec::new();
        let mut display_fields = Vec::new();
        let summary_host = target_opt
            .as_deref()
            .unwrap_or("configured");
        display_fields.push(json_obj([
            ("label", json_str("ssh_target")),
            ("value", json_str(summary_host)),
            ("notable", JsonValue::Bool(true)),
        ]));
        if let Some(wd) = merged
            .get("workdir")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cwd_payload = stringify_json(&json_obj([("path", json_str(wd))]));
            child_bootstrap.push(json_obj([
                ("kind", json_str(WIRE_KIND_LOCAL_CWD_INIT)),
                ("payload_base64", json_str(encode_base64(cwd_payload.as_bytes()))),
                ("headers", JsonValue::Object(BTreeMap::new())),
                ("blob_refs", JsonValue::Array(Vec::new())),
            ]));
            display_fields.push(json_obj([
                ("label", json_str("remote_workdir")),
                ("value", json_str(wd)),
                ("notable", JsonValue::Bool(true)),
            ]));
        }

        let resolved_params_json = stringify_json(&JsonValue::Object(merged));
        let prepared = json_obj([
            ("resolved_placement", json_str(placement)),
            ("resolved_params_json", json_str(resolved_params_json)),
            ("child_session_params", JsonValue::Object(BTreeMap::new())),
            ("child_bootstrap", JsonValue::Array(child_bootstrap)),
            (
                "display",
                json_obj([
                    ("summary", json_str(format!("ssh:{summary_host}"))),
                    ("fields", JsonValue::Array(display_fields)),
                ]),
            ),
        ]);
        let out = json_obj([("ok", prepared)]);
        return if write_output_json(&out) < 0 {
            -1
        } else {
            CONTROL_STOP
        };
    }

    if query_idx == hm.qry_active_runs {
        let st = DurableState::load();
        let live = live_op_set();
        return if write_output_json(&st.ledger.active_runs_json(&live)) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_active_sends {
        let st = DurableState::load();
        let live = live_op_set();
        return if write_output_json(&st.ledger.active_sends_json(&live)) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_required_reload_tags {
        let st = DurableState::load();
        let live = live_op_set();
        let has_live_run = st.ledger.runs.values().any(|op| live.contains(op));
        let tags = if has_live_run {
            vec![json_str(TAG_SESSION_PLACEMENT_HANDLERS)]
        } else {
            Vec::new()
        };
        return if write_output_json(&JsonValue::Array(tags)) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_collect_catalog_providers {
        let desc = SessionCatalogProviderDesc {
            provider: String::from(PROVIDER_SSH),
            label: String::from("SSH remote"),
            is_default: false,
            supports_delete: true,
            supports_revive: true,
        };
        return if write_output_json(&JsonValue::Array(vec![desc.to_json()])) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_collect_live_providers {
        let desc = LiveSessionProviderDesc {
            provider: String::from(PROVIDER_SSH),
            label: String::from("SSH remote"),
            supports_prepare_attach: true,
        };
        return if write_output_json(&JsonValue::Array(vec![desc.to_json()])) < 0 {
            -1
        } else {
            0
        };
    }

    write_error("unknown query_idx")
}

#[unsafe(no_mangle)]
pub extern "C" fn azo_on_message(comp_idx: i32, msg_idx: i32, input_len: i32) -> i32 {
    if comp_idx != 0 {
        return write_error("unknown comp_idx");
    }
    let (_, hm) = build_component();
    let raw = read_input(input_len);
    let payload = parse_json(&raw).unwrap_or(JsonValue::Null);

    if msg_idx == hm.msg_session_started {
        let is_forked = payload
            .as_object()
            .and_then(|m| m.get("kind").and_then(JsonValue::as_str))
            .is_some_and(|k| k == "forked")
            || payload
                .as_object()
                .is_some_and(|m| m.contains_key("Forked") || m.contains_key("forked"));
        let mut st = DurableState::load();
        if is_forked {
            st.ledger.clear_for_fork();
            st.run_meta.clear();
        } else {
            let live = live_op_set();
            st.ledger.retain_live(&live);
            st.run_meta.retain(|rid, _| st.ledger.runs.contains_key(rid));
        }
        st.save();
        RuntimeState::default().save();
        return 0;
    }

    if msg_idx == hm.msg_pipeline_reloaded {
        let mut st = DurableState::load();
        let live = live_op_set();
        st.ledger.retain_live(&live);
        st.run_meta.retain(|rid, _| st.ledger.runs.contains_key(rid));
        let mut rt = RuntimeState::load();
        for (&run_id, meta) in st.run_meta.iter_mut() {
            // Old IPC driver exited during reload, closing its local TCP proxy listener.
            // Retire stale published lease and re-reserve a fresh proxy on the new driver.
            if let Some(old_iid) = meta.published_instance_id.take() {
                let _ = submit_json(
                    EFFECT_ID_LIVE_REGISTRY_OP,
                    &encode_retire_req(&old_iid, Some("reload")),
                );
            }
            meta.reserved_instance_id = None;
            meta.reserved_auth_token = None;
            meta.proxy_started = false;
            if let Some(ref ws_url) = meta.remote_ws_url
                && let Ok(reserve_op) =
                    submit_json(EFFECT_ID_LIVE_REGISTRY_OP, &encode_reserve_req(true))
            {
                rt.reserve_ops.insert(
                    reserve_op,
                    PendingLeaseFlow {
                        flow_kind: String::from("run"),
                        run_id: Some(run_id),
                        request_id: None,
                        session_id: meta.child_session_id.clone(),
                        session_kind: meta.remote_kind.clone(),
                        title: meta.remote_title.clone(),
                        owned_by_parent: true,
                        remote_ws_url: Some(ws_url.clone()),
                        remote_auth_token: meta.remote_auth_token.clone(),
                        reserved_instance_id: None,
                        reserved_auth_token: None,
                    },
                );
            }
        }
        rt.save();
        st.save();
        return 0;
    }

    if msg_idx == hm.msg_session_stopping {
        let is_terminate = matches!(payload.as_str(), Some("terminate") | Some("Terminate"));
        if is_terminate {
            let st = DurableState::load();
            for meta in st.run_meta.values() {
                if let Some(ref iid) = meta.published_instance_id {
                    let _ = submit_json(
                        EFFECT_ID_LIVE_REGISTRY_OP,
                        &encode_retire_req(iid, Some("parent_stopped")),
                    );
                    let _ = submit_json(
                        EFF_RETIRE_PROXY,
                        &json_obj([("instance_id", json_str(iid))]),
                    );
                }
            }
        }
        return 0;
    }

    if msg_idx == hm.msg_run_start {
        return handle_run_start(&payload);
    }
    if msg_idx == hm.msg_run_cancel {
        return handle_run_cancel(&payload);
    }
    if msg_idx == hm.msg_send_start {
        return handle_send_start(&payload);
    }
    if msg_idx == hm.msg_send_cancel {
        return handle_send_cancel(&payload);
    }
    if msg_idx == hm.msg_catalog_req {
        return handle_catalog_request(&payload);
    }
    if msg_idx == hm.msg_catalog_cancel {
        return handle_catalog_cancel(&payload);
    }
    if msg_idx == hm.msg_live_req {
        return handle_live_request(&payload);
    }
    if msg_idx == hm.msg_live_cancel {
        return handle_live_cancel(&payload);
    }

    write_error("unknown msg_idx")
}

fn handle_run_start(payload: &JsonValue) -> i32 {
    let placement = payload
        .get("placement")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if !is_ssh_placement(placement) {
        return CONTROL_CONTINUE;
    }
    let Some(run_id) = payload
        .get("run_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return write_error("PlacedSessionRunStart missing valid run_id");
    };
    let parent_sid = session_id().unwrap_or_default();
    let Some(init) = payload.get("init") else {
        return write_error("PlacedSessionRunStart missing init");
    };
    let explicit_sid = init
        .get("session_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let child_sid = explicit_sid.unwrap_or_else(|| derive_placed_session_id(&parent_sid, run_id));
    let placement_params_json = payload
        .get("placement_params_json")
        .and_then(JsonValue::as_str)
        .map(String::from);

    let req = json_obj([
        ("run_id", json_str(run_id.to_wire())),
        ("parent_session_id", json_str(&parent_sid)),
        ("child_session_id", json_str(&child_sid)),
        ("placement", json_str(placement)),
        (
            "placement_params_json",
            match &placement_params_json {
                Some(s) => json_str(s),
                None => JsonValue::Null,
            },
        ),
        ("init", init.clone()),
        (
            "bootstrap",
            payload
                .get("bootstrap")
                .cloned()
                .unwrap_or_else(|| JsonValue::Array(Vec::new())),
        ),
    ]);

    // Out-of-band reconcile_meta carries the child session_id so `azo-cli` reload guard
    // and `driver/reconcile` can track and protect the active remote subagent across reloads.
    let reconcile_meta = json_obj([
        ("session_id", json_str(&child_sid)),
        ("run_id", json_str(run_id.to_wire())),
        ("placement", json_str(placement)),
    ]);

    let driver_op_id = match submit_json_with_meta(EFF_RUN_CHILD, &req, Some(&reconcile_meta)) {
        Ok(op) => op,
        Err(rc) => {
            let _ = emit_json(
                MSG_ID_PLACED_SESSION_RUN_FINISHED,
                &json_obj([
                    ("run_id", json_str(run_id.to_wire())),
                    (
                        "outcome",
                        json_obj([
                            ("status", json_str("failed")),
                            ("error", json_str(format!("submit ssh_placement.run_child failed ({rc})"))),
                        ]),
                    ),
                ]),
            );
            return CONTROL_STOP;
        }
    };

    let mut st = DurableState::load();
    st.ledger.insert_run(run_id, driver_op_id);
    st.known_remote_sessions.insert(child_sid.clone());
    st.run_meta.insert(
        run_id,
        RunMeta {
            child_session_id: child_sid.clone(),
            placement: placement.to_string(),
            placement_params_json,
            remote_kind: String::from("subagent"),
            ..RunMeta::default()
        },
    );
    st.save();

    // Pre-reserve a host-bound live registry lease (with host-minted LocalSecret) so we can
    // publish the local authenticated WS proxy as soon as the remote child reports ready.
    if let Ok(reserve_op) = submit_json(EFFECT_ID_LIVE_REGISTRY_OP, &encode_reserve_req(true)) {
        let mut rt = RuntimeState::load();
        rt.reserve_ops.insert(
            reserve_op,
            PendingLeaseFlow {
                flow_kind: String::from("run"),
                run_id: Some(run_id),
                request_id: None,
                session_id: child_sid,
                session_kind: String::from("subagent"),
                title: String::new(),
                owned_by_parent: true,
                remote_ws_url: None,
                remote_auth_token: None,
                reserved_instance_id: None,
                reserved_auth_token: None,
            },
        );
        rt.save();
    }

    CONTROL_STOP
}

fn handle_run_cancel(payload: &JsonValue) -> i32 {
    let Some(run_id) = payload
        .get("run_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let st = DurableState::load();
    if let Some(&driver_op) = st.ledger.runs.get(&run_id) {
        let _ = cancel(driver_op);
    }
    0
}

fn handle_send_start(payload: &JsonValue) -> i32 {
    let Some(send_id) = payload
        .get("send_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return write_error("PlacedSessionSendStart missing send_id");
    };
    let Some(req) = payload.get("req") else {
        return write_error("PlacedSessionSendStart missing req");
    };
    let target = req
        .get("session_id")
        .or_else(|| req.get("target"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let mut st = DurableState::load();
    let owned_target = st.known_remote_sessions.contains(target)
        || st
            .run_meta
            .values()
            .any(|m| m.child_session_id == target);
    if !owned_target {
        return CONTROL_CONTINUE;
    }

    let driver_req = json_obj([
        ("send_id", json_str(send_id.to_wire())),
        ("parent_session_id", json_str(session_id().unwrap_or_default())),
        ("req", req.clone()),
    ]);
    match submit_json(EFF_SEND_CHILD, &driver_req) {
        Ok(driver_op) => {
            st.ledger.insert_send(send_id, driver_op);
            st.save();
        }
        Err(rc) => {
            let _ = emit_json(
                MSG_ID_PLACED_SESSION_SEND_FINISHED,
                &json_obj([
                    ("send_id", json_str(send_id.to_wire())),
                    (
                        "outcome",
                        json_obj([
                            ("status", json_str("driver_error")),
                            ("error", json_str(format!("submit ssh_placement.send_child failed ({rc})"))),
                        ]),
                    ),
                ]),
            );
        }
    }
    CONTROL_STOP
}

fn handle_send_cancel(payload: &JsonValue) -> i32 {
    let Some(send_id) = payload
        .get("send_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let st = DurableState::load();
    if let Some(&driver_op) = st.ledger.sends.get(&send_id) {
        let _ = cancel(driver_op);
    }
    0
}

fn handle_catalog_request(payload: &JsonValue) -> i32 {
    let target = payload.get("target_provider").and_then(JsonValue::as_str);
    if let Some(tp) = target
        && tp != PROVIDER_SSH
    {
        return 0;
    }
    let Some(request_id) = payload
        .get("request_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let Some(op_val) = payload.get("op") else {
        return 0;
    };
    let op_kind = op_val
        .get("op")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let project = op_val
        .get("project")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let sid = op_val
        .get("session_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let kind = op_val
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("default")
        .to_string();

    match submit_json(EFF_CATALOG_OP, op_val) {
        Ok(driver_op) => {
            let mut rt = RuntimeState::load();
            rt.catalog_ops.insert(
                driver_op,
                PendingCatalogOp {
                    request_id,
                    op_kind,
                    project,
                    session_id: sid,
                    session_kind: kind,
                },
            );
            rt.save();
        }
        Err(rc) => {
            let _ = emit_catalog_reply(
                request_id,
                PROVIDER_SSH,
                catalog_reply_error(&format!("submit ssh catalog op failed ({rc})")),
            );
        }
    }
    0
}

fn handle_catalog_cancel(payload: &JsonValue) -> i32 {
    let Some(request_id) = payload
        .get("request_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let rt = RuntimeState::load();
    for (&op, pending) in &rt.catalog_ops {
        if pending.request_id == request_id {
            let _ = cancel(op);
        }
    }
    0
}

fn handle_live_request(payload: &JsonValue) -> i32 {
    let target = payload.get("target_provider").and_then(JsonValue::as_str);
    if let Some(tp) = target
        && tp != PROVIDER_SSH
    {
        return 0;
    }
    let Some(request_id) = payload
        .get("request_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let Some(op_val) = payload.get("op") else {
        return 0;
    };
    let op_kind = op_val
        .get("op")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let project = op_val
        .get("project")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let sid = op_val
        .get("session_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();

    match submit_json(EFF_LIVE_OP, op_val) {
        Ok(driver_op) => {
            let mut rt = RuntimeState::load();
            rt.live_ops.insert(
                driver_op,
                PendingLiveOp {
                    request_id,
                    op_kind,
                    project,
                    session_id: sid,
                },
            );
            rt.save();
        }
        Err(rc) => {
            let _ = emit_live_reply(
                request_id,
                PROVIDER_SSH,
                live_reply_error(&format!("submit ssh live op failed ({rc})")),
            );
        }
    }
    0
}

fn handle_live_cancel(payload: &JsonValue) -> i32 {
    let Some(request_id) = payload
        .get("request_id")
        .and_then(JsonValue::as_str)
        .and_then(UniqueId::from_wire)
    else {
        return 0;
    };
    let rt = RuntimeState::load();
    for (&op, pending) in &rt.live_ops {
        if pending.request_id == request_id {
            let _ = cancel(op);
        }
    }
    0
}

fn maybe_start_run_proxy(run_id: UniqueId, st: &mut DurableState, rt: &mut RuntimeState) {
    let Some(meta) = st.run_meta.get_mut(&run_id) else {
        return;
    };
    if meta.proxy_started {
        return;
    }
    let (Some(remote_ws), Some(reserved_iid), Some(local_tok)) = (
        meta.remote_ws_url.clone(),
        meta.reserved_instance_id.clone(),
        meta.reserved_auth_token.clone(),
    ) else {
        return;
    };
    meta.proxy_started = true;
    let proxy_req = json_obj([
        ("instance_id", json_str(&reserved_iid)),
        ("local_auth_token", json_str(&local_tok)),
        ("remote_ws_url", json_str(&remote_ws)),
        (
            "remote_auth_token",
            match &meta.remote_auth_token {
                Some(t) => json_str(t),
                None => JsonValue::Null,
            },
        ),
    ]);
    if let Ok(proxy_op) = submit_json(EFF_PREPARE_PROXY, &proxy_req) {
        rt.proxy_ops.insert(
            proxy_op,
            PendingLeaseFlow {
                flow_kind: String::from("run"),
                run_id: Some(run_id),
                request_id: None,
                session_id: meta.child_session_id.clone(),
                session_kind: if meta.remote_kind.is_empty() {
                    String::from("subagent")
                } else {
                    meta.remote_kind.clone()
                },
                title: meta.remote_title.clone(),
                owned_by_parent: true,
                remote_ws_url: Some(remote_ws),
                remote_auth_token: meta.remote_auth_token.clone(),
                reserved_instance_id: Some(reserved_iid),
                reserved_auth_token: Some(local_tok),
            },
        );
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn azo_on_io(
    comp_idx: i32,
    eff_idx: i32,
    op_gen: i64,
    op_seq: i64,
    input_len: i32,
) -> i32 {
    if comp_idx != 0 {
        return write_error("unknown comp_idx in azo_on_io");
    }
    let (_, hm) = build_component();
    let op_id = UniqueId {
        generation: op_gen as u64,
        seq: op_seq as u64,
    };
    let raw = read_input(input_len);
    let Ok(frame) = parse_json(&raw) else {
        return write_error("invalid IoFrame JSON");
    };

    if eff_idx == hm.io_run_child {
        return handle_io_run_child(op_id, &frame);
    }
    if eff_idx == hm.io_send_child {
        return handle_io_send_child(op_id, &frame);
    }
    if eff_idx == hm.io_catalog_op {
        return handle_io_catalog_op(op_id, &frame);
    }
    if eff_idx == hm.io_live_op {
        return handle_io_live_op(op_id, &frame);
    }
    if eff_idx == hm.io_prepare_proxy {
        return handle_io_prepare_proxy(op_id, &frame);
    }
    if eff_idx == hm.io_retire_proxy {
        return 0;
    }
    if eff_idx == hm.io_live_registry {
        return handle_io_live_registry(op_id, &frame);
    }

    write_error("unknown eff_idx in azo_on_io")
}

fn handle_io_run_child(op_id: UniqueId, frame: &JsonValue) -> i32 {
    let mut st = DurableState::load();
    let Some(run_id) = st.ledger.run_id_for_op(op_id) else {
        return 0;
    };
    match frame.get("kind").and_then(JsonValue::as_str) {
        Some("progress") => {
            let Some(item) = frame.get("item") else {
                return 0;
            };
            match item.get("kind").and_then(JsonValue::as_str) {
                Some("remote_ready") => {
                    let mut rt = RuntimeState::load();
                    if let Some(meta) = st.run_meta.get_mut(&run_id) {
                        meta.remote_ws_url = item
                            .get("remote_ws_url")
                            .and_then(JsonValue::as_str)
                            .map(String::from);
                        meta.remote_auth_token = item
                            .get("remote_auth_token")
                            .and_then(JsonValue::as_str)
                            .map(String::from);
                        if let Some(t) = item.get("title").and_then(JsonValue::as_str) {
                            meta.remote_title = t.to_string();
                        }
                        if let Some(k) = item.get("session_kind").and_then(JsonValue::as_str) {
                            meta.remote_kind = k.to_string();
                        }
                    }
                    maybe_start_run_proxy(run_id, &mut st, &mut rt);
                    st.save();
                    rt.save();
                }
                Some("session_event") => {
                    if let Some(ev) = item.get("event") {
                        let _ = emit_json(
                            MSG_ID_PLACED_SESSION_RUN_PROGRESS,
                            &json_obj([
                                ("run_id", json_str(run_id.to_wire())),
                                ("event", ev.clone()),
                            ]),
                        );
                    }
                }
                _ => {}
            }
            0
        }
        Some("terminal") => {
            st.ledger.remove_run(run_id);
            if let Some(meta) = st.run_meta.remove(&run_id)
                && let Some(ref iid) = meta.published_instance_id
            {
                let _ = submit_json(
                    EFFECT_ID_LIVE_REGISTRY_OP,
                    &encode_retire_req(iid, Some("run_finished")),
                );
                let _ = submit_json(
                    EFF_RETIRE_PROXY,
                    &json_obj([("instance_id", json_str(iid))]),
                );
            }
            st.save();

            let outcome_val = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
            let status = outcome_val
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("failed");
            let placed_outcome = match status {
                "completed" => {
                    let res = outcome_val.get("res").cloned().unwrap_or(JsonValue::Null);
                    if let Some(se) = res.get("session_error") {
                        json_obj([("status", json_str("session_error")), ("error", se.clone())])
                    } else if let Some(out) = res.get("outcome") {
                        json_obj([("status", json_str("completed")), ("outcome", out.clone())])
                    } else {
                        json_obj([
                            ("status", json_str("failed")),
                            ("error", json_str("ssh driver returned malformed run result")),
                        ])
                    }
                }
                "cancelled" => json_obj([("status", json_str("cancelled"))]),
                "interrupted" => json_obj([("status", json_str("interrupted"))]),
                _ => {
                    let err = outcome_val
                        .get("error")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("ssh run_child driver failed");
                    json_obj([("status", json_str("failed")), ("error", json_str(err))])
                }
            };
            let _ = emit_json(
                MSG_ID_PLACED_SESSION_RUN_FINISHED,
                &json_obj([
                    ("run_id", json_str(run_id.to_wire())),
                    ("outcome", placed_outcome),
                ]),
            );
            0
        }
        _ => 0,
    }
}

fn handle_io_send_child(op_id: UniqueId, frame: &JsonValue) -> i32 {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return 0;
    }
    let mut st = DurableState::load();
    let Some(send_id) = st.ledger.send_id_for_op(op_id) else {
        return 0;
    };
    st.ledger.remove_send(send_id);
    st.save();

    let outcome_val = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
    let status = outcome_val
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("failed");
    let placed_outcome = match status {
        "completed" => {
            let res = outcome_val.get("res").cloned().unwrap_or(JsonValue::Null);
            if let Some(ack) = res.get("ack") {
                json_obj([("status", json_str("delivered")), ("ack", ack.clone())])
            } else if let Some(se) = res.get("session_error") {
                json_obj([("status", json_str("session_error")), ("error", se.clone())])
            } else {
                json_obj([
                    ("status", json_str("driver_error")),
                    ("error", json_str("ssh driver returned malformed send result")),
                ])
            }
        }
        "cancelled" => json_obj([("status", json_str("cancelled"))]),
        "interrupted" => json_obj([("status", json_str("interrupted"))]),
        _ => {
            let err = outcome_val
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("ssh send_child failed");
            json_obj([("status", json_str("driver_error")), ("error", json_str(err))])
        }
    };
    let _ = emit_json(
        MSG_ID_PLACED_SESSION_SEND_FINISHED,
        &json_obj([
            ("send_id", json_str(send_id.to_wire())),
            ("outcome", placed_outcome),
        ]),
    );
    0
}

fn handle_io_catalog_op(op_id: UniqueId, frame: &JsonValue) -> i32 {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(pending) = rt.catalog_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
    if outcome.get("status").and_then(JsonValue::as_str) != Some("completed") {
        rt.save();
        let err = outcome
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("ssh catalog op failed");
        let _ = emit_catalog_reply(pending.request_id, PROVIDER_SSH, catalog_reply_error(err));
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(JsonValue::Null);
    if let Some(err) = res.get("error").and_then(JsonValue::as_str) {
        rt.save();
        let _ = emit_catalog_reply(pending.request_id, PROVIDER_SSH, catalog_reply_error(err));
        return 0;
    }

    match pending.op_kind.as_str() {
        "list" => {
            rt.save();
            let project = res
                .get("project")
                .and_then(JsonValue::as_str)
                .unwrap_or(&pending.project);
            let observed_at_ms = res
                .get("observed_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let mut entries = Vec::new();
            if let Some(JsonValue::Array(arr)) = res.get("entries") {
                for item in arr {
                    let s = |k: &str| {
                        item.get(k)
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    entries.push(SavedSessionSummary {
                        session_id: s("session_id"),
                        title: s("title"),
                        description: s("description"),
                        parent_session_id: s("parent_session_id"),
                        branch_point_item_id: s("branch_point_item_id"),
                        kind: s("kind"),
                        created_at_ms: item
                            .get("created_at_ms")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        updated_at_ms: item
                            .get("updated_at_ms")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        provider: Some(String::from(PROVIDER_SSH)),
                    });
                }
            }
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                catalog_reply_listed(project, observed_at_ms, &entries),
            );
        }
        "resolve_ref" => {
            rt.save();
            let sid = res.get("session_id").and_then(JsonValue::as_str).unwrap_or("");
            let kind = res.get("kind").and_then(JsonValue::as_str).unwrap_or("default");
            let title = res.get("title").and_then(JsonValue::as_str).unwrap_or("");
            let updated_at_ms = res
                .get("updated_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                catalog_reply_resolved(sid, kind, title, updated_at_ms),
            );
        }
        "delete" => {
            rt.save();
            let sid = res.get("session_id").and_then(JsonValue::as_str).unwrap_or("");
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                catalog_reply_deleted(sid),
            );
        }
        "revive" => {
            let sid = res
                .get("session_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&pending.session_id)
                .to_string();
            let kind = res
                .get("kind")
                .and_then(JsonValue::as_str)
                .unwrap_or(&pending.session_kind)
                .to_string();
            let title = res
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let Some(remote_ws_url) = res
                .get("remote_ws_url")
                .and_then(JsonValue::as_str)
                .map(String::from)
            else {
                rt.save();
                let _ = emit_catalog_reply(
                    pending.request_id,
                    PROVIDER_SSH,
                    catalog_reply_error("ssh revive did not return remote_ws_url"),
                );
                return 0;
            };
            let remote_auth_token = res
                .get("remote_auth_token")
                .and_then(JsonValue::as_str)
                .map(String::from);
            match submit_json(EFFECT_ID_LIVE_REGISTRY_OP, &encode_reserve_req(true)) {
                Ok(reserve_op) => {
                    rt.reserve_ops.insert(
                        reserve_op,
                        PendingLeaseFlow {
                            flow_kind: String::from("revive"),
                            run_id: None,
                            request_id: Some(pending.request_id),
                            session_id: sid,
                            session_kind: kind,
                            title,
                            owned_by_parent: false,
                            remote_ws_url: Some(remote_ws_url),
                            remote_auth_token,
                            reserved_instance_id: None,
                            reserved_auth_token: None,
                        },
                    );
                    rt.save();
                }
                Err(rc) => {
                    rt.save();
                    let _ = emit_catalog_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        catalog_reply_error(&format!("live registry reserve failed ({rc})")),
                    );
                }
            }
        }
        other => {
            rt.save();
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                catalog_reply_error(&format!("unsupported ssh catalog op '{other}'")),
            );
        }
    }
    0
}

fn handle_io_live_op(op_id: UniqueId, frame: &JsonValue) -> i32 {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(pending) = rt.live_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
    if outcome.get("status").and_then(JsonValue::as_str) != Some("completed") {
        rt.save();
        let err = outcome
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("ssh live op failed");
        let _ = emit_live_reply(pending.request_id, PROVIDER_SSH, live_reply_error(err));
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(JsonValue::Null);
    if let Some(err) = res.get("error").and_then(JsonValue::as_str) {
        rt.save();
        let _ = emit_live_reply(pending.request_id, PROVIDER_SSH, live_reply_error(err));
        return 0;
    }

    match pending.op_kind.as_str() {
        "list_live" => {
            rt.save();
            let project = res
                .get("project")
                .and_then(JsonValue::as_str)
                .unwrap_or(&pending.project);
            let observed_at_ms = res
                .get("observed_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let mut entries = Vec::new();
            if let Some(JsonValue::Array(arr)) = res.get("entries") {
                for item in arr {
                    let s = |k: &str| {
                        item.get(k)
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    entries.push(LiveSessionEntry {
                        provider: String::from(PROVIDER_SSH),
                        session_id: s("session_id"),
                        instance_id: s("instance_id"),
                        title: s("title"),
                        description: s("description"),
                        kind: s("kind"),
                        parent_session_id: s("parent_session_id"),
                        status: s("status"),
                        lifecycle: s("lifecycle"),
                        lifecycle_holder: s("lifecycle_holder"),
                        websocket_url: None,
                        requires_prepare_attach: true,
                        started_at_ms: item
                            .get("started_at_ms")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        updated_at_ms: item
                            .get("updated_at_ms")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                    });
                }
            }
            let _ = emit_live_reply(
                pending.request_id,
                PROVIDER_SSH,
                live_reply_listed(project, observed_at_ms, &entries),
            );
        }
        "prepare_attach" => {
            let sid = res
                .get("session_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&pending.session_id)
                .to_string();
            let kind = res
                .get("kind")
                .and_then(JsonValue::as_str)
                .unwrap_or("default")
                .to_string();
            let title = res
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let Some(remote_ws_url) = res
                .get("remote_ws_url")
                .and_then(JsonValue::as_str)
                .map(String::from)
            else {
                rt.save();
                let _ = emit_live_reply(
                    pending.request_id,
                    PROVIDER_SSH,
                    live_reply_error("remote live session missing websocket endpoint"),
                );
                return 0;
            };
            let remote_auth_token = res
                .get("remote_auth_token")
                .and_then(JsonValue::as_str)
                .map(String::from);
            match submit_json(EFFECT_ID_LIVE_REGISTRY_OP, &encode_reserve_req(true)) {
                Ok(reserve_op) => {
                    rt.reserve_ops.insert(
                        reserve_op,
                        PendingLeaseFlow {
                            flow_kind: String::from("prepare_attach"),
                            run_id: None,
                            request_id: Some(pending.request_id),
                            session_id: sid,
                            session_kind: kind,
                            title,
                            owned_by_parent: false,
                            remote_ws_url: Some(remote_ws_url),
                            remote_auth_token,
                            reserved_instance_id: None,
                            reserved_auth_token: None,
                        },
                    );
                    rt.save();
                }
                Err(rc) => {
                    rt.save();
                    let _ = emit_live_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        live_reply_error(&format!("live registry reserve failed ({rc})")),
                    );
                }
            }
        }
        other => {
            rt.save();
            let _ = emit_live_reply(
                pending.request_id,
                PROVIDER_SSH,
                live_reply_error(&format!("unsupported ssh live op '{other}'")),
            );
        }
    }
    0
}

fn fail_lease_flow(flow: &PendingLeaseFlow, msg: &str) {
    match flow.flow_kind.as_str() {
        "revive" => {
            if let Some(req_id) = flow.request_id {
                let _ = emit_catalog_reply(req_id, PROVIDER_SSH, catalog_reply_error(msg));
            }
        }
        "prepare_attach" => {
            if let Some(req_id) = flow.request_id {
                let _ = emit_live_reply(req_id, PROVIDER_SSH, live_reply_error(msg));
            }
        }
        _ => {}
    }
}

fn handle_io_prepare_proxy(op_id: UniqueId, frame: &JsonValue) -> i32 {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(flow) = rt.proxy_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
    if outcome.get("status").and_then(JsonValue::as_str) != Some("completed") {
        rt.save();
        let err = outcome
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("ssh prepare_proxy failed");
        fail_lease_flow(&flow, err);
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(JsonValue::Null);
    let Some(ws_url) = res
        .get("websocket_url")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    else {
        rt.save();
        fail_lease_flow(&flow, "prepare_proxy returned no websocket_url");
        return 0;
    };
    let Some(ref reserved_iid) = flow.reserved_instance_id else {
        rt.save();
        fail_lease_flow(&flow, "missing reserved_instance_id");
        return 0;
    };

    let mut spec = PublishLiveSpec::new(reserved_iid, &flow.session_id, ws_url);
    spec.title = flow.title.clone();
    spec.kind = Some(flow.session_kind.clone());
    spec.capabilities = vec![String::from("attach")];
    spec.extra_metadata.insert(
        String::from("parent_session_id"),
        json_str(session_id().unwrap_or_default()),
    );
    spec.extra_metadata.insert(
        String::from("owned_by_parent"),
        JsonValue::Bool(flow.owned_by_parent),
    );
    spec.extra_metadata
        .insert(String::from("placement"), json_str(PLACEMENT_SSH));

    match submit_json(EFFECT_ID_LIVE_REGISTRY_OP, &spec.to_publish_json()) {
        Ok(pub_op) => {
            rt.publish_ops.insert(pub_op, flow);
            rt.save();
        }
        Err(rc) => {
            rt.save();
            fail_lease_flow(&flow, &format!("live registry publish submit failed ({rc})"));
        }
    }
    0
}

fn handle_io_live_registry(op_id: UniqueId, frame: &JsonValue) -> i32 {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let outcome = frame.get("outcome").cloned().unwrap_or(JsonValue::Null);
    let completed = outcome.get("status").and_then(JsonValue::as_str) == Some("completed");
    let reply = if completed {
        outcome
            .get("res")
            .and_then(|v| decode_live_registry_reply(v).ok())
    } else {
        None
    };

    if let Some(mut flow) = rt.reserve_ops.remove(&op_id) {
        match reply {
            Some(LiveRegistryReply::Reserved {
                instance_id,
                auth_token,
            }) => {
                if flow.flow_kind == "run" {
                    let mut st = DurableState::load();
                    if let Some(run_id) = flow.run_id {
                        if let Some(meta) = st.run_meta.get_mut(&run_id) {
                            meta.reserved_instance_id = Some(instance_id);
                            meta.reserved_auth_token = auth_token;
                        }
                        maybe_start_run_proxy(run_id, &mut st, &mut rt);
                        st.save();
                    }
                    rt.save();
                    return 0;
                }
                let Some(ref remote_ws) = flow.remote_ws_url else {
                    rt.save();
                    fail_lease_flow(&flow, "missing remote_ws_url");
                    return 0;
                };
                let Some(ref local_tok) = auth_token else {
                    rt.save();
                    fail_lease_flow(&flow, "live registry did not mint auth_token");
                    return 0;
                };
                let proxy_req = json_obj([
                    ("instance_id", json_str(&instance_id)),
                    ("local_auth_token", json_str(local_tok)),
                    ("remote_ws_url", json_str(remote_ws)),
                    (
                        "remote_auth_token",
                        match &flow.remote_auth_token {
                            Some(t) => json_str(t),
                            None => JsonValue::Null,
                        },
                    ),
                ]);
                flow.reserved_instance_id = Some(instance_id);
                flow.reserved_auth_token = auth_token;
                match submit_json(EFF_PREPARE_PROXY, &proxy_req) {
                    Ok(proxy_op) => {
                        rt.proxy_ops.insert(proxy_op, flow);
                        rt.save();
                    }
                    Err(rc) => {
                        rt.save();
                        fail_lease_flow(&flow, &format!("submit prepare_proxy failed ({rc})"));
                    }
                }
            }
            Some(LiveRegistryReply::Unavailable { message }) => {
                rt.save();
                // In --oneshot mode live registry is unavailable; run flows continue without proxy.
                if flow.flow_kind != "run" {
                    fail_lease_flow(&flow, &message);
                }
            }
            Some(LiveRegistryReply::Error { message }) => {
                rt.save();
                fail_lease_flow(&flow, &message);
            }
            _ => {
                rt.save();
                fail_lease_flow(&flow, "live registry reserve failed");
            }
        }
        return 0;
    }

    if let Some(flow) = rt.publish_ops.remove(&op_id) {
        rt.save();
        match reply {
            Some(LiveRegistryReply::Published { instance_id }) => match flow.flow_kind.as_str() {
                "run" => {
                    if let Some(run_id) = flow.run_id {
                        let mut st = DurableState::load();
                        if let Some(meta) = st.run_meta.get_mut(&run_id) {
                            meta.published_instance_id = Some(instance_id);
                            st.save();
                        } else {
                            // Run already finished before publish settled; retire immediately!
                            let _ = submit_json(
                                EFFECT_ID_LIVE_REGISTRY_OP,
                                &encode_retire_req(&instance_id, Some("run_already_finished")),
                            );
                            let _ = submit_json(
                                EFF_RETIRE_PROXY,
                                &json_obj([("instance_id", json_str(&instance_id))]),
                            );
                        }
                    }
                }
                "revive" => {
                    if let Some(req_id) = flow.request_id {
                        let _ = emit_catalog_reply(
                            req_id,
                            PROVIDER_SSH,
                            catalog_reply_revived(
                                &flow.session_id,
                                &flow.session_kind,
                                Some(&instance_id),
                            ),
                        );
                    }
                }
                "prepare_attach" => {
                    if let Some(req_id) = flow.request_id {
                        let _ = emit_live_reply(
                            req_id,
                            PROVIDER_SSH,
                            live_reply_attach_prepared(
                                &flow.session_id,
                                &instance_id,
                                &flow.session_kind,
                            ),
                        );
                    }
                }
                _ => {}
            },
            Some(LiveRegistryReply::Error { message })
            | Some(LiveRegistryReply::Unavailable { message }) => {
                fail_lease_flow(&flow, &message);
            }
            _ => {
                fail_lease_flow(&flow, "live registry publish failed");
            }
        }
        return 0;
    }

    0
}
