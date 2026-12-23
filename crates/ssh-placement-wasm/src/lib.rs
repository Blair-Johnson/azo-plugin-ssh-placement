//! Pure Sans-I/O WASM plugin (`azo-plugin-ssh-placement`) implementing:
//! - Pure Model B remote placement (`ssh` / `ssh:<target>`) via shared `azo-wire` contracts
//! - Host-bound authenticated loopback proxy leases via `l3.live_registry.op`
//!   (`Reserve` -> `PrepareProxy` -> `Publish` / `Rotate` -> `Retire`) with typed
//!   `expected_hello_instance_id` for pure dumb-forwarder WebSocket proxying
//! - Out-of-band `reconcile_meta` (`{"session_id": ...}`) on survivable `ssh_placement.run_child` ops
//! - Multi-provider saved session catalog (`ssh`: `List`, `ResolveRef`, `Delete`, `Revive`, `NotFound`)
//! - Multi-provider live session discovery (`ssh`: `ListLive`, idempotent `PrepareAttach`)

use std::collections::{BTreeMap, BTreeSet};

use azo_plugin_sdk::catalog::{
    LiveSessionEntry, LiveSessionOpKind, LiveSessionProviderDesc, LiveSessionReplyBody,
    SavedSessionSummary, SessionCatalogOpKind, SessionCatalogProviderDesc, SessionCatalogReplyBody,
    add_catalog_provider_hooks, add_live_session_provider_hooks, decode_catalog_cancel,
    decode_catalog_request, decode_live_cancel, decode_live_request, emit_catalog_reply,
    emit_live_reply,
};
use azo_plugin_sdk::lifecycle::{
    MSG_ID_FRONTEND_LIFECYCLE_CHANGED, decode_frontend_lifecycle, read_frontend_lifecycle,
};
use azo_plugin_sdk::live_registry::{
    EFFECT_ID_LIVE_REGISTRY_OP, LeaseLifetime, LiveRegistryRes, PublishLiveSpec, submit_publish,
    submit_reserve, submit_retire, submit_rotate,
};
use azo_plugin_sdk::placement::{
    PlacedProviderLedger, PlacedRunOutcome, PlacedSendOutcome, PlacementDisplay,
    PlacementDisplayField, PreparePlacementOutcome, PreparedSessionPlacement,
    QUERY_ID_REQUIRED_RELOAD_TAGS, RequiredReloadTag, SendAck, SessionError, SessionEvent,
    SessionRunOutcome, TAG_SESSION_PLACEMENT_HANDLERS, WIRE_KIND_LOCAL_CWD_INIT, WireEnvelope,
    add_placement_provider_hooks, decode_prepare_placement_fold, decode_run_cancel,
    decode_run_start, decode_send_cancel, decode_send_start, emit_placed_run_finished,
    emit_placed_run_progress, emit_placed_send_finished,
};
use azo_plugin_sdk::serde_json::{self, Value, json};
use azo_plugin_sdk::sessions::{ComponentDesc, QueryKindDesc, derive_placed_session_id};
use azo_plugin_sdk::{
    ABI_VERSION, CONTROL_CONTINUE, CONTROL_STOP, Id, JsonValue, UniqueId, cancel, json_i64,
    json_obj, json_str, json_u64, ops_json, query_json, query_typed, read_input, session_id,
    state_get_typed, state_put_typed, submit_typed, submit_typed_with_meta, write_error,
    write_output_json, write_output_typed,
};
use serde::{Deserialize, Serialize};

const FEATURE_ID: &str = "ssh_placement.plugin";
const COMP_ID: &str = "ssh_placement.provider";
const SLICE_STATE: &str = "ssh_placement.state";
const SLICE_RUNTIME: &str = "ssh_placement.runtime";

const PLACEMENT_SSH: &str = "ssh";
const PROVIDER_SSH: &str = "ssh";

const SETTING_SSH_TARGET: &str = "ssh_placement.target";
const SETTING_SSH_REMOTE_WORKDIR: &str = "ssh_placement.remote_workdir";
const SETTING_SSH_REMOTE_AZO_BIN: &str = "ssh_placement.remote_azo_bin";
const SETTING_SSH_LLM_MODE: &str = "ssh_placement.llm_mode";

const LLM_MODE_PARENT_PROXY: &str = "parent_proxy";
const LLM_MODE_HYBRID: &str = "hybrid";
const LLM_MODE_REMOTE_NATIVE: &str = "remote_native";

const QUERY_ID_CONFIG_SPECS: &str = "l1.config.specs";
const QUERY_ID_CONFIG_VALIDATE: &str = "l1.config.validate";
const QUERY_ID_CONFIG_RESOLVE: &str = "l1.config.resolve";
const QUERY_ID_PLUGIN_SETTINGS_UI_META: &str = "l3.frontend.plugin_settings.ui_meta";
const QUERY_ID_LIST_MODEL_PROFILES: &str = "l3.models.list";

const EFF_RUN_CHILD: &str = "ssh_placement.run_child";
const EFF_SEND_CHILD: &str = "ssh_placement.send_child";
const EFF_CATALOG_OP: &str = "ssh_placement.catalog_op";
const EFF_LIVE_OP: &str = "ssh_placement.live_op";
const EFF_PREPARE_PROXY: &str = "ssh_placement.prepare_proxy";
const EFF_RETIRE_PROXY: &str = "ssh_placement.retire_proxy";
const EFF_SYNC_LIFECYCLE: &str = "ssh_placement.sync_lifecycle";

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
    msg_lifecycle_changed: i32,
    qry_collect_placements: i32,
    qry_prepare_placement: i32,
    qry_active_runs: i32,
    qry_active_sends: i32,
    qry_required_reload_tags: i32,
    qry_collect_catalog_providers: i32,
    qry_collect_live_providers: i32,
    qry_config_specs: i32,
    qry_config_validate: i32,
    qry_plugin_settings_ui_meta: i32,
    io_run_child: i32,
    io_send_child: i32,
    io_catalog_op: i32,
    io_live_op: i32,
    io_prepare_proxy: i32,
    io_retire_proxy: i32,
    io_sync_lifecycle: i32,
    io_live_registry: i32,
}

fn build_component() -> (ComponentDesc, HandlerMap) {
    let mut comp = ComponentDesc::new(COMP_ID);
    let ph = add_placement_provider_hooks(&mut comp);
    let ch = add_catalog_provider_hooks(&mut comp);
    let lh = add_live_session_provider_hooks(&mut comp);
    let qry_required_reload_tags =
        comp.ensure_on_query(QueryKindDesc::Collect, QUERY_ID_REQUIRED_RELOAD_TAGS);
    let msg_lifecycle_changed = comp.ensure_on_message(MSG_ID_FRONTEND_LIFECYCLE_CHANGED);
    let qry_config_specs = comp.ensure_on_query(QueryKindDesc::Collect, QUERY_ID_CONFIG_SPECS);
    let qry_config_validate =
        comp.ensure_on_query(QueryKindDesc::Collect, QUERY_ID_CONFIG_VALIDATE);
    let qry_plugin_settings_ui_meta =
        comp.ensure_on_query(QueryKindDesc::Collect, QUERY_ID_PLUGIN_SETTINGS_UI_META);

    for eff in [
        EFF_RUN_CHILD,
        EFF_SEND_CHILD,
        EFF_CATALOG_OP,
        EFF_LIVE_OP,
        EFF_PREPARE_PROXY,
        EFF_RETIRE_PROXY,
        EFF_SYNC_LIFECYCLE,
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
    let io_sync_lifecycle = comp.ensure_on_io(EFF_SYNC_LIFECYCLE);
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
        msg_lifecycle_changed,
        qry_collect_placements: ph.query_collect_placements,
        qry_prepare_placement: ph.query_prepare_placement,
        qry_active_runs: ph.query_active_runs,
        qry_active_sends: ph.query_active_sends,
        qry_required_reload_tags,
        qry_collect_catalog_providers: ch.query_collect_providers,
        qry_collect_live_providers: lh.query_collect_providers,
        qry_config_specs,
        qry_config_validate,
        qry_plugin_settings_ui_meta,
        io_run_child,
        io_send_child,
        io_catalog_op,
        io_live_op,
        io_prepare_proxy,
        io_retire_proxy,
        io_sync_lifecycle,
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
                json_obj([("id", json_str(EFF_SYNC_LIFECYCLE)), ("survivable", JsonValue::Bool(false))]),
            ]),
        ),
    ])
}

// =========================================================================
// Durable & Ephemeral State
// =========================================================================

mod tuple_key_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<(String, String), String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let entries: Vec<(&str, &str, &str)> = map
            .iter()
            .map(|((s, r), p)| (s.as_str(), r.as_str(), p.as_str()))
            .collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<(String, String), String>, D::Error> {
        let entries: Vec<(String, String, String)> = Vec::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (s, r, p) in entries {
            out.insert((s, r), p);
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RunMeta {
    child_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_ws_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_auth_token: Option<String>,
    #[serde(default)]
    remote_title: String,
    #[serde(default = "default_subagent_kind")]
    remote_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved_auth_token: Option<String>,
    #[serde(default)]
    proxy_started: bool,
}

fn default_subagent_kind() -> String {
    String::from("subagent")
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DurableState {
    #[serde(default)]
    ledger: PlacedProviderLedger,
    #[serde(default)]
    run_meta: BTreeMap<UniqueId, RunMeta>,
    #[serde(default)]
    known_remote_sessions: BTreeSet<String>,
}

impl DurableState {
    fn load() -> Self {
        state_get_typed(SLICE_STATE).unwrap_or_default()
    }

    fn save(&self) {
        let _ = state_put_typed(SLICE_STATE, self);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingLeaseFlow {
    flow_kind: String, // "run" | "revive" | "prepare_attach"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_id: Option<UniqueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<UniqueId>,
    session_id: String,
    session_kind: String,
    title: String,
    owned_by_parent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_ws_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_auth_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved_instance_id: Option<String>,
    /// Previous published `plug-*` instance ID when refreshing an existing lease across
    /// `PipelineReloaded` via `LiveRegistryReq::Rotate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotate_from_instance_id: Option<String>,
    /// Cached `PublishLiveSpec` enabling one clean `Publish` fallback if `Rotate` fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_spec: Option<PublishLiveSpec>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingCatalogOp {
    request_id: UniqueId,
    op_kind: String, // "list" | "resolve_ref" | "delete" | "revive"
    project: String,
    session_id: String,
    session_kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingLiveOp {
    request_id: UniqueId,
    op_kind: String, // "list_live" | "prepare_attach"
    project: String,
    session_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RuntimeState {
    #[serde(default)]
    catalog_ops: BTreeMap<UniqueId, PendingCatalogOp>,
    #[serde(default)]
    live_ops: BTreeMap<UniqueId, PendingLiveOp>,
    #[serde(default)]
    reserve_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
    #[serde(default)]
    proxy_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
    #[serde(default)]
    publish_ops: BTreeMap<UniqueId, PendingLeaseFlow>,
    /// Ephemeral idempotency cache mapping `(session_id, remote_instance_id) -> plug_instance_id`
    /// for non-run `PrepareAttach` / `Revive` local proxies. Cleared & retired on `PipelineReloaded`.
    #[serde(default, with = "tuple_key_map")]
    active_proxies: BTreeMap<(String, String), String>,
}

impl RuntimeState {
    fn load() -> Self {
        state_get_typed(SLICE_RUNTIME).unwrap_or_default()
    }

    fn save(&self) {
        let _ = state_put_typed(SLICE_RUNTIME, self);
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

fn current_parent_lifecycle_mode() -> String {
    match read_frontend_lifecycle() {
        Ok(lc) if lc.mode.trim() == "background" => String::from("background"),
        _ => String::from("foreground"),
    }
}

fn resolve_setting_str(key: &str) -> Option<String> {
    let val = query_json(QUERY_ID_CONFIG_RESOLVE, &json_str(key)).ok()?;
    if val.get("type").and_then(JsonValue::as_str) == Some("str") {
        val.get("v")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    } else {
        None
    }
}

fn is_valid_llm_mode(mode: &str) -> bool {
    matches!(
        mode,
        LLM_MODE_PARENT_PROXY | LLM_MODE_HYBRID | LLM_MODE_REMOTE_NATIVE
    )
}

fn collect_parent_llm_snapshot(call_params_json: Option<&str>) -> Value {
    let call_mode = call_params_json
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| {
            v.get("llm_mode")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| is_valid_llm_mode(m))
                .map(String::from)
        });
    let mode = call_mode
        .or_else(|| resolve_setting_str(SETTING_SSH_LLM_MODE).filter(|m| is_valid_llm_mode(m)))
        .unwrap_or_else(|| String::from(LLM_MODE_PARENT_PROXY));

    if mode == LLM_MODE_REMOTE_NATIVE {
        return json!({
            "mode": mode,
            "profiles": [],
        });
    }

    let active_profile = resolve_setting_str("llm.profile");
    let fallback_api = resolve_setting_str("llm.api");
    let fallback_endpoint = resolve_setting_str("llm.endpoint");
    let fallback_model = resolve_setting_str("llm.model");

    let mut profiles: Vec<Value> = Vec::new();
    if let Ok(Value::Array(entries)) = query_typed::<(), Value>(QUERY_ID_LIST_MODEL_PROFILES, &()) {
        for entry in entries {
            let Some(pair) = entry.as_array() else {
                continue;
            };
            if pair.len() != 2 {
                continue;
            }
            let Some(res) = pair[1].as_object() else {
                continue;
            };
            if let Some(ok_prof) = res.get("Ok").or_else(|| res.get("ok"))
                && ok_prof.is_object()
            {
                profiles.push(ok_prof.clone());
            }
        }
    }

    json!({
        "mode": mode,
        "active_profile": active_profile,
        "fallback_api": fallback_api,
        "fallback_endpoint": fallback_endpoint,
        "fallback_model": fallback_model,
        "profiles": profiles,
    })
}

fn current_cfg_overrides() -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(t) = resolve_setting_str(SETTING_SSH_TARGET) {
        obj.insert(String::from("target"), Value::String(t));
    }
    if let Some(wd) = resolve_setting_str(SETTING_SSH_REMOTE_WORKDIR) {
        obj.insert(String::from("remote_workdir"), Value::String(wd));
    }
    if let Some(bin) = resolve_setting_str(SETTING_SSH_REMOTE_AZO_BIN) {
        obj.insert(String::from("remote_azo_bin"), Value::String(bin));
    }
    Value::Object(obj)
}

fn build_config_specs() -> JsonValue {
    let setting_str = |v: &str| json_obj([("type", json_str("str")), ("v", json_str(v))]);
    let spec = |key: &str, desc: &str, default: &str| {
        json_obj([
            ("key", json_str(key)),
            ("description", json_str(desc)),
            ("default", setting_str(default)),
            ("allow_global", JsonValue::Bool(true)),
        ])
    };
    JsonValue::Array(vec![
        spec(
            SETTING_SSH_TARGET,
            "Default SSH target (`user@host`) used when launching subagents with placement='ssh' without an explicit target.",
            "",
        ),
        spec(
            SETTING_SSH_REMOTE_WORKDIR,
            "Default working directory on the remote SSH host when placement_params.workdir is omitted.",
            "",
        ),
        spec(
            SETTING_SSH_REMOTE_AZO_BIN,
            "Path or binary name of `azo` on the remote SSH host (default: 'azo').",
            "azo",
        ),
        spec(
            SETTING_SSH_LLM_MODE,
            "How remote SSH subagents authenticate LLM inference: 'parent_proxy' (tunnel parent keys + remote models in /model), 'hybrid' (prefer remote keys, fallback to parent proxy + parent/* in /model), or 'remote_native' (remote config only, no LLM tunnel).",
            LLM_MODE_PARENT_PROXY,
        ),
    ])
}

fn validate_config_setting(raw: &[u8]) -> Vec<String> {
    let Ok(req) = serde_json::from_slice::<Value>(raw) else {
        return Vec::new();
    };
    let Some(key) = req.get("key").and_then(Value::as_str) else {
        return Vec::new();
    };
    if !matches!(
        key,
        SETTING_SSH_TARGET
            | SETTING_SSH_REMOTE_WORKDIR
            | SETTING_SSH_REMOTE_AZO_BIN
            | SETTING_SSH_LLM_MODE
    ) {
        return Vec::new();
    }
    let val = req.get("value").unwrap_or(&Value::Null);
    if val.is_null() || val.get("type").and_then(Value::as_str) == Some("null") {
        return Vec::new();
    }
    if val.get("type").and_then(Value::as_str) != Some("str") {
        return vec![format!("{key} must be a string")];
    }
    let s = val.get("v").and_then(Value::as_str).unwrap_or("").trim();
    if key == SETTING_SSH_TARGET && !s.is_empty()
        && let Err(msg) = validate_ssh_target(s)
    {
        return vec![msg];
    }
    if key == SETTING_SSH_LLM_MODE && !s.is_empty() && !is_valid_llm_mode(s) {
        return vec![format!(
            "{SETTING_SSH_LLM_MODE} must be one of: parent_proxy, hybrid, remote_native"
        )];
    }
    Vec::new()
}

fn build_plugin_settings_ui_meta() -> JsonValue {
    let row = |key: &str, label: &str, help: &str, order: i64| {
        json_obj([
            ("wire_key", json_str(key)),
            ("setting_key", json_str(key)),
            ("group", json_str("SSH Remote Placement")),
            ("label", json_str(label)),
            ("help", json_str(help)),
            ("kind", json_str("text")),
            ("writable", JsonValue::Bool(true)),
            ("apply", json_str("live")),
            ("persist_global", JsonValue::Bool(true)),
            ("order_hint", json_i64(order)),
        ])
    };
    let mut llm_mode_labels = BTreeMap::new();
    llm_mode_labels.insert(
        String::from(LLM_MODE_PARENT_PROXY),
        json_str("Parent proxy (parent keys + remote models in /model)"),
    );
    llm_mode_labels.insert(
        String::from(LLM_MODE_HYBRID),
        json_str("Hybrid (prefer remote keys, fallback + parent/* in /model)"),
    );
    llm_mode_labels.insert(
        String::from(LLM_MODE_REMOTE_NATIVE),
        json_str("Remote native only (no LLM tunnel)"),
    );
    JsonValue::Array(vec![
        row(
            SETTING_SSH_TARGET,
            "Default SSH target",
            "Default `user@host` destination for `placement: \"ssh\"` (overrides ssh-placement.json when non-empty).",
            10,
        ),
        row(
            SETTING_SSH_REMOTE_WORKDIR,
            "Default remote workdir",
            "Default working directory on the remote host when `placement_params.workdir` is omitted.",
            20,
        ),
        row(
            SETTING_SSH_REMOTE_AZO_BIN,
            "Remote azo binary",
            "Binary name or absolute path to `azo` on the remote host (default: `azo`).",
            30,
        ),
        json_obj([
            ("wire_key", json_str(SETTING_SSH_LLM_MODE)),
            ("setting_key", json_str(SETTING_SSH_LLM_MODE)),
            ("group", json_str("SSH Remote Placement")),
            ("label", json_str("Remote LLM auth mode")),
            (
                "help",
                json_str(
                    "Choose whether remote subagents tunnel LLM calls through your local credentials (`parent_proxy`), prefer remote keys with parent fallback (`hybrid`), or use only remote config (`remote_native`).",
                ),
            ),
            ("kind", json_str("choice")),
            ("writable", JsonValue::Bool(true)),
            ("apply", json_str("live")),
            (
                "choices",
                JsonValue::Array(vec![
                    json_str(LLM_MODE_PARENT_PROXY),
                    json_str(LLM_MODE_HYBRID),
                    json_str(LLM_MODE_REMOTE_NATIVE),
                ]),
            ),
            ("value_labels", JsonValue::Object(llm_mode_labels)),
            ("persist_global", JsonValue::Bool(true)),
            ("order_hint", json_i64(40)),
        ]),
    ])
}

fn is_ssh_placement(p: &str) -> bool {
    p == PLACEMENT_SSH || p.starts_with("ssh:")
}

fn extract_target_from_placement(
    placement: &str,
    params: &serde_json::Map<String, Value>,
) -> Option<String> {
    if let Some(t) = params
        .get("target")
        .and_then(Value::as_str)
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

fn parse_json_object_str(raw: &str) -> Result<serde_json::Map<String, Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(serde_json::Map::new());
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(m)) => Ok(m),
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

fn retire_proxy_only(instance_id: &str) {
    let _ = submit_typed(EFF_RETIRE_PROXY, &json!({ "instance_id": instance_id }));
}

fn retire_lease_and_proxy(instance_id: &str, reason: &str) {
    let _ = submit_retire(instance_id, Some(String::from(reason)));
    retire_proxy_only(instance_id);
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

    if query_idx == hm.qry_config_specs {
        return if write_output_json(&build_config_specs()) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_config_validate {
        let errs = validate_config_setting(&raw);
        return if write_output_typed(&errs) < 0 { -1 } else { 0 };
    }

    if query_idx == hm.qry_plugin_settings_ui_meta {
        return if write_output_json(&build_plugin_settings_ui_meta()) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_collect_placements {
        let configured_target = resolve_setting_str(SETTING_SSH_TARGET);
        let configured_workdir = resolve_setting_str(SETTING_SSH_REMOTE_WORKDIR);
        let description = match &configured_target {
            Some(t) => format!("Spawn subagent on a remote host over SSH (default target: {t})."),
            None => String::from(
                "Spawn subagent on a remote host over SSH (configure `ssh_placement.target` in /config -> Plugins or `ssh-placement.json`).",
            ),
        };
        let mut docs = String::from(
            "Spawns a managed `azo` child session on a remote machine over non-interactive SSH (`BatchMode=yes`), with live `/attach` proxying, `/reload` survival, and `Leave` + `--resume` support.\n\n\
             **Placement ID forms:**\n\
             - `\"ssh\"` — uses the configured default target.\n\
             - `\"ssh:user@host\"` — shorthand to target a specific SSH host.\n\n\
             **`params.placement_params` keys (do not use `cwd` for SSH placement):**\n\
             - `target` (optional string): SSH destination (`user@host`), overrides the default target.\n\
             - `workdir` (optional string): Absolute working directory on the remote host.\n\
             - `llm_mode` (optional string): `\"parent_proxy\"` (default), `\"hybrid\"`, or `\"remote_native\"`.\n",
        );
        if let Some(ref t) = configured_target {
            docs.push_str(&format!("\n**Configured default target:** `{t}`\n"));
        }
        if let Some(ref wd) = configured_workdir {
            docs.push_str(&format!("**Configured default remote workdir:** `{wd}`\n"));
        }
        docs.push_str(
            "\n**Example `launch_session` call:**\n\
             ```json\n\
             {\n\
               \"kind\": \"subagent\",\n\
               \"prompt\": \"Run tests on the remote host and report failures.\",\n\
               \"params\": {\n\
                 \"placement\": \"ssh\",\n\
                 \"placement_params\": { \"workdir\": \"/path/on/remote\" },\n\
                 \"lifecycle\": \"yield\"\n\
               }\n\
             }\n\
             ```",
        );
        let desc = json!({
            "name": PLACEMENT_SSH,
            "aliases": [],
            "description": description,
            "params_hint": "target?, workdir?, llm_mode?",
            "docs": docs,
            "is_default": false,
            "supports_presets": false,
            "presets": [],
        });
        return if write_output_typed(&vec![desc]) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_prepare_placement {
        let Ok(env) = decode_prepare_placement_fold(&raw) else {
            return write_error("invalid PrepareSessionPlacement fold envelope JSON");
        };
        if env.acc.is_some() {
            return if write_output_typed(&env.acc) < 0 {
                -1
            } else {
                CONTROL_CONTINUE
            };
        }
        let placement = env.input.placement.as_ref();
        if !is_ssh_placement(placement) {
            return if write_output_typed(&Option::<PreparePlacementOutcome>::None) < 0 {
                -1
            } else {
                CONTROL_CONTINUE
            };
        }

        let mut merged = serde_json::Map::new();
        let sources: [Option<&str>; 3] = [
            Some(env.input.profile_params_json.as_str()),
            env.input.prior_params_json.as_deref(),
            Some(env.input.call_params_json.as_str()),
        ];
        for raw_str in sources.into_iter().flatten() {
            match parse_json_object_str(raw_str) {
                Ok(m) => {
                    for (k, v) in m {
                        merged.insert(k, v);
                    }
                }
                Err(message) => {
                    let out = Some(PreparePlacementOutcome::Error { message });
                    return if write_output_typed(&out) < 0 {
                        -1
                    } else {
                        CONTROL_STOP
                    };
                }
            }
        }

        if let Some(lm) = merged.get("llm_mode").and_then(Value::as_str)
            && !lm.trim().is_empty()
            && !is_valid_llm_mode(lm.trim())
        {
            let out = Some(PreparePlacementOutcome::Error {
                message: format!(
                    "invalid ssh placement_params.llm_mode '{lm}' (expected parent_proxy, hybrid, or remote_native)"
                ),
            });
            return if write_output_typed(&out) < 0 {
                -1
            } else {
                CONTROL_STOP
            };
        }

        let target_opt = extract_target_from_placement(placement, &merged);
        if let Some(ref t) = target_opt
            && let Err(message) = validate_ssh_target(t)
        {
            let out = Some(PreparePlacementOutcome::Error { message });
            return if write_output_typed(&out) < 0 {
                -1
            } else {
                CONTROL_STOP
            };
        }
        if let Some(ref t) = target_opt {
            merged.insert(String::from("target"), Value::String(t.clone()));
        }

        let mut child_bootstrap = Vec::new();
        let mut display_fields = Vec::new();
        let default_target_setting = resolve_setting_str(SETTING_SSH_TARGET);
        let summary_host = target_opt
            .as_deref()
            .or(default_target_setting.as_deref())
            .unwrap_or("configured");
        display_fields.push(PlacementDisplayField {
            label: String::from("ssh_target"),
            value: String::from(summary_host),
            notable: true,
        });
        if let Some(wd) = merged
            .get("workdir")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // Canonical `WIRE_KIND_LOCAL_CWD_INIT` payload is raw UTF-8 path bytes!
            child_bootstrap.push(WireEnvelope::new(
                WIRE_KIND_LOCAL_CWD_INIT,
                wd.as_bytes().to_vec(),
            ));
            display_fields.push(PlacementDisplayField {
                label: String::from("remote_workdir"),
                value: String::from(wd),
                notable: true,
            });
        }

        let resolved_params_json = serde_json::to_string(&Value::Object(merged)).ok();
        let prepared = PreparedSessionPlacement {
            resolved_placement: Id::from(placement.to_string()),
            resolved_params_json,
            child_session_params: BTreeMap::new(),
            child_bootstrap,
            display: PlacementDisplay {
                summary: Some(format!("ssh:{summary_host}")),
                fields: display_fields,
            },
        };
        let out = Some(PreparePlacementOutcome::Prepared(prepared));
        return if write_output_typed(&out) < 0 {
            -1
        } else {
            CONTROL_STOP
        };
    }

    if query_idx == hm.qry_active_runs {
        let st = DurableState::load();
        let live = live_op_set();
        return if write_output_typed(&st.ledger.active_runs(&live)) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_active_sends {
        let st = DurableState::load();
        let live = live_op_set();
        return if write_output_typed(&st.ledger.active_sends(&live)) < 0 {
            -1
        } else {
            0
        };
    }

    if query_idx == hm.qry_required_reload_tags {
        let st = DurableState::load();
        let live = live_op_set();
        let active_count = st
            .ledger
            .runs
            .values()
            .filter(|op| live.contains(op))
            .count();
        let tags = if active_count > 0 {
            vec![RequiredReloadTag {
                tag: String::from(TAG_SESSION_PLACEMENT_HANDLERS),
                reason: format!("{active_count} active remote SSH subagent run(s)"),
            }]
        } else {
            Vec::new()
        };
        return if write_output_typed(&tags) < 0 {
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
        return if write_output_typed(&vec![desc]) < 0 {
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
        return if write_output_typed(&vec![desc]) < 0 {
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

    if msg_idx == hm.msg_session_started {
        let payload: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let is_forked = payload
            .as_object()
            .and_then(|m| m.get("kind").and_then(Value::as_str))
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
            // Reset stale ephemeral proxy/lease fields on restored runs so `remote_ready`
            // from the reconciled driver starts a fresh local proxy & lease cleanly.
            for meta in st.run_meta.values_mut() {
                meta.published_instance_id = None;
                meta.reserved_instance_id = None;
                meta.reserved_auth_token = None;
                meta.proxy_started = false;
            }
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

        // Retire & clear all non-run cached `PrepareAttach` / `Revive` proxies on reload
        // because the old IPC driver exited and closed its local proxy listeners.
        let prev_rt = RuntimeState::load();
        for plug_iid in prev_rt.active_proxies.into_values() {
            retire_lease_and_proxy(&plug_iid, "reload");
        }
        let mut rt = RuntimeState::default();

        for (&run_id, meta) in st.run_meta.iter_mut() {
            // Refresh run proxy lease via `Reserve -> PrepareProxy -> Rotate` so attached
            // `azo-tui` clients receive a clean `reload_previous_instance_id` tombstone.
            let old_iid = meta.published_instance_id.clone();
            meta.reserved_instance_id = None;
            meta.reserved_auth_token = None;
            meta.proxy_started = false;
            if let Some(ref ws_url) = meta.remote_ws_url {
                match submit_reserve(true) {
                    Ok(reserve_op) => {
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
                                remote_instance_id: meta.remote_instance_id.clone(),
                                remote_ws_url: Some(ws_url.clone()),
                                remote_auth_token: meta.remote_auth_token.clone(),
                                reserved_instance_id: None,
                                rotate_from_instance_id: old_iid,
                                pending_spec: None,
                            },
                        );
                    }
                    Err(_) => {
                        if let Some(stale_iid) = meta.published_instance_id.take() {
                            retire_lease_and_proxy(&stale_iid, "reload");
                        }
                    }
                }
            } else if let Some(stale_iid) = meta.published_instance_id.take() {
                retire_lease_and_proxy(&stale_iid, "reload");
            }
        }
        rt.save();
        st.save();
        return 0;
    }

    if msg_idx == hm.msg_session_stopping {
        let payload: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let is_terminate = matches!(payload.as_str(), Some("terminate") | Some("Terminate"));
        if is_terminate {
            let st = DurableState::load();
            for meta in st.run_meta.values() {
                if let Some(ref iid) = meta.published_instance_id {
                    retire_lease_and_proxy(iid, "parent_stopped");
                }
                if let Some(ref rid) = meta.reserved_instance_id
                    && meta.published_instance_id.as_deref() != Some(rid.as_str())
                {
                    retire_proxy_only(rid);
                }
            }
        }
        return 0;
    }

    if msg_idx == hm.msg_run_start {
        return handle_run_start(&raw);
    }
    if msg_idx == hm.msg_run_cancel {
        return handle_run_cancel(&raw);
    }
    if msg_idx == hm.msg_send_start {
        return handle_send_start(&raw);
    }
    if msg_idx == hm.msg_send_cancel {
        return handle_send_cancel(&raw);
    }
    if msg_idx == hm.msg_catalog_req {
        return handle_catalog_request(&raw);
    }
    if msg_idx == hm.msg_catalog_cancel {
        return handle_catalog_cancel(&raw);
    }
    if msg_idx == hm.msg_live_req {
        return handle_live_request(&raw);
    }
    if msg_idx == hm.msg_live_cancel {
        return handle_live_cancel(&raw);
    }
    if msg_idx == hm.msg_lifecycle_changed {
        let mode = match decode_frontend_lifecycle(&raw) {
            Ok(lc) if lc.mode.trim() == "background" => "background",
            Ok(_) => "foreground",
            Err(_) => return 0,
        };
        let st = DurableState::load();
        let live = live_op_set();
        for active in st.ledger.active_runs(&live) {
            if let Some(meta) = st.run_meta.get(&active.run_id) {
                let _ = submit_typed(
                    EFF_SYNC_LIFECYCLE,
                    &json!({
                        "session_id": meta.child_session_id,
                        "mode": mode,
                    }),
                );
            }
        }
        return 0;
    }

    write_error("unknown msg_idx")
}

fn handle_run_start(raw: &[u8]) -> i32 {
    let Ok(payload) = decode_run_start(raw) else {
        return write_error("PlacedSessionRunStart invalid JSON");
    };
    let placement = payload.placement.as_deref().unwrap_or("");
    if !is_ssh_placement(placement) {
        return CONTROL_CONTINUE;
    }
    let run_id = payload.run_id;
    let parent_sid = session_id().unwrap_or_default();
    let explicit_sid = match &payload.init {
        azo_plugin_sdk::placement::DurableSessionInit::Fresh { session_id, .. }
        | azo_plugin_sdk::placement::DurableSessionInit::Fork { session_id, .. } => session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        azo_plugin_sdk::placement::DurableSessionInit::Restore { session_id, .. } => {
            let t = session_id.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
    };
    let child_sid = explicit_sid.unwrap_or_else(|| derive_placed_session_id(&parent_sid, run_id));

    let req = json!({
        "run_id": run_id.to_wire(),
        "parent_session_id": parent_sid,
        "child_session_id": child_sid,
        "placement": placement,
        "placement_params_json": payload.placement_params_json,
        "initial_lifecycle": current_parent_lifecycle_mode(),
        "cfg_overrides": current_cfg_overrides(),
        "parent_llm": collect_parent_llm_snapshot(payload.placement_params_json.as_deref()),
        "init": payload.init,
        "bootstrap": payload.bootstrap,
    });
    let reconcile_meta = json!({
        "session_id": child_sid,
        "run_id": run_id.to_wire(),
        "placement": placement,
    });

    let driver_op_id = match submit_typed_with_meta(EFF_RUN_CHILD, &req, Some(&reconcile_meta)) {
        Ok(op) => op,
        Err(rc) => {
            let _ = emit_placed_run_finished(
                run_id,
                PlacedRunOutcome::Failed {
                    error: format!("submit ssh_placement.run_child failed ({rc})"),
                },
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
            remote_kind: String::from("subagent"),
            ..RunMeta::default()
        },
    );
    st.save();

    // Pre-reserve a host-bound live registry lease (with host-minted bearer auth token) so we
    // can publish the local authenticated WS proxy as soon as the remote child reports ready.
    if let Ok(reserve_op) = submit_reserve(true) {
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
                remote_instance_id: None,
                remote_ws_url: None,
                remote_auth_token: None,
                reserved_instance_id: None,
                rotate_from_instance_id: None,
                pending_spec: None,
            },
        );
        rt.save();
    }

    CONTROL_STOP
}

fn handle_run_cancel(raw: &[u8]) -> i32 {
    let Ok(payload) = decode_run_cancel(raw) else {
        return 0;
    };
    let st = DurableState::load();
    if let Some(&driver_op) = st.ledger.runs.get(&payload.run_id) {
        let _ = cancel(driver_op);
    }
    0
}

fn handle_send_start(raw: &[u8]) -> i32 {
    let Ok(payload) = decode_send_start(raw) else {
        return write_error("PlacedSessionSendStart invalid JSON");
    };
    let send_id = payload.send_id;
    let target = payload.req.session_id.as_str();
    let mut st = DurableState::load();
    let owned_target = st.known_remote_sessions.contains(target)
        || st.run_meta.values().any(|m| m.child_session_id == target);
    if !owned_target {
        return CONTROL_CONTINUE;
    }

    let driver_req = json!({
        "send_id": send_id.to_wire(),
        "parent_session_id": session_id().unwrap_or_default(),
        "req": payload.req,
    });
    match submit_typed(EFF_SEND_CHILD, &driver_req) {
        Ok(driver_op) => {
            st.ledger.insert_send(send_id, driver_op);
            st.save();
        }
        Err(rc) => {
            let _ = emit_placed_send_finished(
                send_id,
                PlacedSendOutcome::DriverError {
                    error: format!("submit ssh_placement.send_child failed ({rc})"),
                },
            );
        }
    }
    CONTROL_STOP
}

fn handle_send_cancel(raw: &[u8]) -> i32 {
    let Ok(payload) = decode_send_cancel(raw) else {
        return 0;
    };
    let st = DurableState::load();
    if let Some(&driver_op) = st.ledger.sends.get(&payload.send_id) {
        let _ = cancel(driver_op);
    }
    0
}

fn handle_catalog_request(raw: &[u8]) -> i32 {
    let Ok(req) = decode_catalog_request(raw) else {
        return 0;
    };
    if let Some(ref tp) = req.target_provider
        && tp != PROVIDER_SSH
    {
        return 0;
    }
    let (op_kind, project, sid, kind) = match &req.op {
        SessionCatalogOpKind::List { project } => {
            (String::from("list"), project.clone(), String::new(), String::from("default"))
        }
        SessionCatalogOpKind::ResolveRef { .. } => {
            (String::from("resolve_ref"), String::new(), String::new(), String::from("default"))
        }
        SessionCatalogOpKind::Delete { .. } => {
            (String::from("delete"), String::new(), String::new(), String::from("default"))
        }
        SessionCatalogOpKind::Revive { session_id, kind } => {
            (String::from("revive"), String::new(), session_id.clone(), kind.clone())
        }
    };

    let mut driver_req = serde_json::to_value(&req.op).unwrap_or(Value::Null);
    if let Value::Object(ref mut m) = driver_req {
        m.insert(String::from("cfg_overrides"), current_cfg_overrides());
    }
    match submit_typed(EFF_CATALOG_OP, &driver_req) {
        Ok(driver_op) => {
            let mut rt = RuntimeState::load();
            rt.catalog_ops.insert(
                driver_op,
                PendingCatalogOp {
                    request_id: req.request_id,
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
                req.request_id,
                PROVIDER_SSH,
                SessionCatalogReplyBody::Error {
                    message: format!("submit ssh catalog op failed ({rc})"),
                },
            );
        }
    }
    0
}

fn handle_catalog_cancel(raw: &[u8]) -> i32 {
    let Ok(req) = decode_catalog_cancel(raw) else {
        return 0;
    };
    let rt = RuntimeState::load();
    for (&op, pending) in &rt.catalog_ops {
        if pending.request_id == req.request_id {
            let _ = cancel(op);
        }
    }
    0
}

fn handle_live_request(raw: &[u8]) -> i32 {
    let Ok(req) = decode_live_request(raw) else {
        return 0;
    };
    if let Some(ref tp) = req.target_provider
        && tp != PROVIDER_SSH
    {
        return 0;
    }
    let (op_kind, project, sid) = match &req.op {
        LiveSessionOpKind::ListLive { project } => {
            (String::from("list_live"), project.clone(), String::new())
        }
        LiveSessionOpKind::PrepareAttach { session_id, .. } => {
            (String::from("prepare_attach"), String::new(), session_id.clone())
        }
    };

    let mut driver_req = serde_json::to_value(&req.op).unwrap_or(Value::Null);
    if let Value::Object(ref mut m) = driver_req {
        m.insert(String::from("cfg_overrides"), current_cfg_overrides());
    }
    match submit_typed(EFF_LIVE_OP, &driver_req) {
        Ok(driver_op) => {
            let mut rt = RuntimeState::load();
            rt.live_ops.insert(
                driver_op,
                PendingLiveOp {
                    request_id: req.request_id,
                    op_kind,
                    project,
                    session_id: sid,
                },
            );
            rt.save();
        }
        Err(rc) => {
            let _ = emit_live_reply(
                req.request_id,
                PROVIDER_SSH,
                LiveSessionReplyBody::Error {
                    message: format!("submit ssh live op failed ({rc})"),
                },
            );
        }
    }
    0
}

fn handle_live_cancel(raw: &[u8]) -> i32 {
    let Ok(req) = decode_live_cancel(raw) else {
        return 0;
    };
    let rt = RuntimeState::load();
    for (&op, pending) in &rt.live_ops {
        if pending.request_id == req.request_id {
            let _ = cancel(op);
        }
    }
    0
}

fn maybe_start_run_proxy(
    run_id: UniqueId,
    rotate_from_instance_id: Option<String>,
    st: &mut DurableState,
    rt: &mut RuntimeState,
) {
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
    let proxy_req = json!({
        "instance_id": reserved_iid,
        "local_auth_token": local_tok,
        "remote_ws_url": remote_ws,
        "remote_auth_token": meta.remote_auth_token,
    });
    match submit_typed(EFF_PREPARE_PROXY, &proxy_req) {
        Ok(proxy_op) => {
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
                    remote_instance_id: meta.remote_instance_id.clone(),
                    remote_ws_url: Some(remote_ws),
                    remote_auth_token: meta.remote_auth_token.clone(),
                    reserved_instance_id: Some(reserved_iid),
                    rotate_from_instance_id,
                    pending_spec: None,
                },
            );
        }
        Err(_) => {
            meta.proxy_started = false;
            if let Some(old_iid) = rotate_from_instance_id {
                retire_lease_and_proxy(&old_iid, "reload");
                if meta.published_instance_id.as_deref() == Some(old_iid.as_str()) {
                    meta.published_instance_id = None;
                }
            }
        }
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
    let Ok(frame) = serde_json::from_slice::<Value>(&raw) else {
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
    if eff_idx == hm.io_retire_proxy || eff_idx == hm.io_sync_lifecycle {
        return 0;
    }
    if eff_idx == hm.io_live_registry {
        return handle_io_live_registry(op_id, &frame);
    }

    write_error("unknown eff_idx in azo_on_io")
}

fn handle_io_run_child(op_id: UniqueId, frame: &Value) -> i32 {
    let mut st = DurableState::load();
    let Some(run_id) = st.ledger.run_id_for_op(op_id) else {
        return 0;
    };
    match frame.get("kind").and_then(Value::as_str) {
        Some("progress") => {
            let Some(item) = frame.get("item") else {
                return 0;
            };
            match item.get("kind").and_then(Value::as_str) {
                Some("remote_ready") => {
                    let mut rt = RuntimeState::load();
                    let mut need_reserve = false;
                    if let Some(meta) = st.run_meta.get_mut(&run_id) {
                        meta.remote_instance_id = item
                            .get("remote_instance_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(String::from);
                        meta.remote_ws_url = item
                            .get("remote_ws_url")
                            .and_then(Value::as_str)
                            .map(String::from);
                        meta.remote_auth_token = item
                            .get("remote_auth_token")
                            .and_then(Value::as_str)
                            .map(String::from);
                        if let Some(t) = item.get("title").and_then(Value::as_str) {
                            meta.remote_title = t.to_string();
                        }
                        if let Some(k) = item.get("session_kind").and_then(Value::as_str) {
                            meta.remote_kind = k.to_string();
                        }
                        // If a restored run's driver sent `remote_ready` without a pre-existing
                        // reservation in flight (e.g. after parent `--resume`), reserve now!
                        let reserve_in_flight = rt
                            .reserve_ops
                            .values()
                            .any(|f| f.run_id == Some(run_id));
                        if meta.reserved_instance_id.is_none()
                            && !meta.proxy_started
                            && !reserve_in_flight
                            && meta.remote_ws_url.is_some()
                        {
                            need_reserve = true;
                        }
                    }
                    if need_reserve
                        && let Some(meta) = st.run_meta.get(&run_id)
                        && let Ok(reserve_op) = submit_reserve(true)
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
                                remote_instance_id: meta.remote_instance_id.clone(),
                                remote_ws_url: meta.remote_ws_url.clone(),
                                remote_auth_token: meta.remote_auth_token.clone(),
                                reserved_instance_id: None,
                                rotate_from_instance_id: None,
                                pending_spec: None,
                            },
                        );
                    }
                    maybe_start_run_proxy(run_id, None, &mut st, &mut rt);
                    st.save();
                    rt.save();
                }
                Some("session_event") => {
                    if let Some(ev_val) = item.get("event")
                        && let Ok(ev) = serde_json::from_value::<SessionEvent>(ev_val.clone())
                    {
                        let _ = emit_placed_run_progress(run_id, ev);
                    }
                }
                _ => {}
            }
            0
        }
        Some("terminal") => {
            st.ledger.remove_run(run_id);
            if let Some(meta) = st.run_meta.remove(&run_id) {
                if let Some(ref iid) = meta.published_instance_id {
                    retire_lease_and_proxy(iid, "run_finished");
                }
                if let Some(ref rid) = meta.reserved_instance_id
                    && meta.published_instance_id.as_deref() != Some(rid.as_str())
                {
                    retire_proxy_only(rid);
                }
            }
            st.save();

            let outcome_val = frame.get("outcome").cloned().unwrap_or(Value::Null);
            let status = outcome_val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("failed");
            let placed_outcome = match status {
                "completed" => {
                    let res = outcome_val.get("res").cloned().unwrap_or(Value::Null);
                    if let Some(se_val) = res.get("session_error") {
                        match serde_json::from_value::<SessionError>(se_val.clone()) {
                            Ok(error) => PlacedRunOutcome::SessionError { error },
                            Err(e) => PlacedRunOutcome::Failed {
                                error: format!("malformed session_error: {e}"),
                            },
                        }
                    } else if let Some(out_val) = res.get("outcome") {
                        match serde_json::from_value::<SessionRunOutcome>(out_val.clone()) {
                            Ok(outcome) => PlacedRunOutcome::Completed { outcome },
                            Err(e) => PlacedRunOutcome::Failed {
                                error: format!("malformed SessionRunOutcome: {e}"),
                            },
                        }
                    } else {
                        PlacedRunOutcome::Failed {
                            error: String::from("ssh driver returned malformed run result"),
                        }
                    }
                }
                "cancelled" => PlacedRunOutcome::Cancelled,
                "interrupted" => PlacedRunOutcome::Interrupted,
                _ => {
                    let err = outcome_val
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("ssh run_child driver failed");
                    PlacedRunOutcome::Failed {
                        error: String::from(err),
                    }
                }
            };
            let _ = emit_placed_run_finished(run_id, placed_outcome);
            0
        }
        _ => 0,
    }
}

fn handle_io_send_child(op_id: UniqueId, frame: &Value) -> i32 {
    if frame.get("kind").and_then(Value::as_str) != Some("terminal") {
        return 0;
    }
    let mut st = DurableState::load();
    let Some(send_id) = st.ledger.send_id_for_op(op_id) else {
        return 0;
    };
    st.ledger.remove_send(send_id);
    st.save();

    let outcome_val = frame.get("outcome").cloned().unwrap_or(Value::Null);
    let status = outcome_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("failed");
    let placed_outcome = match status {
        "completed" => {
            let res = outcome_val.get("res").cloned().unwrap_or(Value::Null);
            if let Some(ack_val) = res.get("ack") {
                match serde_json::from_value::<SendAck>(ack_val.clone()) {
                    Ok(ack) => PlacedSendOutcome::Delivered { ack },
                    Err(e) => PlacedSendOutcome::DriverError {
                        error: format!("malformed SendAck: {e}"),
                    },
                }
            } else if let Some(se_val) = res.get("session_error") {
                match serde_json::from_value::<SessionError>(se_val.clone()) {
                    Ok(error) => PlacedSendOutcome::SessionError { error },
                    Err(e) => PlacedSendOutcome::DriverError {
                        error: format!("malformed session_error: {e}"),
                    },
                }
            } else {
                PlacedSendOutcome::DriverError {
                    error: String::from("ssh driver returned malformed send result"),
                }
            }
        }
        "cancelled" => PlacedSendOutcome::Cancelled,
        "interrupted" => PlacedSendOutcome::Interrupted,
        _ => {
            let err = outcome_val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("ssh send_child failed");
            PlacedSendOutcome::DriverError {
                error: String::from(err),
            }
        }
    };
    let _ = emit_placed_send_finished(send_id, placed_outcome);
    0
}

fn handle_io_catalog_op(op_id: UniqueId, frame: &Value) -> i32 {
    if frame.get("kind").and_then(Value::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(pending) = rt.catalog_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(Value::Null);
    if outcome.get("status").and_then(Value::as_str) != Some("completed") {
        rt.save();
        let err = outcome
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("ssh catalog op failed");
        let _ = emit_catalog_reply(
            pending.request_id,
            PROVIDER_SSH,
            SessionCatalogReplyBody::Error {
                message: String::from(err),
            },
        );
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(Value::Null);
    if res.get("not_found").and_then(Value::as_bool) == Some(true) {
        rt.save();
        let _ = emit_catalog_reply(
            pending.request_id,
            PROVIDER_SSH,
            SessionCatalogReplyBody::NotFound,
        );
        return 0;
    }
    if let Some(err) = res.get("error").and_then(Value::as_str) {
        rt.save();
        let _ = emit_catalog_reply(
            pending.request_id,
            PROVIDER_SSH,
            SessionCatalogReplyBody::Error {
                message: String::from(err),
            },
        );
        return 0;
    }

    match pending.op_kind.as_str() {
        "list" => {
            rt.save();
            let project = res
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or(&pending.project)
                .to_string();
            let observed_at_ms = res
                .get("observed_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut entries = Vec::new();
            if let Some(Value::Array(arr)) = res.get("entries") {
                for item in arr {
                    let s = |k: &str| {
                        item.get(k)
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    entries.push(SavedSessionSummary {
                        session_id: s("session_id"),
                        title: s("title"),
                        description: s("description"),
                        parent_session_id: s("parent_session_id"),
                        branch_point_item_id: s("branch_point_item_id"),
                        kind: {
                            let k = s("kind");
                            if k.is_empty() {
                                String::from("default")
                            } else {
                                k
                            }
                        },
                        created_at_ms: item
                            .get("created_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        updated_at_ms: item
                            .get("updated_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        provider: Some(String::from(PROVIDER_SSH)),
                    });
                }
            }
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                SessionCatalogReplyBody::Listed {
                    project,
                    observed_at_ms,
                    entries,
                },
            );
        }
        "resolve_ref" => {
            rt.save();
            let session_id = res
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let kind = res
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            let title = res
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let updated_at_ms = res
                .get("updated_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                SessionCatalogReplyBody::Resolved {
                    session_id,
                    kind,
                    title,
                    updated_at_ms,
                },
            );
        }
        "delete" => {
            rt.save();
            let session_id = res
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                SessionCatalogReplyBody::Deleted { session_id },
            );
        }
        "revive" => {
            let sid = res
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or(&pending.session_id)
                .to_string();
            let kind = res
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or(&pending.session_kind)
                .to_string();
            let title = res
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let remote_instance_id = res
                .get("remote_instance_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let Some(remote_ws_url) = res
                .get("remote_ws_url")
                .and_then(Value::as_str)
                .map(String::from)
            else {
                rt.save();
                let _ = emit_catalog_reply(
                    pending.request_id,
                    PROVIDER_SSH,
                    SessionCatalogReplyBody::Error {
                        message: String::from("ssh revive did not return remote_ws_url"),
                    },
                );
                return 0;
            };
            let remote_auth_token = res
                .get("remote_auth_token")
                .and_then(Value::as_str)
                .map(String::from);
            if let Some(ref remote_iid) = remote_instance_id {
                let st = DurableState::load();
                let run_proxy = st.run_meta.values().find_map(|m| {
                    if m.child_session_id == sid
                        && m.remote_instance_id.as_deref() == Some(remote_iid.as_str())
                    {
                        m.published_instance_id.clone()
                    } else {
                        None
                    }
                });
                if let Some(existing_plug_iid) = run_proxy {
                    rt.save();
                    let _ = emit_catalog_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        SessionCatalogReplyBody::Revived {
                            session_id: sid,
                            kind,
                            instance_id: Some(existing_plug_iid),
                        },
                    );
                    return 0;
                }
                if let Some(cached_plug_iid) =
                    rt.active_proxies.get(&(sid.clone(), remote_iid.clone()))
                {
                    let instance_id = cached_plug_iid.clone();
                    rt.save();
                    let _ = emit_catalog_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        SessionCatalogReplyBody::Revived {
                            session_id: sid,
                            kind,
                            instance_id: Some(instance_id),
                        },
                    );
                    return 0;
                }
            }
            match submit_reserve(true) {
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
                            remote_instance_id,
                            remote_ws_url: Some(remote_ws_url),
                            remote_auth_token,
                            reserved_instance_id: None,
                            rotate_from_instance_id: None,
                            pending_spec: None,
                        },
                    );
                    rt.save();
                }
                Err(rc) => {
                    rt.save();
                    let _ = emit_catalog_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        SessionCatalogReplyBody::Error {
                            message: format!("live registry reserve failed ({rc})"),
                        },
                    );
                }
            }
        }
        other => {
            rt.save();
            let _ = emit_catalog_reply(
                pending.request_id,
                PROVIDER_SSH,
                SessionCatalogReplyBody::Error {
                    message: format!("unsupported ssh catalog op '{other}'"),
                },
            );
        }
    }
    0
}

fn handle_io_live_op(op_id: UniqueId, frame: &Value) -> i32 {
    if frame.get("kind").and_then(Value::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(pending) = rt.live_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(Value::Null);
    if outcome.get("status").and_then(Value::as_str) != Some("completed") {
        rt.save();
        let err = outcome
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("ssh live op failed");
        let _ = emit_live_reply(
            pending.request_id,
            PROVIDER_SSH,
            LiveSessionReplyBody::Error {
                message: String::from(err),
            },
        );
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(Value::Null);
    if let Some(err) = res.get("error").and_then(Value::as_str) {
        rt.save();
        let _ = emit_live_reply(
            pending.request_id,
            PROVIDER_SSH,
            LiveSessionReplyBody::Error {
                message: String::from(err),
            },
        );
        return 0;
    }

    match pending.op_kind.as_str() {
        "list_live" => {
            rt.save();
            let project = res
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or(&pending.project)
                .to_string();
            let observed_at_ms = res
                .get("observed_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut entries = Vec::new();
            if let Some(Value::Array(arr)) = res.get("entries") {
                for item in arr {
                    let s = |k: &str| {
                        item.get(k)
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    entries.push(LiveSessionEntry {
                        provider: String::from(PROVIDER_SSH),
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
                        parent_session_id: s("parent_session_id"),
                        status: {
                            let st = s("status");
                            if st.is_empty() {
                                String::from("running")
                            } else {
                                st
                            }
                        },
                        lifecycle: s("lifecycle"),
                        lifecycle_holder: s("lifecycle_holder"),
                        websocket_url: None,
                        requires_prepare_attach: true,
                        started_at_ms: item
                            .get("started_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        updated_at_ms: item
                            .get("updated_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    });
                }
            }
            let _ = emit_live_reply(
                pending.request_id,
                PROVIDER_SSH,
                LiveSessionReplyBody::Listed {
                    project,
                    observed_at_ms,
                    entries,
                },
            );
        }
        "prepare_attach" => {
            let sid = res
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or(&pending.session_id)
                .to_string();
            let kind = res
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            let title = res
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let remote_instance_id = res
                .get("remote_instance_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let Some(remote_ws_url) = res
                .get("remote_ws_url")
                .and_then(Value::as_str)
                .map(String::from)
            else {
                rt.save();
                let _ = emit_live_reply(
                    pending.request_id,
                    PROVIDER_SSH,
                    LiveSessionReplyBody::Error {
                        message: String::from("remote live session missing websocket endpoint"),
                    },
                );
                return 0;
            };
            let remote_auth_token = res
                .get("remote_auth_token")
                .and_then(Value::as_str)
                .map(String::from);

            // Idempotent PrepareAttach: only checked AFTER confirming live `remote_instance_id`
            // from the remote host! Reuse active `st.run_meta` proxy or cached `rt.active_proxies`.
            if let Some(ref remote_iid) = remote_instance_id {
                let st = DurableState::load();
                let run_proxy = st.run_meta.values().find_map(|m| {
                    if m.child_session_id == sid
                        && m.remote_instance_id.as_deref() == Some(remote_iid.as_str())
                    {
                        m.published_instance_id.clone()
                    } else {
                        None
                    }
                });
                if let Some(existing_plug_iid) = run_proxy {
                    rt.save();
                    let _ = emit_live_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        LiveSessionReplyBody::AttachPrepared {
                            session_id: sid,
                            instance_id: existing_plug_iid,
                            kind,
                        },
                    );
                    return 0;
                }
                if let Some(cached_plug_iid) =
                    rt.active_proxies.get(&(sid.clone(), remote_iid.clone()))
                {
                    let instance_id = cached_plug_iid.clone();
                    rt.save();
                    let _ = emit_live_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        LiveSessionReplyBody::AttachPrepared {
                            session_id: sid,
                            instance_id,
                            kind,
                        },
                    );
                    return 0;
                }
            }

            match submit_reserve(true) {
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
                            remote_instance_id,
                            remote_ws_url: Some(remote_ws_url),
                            remote_auth_token,
                            reserved_instance_id: None,
                            rotate_from_instance_id: None,
                            pending_spec: None,
                        },
                    );
                    rt.save();
                }
                Err(rc) => {
                    rt.save();
                    let _ = emit_live_reply(
                        pending.request_id,
                        PROVIDER_SSH,
                        LiveSessionReplyBody::Error {
                            message: format!("live registry reserve failed ({rc})"),
                        },
                    );
                }
            }
        }
        other => {
            rt.save();
            let _ = emit_live_reply(
                pending.request_id,
                PROVIDER_SSH,
                LiveSessionReplyBody::Error {
                    message: format!("unsupported ssh live op '{other}'"),
                },
            );
        }
    }
    0
}

fn fail_lease_flow(flow: &PendingLeaseFlow, msg: &str) {
    if flow.flow_kind == "run"
        && let Some(run_id) = flow.run_id
    {
        let mut st = DurableState::load();
        if let Some(meta) = st.run_meta.get_mut(&run_id) {
            meta.proxy_started = false;
            st.save();
        }
    }
    match flow.flow_kind.as_str() {
        "revive" => {
            if let Some(req_id) = flow.request_id {
                let _ = emit_catalog_reply(
                    req_id,
                    PROVIDER_SSH,
                    SessionCatalogReplyBody::Error {
                        message: String::from(msg),
                    },
                );
            }
        }
        "prepare_attach" => {
            if let Some(req_id) = flow.request_id {
                let _ = emit_live_reply(
                    req_id,
                    PROVIDER_SSH,
                    LiveSessionReplyBody::Error {
                        message: String::from(msg),
                    },
                );
            }
        }
        _ => {}
    }
}

fn handle_io_prepare_proxy(op_id: UniqueId, frame: &Value) -> i32 {
    if frame.get("kind").and_then(Value::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let Some(mut flow) = rt.proxy_ops.remove(&op_id) else {
        return 0;
    };
    let outcome = frame.get("outcome").cloned().unwrap_or(Value::Null);
    if outcome.get("status").and_then(Value::as_str) != Some("completed") {
        rt.save();
        if let Some(ref old_iid) = flow.rotate_from_instance_id {
            retire_lease_and_proxy(old_iid, "reload");
        }
        let err = outcome
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("ssh prepare_proxy failed");
        fail_lease_flow(&flow, err);
        return 0;
    }
    let res = outcome.get("res").cloned().unwrap_or(Value::Null);
    let Some(ws_url) = res
        .get("websocket_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        rt.save();
        if let Some(ref reserved_iid) = flow.reserved_instance_id {
            retire_proxy_only(reserved_iid);
        }
        if let Some(ref old_iid) = flow.rotate_from_instance_id {
            retire_lease_and_proxy(old_iid, "reload");
        }
        fail_lease_flow(&flow, "prepare_proxy returned no websocket_url");
        return 0;
    };
    let Some(reserved_iid) = flow.reserved_instance_id.clone() else {
        rt.save();
        fail_lease_flow(&flow, "missing reserved_instance_id");
        return 0;
    };

    // If a run finished while `prepare_proxy` was in flight, tear down the newly bound proxy
    // immediately instead of publishing an orphaned lease!
    if flow.flow_kind == "run"
        && let Some(run_id) = flow.run_id
    {
        let st = DurableState::load();
        if !st.run_meta.contains_key(&run_id) {
            rt.save();
            retire_proxy_only(&reserved_iid);
            if let Some(ref old_iid) = flow.rotate_from_instance_id {
                retire_lease_and_proxy(old_iid, "run_already_finished");
            }
            return 0;
        }
    }

    let mut extra_metadata = BTreeMap::new();
    extra_metadata.insert(
        String::from("placement"),
        Value::String(String::from(PLACEMENT_SSH)),
    );
    let spec = PublishLiveSpec {
        session_id: flow.session_id.clone(),
        websocket_url: String::from(ws_url),
        lifetime: LeaseLifetime::HostBound,
        title: flow.title.clone(),
        description: String::new(),
        kind: Some(flow.session_kind.clone()),
        capabilities: vec![String::from("attach")],
        generation: None,
        attach_scope: None,
        lifecycle: if flow.owned_by_parent {
            Some(current_parent_lifecycle_mode())
        } else {
            None
        },
        lifecycle_holder: if flow.owned_by_parent {
            Some(String::new())
        } else {
            None
        },
        parent_session_id: session_id().filter(|s| !s.is_empty()),
        owned_by_parent: Some(flow.owned_by_parent),
        expected_hello_instance_id: flow.remote_instance_id.clone(),
        extra_metadata,
    };

    let submit_res = if let Some(ref old_iid) = flow.rotate_from_instance_id {
        flow.pending_spec = Some(spec.clone());
        submit_rotate(old_iid.clone(), reserved_iid.clone(), spec)
    } else {
        flow.pending_spec = None;
        submit_publish(reserved_iid.clone(), spec)
    };

    match submit_res {
        Ok(pub_op) => {
            rt.publish_ops.insert(pub_op, flow);
            rt.save();
        }
        Err(rc) => {
            rt.save();
            retire_proxy_only(&reserved_iid);
            if let Some(ref old_iid) = flow.rotate_from_instance_id {
                retire_lease_and_proxy(old_iid, "reload");
            }
            fail_lease_flow(&flow, &format!("live registry publish/rotate submit failed ({rc})"));
        }
    }
    0
}

fn handle_io_live_registry(op_id: UniqueId, frame: &Value) -> i32 {
    if frame.get("kind").and_then(Value::as_str) != Some("terminal") {
        return 0;
    }
    let mut rt = RuntimeState::load();
    let outcome = frame.get("outcome").cloned().unwrap_or(Value::Null);
    let completed = outcome.get("status").and_then(Value::as_str) == Some("completed");
    let reply = if completed {
        outcome
            .get("res")
            .cloned()
            .and_then(|v| serde_json::from_value::<LiveRegistryRes>(v).ok())
    } else {
        None
    };

    if let Some(mut flow) = rt.reserve_ops.remove(&op_id) {
        match reply {
            Some(LiveRegistryRes::Reserved {
                instance_id,
                auth_token,
            }) => {
                if flow.flow_kind == "run" {
                    let mut st = DurableState::load();
                    if let Some(run_id) = flow.run_id {
                        if let Some(meta) = st.run_meta.get_mut(&run_id) {
                            meta.reserved_instance_id = Some(instance_id);
                            meta.reserved_auth_token = auth_token;
                            maybe_start_run_proxy(
                                run_id,
                                flow.rotate_from_instance_id.take(),
                                &mut st,
                                &mut rt,
                            );
                            st.save();
                        } else if let Some(ref old_iid) = flow.rotate_from_instance_id {
                            // Run finished mid-reload while reserve was in flight.
                            retire_lease_and_proxy(old_iid, "run_already_finished");
                        }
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
                let proxy_req = json!({
                    "instance_id": instance_id,
                    "local_auth_token": local_tok,
                    "remote_ws_url": remote_ws,
                    "remote_auth_token": flow.remote_auth_token,
                });
                flow.reserved_instance_id = Some(instance_id);
                match submit_typed(EFF_PREPARE_PROXY, &proxy_req) {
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
            Some(LiveRegistryRes::Unavailable { message }) => {
                rt.save();
                // In --oneshot mode live registry is unavailable; run flows continue without proxy.
                if flow.flow_kind != "run" {
                    fail_lease_flow(&flow, &message);
                }
            }
            Some(LiveRegistryRes::Error { message }) => {
                rt.save();
                if let Some(ref old_iid) = flow.rotate_from_instance_id {
                    retire_lease_and_proxy(old_iid, "reload");
                }
                fail_lease_flow(&flow, &message);
            }
            _ => {
                rt.save();
                if let Some(ref old_iid) = flow.rotate_from_instance_id {
                    retire_lease_and_proxy(old_iid, "reload");
                }
                fail_lease_flow(&flow, "live registry reserve failed");
            }
        }
        return 0;
    }

    if let Some(mut flow) = rt.publish_ops.remove(&op_id) {
        match reply {
            Some(LiveRegistryRes::Published { instance_id })
            | Some(LiveRegistryRes::Rotated { instance_id, .. }) => {
                match flow.flow_kind.as_str() {
                    "run" => {
                        rt.save();
                        if let Some(run_id) = flow.run_id {
                            let mut st = DurableState::load();
                            if let Some(meta) = st.run_meta.get_mut(&run_id) {
                                meta.published_instance_id = Some(instance_id);
                                st.save();
                            } else {
                                // Run finished before publish/rotate settled; retire immediately!
                                retire_lease_and_proxy(&instance_id, "run_already_finished");
                            }
                        }
                    }
                    "revive" => {
                        if let Some(ref remote_iid) = flow.remote_instance_id {
                            rt.active_proxies.insert(
                                (flow.session_id.clone(), remote_iid.clone()),
                                instance_id.clone(),
                            );
                        }
                        rt.save();
                        if let Some(req_id) = flow.request_id {
                            let _ = emit_catalog_reply(
                                req_id,
                                PROVIDER_SSH,
                                SessionCatalogReplyBody::Revived {
                                    session_id: flow.session_id,
                                    kind: flow.session_kind,
                                    instance_id: Some(instance_id),
                                },
                            );
                        }
                    }
                    "prepare_attach" => {
                        if let Some(ref remote_iid) = flow.remote_instance_id {
                            rt.active_proxies.insert(
                                (flow.session_id.clone(), remote_iid.clone()),
                                instance_id.clone(),
                            );
                        }
                        rt.save();
                        if let Some(req_id) = flow.request_id {
                            let _ = emit_live_reply(
                                req_id,
                                PROVIDER_SSH,
                                LiveSessionReplyBody::AttachPrepared {
                                    session_id: flow.session_id,
                                    instance_id,
                                    kind: flow.session_kind,
                                },
                            );
                        }
                    }
                    _ => {
                        rt.save();
                    }
                }
            }
            other => {
                // If `Rotate` failed (e.g. predecessor lease already retired/gone), fall back
                // once to plain `Publish` with the still-valid reserved_instance_id!
                if flow.rotate_from_instance_id.take().is_some()
                    && let Some(spec) = flow.pending_spec.take()
                    && let Some(reserved_iid) = flow.reserved_instance_id.clone()
                    && let Ok(pub_op) = submit_publish(reserved_iid, spec)
                {
                    rt.publish_ops.insert(pub_op, flow);
                    rt.save();
                    return 0;
                }
                rt.save();
                if let Some(ref reserved_iid) = flow.reserved_instance_id {
                    retire_proxy_only(reserved_iid);
                }
                let msg = match other {
                    Some(LiveRegistryRes::Error { message })
                    | Some(LiveRegistryRes::Unavailable { message }) => message,
                    _ => String::from("live registry publish/rotate failed"),
                };
                fail_lease_flow(&flow, &msg);
            }
        }
        return 0;
    }

    0
}
