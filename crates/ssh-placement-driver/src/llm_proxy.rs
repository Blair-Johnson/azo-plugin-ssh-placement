//! Authenticated loopback streaming HTTP/1.1 LLM reverse proxy for remote SSH subagents.
//!
//! Keeps all parent API keys/credentials strictly on the parent machine while allowing
//! remote subagents (via `ssh -N -R` reverse tunnel + ephemeral `--config proxy-models.json`)
//! to call parent-configured models and see the union of remote native + `parent/*` profiles
//! in `/model`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::TryStreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub const PROXY_TOKEN_ENV_VAR: &str = "AZO_SSH_LLM_PROXY_TOKEN";
pub const PROXY_TOKEN_HEADER: &str = "x-azo-proxy-token";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LlmProxyRoute {
    pub upstream_base: String,
    pub api: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_hint: Option<Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParentLlmSnapshot {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub active_profile: Option<String>,
    #[serde(default)]
    pub fallback_api: Option<String>,
    #[serde(default)]
    pub fallback_endpoint: Option<String>,
    #[serde(default)]
    pub fallback_model: Option<String>,
    #[serde(default)]
    pub profiles: Vec<Value>,
}

#[derive(Clone, Debug)]
struct ChildProxyEntry {
    token: String,
    routes: BTreeMap<String, LlmProxyRoute>,
}

struct LlmProxyState {
    /// Active per-child proxy registrations keyed by `child_session_id`.
    by_session: BTreeMap<String, ChildProxyEntry>,
    client: reqwest::Client,
}

pub struct LlmProxyServer {
    port: u16,
    state: Arc<Mutex<LlmProxyState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LlmProxyServer {
    pub async fn start() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind local LLM proxy: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("local LLM proxy addr: {e}"))?
            .port();
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|e| format!("build reqwest client for LLM proxy: {e}"))?;
        let state = Arc::new(Mutex::new(LlmProxyState {
            by_session: BTreeMap::new(),
            client,
        }));
        let (tx, mut rx) = oneshot::channel::<()>();
        let state_accept = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { continue };
                        let st = Arc::clone(&state_accept);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let st = Arc::clone(&st);
                                async move { Ok::<_, Infallible>(handle_proxy_request(st, req).await) }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            port,
            state,
            shutdown_tx: Some(tx),
            task: Some(task),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn register_child(
        &self,
        session_id: &str,
        token: String,
        routes: BTreeMap<String, LlmProxyRoute>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.by_session
            .insert(session_id.to_string(), ChildProxyEntry { token, routes });
    }

    pub fn revoke_child(&self, session_id: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.by_session.remove(session_id);
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

pub fn generate_ephemeral_token() -> String {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((now >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(31);
        }
    }
    let mut hex = String::with_capacity(64);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn text_response(status: StatusCode, msg: &str) -> Response<BoxBody<Bytes, std::io::Error>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(msg.as_bytes().to_vec()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn default_upstream_base(api: &str) -> Option<&'static str> {
    match api.trim() {
        "anthropic" | "anthropic_messages" => Some("https://api.anthropic.com"),
        "gemini" | "google" | "google_genai" => Some("https://generativelanguage.googleapis.com"),
        "openai" | "openai_responses" | "openai_compat" | "chat_completions" => {
            Some("https://api.openai.com/v1")
        }
        _ => None,
    }
}

fn join_upstream_url(base: &str, suffix: &str) -> String {
    let base_trimmed = base.trim_end_matches('/');
    if suffix.is_empty() {
        base_trimmed.to_string()
    } else if suffix.starts_with('/') || suffix.starts_with('?') {
        format!("{base_trimmed}{suffix}")
    } else {
        format!("{base_trimmed}/{suffix}")
    }
}

fn resolve_parent_auth_headers(route: &LlmProxyRoute) -> Result<Vec<(String, String)>, String> {
    if let Some(ref hint) = route.auth_hint {
        // `AuthHint` wire representation: either `{"kind":"none"}` / `"none"` or
        // `{"kind":"env","var":"...","header":"...","prefix":"..."}` or Rust-tagged enum.
        let kind = hint
            .get("kind")
            .and_then(Value::as_str)
            .or_else(|| hint.as_str());
        if kind == Some("none") || kind == Some("None") {
            return Ok(Vec::new());
        }
        if kind == Some("env") {
            let var = hint
                .get("var")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let header = hint
                .get("header")
                .and_then(Value::as_str)
                .unwrap_or("authorization");
            let prefix = hint
                .get("prefix")
                .and_then(Value::as_str)
                .unwrap_or("Bearer ");
            let val = std::env::var(var)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing parent env var '{var}'"))?;
            return Ok(vec![(header.to_string(), format!("{prefix}{val}"))]);
        }
        if let Some(env_obj) = hint.get("Env").and_then(Value::as_object) {
            let var = env_obj
                .get("var")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let header = env_obj
                .get("header")
                .and_then(Value::as_str)
                .unwrap_or("authorization");
            let prefix = env_obj
                .get("prefix")
                .and_then(Value::as_str)
                .unwrap_or("Bearer ");
            let val = std::env::var(var)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing parent env var '{var}'"))?;
            return Ok(vec![(header.to_string(), format!("{prefix}{val}"))]);
        }
    }

    match route.api.trim() {
        "anthropic" | "anthropic_messages" => {
            let key = std::env::var("ANTHROPIC_API_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| String::from("missing parent ANTHROPIC_API_KEY"))?;
            Ok(vec![(String::from("x-api-key"), key)])
        }
        "gemini" | "google" | "google_genai" => {
            let key = std::env::var("GEMINI_API_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| std::env::var("GOOGLE_API_KEY").ok().filter(|v| !v.is_empty()))
                .ok_or_else(|| String::from("missing parent GEMINI_API_KEY / GOOGLE_API_KEY"))?;
            Ok(vec![(String::from("x-goog-api-key"), key)])
        }
        "openai" | "openai_responses" | "openai_compat" | "chat_completions" => {
            let key = std::env::var("OPENAI_API_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| String::from("missing parent OPENAI_API_KEY"))?;
            Ok(vec![(
                String::from("authorization"),
                format!("Bearer {key}"),
            )])
        }
        other => Err(format!("unsupported LLM API '{other}' in parent proxy")),
    }
}

fn is_stripped_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "x-azo-proxy-token"
    )
}

fn is_stripped_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

async fn handle_proxy_request(
    state: Arc<Mutex<LlmProxyState>>,
    req: Request<Incoming>,
) -> Response<BoxBody<Bytes, std::io::Error>> {
    let provided_tok = req
        .headers()
        .get(PROXY_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided_tok.is_empty() {
        return text_response(StatusCode::UNAUTHORIZED, "missing proxy auth token");
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let Some(after_p) = path_and_query.strip_prefix("/p/") else {
        return text_response(StatusCode::NOT_FOUND, "expected /p/<profile>/... path");
    };
    let (slug, rest) = match after_p.find(['/', '?']) {
        Some(idx) => (&after_p[..idx], &after_p[idx..]),
        None => (after_p, ""),
    };

    let (client, route) = {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let matched = st
            .by_session
            .values()
            .find(|e| ct_eq(e.token.as_bytes(), provided_tok.as_bytes()));
        let Some(entry) = matched else {
            return text_response(StatusCode::UNAUTHORIZED, "invalid proxy auth token");
        };
        let Some(route) = entry.routes.get(slug).cloned() else {
            return text_response(
                StatusCode::NOT_FOUND,
                &format!("unknown proxied profile '{slug}'"),
            );
        };
        (st.client.clone(), route)
    };

    let upstream_base = if route.upstream_base.trim().is_empty() {
        let Some(def) = default_upstream_base(&route.api) else {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("no upstream endpoint for api '{}'", route.api),
            );
        };
        def.to_string()
    } else {
        route.upstream_base.clone()
    };
    let upstream_url = join_upstream_url(&upstream_base, rest);

    let auth_headers = match resolve_parent_auth_headers(&route) {
        Ok(h) => h,
        Err(msg) => return text_response(StatusCode::UNAUTHORIZED, &msg),
    };

    let method = req.method().clone();
    let incoming_headers = req.headers().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => return text_response(StatusCode::BAD_REQUEST, &format!("read body: {e}")),
    };

    let mut out_headers = HeaderMap::new();
    for (k, v) in &incoming_headers {
        let lk = k.as_str().to_ascii_lowercase();
        if !is_stripped_request_header(&lk) {
            out_headers.append(k.clone(), v.clone());
        }
    }
    for (k, v) in auth_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            out_headers.insert(hn, hv);
        }
    }

    let upstream_resp = match client
        .request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST),
            &upstream_url,
        )
        .headers(out_headers)
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream LLM request failed: {e}"),
            );
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (k, v) in upstream_resp.headers() {
        let lk = k.as_str().to_ascii_lowercase();
        if !is_stripped_response_header(&lk) {
            builder = builder.header(k, v);
        }
    }

    let stream = upstream_resp
        .bytes_stream()
        .map_ok(Frame::data)
        .map_err(|e| std::io::Error::other(e.to_string()));
    let body = StreamBody::new(stream).boxed();
    builder.body(body).unwrap_or_else(|e| {
        text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("build proxy response: {e}"),
        )
    })
}

pub fn safe_profile_slug(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for ch in id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("default")
    } else {
        out
    }
}

/// Convert a serialized `ResolvedModelProfile` into a `--config` profile JSON object pointed at
/// the reverse-tunneled parent LLM proxy (`http://127.0.0.1:<proxy_port>/p/<slug>`).
fn build_proxied_profile_json(p: &Value, proxy_port: u16, slug: &str) -> Option<(Value, LlmProxyRoute)> {
    let api = p.get("api").and_then(Value::as_str)?.trim().to_string();
    let model = p.get("model").and_then(Value::as_str)?.trim().to_string();
    if api.is_empty() || model.is_empty() {
        return None;
    }
    let upstream_base = p
        .get("endpoint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let auth_hint = p.get("auth").cloned().filter(|v| !v.is_null());

    let mut obj = serde_json::Map::new();
    obj.insert(String::from("api"), Value::String(api.clone()));
    obj.insert(
        String::from("endpoint"),
        Value::String(format!("http://127.0.0.1:{proxy_port}/p/{slug}")),
    );
    obj.insert(String::from("model"), Value::String(model));
    obj.insert(
        String::from("auth"),
        json!({
            "kind": "env",
            "var": PROXY_TOKEN_ENV_VAR,
            "header": PROXY_TOKEN_HEADER,
            "prefix": ""
        }),
    );
    for copy_key in [
        "max_output_tokens",
        "temperature",
        "extra_json",
        "media",
        "context_window_tokens",
        "compaction",
    ] {
        if let Some(v) = p.get(copy_key)
            && !v.is_null()
        {
            match copy_key {
                "extra_json" => {
                    if v.is_object() {
                        obj.insert(String::from("extra_json"), v.clone());
                    } else if let Some(s) = v.as_str()
                        && let Ok(parsed) = serde_json::from_str::<Value>(s)
                        && parsed.is_object()
                    {
                        obj.insert(String::from("extra_json"), parsed);
                    }
                }
                "context_window_tokens" => {
                    if v.as_u64().is_some_and(|n| n > 0) {
                        obj.insert(String::from("context_window_tokens"), v.clone());
                    }
                }
                "media" => {
                    if v.get("mime_patterns").is_some_and(Value::is_array) {
                        obj.insert(String::from("media"), v.clone());
                    }
                }
                "compaction" => {
                    if let Some(m) = v.as_object() {
                        let filtered: serde_json::Map<String, Value> = m
                            .iter()
                            .filter(|(_, val)| !val.is_null())
                            .map(|(k, val)| (k.clone(), val.clone()))
                            .collect();
                        if !filtered.is_empty() {
                            obj.insert(String::from("compaction"), Value::Object(filtered));
                        }
                    }
                }
                _ => {
                    obj.insert(String::from(copy_key), v.clone());
                }
            }
        }
    }
    let route = LlmProxyRoute {
        upstream_base,
        api,
        auth_hint,
    };
    Some((Value::Object(obj), route))
}

pub struct BuiltProxyConfig {
    /// `--config` JSON payload for the remote child (contains `profiles` and optional `settings`).
    pub config_json: Value,
    /// Route table to register on the local `LlmProxyServer`.
    pub routes: BTreeMap<String, LlmProxyRoute>,
    /// In `hybrid` mode, optional `(active_profile_id, proxy_profile_obj)` to inject ONLY if
    /// the remote host lacks that profile or its required credentials.
    pub hybrid_fallback: Option<(String, Value)>,
}

/// Build the ephemeral `--config` JSON + local route table from a `ParentLlmSnapshot`.
pub fn build_child_proxy_config(
    snap: &ParentLlmSnapshot,
    remote_proxy_port: u16,
) -> Option<BuiltProxyConfig> {
    let mode = snap.mode.trim();
    if mode == "remote_native" {
        return None;
    }

    let mut profiles_map = serde_json::Map::new();
    let mut routes = BTreeMap::new();
    let mut active_proxy_entry: Option<(String, Value)> = None;
    let active_id = snap
        .active_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    for p in &snap.profiles {
        let Some(pid) = p.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if pid.is_empty() {
            continue;
        }
        let slug = safe_profile_slug(pid);
        let Some((proxied_obj, route)) = build_proxied_profile_json(p, remote_proxy_port, &slug)
        else {
            continue;
        };
        routes.insert(slug, route);
        let namespaced = format!("parent/{pid}");
        profiles_map.insert(namespaced, proxied_obj.clone());
        if active_id == Some(pid) {
            active_proxy_entry = Some((pid.to_string(), proxied_obj));
        }
    }

    // Fallback when parent runs with raw `--api`/`--model`/`--endpoint` instead of a named profile.
    if active_proxy_entry.is_none()
        && let (Some(api), Some(model)) = (
            snap.fallback_api.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            snap.fallback_model.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        )
    {
        let fallback_profile = json!({
            "api": api,
            "endpoint": snap.fallback_endpoint.as_deref().unwrap_or(""),
            "model": model,
            "auth": if snap.fallback_endpoint.as_deref().unwrap_or("").contains("127.0.0.1")
                || snap.fallback_endpoint.as_deref().unwrap_or("").contains("localhost")
            {
                Value::Null
            } else {
                Value::Null
            }
        });
        let slug = String::from("_parent_active");
        if let Some((proxied_obj, route)) =
            build_proxied_profile_json(&fallback_profile, remote_proxy_port, &slug)
        {
            routes.insert(slug, route);
            profiles_map.insert(String::from("parent/default"), proxied_obj.clone());
            active_proxy_entry = Some((String::from("parent/default"), proxied_obj));
        }
    }

    if routes.is_empty() {
        return None;
    }

    let mut settings_map = serde_json::Map::new();
    let mut hybrid_fallback = None;
    if mode == "hybrid" {
        hybrid_fallback = active_proxy_entry;
    } else if let Some((active_name, active_obj)) = active_proxy_entry {
        // `parent_proxy` mode: also bind the inherited profile name so `child.rs`'s inherited
        // `llm.profile` resolves straight through the parent proxy while leaving all other
        // remote-native profiles untouched in `/model`.
        profiles_map.insert(active_name.clone(), active_obj);
        settings_map.insert(String::from("llm.profile"), Value::String(active_name));
    }

    let mut root = serde_json::Map::new();
    root.insert(String::from("profiles"), Value::Object(profiles_map));
    if !settings_map.is_empty() {
        root.insert(String::from("settings"), Value::Object(settings_map));
    }

    Some(BuiltProxyConfig {
        config_json: Value::Object(root),
        routes,
        hybrid_fallback,
    })
}
