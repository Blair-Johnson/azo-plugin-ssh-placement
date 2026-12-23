#![forbid(unsafe_code)]

//! Authenticated local loopback WebSocket proxy bridging `azo-tui` (using the host-minted
//! `LocalSecret` `auth_token` from `LiveRegistryOp::Reserve`) to a remote child's WebSocket
//! endpoint (either direct in `local_shim_mode` or through an `ssh -N -L` tunnel).

use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Child;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, Response, StatusCode};
use tokio_tungstenite::{accept_hdr_async, connect_async};

pub struct ProxyHandle {
    pub websocket_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    tunnel_child: Option<Child>,
}

impl ProxyHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut child) = self.tunnel_child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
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

/// Bind a local loopback `127.0.0.1:0` WebSocket server validating `Bearer <local_auth_token>`
/// and relaying frames bidirectionally to `upstream_ws_url` (injecting `Bearer <upstream_token>`).
pub async fn start_ws_proxy(
    local_auth_token: String,
    upstream_ws_url: String,
    upstream_auth_token: Option<String>,
    tunnel_child: Option<Child>,
) -> Result<ProxyHandle, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind local ws proxy: {e}"))?;
    let local_addr: SocketAddr = listener
        .local_addr()
        .map_err(|e| format!("local_addr ws proxy: {e}"))?;
    let websocket_url = format!("ws://{local_addr}/session");

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let expected_header = Arc::new(format!("Bearer {local_auth_token}"));
    let upstream_url = Arc::new(upstream_ws_url);
    let upstream_tok = Arc::new(upstream_auth_token);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        break;
                    };
                    let exp = Arc::clone(&expected_header);
                    let up_url = Arc::clone(&upstream_url);
                    let up_tok = Arc::clone(&upstream_tok);
                    tokio::spawn(async move {
                        let _ = handle_proxy_conn(stream, exp, up_url, up_tok).await;
                    });
                }
            }
        }
    });

    Ok(ProxyHandle {
        websocket_url,
        shutdown_tx: Some(shutdown_tx),
        tunnel_child,
    })
}

async fn handle_proxy_conn(
    stream: TcpStream,
    expected_auth: Arc<String>,
    upstream_url: Arc<String>,
    upstream_token: Arc<Option<String>>,
) -> Result<(), String> {
    let client_ws = accept_hdr_async(
        stream,
        move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
              resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
            let auth_ok = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|got| ct_eq(got.as_bytes(), expected_auth.as_bytes()));
            if !auth_ok {
                let mut reject = Response::new(Some(String::from("Unauthorized")));
                *reject.status_mut() = StatusCode::UNAUTHORIZED;
                return Err(reject);
            }
            Ok(resp)
        },
    )
    .await
    .map_err(|e| format!("proxy client ws handshake failed: {e}"))?;

    let mut req = upstream_url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("build upstream ws request: {e}"))?;
    if let Some(tok) = upstream_token.as_deref()
        && !tok.trim().is_empty()
    {
        let val = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|e| format!("invalid upstream auth header: {e}"))?;
        req.headers_mut().insert("Authorization", val);
    }

    let (upstream_ws, _resp) = connect_async(req)
        .await
        .map_err(|e| format!("connect upstream ws '{}': {e}", upstream_url))?;

    let (mut c_tx, mut c_rx) = client_ws.split();
    let (mut u_tx, mut u_rx) = upstream_ws.split();

    loop {
        tokio::select! {
            msg = c_rx.next() => {
                match msg {
                    Some(Ok(m)) => {
                        let is_close = m.is_close();
                        if u_tx.send(m).await.is_err() || is_close {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            msg = u_rx.next() => {
                match msg {
                    Some(Ok(m)) => {
                        let is_close = m.is_close();
                        if c_tx.send(m).await.is_err() || is_close {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    let _ = c_tx.close().await;
    let _ = u_tx.close().await;
    Ok(())
}
