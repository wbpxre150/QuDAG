//! Hand-written length-prefixed RPC client for the node's loopback socket.
//!
//! Wire contract (proven live in `reports/rust-triage.md` §2–§3):
//!
//! - **One request per connection.** The server does not support reusing a
//!   connection, so every call opens a fresh `TcpStream` and closes it after
//!   the response. There is no retry logic here — callers decide.
//! - **Framing.** `u32` big-endian body length, then the JSON body.
//! - **Request shape.** `{"id":"<uuid-v4>","method":"<name>","params":<v|null>}`.
//!   The `id` must be a UUID string and `params` must ALWAYS be present
//!   (`null` for no-arg methods); a wrong-shaped request makes the server
//!   silently drop the socket with no error frame.
//! - **Response shape.** `{"id","result","error"}` with both the `result` and
//!   `error` keys always present.
//! - **Deadlines.** Every step is wrapped in a 30 s timeout; the server side
//!   allows 30 s per request.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

/// Per-step deadline (the server side allows 30 s per request).
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest response body accepted; mirrors the server's own 10 MiB clamp.
const MAX_RESPONSE_LEN: u32 = 10 * 1024 * 1024;

/// Wire request. `id` is a fresh UUID v4 per call; `params` is always
/// serialized (`serde_json::Value::Null` for no-arg methods).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: Uuid,
    pub method: String,
    pub params: serde_json::Value,
}

/// Wire response. The server always sends both `result` and `error` keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: Uuid,
    pub result: Option<serde_json::Value>,
    pub error: Option<RpcErr>,
}

/// Application error envelope carried by [`RpcResponse::error`]
/// (`-32000`, `-3260x`, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcErr {
    pub code: i32,
    pub message: String,
}

/// Typed client failure. The client never retries; callers decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    /// Connect refused or io failure (including a connect timeout): the node
    /// is not listening.
    NodeUnreachable,
    /// The connection ended without a usable response: EOF at or inside the
    /// length header, an over-size header, a malformed frame, a step timeout,
    /// or a rate limit (the server silently drops malformed requests).
    ClosedWithoutResponse,
    /// An application envelope (`-32000` / `-3260x`) from the node.
    App { code: i32, message: String },
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeUnreachable => write!(f, "node not listening"),
            Self::ClosedWithoutResponse => {
                write!(f, "no response (malformed request or rate limit)")
            }
            Self::App { code, message } => write!(f, "RPC error {code}: {message}"),
        }
    }
}

impl std::error::Error for RpcError {}

/// Minimal RPC client: one fresh TCP connection per request, no retry.
#[derive(Debug, Clone)]
pub struct RpcClient {
    host: String,
    port: u16,
}

impl RpcClient {
    /// Client for the node's RPC socket at `host`:`port`.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Invoke `method` with `params` and return the response's `result`.
    ///
    /// `params` is always sent; pass [`serde_json::Value::Null`] for no-arg
    /// methods (or use [`RpcClient::call_no_args`]).
    pub async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let request = RpcRequest {
            id: Uuid::new_v4(),
            method: method.to_string(),
            params,
        };
        let body = serde_json::to_vec(&request).expect("serializing an RpcRequest cannot fail");

        // One request per connection: fresh socket, framed write, framed read.
        let mut stream = timeout(STEP_TIMEOUT, TcpStream::connect((self.host.as_str(), self.port)))
            .await
            .map_err(|_| RpcError::NodeUnreachable)?
            .map_err(|_| RpcError::NodeUnreachable)?;

        timeout(STEP_TIMEOUT, async {
            stream.write_u32(body.len() as u32).await?;
            stream.write_all(&body).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| RpcError::ClosedWithoutResponse)?
        .map_err(|_| RpcError::ClosedWithoutResponse)?;

        let resp_len = timeout(STEP_TIMEOUT, stream.read_u32())
            .await
            .map_err(|_| RpcError::ClosedWithoutResponse)?
            .map_err(|_| RpcError::ClosedWithoutResponse)?;
        if resp_len > MAX_RESPONSE_LEN {
            return Err(RpcError::ClosedWithoutResponse);
        }

        let mut buf = vec![0u8; resp_len as usize];
        timeout(STEP_TIMEOUT, stream.read_exact(&mut buf))
            .await
            .map_err(|_| RpcError::ClosedWithoutResponse)?
            .map_err(|_| RpcError::ClosedWithoutResponse)?;

        let response: RpcResponse =
            serde_json::from_slice(&buf).map_err(|_| RpcError::ClosedWithoutResponse)?;

        if let Some(err) = response.error {
            return Err(RpcError::App {
                code: err.code,
                message: err.message,
            });
        }
        // The real server always sends `Some(result)` on success; a missing
        // result means the frame carried no usable response.
        response.result.ok_or(RpcError::ClosedWithoutResponse)
    }

    /// Invoke a no-arg method. `params` is serialized as `null` — the server
    /// silently drops requests that omit the key.
    pub async fn call_no_args(&self, method: &str) -> Result<serde_json::Value, RpcError> {
        self.call(method, serde_json::Value::Null).await
    }
}