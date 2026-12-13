//! Framing contract tests for [`qudag_tui::rpc`].
//!
//! Each test binds an ephemeral `TcpListener` on `127.0.0.1:0` (no fixed
//! ports, no running node) and speaks the wire contract by hand: a `u32`
//! big-endian length prefix + JSON body, a UUID-string `id`, and a `params`
//! key that is always present (`null` for no-arg methods).

use qudag_tui::rpc::{RpcClient, RpcError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// Write one framed body to the wire: u32 BE length + bytes.
async fn write_frame(stream: &mut TcpStream, body: &[u8]) {
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .expect("fake server can write the length prefix");
    stream
        .write_all(body)
        .await
        .expect("fake server can write the body");
    stream.flush().await.expect("fake server can flush");
}

/// Read one framed request off the wire: returns the raw 4-byte BE header
/// and the body bytes.
async fn read_one_frame(stream: &mut TcpStream) -> ([u8; 4], Vec<u8>) {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .expect("fake server reads the length header");
    let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
    stream
        .read_exact(&mut body)
        .await
        .expect("fake server reads the body");
    (header, body)
}

#[tokio::test]
async fn request_frame_is_be_length_prefixed_with_uuid_id_and_null_params() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (capture_tx, capture_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (header, body) = read_one_frame(&mut stream).await;
        // The client checks the echoed id (P2-10): parse the request id
        // out of the body BEFORE handing it to the capture channel.
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        capture_tx.send((header, body)).unwrap();

        // Reply with a canned success so the client call completes —
        // echoing the request's id, as the real node does.
        let reply = serde_json::json!({
            "id": request["id"],
            "result": {"ok": true},
            "error": null,
        });
        write_frame(&mut stream, reply.to_string().as_bytes()).await;
    });

    let client = RpcClient::new("127.0.0.1", port);
    let result = client.call_no_args("messenger_status").await.unwrap();
    assert_eq!(result, serde_json::json!({"ok": true}));

    let (header, body) = capture_rx.await.unwrap();
    // The 4-byte length prefix is byte-exact big-endian for the body length.
    assert_eq!(header, (body.len() as u32).to_be_bytes());

    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // `id` parses as a UUID (and is v4).
    let id = request["id"].as_str().expect("id is a UUID string");
    let parsed = Uuid::parse_str(id).expect("id parses as a UUID");
    assert_eq!(parsed.get_version_num(), 4);
    // The `params` key is present and null for a no-arg call.
    assert!(
        request.get("params").is_some(),
        "the params key must always be present"
    );
    assert_eq!(request["params"], serde_json::Value::Null);
    assert_eq!(request["method"], "messenger_status");

    server.await.unwrap();
}

#[tokio::test]
async fn server_close_without_answering_is_closed_without_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        // Accept and immediately drop: EOF before the length header, the
        // same silent drop the real node performs on a malformed request.
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let client = RpcClient::new("127.0.0.1", port);
    let err = client
        .call_no_args("messenger_status")
        .await
        .unwrap_err();
    assert_eq!(err, RpcError::ClosedWithoutResponse);
    // The Display text is what the UI surfaces.
    assert!(err.to_string().contains("no response"));

    server.abort();
}

#[tokio::test]
async fn app_error_envelope_maps_to_app_variant() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_header, body) = read_one_frame(&mut stream).await;
        // The client checks the echoed id (P2-10): echo the request's id.
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let reply = serde_json::json!({
            "id": request["id"],
            "result": null,
            "error": {"code": -32000, "message": "no messenger identity: create one first"},
        });
        write_frame(&mut stream, reply.to_string().as_bytes()).await;
    });

    let client = RpcClient::new("127.0.0.1", port);
    let err = client
        .call("messenger_identity", serde_json::json!({"name": null}))
        .await
        .unwrap_err();
    match err {
        RpcError::App { code, message } => {
            assert_eq!(code, -32000);
            assert_eq!(message, "no messenger identity: create one first");
        }
        other => panic!("expected an App envelope error, got {other:?}"),
    }

    server.await.unwrap();
}

#[tokio::test]
async fn normal_roundtrip_returns_result_value() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_header, body) = read_one_frame(&mut stream).await;
        // The client checks the echoed id (P2-10): echo the request's id.
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let reply = serde_json::json!({
            "id": request["id"],
            "result": {"connected_peers": 2, "identity": null},
            "error": null,
        });
        write_frame(&mut stream, reply.to_string().as_bytes()).await;
    });

    let client = RpcClient::new("127.0.0.1", port);
    let result = client.call_no_args("messenger_status").await.unwrap();
    assert_eq!(result["connected_peers"], serde_json::json!(2));
    assert!(result["identity"].is_null());

    server.await.unwrap();
}

#[tokio::test]
async fn response_id_mismatch_is_closed_without_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_header, _body) = read_one_frame(&mut stream).await;
        // A stale id: the frame is not an answer to THIS request
        // (P2-10), however well-formed it is. The all-zero UUID can
        // never collide with the client's fresh v4 id.
        let reply = serde_json::json!({
            "id": "00000000-0000-4000-8000-000000000000",
            "result": {"ok": true},
            "error": null,
        });
        write_frame(&mut stream, reply.to_string().as_bytes()).await;
    });

    let client = RpcClient::new("127.0.0.1", port);
    let err = client
        .call_no_args("messenger_status")
        .await
        .unwrap_err();
    assert_eq!(err, RpcError::ClosedWithoutResponse);

    server.abort();
}