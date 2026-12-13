//! End-to-end flow tests: the real [`qudag_tui::rpc::RpcClient`] (through
//! [`qudag_tui::app::RpcAdapter`]) plus [`qudag_tui::app::update`] driven
//! against a hand-written fake node that speaks the real wire format.
//!
//! Every test binds an ephemeral `TcpListener` on `127.0.0.1:0` — no fixed
//! ports, no running node, no filesystem state — and answers with canned
//! JSON keyed by method while counting requests per method. The fake node
//! speaks the exact contract the real node uses: a `u32` big-endian length
//! prefix + JSON body, one request per connection, a UUID-string `id`, and
//! a `params` key that is always present. Assertions await the counters and
//! the app state (the fake records each request before it writes the
//! response), never sleeps.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use qudag_tui::app::{self, AppState, Msg, RpcAdapter, Tab};
use qudag_tui::dto;
use qudag_tui::ui;
use ratatui::{backend::TestBackend, Terminal};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// The fake node's scripted reply for one method: a canned JSON-RPC
/// result or a canned error envelope.
enum Canned {
    Result(Value),
    Error(i32, String),
}

/// Shared fake-node state: per-method request counters, the `params` of
/// each method's most recent request, and the canned replies keyed by
/// method.
#[derive(Default)]
struct FakeState {
    counts: Mutex<BTreeMap<String, usize>>,
    last_params: Mutex<HashMap<String, Value>>,
    replies: Mutex<HashMap<String, Canned>>,
}

/// A hand-written fake full node: an ephemeral TCP server that speaks the
/// real framing and answers from canned, per-method replies.
struct FakeNode {
    port: u16,
    state: Arc<FakeState>,
    task: JoinHandle<()>,
}

impl FakeNode {
    /// Bind `127.0.0.1:0` and spawn the accept loop.
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake node binds an ephemeral port");
        let port = listener.local_addr().expect("fake node has a port").port();
        let state = Arc::new(FakeState::default());
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // One request per connection — the house contract the real
                // client follows.
                let Some(body) = read_one_frame(&mut stream).await else {
                    continue;
                };
                let Some(reply) = serve(&body, &task_state) else {
                    continue;
                };
                write_frame(&mut stream, reply.to_string().as_bytes()).await;
            }
        });
        Self { port, state, task }
    }

    /// Script the canned reply for `method` (last write wins).
    fn reply(&self, method: &str, canned: Canned) {
        self.state
            .replies
            .lock()
            .expect("fake not poisoned")
            .insert(method.to_string(), canned);
    }

    /// Requests received for `method` so far.
    fn count(&self, method: &str) -> usize {
        *self
            .state
            .counts
            .lock()
            .expect("fake not poisoned")
            .get(method)
            .unwrap_or(&0)
    }

    /// The `params` of the most recent request for `method`.
    fn last_params(&self, method: &str) -> Value {
        self.state
            .last_params
            .lock()
            .expect("fake not poisoned")
            .get(method)
            .cloned()
            .unwrap_or(Value::Null)
    }
}

impl Drop for FakeNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Handle one request body: bump the method counter, record its `params`,
/// and build the canned response envelope.
fn serve(body: &[u8], state: &FakeState) -> Option<Value> {
    let request: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => {
            // Unparseable request: a JSON-RPC parse error, id null.
            return Some(envelope(Value::Null, None, Some((-32700, "parse error".to_string()))));
        }
    };
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let params = request.get("params").cloned().unwrap_or(Value::Null);

    *state
        .counts
        .lock()
        .expect("fake not poisoned")
        .entry(method.clone())
        .or_insert(0) += 1;
    state
        .last_params
        .lock()
        .expect("fake not poisoned")
        .insert(method.clone(), params);

    let id = request.get("id").cloned().unwrap_or(Value::Null);
    match state.replies.lock().expect("fake not poisoned").get(&method) {
        Some(Canned::Result(value)) => Some(envelope(id, Some(value.clone()), None)),
        Some(Canned::Error(code, message)) => {
            Some(envelope(id, None, Some((*code, message.clone()))))
        }
        // Unknown method: an error envelope so no client call can hang.
        None => Some(envelope(id, None, Some((-32601, format!("method not found: {method}"))))),
    }
}

/// Build one JSON-RPC envelope: `id`, `result`, `error` — all keys present.
fn envelope(id: Value, result: Option<Value>, error: Option<(i32, String)>) -> Value {
    let error_value = match error {
        Some((code, message)) => json!({"code": code, "message": message}),
        None => Value::Null,
    };
    json!({
        "id": id,
        "result": result.unwrap_or(Value::Null),
        "error": error_value,
    })
}

/// Write one framed body: u32 BE length + bytes. Best-effort — the client
/// may already be gone; the tests own the assertions, not the fake's writes.
async fn write_frame(stream: &mut TcpStream, body: &[u8]) {
    let _ = stream.write_all(&(body.len() as u32).to_be_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

/// Read one framed request: u32 BE length + body. `None` on EOF or an
/// over-size header (mirrors the real client's 10 MiB cap).
async fn read_one_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.ok()?;
    let len = u32::from_be_bytes(header) as usize;
    if len > 10 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

/// Render one 100x30 frame through the real [`ui::draw`] (TestBackend) —
/// the same path `--dump` uses — and return plain-text rows with trailing
/// spaces trimmed.
fn render(state: &AppState) -> String {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("TestBackend never fails");
    terminal
        .draw(|frame| ui::draw(state, frame))
        .expect("TestBackend draw never fails");
    let buffer = terminal.backend().buffer();
    buffer
        .content()
        .chunks(100)
        .map(|row| {
            row.iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Canned `messenger_identity` result.
fn identity_json(dark_address: &str) -> Value {
    json!({
        "dark_address": dark_address,
        "app_peer_id": "12D3KooWfake",
        "signing_key_fingerprint": "396fa40f3546b4c1b717ebf65c7ba6f",
        "kem_key_length": 1184,
        "node_role": "client",
    })
}

/// Canned `messenger_contacts_add` result: a 16-byte signing key so the
/// client-side fingerprint is the hex of `00..0f`.
fn contact_json(dark_address: &str, display_name: &str) -> Value {
    let signing_key: Vec<u8> = (0..16u8).collect();
    let kem_key: Vec<u8> = vec![0x42; 16];
    json!({
        "dark_address": dark_address,
        "display_name": display_name,
        "peer_id": "12D3KooWfake",
        "public_signing_key": signing_key,
        "public_kem_key": kem_key,
        "addresses": [],
        "reputation": 1.0,
        "first_contact": 1700000000,
        "last_seen": null,
    })
}

/// Canned `messenger_dark_status` / `messenger_dark_register` result.
fn dark_status_json(domain: &str, registered: bool) -> Value {
    json!({
        "domain": domain,
        "registered": registered,
        "expires_at": 1797234506,
        "addresses": [{"ip": "127.0.0.1", "port": 18110}],
        "already": false,
    })
}

/// Canned `messenger_read` result for a 1-based index.
fn read_result_json(index: u64, plaintext: &str) -> Value {
    json!({
        "id": format!("m{index}"),
        "from_address": "alice.dark",
        "timestamp": 1700000000 + index as i64,
        "plaintext": plaintext,
    })
}

#[tokio::test]
async fn create_identity_request_carries_name() {
    let node = FakeNode::start().await;
    node.reply("messenger_identity", Canned::Result(identity_json("alice.dark")));

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    assert_eq!(state.tab, Tab::Identity, "cold start focuses identity");

    for c in "alice".chars() {
        app::update(Msg::Char(c), &mut state, &rpc).await;
    }
    app::update(Msg::Enter, &mut state, &rpc).await;

    // Exactly one identity request, and its params carry the typed name.
    assert_eq!(node.count("messenger_identity"), 1);
    assert_eq!(
        node.last_params("messenger_identity"),
        json!({"name": "alice"})
    );
    assert!(!state.needs_identity);
    assert_eq!(
        state.identity.as_ref().expect("identity set").dark_address,
        "alice.dark"
    );
    assert!(state.status_line.contains("alice.dark"));
}

#[tokio::test]
async fn send_error_path_issues_one_request_and_renders_readable_error() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_send",
        Canned::Error(-32000, "dark domain error: Domain not found".to_string()),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Send;
    state.inputs.send_address = "bob.dark".to_string();
    state.inputs.send_text = "hello from tui".to_string();

    app::update(Msg::Enter, &mut state, &rpc).await;

    // Exactly one request — messenger_send is never retried (double
    // delivery), even on the error path.
    assert_eq!(node.count("messenger_send"), 1);
    assert_eq!(
        node.last_params("messenger_send"),
        json!({"address": "bob.dark", "text": "hello from tui"})
    );
    // The error is mapped to readable status-line text; no panic, nothing
    // lost.
    assert_eq!(
        state.status_line,
        "dark domain not found: the address is not registered on the DHT"
    );
    assert!(state.send_result.is_none());
    assert!(!state.quit);
}

#[tokio::test]
async fn dark_register_quorum_failed_then_reports_status_truth() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_dark_register",
        Canned::Error(
            -32000,
            "dark domain error: DHT operation failed: DHT put failed: \
             QuorumFailed { key: Key(b\"x\"), success: [], quorum: 2 }"
                .to_string(),
        ),
    );
    node.reply(
        "messenger_dark_status",
        Canned::Result(dark_status_json("alice.dark", true)),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Dark; // empty domain => the register flow

    app::update(Msg::Enter, &mut state, &rpc).await;

    // Exactly one register + exactly one status re-read — never a register
    // retry.
    assert_eq!(node.count("messenger_dark_register"), 1);
    assert_eq!(node.count("messenger_dark_status"), 1);
    // The re-read is the source of truth: registered => success note even
    // though register returned QuorumFailed.
    assert!(state.dark.as_ref().expect("status re-read").registered);
    assert!(state.status_line.contains("registered"));
    assert!(state.status_line.contains("alice.dark"));
}

#[tokio::test]
async fn read_index_one_renders_plaintext() {
    let node = FakeNode::start().await;
    node.reply("messenger_read", Canned::Result(read_result_json(1, "hello from tui")));

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Read;
    app::update(Msg::Char('1'), &mut state, &rpc).await;
    app::update(Msg::Enter, &mut state, &rpc).await;

    assert_eq!(node.count("messenger_read"), 1);
    assert_eq!(node.last_params("messenger_read"), json!({"index": 1}));
    assert_eq!(
        state.read_result.as_ref().expect("read result set").plaintext,
        "hello from tui"
    );

    // The plaintext is visible in a real TestBackend render.
    let frame = render(&state);
    assert!(frame.contains("plaintext:"));
    assert!(frame.contains("hello from tui"));
}

#[tokio::test]
async fn read_out_of_range_readable_error() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_read",
        Canned::Error(-32000, "message not found at index 5".to_string()),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Read;
    app::update(Msg::Char('5'), &mut state, &rpc).await;
    app::update(Msg::Enter, &mut state, &rpc).await;

    assert_eq!(node.count("messenger_read"), 1);
    assert!(state.read_result.is_none());
    // Readable pass-through text on the status line and in the render —
    // no panic.
    assert_eq!(state.status_line, "message not found at index 5");
    let frame = render(&state);
    assert!(frame.contains("message not found at index 5"));
}

#[tokio::test]
async fn contacts_add_success_then_already_exists_error() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_contacts_add",
        Canned::Result(contact_json("bob.dark", "bob")),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Contacts;
    state.inputs.contact_address = "bob.dark".to_string();
    state.inputs.contact_name = "bob".to_string();

    app::update(Msg::Enter, &mut state, &rpc).await;

    // Success: one request carrying address + display name; the contact is
    // recorded with the client-side fingerprint (never raw key arrays).
    assert_eq!(node.count("messenger_contacts_add"), 1);
    assert_eq!(
        node.last_params("messenger_contacts_add"),
        json!({"address": "bob.dark", "display_name": "bob"})
    );
    assert_eq!(state.status_line, "contact added");
    assert_eq!(state.contacts.len(), 1);
    assert_eq!(state.contacts[0].dark_address, "bob.dark");
    assert_eq!(
        dto::key_fingerprint(&state.contacts[0].public_signing_key),
        "000102030405060708090a0b0c0d0e0f"
    );

    // The same add again: the node rejects it; exactly one more request,
    // and the rejected add changes nothing.
    node.reply(
        "messenger_contacts_add",
        Canned::Error(-32000, "contact already exists".to_string()),
    );
    state.inputs.contact_address = "bob.dark".to_string();
    app::update(Msg::Enter, &mut state, &rpc).await;

    assert_eq!(node.count("messenger_contacts_add"), 2);
    assert!(state.status_line.contains("contact already exists"));
    assert_eq!(state.contacts.len(), 1, "the rejected add changed nothing");
}

#[tokio::test]
async fn inbox_renders_oldest_first() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_inbox",
        Canned::Result(json!([
            {"id": "m1", "from_address": "alice.dark", "to_address": "self.dark",
             "timestamp": 100, "read": false, "read_at": null},
            {"id": "m2", "from_address": "bob.dark", "to_address": "self.dark",
             "timestamp": 200, "read": false, "read_at": null},
            {"id": "m3", "from_address": "carol.dark", "to_address": "self.dark",
             "timestamp": 300, "read": true, "read_at": 350},
        ])),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Inbox;

    // The 2 s tick polls the inbox exactly once while it is focused.
    app::update(Msg::Tick, &mut state, &rpc).await;

    assert_eq!(node.count("messenger_inbox"), 1);
    // Oldest first: the node's order is preserved, untouched.
    let stamps: Vec<i64> = state.inbox.iter().map(|entry| entry.timestamp).collect();
    assert_eq!(stamps, vec![100, 200, 300]);

    let frame = render(&state);
    let first = frame
        .find("1. alice.dark @ 100")
        .expect("oldest entry rendered");
    let third = frame
        .find("3. carol.dark @ 300")
        .expect("newest entry rendered");
    assert!(first < third, "oldest entry renders above the newest");
    assert!(frame.contains("[unread]"));
    assert!(frame.contains("[read]"));
}

#[tokio::test]
async fn contacts_remove_empties_the_list_and_not_found_is_readable() {
    let node = FakeNode::start().await;
    node.reply(
        "messenger_contacts_list",
        Canned::Result(json!([
            contact_json("bob.dark", "bob"),
            contact_json("carol.dark", "carol"),
        ])),
    );
    // The real node answers a successful remove with {"status": "success"}
    // (rpc_server.rs); a non-null result is what the client accepts.
    node.reply(
        "messenger_contacts_remove",
        Canned::Result(json!({"status": "success"})),
    );

    let rpc = RpcAdapter::new("127.0.0.1", node.port);
    let mut state = AppState::new("127.0.0.1", node.port);
    state.tab = Tab::Contacts;
    app::update(Msg::Refresh, &mut state, &rpc).await;
    assert_eq!(state.contacts.len(), 2);
    assert_eq!(node.count("messenger_contacts_list"), 1);

    // Select the second contact (main.rs's Up/Down binding moves this same
    // field) and press Delete (Msg::RemoveContact): exactly ONE
    // messenger_contacts_remove carrying the selected address — no retry,
    // no duplicate.
    state.contacts_selected = 1;
    app::update(Msg::RemoveContact, &mut state, &rpc).await;

    assert_eq!(
        node.count("messenger_contacts_remove"),
        1,
        "exactly one remove request per Delete press"
    );
    assert_eq!(
        node.last_params("messenger_contacts_remove"),
        json!({"address": "carol.dark"})
    );
    assert_eq!(state.contacts.len(), 1);
    assert_eq!(state.contacts[0].dark_address, "bob.dark");
    assert_eq!(state.contacts_selected, 0, "selection clamped into the list");
    assert!(state.status_line.contains("removed"));

    // The removed contact is gone from a real TestBackend render (the
    // status line still names it, so assert on the rendered list line).
    let frame = render(&state);
    assert!(frame.contains("> bob <bob.dark>"));
    assert!(!frame.contains("carol <carol.dark>"));

    // Remove the last contact: the emptied list is visible in the render.
    app::update(Msg::RemoveContact, &mut state, &rpc).await;
    assert_eq!(node.count("messenger_contacts_remove"), 2);
    assert_eq!(
        node.last_params("messenger_contacts_remove"),
        json!({"address": "bob.dark"})
    );
    assert!(state.contacts.is_empty());
    assert_eq!(state.contacts_selected, 0);
    let frame = render(&state);
    assert!(frame.contains("no contacts yet"));

    // A -32000 "contact not found: ..." reply flows through map_error:
    // readable text in the status line and the frame, no panic, and the
    // contact list is unchanged.
    node.reply(
        "messenger_contacts_list",
        Canned::Result(json!([contact_json("ghost.dark", "ghost")])),
    );
    node.reply(
        "messenger_contacts_remove",
        Canned::Error(-32000, "contact not found: ghost.dark".to_string()),
    );
    app::update(Msg::Refresh, &mut state, &rpc).await;
    state.contacts_selected = 0;
    app::update(Msg::RemoveContact, &mut state, &rpc).await;

    assert_eq!(node.count("messenger_contacts_remove"), 3);
    assert_eq!(state.status_line, "contact not found: ghost.dark");
    assert_eq!(state.contacts.len(), 1, "the failed remove changed nothing");
    let frame = render(&state);
    assert!(frame.contains("contact not found: ghost.dark"));
    assert!(!state.quit);
}