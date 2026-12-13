//! Application state machine and the object-safe RPC seam.
//!
//! [`MessengerRpc`] is the async seam: every method returns a hand-boxed
//! future (`Pin<Box<dyn Future<...> + Send + '_>>`) instead of using
//! `async-trait` (not a dependency here), so the trait stays object-safe.
//! The production adapter [`RpcAdapter`] wraps [`crate::rpc::RpcClient`];
//! tests inject a fake implementing the same trait.
//!
//! [`update`] is the pure-ish state transition: it issues RPCs only as
//! decided here. Rate-limit discipline (60 req/min/IP server-side):
//!
//! - a 2 s [`Msg::Tick`] issues ONE `messenger_inbox` call only while the
//!   inbox tab is focused, zero otherwise;
//! - `r` ([`Msg::Refresh`]) issues exactly one RPC for the focused pane;
//! - every outbound request (tick, manual refresh, action) counts against
//!   a rolling 60 s / 50-request budget (P2-3); once the window is full
//!   the request is refused with a "rate-limit budget reached" note;
//! - `messenger_send` and `messenger_dark_register` are never retried —
//!   the register flow re-reads `messenger_dark_status` once afterwards and
//!   reports THAT (a single-node testnet returns QuorumFailed while the
//!   registration actually persisted; rust-triage §7).

use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;

use crate::dto::{
    self, Contact, DarkCheckResult, DarkStatus, DhtMetrics, IdentityInfo, InboxEntry,
    MessengerStatus, ReadResult, SendResult,
};
use crate::rpc::{RpcClient, RpcError};

/// Boxed future returned by [`MessengerRpc`] methods: the object-safe
/// replacement for `async fn` in a trait (no `async-trait` dependency).
pub type RpcFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RpcError>> + Send + 'a>>;

/// The messenger RPC surface the app drives. Object-safe: every method
/// takes `&self` and returns a boxed future.
pub trait MessengerRpc: Send + Sync {
    /// `messenger_identity` — creates and persists the identity when
    /// `name` is given and none exists yet.
    fn identity(&self, name: Option<String>) -> RpcFuture<'_, IdentityInfo>;
    /// `messenger_status`.
    fn status(&self) -> RpcFuture<'_, MessengerStatus>;
    /// `messenger_send` — never retried (double delivery).
    fn send(&self, address: String, text: String) -> RpcFuture<'_, SendResult>;
    /// `messenger_inbox` (oldest first).
    fn inbox(&self) -> RpcFuture<'_, Vec<InboxEntry>>;
    /// `messenger_read` — `index` is 1-based.
    fn read(&self, index: u64) -> RpcFuture<'_, ReadResult>;
    /// `messenger_contacts_list`.
    fn contacts_list(&self) -> RpcFuture<'_, Vec<Contact>>;
    /// `messenger_contacts_add`.
    fn contacts_add(
        &self,
        address: String,
        display_name: Option<String>,
    ) -> RpcFuture<'_, Contact>;
    /// `messenger_contacts_remove`.
    fn contacts_remove(&self, address: String) -> RpcFuture<'_, ()>;
    /// `messenger_dht_metrics`.
    fn dht_metrics(&self) -> RpcFuture<'_, DhtMetrics>;
    /// `messenger_dark_register` — never retried.
    fn dark_register(&self) -> RpcFuture<'_, DarkStatus>;
    /// `messenger_dark_status` — the source of truth after a register.
    fn dark_status(&self) -> RpcFuture<'_, DarkStatus>;
    /// `messenger_dark_check`.
    fn dark_check(&self, domain: String) -> RpcFuture<'_, DarkCheckResult>;
}

/// Production [`MessengerRpc`]: a thin adapter over [`crate::rpc::RpcClient`].
/// No retry logic anywhere — the client itself never retries.
#[derive(Debug, Clone)]
pub struct RpcAdapter {
    client: RpcClient,
}

impl RpcAdapter {
    /// Adapter for the node's RPC socket at `host`:`port`.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            client: RpcClient::new(host, port),
        }
    }
}

/// Decode a raw JSON result into a DTO; a shape mismatch is reported as an
/// application-style error rather than a panic.
fn decode<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, RpcError> {
    serde_json::from_value(value).map_err(|e| RpcError::App {
        code: -32603,
        message: format!("malformed messenger response: {e}"),
    })
}

impl MessengerRpc for RpcAdapter {
    fn identity(&self, name: Option<String>) -> RpcFuture<'_, IdentityInfo> {
        Box::pin(async move {
            let value = self
                .client
                .call("messenger_identity", dto::identity_params(name.as_deref()))
                .await?;
            decode(value)
        })
    }

    fn status(&self) -> RpcFuture<'_, MessengerStatus> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_status").await?;
            decode(value)
        })
    }

    fn send(&self, address: String, text: String) -> RpcFuture<'_, SendResult> {
        Box::pin(async move {
            let value = self
                .client
                .call("messenger_send", dto::send_params(&address, &text))
                .await?;
            decode(value)
        })
    }

    fn inbox(&self) -> RpcFuture<'_, Vec<InboxEntry>> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_inbox").await?;
            decode(value)
        })
    }

    fn read(&self, index: u64) -> RpcFuture<'_, ReadResult> {
        Box::pin(async move {
            let value = self.client.call("messenger_read", dto::read_params(index)).await?;
            decode(value)
        })
    }

    fn contacts_list(&self) -> RpcFuture<'_, Vec<Contact>> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_contacts_list").await?;
            decode(value)
        })
    }

    fn contacts_add(
        &self,
        address: String,
        display_name: Option<String>,
    ) -> RpcFuture<'_, Contact> {
        Box::pin(async move {
            let value = self
                .client
                .call(
                    "messenger_contacts_add",
                    dto::contacts_add_params(&address, display_name.as_deref()),
                )
                .await?;
            decode(value)
        })
    }

    fn contacts_remove(&self, address: String) -> RpcFuture<'_, ()> {
        Box::pin(async move {
            self.client
                .call(
                    "messenger_contacts_remove",
                    dto::contacts_remove_params(&address),
                )
                .await?;
            Ok(())
        })
    }

    fn dht_metrics(&self) -> RpcFuture<'_, DhtMetrics> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_dht_metrics").await?;
            decode(value)
        })
    }

    fn dark_register(&self) -> RpcFuture<'_, DarkStatus> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_dark_register").await?;
            decode(value)
        })
    }

    fn dark_status(&self) -> RpcFuture<'_, DarkStatus> {
        Box::pin(async move {
            let value = self.client.call_no_args("messenger_dark_status").await?;
            decode(value)
        })
    }

    fn dark_check(&self, domain: String) -> RpcFuture<'_, DarkCheckResult> {
        Box::pin(async move {
            let value = self
                .client
                .call("messenger_dark_check", dto::dark_check_params(&domain))
                .await?;
            decode(value)
        })
    }
}

/// The ten panes, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Identity show/create.
    Identity,
    /// Messenger status (read-only).
    Status,
    /// Contacts list/add.
    Contacts,
    /// Send a message.
    Send,
    /// Inbox (oldest first).
    Inbox,
    /// Read one message by 1-based index.
    Read,
    /// DHT metrics (read-only).
    Dht,
    /// Dark register/status/check.
    Dark,
    /// Exchange — honest stub, no RPC.
    Exchange,
    /// Network/peers — honest stub, no RPC.
    Network,
}

impl Tab {
    /// Tabs in display order.
    pub const ALL: [Tab; 10] = [
        Tab::Identity,
        Tab::Status,
        Tab::Contacts,
        Tab::Send,
        Tab::Inbox,
        Tab::Read,
        Tab::Dht,
        Tab::Dark,
        Tab::Exchange,
        Tab::Network,
    ];

    /// Human-readable name (also the `--dump` argument in stage 5).
    pub fn as_str(self) -> &'static str {
        match self {
            Tab::Identity => "identity",
            Tab::Status => "status",
            Tab::Contacts => "contacts",
            Tab::Send => "send",
            Tab::Inbox => "inbox",
            Tab::Read => "read",
            Tab::Dht => "dht",
            Tab::Dark => "dark",
            Tab::Exchange => "exchange",
            Tab::Network => "network",
        }
    }

    /// The next tab, wrapping around.
    pub fn next(self) -> Tab {
        let idx = Tab::ALL
            .iter()
            .position(|&t| t == self)
            .expect("every Tab variant is in ALL");
        Tab::ALL[(idx + 1) % Tab::ALL.len()]
    }
}

/// Per-tab input lines. `Char` input goes to the focused tab's primary
/// line; secondary fields (send address, contact display name) are set by
/// the stage-4 UI directly.
#[derive(Debug, Default, Clone)]
pub struct TabInputs {
    /// Identity tab: name for a new identity.
    pub identity_name: String,
    /// Send tab: recipient dark address.
    pub send_address: String,
    /// Send tab: message text.
    pub send_text: String,
    /// Read tab: 1-based message index.
    pub read_index: String,
    /// Contacts tab: dark address to add.
    pub contact_address: String,
    /// Contacts tab: optional display name.
    pub contact_name: String,
    /// Dark tab: domain for a dark check (empty = register flow).
    pub dark_domain: String,
}

/// P2-3 client-side rate-limit budget. The server silently drops the
/// socket past 60 requests/min/IP (`core/protocol/src/rpc_server.rs`),
/// so the app keeps a rolling 60 s window of outbound request timestamps
/// and refuses further requests once the window holds 50 — comfortably
/// under the server limit while allowing the 30/min inbox tick plus
/// manual refreshes and actions.
pub const BUDGET_WINDOW: Duration = Duration::from_secs(60);
/// Max outbound requests inside [`BUDGET_WINDOW`].
pub const BUDGET_MAX_REQUESTS: usize = 50;

const BUDGET_WINDOW_MS: u64 = BUDGET_WINDOW.as_millis() as u64;

/// The clock behind the budget window: milliseconds since an arbitrary
/// monotonic epoch. Production reads the system clock; tests inject a
/// fake so the rolling window is deterministic without sleeping.
pub type BudgetClock = Rc<dyn Fn() -> u64>;

/// Production [`BudgetClock`]: ms since the Unix epoch.
fn system_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Full application state.
pub struct AppState {
    /// Focused tab.
    pub tab: Tab,
    /// Per-tab input lines.
    pub inputs: TabInputs,
    /// Persistent status line (rendered on the last row of every pane).
    pub status_line: String,
    /// `?` help overlay toggle.
    pub show_help: bool,
    /// `q` was pressed: the event loop should exit.
    pub quit: bool,
    /// Edit mode (stage 8 / P1-1): `Enter` on a pane with an input
    /// activates it; while set, every printable character — `q`, `?`,
    /// `r` included — goes into the focused field verbatim, `Enter`
    /// submits and returns to view mode, `Esc` cancels.
    pub editing: bool,
    /// The node answered "no messenger identity": prompt to create one.
    /// Set by any RPC error starting with that phrase; never panics.
    pub needs_identity: bool,
    /// Last `messenger_identity` result.
    pub identity: Option<IdentityInfo>,
    /// Last `messenger_status` result.
    pub status: Option<MessengerStatus>,
    /// Last `messenger_inbox` result (oldest first).
    pub inbox: Vec<InboxEntry>,
    /// Last `messenger_contacts_list` result (plus locally added contacts).
    pub contacts: Vec<Contact>,
    /// Selected index into [`contacts`](Self::contacts): on the contacts
    /// tab Up/Down move it and `Delete` removes that contact.
    pub contacts_selected: usize,
    /// Last `messenger_send` result.
    pub send_result: Option<SendResult>,
    /// Last `messenger_read` result.
    pub read_result: Option<ReadResult>,
    /// Last `messenger_dht_metrics` result.
    pub dht: Option<DhtMetrics>,
    /// Last `messenger_dark_status` result.
    pub dark: Option<DarkStatus>,
    /// Last `messenger_dark_check` result.
    pub dark_check: Option<DarkCheckResult>,
    /// RPC target host (used in error text).
    pub rpc_host: String,
    /// RPC target port (used in error text).
    pub rpc_port: u16,
    /// P2-3: rolling 60 s window of outbound request timestamps (ms on
    /// [`BudgetClock`]), oldest first; pruned on every budget check.
    budget_window: Vec<u64>,
    /// P2-3: the clock behind [`budget_window`](Self::budget_window);
    /// production reads the system clock, tests inject a fake.
    budget_clock: BudgetClock,
}

impl AppState {
    /// Fresh state, focused on the identity tab (the cold-start pane).
    pub fn new(rpc_host: impl Into<String>, rpc_port: u16) -> Self {
        Self {
            tab: Tab::Identity,
            inputs: TabInputs::default(),
            status_line: String::new(),
            show_help: false,
            quit: false,
            editing: false,
            needs_identity: false,
            identity: None,
            status: None,
            inbox: Vec::new(),
            contacts: Vec::new(),
            contacts_selected: 0,
            send_result: None,
            read_result: None,
            dht: None,
            dark: None,
            dark_check: None,
            rpc_host: rpc_host.into(),
            rpc_port,
            budget_window: Vec::new(),
            budget_clock: Rc::new(system_clock_ms),
        }
    }

    /// P2-3: may ONE more outbound request go out? Prunes the rolling
    /// window to [`BUDGET_WINDOW`] and records the current clock time
    /// when it returns `true`; returns `false` once the window already
    /// holds [`BUDGET_MAX_REQUESTS`] timestamps.
    fn budget_allow(&mut self) -> bool {
        let now = (self.budget_clock)();
        self.budget_window
            .retain(|&t| now.saturating_sub(t) < BUDGET_WINDOW_MS);
        if self.budget_window.len() >= BUDGET_MAX_REQUESTS {
            return false;
        }
        self.budget_window.push(now);
        true
    }
}

/// Events the event loop (stage 4) feeds to [`update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg {
    /// A 2 s interval tick.
    Tick,
    /// A printable character. In view mode: `?` help, `q` quit, `r`
    /// refresh-when-idle, anything else types into the focused input
    /// line. While [`AppState::editing`]: every character — `q`, `?`,
    /// `r` included — goes into the focused field verbatim.
    Char(char),
    /// `Enter`: activate the focused tab's action; also leaves edit
    /// mode (stage 8).
    Enter,
    /// `Esc`: cancel — clear the focused input line, transient results,
    /// and edit mode.
    Esc,
    /// `r`: manual refresh of the focused pane (exactly one RPC).
    Refresh,
    /// Tab key: move to the next tab.
    NextTab,
    /// `Delete` on the contacts tab: remove the selected contact —
    /// exactly one `messenger_contacts_remove`, never retried.
    RemoveContact,
}

/// Map an [`RpcError`] to readable status-line text (rust-triage §3/§6/§8):
///
/// - `NodeUnreachable` → `"node not listening on <host>:<port>"`
/// - `ClosedWithoutResponse` → `"no response (malformed request or rate limit)"`
/// - messages starting `no messenger identity` → create-identity prompt
/// - `Domain not found` → readable "not registered on the DHT" text
/// - everything else (e.g. `message not found at index N`,
///   `contact not found: x`) passes through — already readable.
pub fn map_error(err: &RpcError, host: &str, port: u16) -> String {
    match err {
        RpcError::NodeUnreachable => format!("node not listening on {host}:{port}"),
        RpcError::ClosedWithoutResponse => {
            "no response (malformed request or rate limit)".to_string()
        }
        RpcError::App { message, .. } => {
            if message.starts_with("no messenger identity") {
                "no messenger identity yet: type a name and press Enter to create one".to_string()
            } else if message.contains("Domain not found") {
                "dark domain not found: the address is not registered on the DHT".to_string()
            } else {
                message.clone()
            }
        }
    }
}

/// Record a failed RPC in the status line; the `no messenger identity`
/// error additionally puts the app in the create-identity prompt state.
fn fail(state: &mut AppState, err: &RpcError) {
    if let RpcError::App { message, .. } = err {
        if message.starts_with("no messenger identity") {
            state.needs_identity = true;
        }
    }
    state.status_line = map_error(err, &state.rpc_host, state.rpc_port);
}

/// P2-3 gate: record ONE outbound request in the rolling budget window.
/// Returns `false` — having written the refusal note — once the window
/// already holds [`BUDGET_MAX_REQUESTS`] requests; the caller must then
/// skip the request entirely (the client can never trip the server's
/// silent drop at 60/min/IP).
fn budget_gate(state: &mut AppState) -> bool {
    if state.budget_allow() {
        return true;
    }
    state.status_line = "rate-limit budget reached".to_string();
    false
}

/// The focused tab's primary input line, if it has one.
fn active_input_mut(state: &mut AppState) -> Option<&mut String> {
    match state.tab {
        Tab::Identity => Some(&mut state.inputs.identity_name),
        Tab::Send => Some(&mut state.inputs.send_address),
        Tab::Contacts => Some(&mut state.inputs.contact_address),
        Tab::Read => Some(&mut state.inputs.read_index),
        Tab::Dark => Some(&mut state.inputs.dark_domain),
        Tab::Status | Tab::Inbox | Tab::Dht | Tab::Exchange | Tab::Network => None,
    }
}

/// Whether the pane has a text input that `Enter` can activate for
/// editing (stage 8): `Enter` in view mode on such a pane enters edit
/// mode; on the input-less panes it runs the action directly. Mirrors
/// [`active_input_mut`].
pub fn pane_has_input(tab: Tab) -> bool {
    matches!(
        tab,
        Tab::Identity | Tab::Send | Tab::Contacts | Tab::Read | Tab::Dark
    )
}

/// One `messenger_inbox` call — the only RPC the 2 s tick is allowed to
/// issue, and only while the inbox tab is focused.
async fn poll_inbox(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.inbox().await {
        Ok(entries) => {
            // P2-9: a successful poll no longer rewrites the status
            // line, so action messages survive while the inbox tab is
            // focused; errors still land there via `fail`.
            state.inbox = entries;
        }
        Err(e) => fail(state, &e),
    }
}

async fn refresh_identity(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.identity(None).await {
        Ok(info) => {
            state.needs_identity = false;
            state.status_line = format!("identity: {}", info.dark_address);
            state.identity = Some(info);
        }
        Err(e) => fail(state, &e),
    }
}

async fn create_identity(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let name = state.inputs.identity_name.trim().to_string();
    if name.is_empty() {
        state.status_line = "type an identity name, then press Enter".to_string();
        return;
    }
    if !budget_gate(state) {
        return;
    }
    match rpc.identity(Some(name)).await {
        Ok(info) => {
            state.needs_identity = false;
            state.status_line = format!("identity ready: {}", info.dark_address);
            state.inputs.identity_name.clear();
            state.identity = Some(info);
        }
        Err(e) => fail(state, &e),
    }
}

async fn refresh_status(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.status().await {
        Ok(status) => {
            state.status_line = format!(
                "status: {} peer(s), {} circuit(s)",
                status.connected_peers.len(),
                status.circuit_count
            );
            state.status = Some(status);
        }
        Err(e) => fail(state, &e),
    }
}

async fn refresh_contacts(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.contacts_list().await {
        Ok(contacts) => {
            state.status_line = format!("contacts: {}", contacts.len());
            state.contacts = contacts;
        }
        Err(e) => fail(state, &e),
    }
}

async fn do_contacts_add(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let address = state.inputs.contact_address.trim().to_string();
    if address.is_empty() {
        state.status_line = "contacts add needs an address".to_string();
        return;
    }
    let display_name = {
        let name = state.inputs.contact_name.trim();
        (!name.is_empty()).then(|| name.to_string())
    };
    if !budget_gate(state) {
        return;
    }
    match rpc.contacts_add(address, display_name).await {
        Ok(contact) => {
            state
                .contacts
                .retain(|c| c.dark_address != contact.dark_address);
            state.contacts.push(contact);
            state.status_line = "contact added".to_string();
            state.inputs.contact_address.clear();
            state.inputs.contact_name.clear();
        }
        Err(e) => fail(state, &e),
    }
}

/// `Delete` on the contacts tab (P0-1): remove the SELECTED contact.
/// Exactly one `messenger_contacts_remove` — never retried (write RPC,
/// scope decision 4). On success the contact leaves `state.contacts` and
/// the selection is clamped into the shrunken list; a `-32000 "contact
/// not found: ..."` reply flows through [`map_error`] via [`fail`].
async fn do_contacts_remove(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let Some(contact) = state.contacts.get(state.contacts_selected) else {
        state.status_line = "contacts remove: select a contact first (Up/Down)".to_string();
        return;
    };
    let address = contact.dark_address.clone();
    if !budget_gate(state) {
        return;
    }
    match rpc.contacts_remove(address.clone()).await {
        Ok(()) => {
            state.contacts.retain(|c| c.dark_address != address);
            if state.contacts.is_empty() {
                state.contacts_selected = 0;
            } else if state.contacts_selected >= state.contacts.len() {
                state.contacts_selected = state.contacts.len() - 1;
            }
            state.status_line = format!("contact removed: {address}");
        }
        Err(e) => fail(state, &e),
    }
}

/// Send exactly once — `messenger_send` is never retried (double delivery).
async fn do_send(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let address = state.inputs.send_address.trim().to_string();
    let text = state.inputs.send_text.trim().to_string();
    if address.is_empty() || text.is_empty() {
        state.status_line = "send needs both an address and a text".to_string();
        return;
    }
    if !budget_gate(state) {
        return;
    }
    match rpc.send(address, text).await {
        Ok(result) => {
            state.status_line = format!("sent: {} ({} hop(s))", result.message_id, result.circuit_hops.len());
            state.send_result = Some(result);
        }
        Err(e) => fail(state, &e),
    }
}

async fn do_read(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let raw = state.inputs.read_index.trim().to_string();
    if raw.is_empty() {
        state.status_line = "read needs a 1-based index".to_string();
        return;
    }
    match raw.parse::<u64>() {
        Err(_) => state.status_line = "index must be a positive integer (1-based)".to_string(),
        Ok(index) => {
            if !budget_gate(state) {
                return;
            }
            match rpc.read(index).await {
                Ok(result) => {
                    state.status_line =
                        format!("read: {} from {}", result.id, result.from_address);
                    state.read_result = Some(result);
                }
                Err(e) => fail(state, &e),
            }
        }
    }
}

async fn refresh_dht(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.dht_metrics().await {
        Ok(metrics) => {
            state.status_line = format!("dht: {} domain(s) registered", metrics.domains_registered);
            state.dht = Some(metrics);
        }
        Err(e) => fail(state, &e),
    }
}

async fn refresh_dark(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    match rpc.dark_status().await {
        Ok(status) => {
            state.status_line = if status.registered {
                format!("dark: {} registered", status.domain)
            } else {
                format!("dark: {} not registered", status.domain)
            };
            state.dark = Some(status);
        }
        Err(e) => fail(state, &e),
    }
}

/// The register flow: call `messenger_dark_register` exactly ONCE, then
/// ALWAYS re-read `messenger_dark_status` and report that. On a single-node
/// testnet the register call returns QuorumFailed while the registration
/// actually persisted, so the re-read is the source of truth.
async fn register_dark(state: &mut AppState, rpc: &dyn MessengerRpc) {
    if !budget_gate(state) {
        return;
    }
    let register_err = rpc.dark_register().await.err();
    // The status re-read is an outbound request too: gate it separately.
    if !budget_gate(state) {
        return;
    }
    match rpc.dark_status().await {
        Ok(status) => {
            let registered = status.registered;
            let domain = status.domain.clone();
            state.dark = Some(status);
            state.status_line = if registered {
                if register_err.is_some() {
                    format!(
                        "registered: {domain} (the register call reported an error, \
                         but the re-read status says registered)"
                    )
                } else {
                    format!("registered: {domain}")
                }
            } else if let Some(err) = register_err {
                format!(
                    "not registered: {}",
                    map_error(&err, &state.rpc_host, state.rpc_port)
                )
            } else {
                "not registered".to_string()
            };
        }
        Err(e) => fail(state, &e),
    }
}

async fn do_dark_check(state: &mut AppState, rpc: &dyn MessengerRpc) {
    let domain = state.inputs.dark_domain.trim().to_string();
    if !budget_gate(state) {
        return;
    }
    match rpc.dark_check(domain).await {
        Ok(result) => {
            state.status_line = if result.found {
                format!("dark check: {} found", result.domain)
            } else {
                format!("dark check: {} not found", result.domain)
            };
            state.dark_check = Some(result);
        }
        Err(e) => fail(state, &e),
    }
}

/// `Enter`: activate the focused tab's action.
async fn activate(state: &mut AppState, rpc: &dyn MessengerRpc) {
    match state.tab {
        Tab::Identity => {
            if state.needs_identity || !state.inputs.identity_name.trim().is_empty() {
                create_identity(state, rpc).await;
            } else {
                refresh_identity(state, rpc).await;
            }
        }
        Tab::Status => refresh_status(state, rpc).await,
        Tab::Contacts => do_contacts_add(state, rpc).await,
        Tab::Send => do_send(state, rpc).await,
        Tab::Inbox => poll_inbox(state, rpc).await,
        Tab::Read => do_read(state, rpc).await,
        Tab::Dht => refresh_dht(state, rpc).await,
        Tab::Dark => {
            if state.inputs.dark_domain.trim().is_empty() {
                register_dark(state, rpc).await;
            } else {
                do_dark_check(state, rpc).await;
            }
        }
        Tab::Exchange | Tab::Network => {
            // Honest stubs: no real data source exists on this RPC server.
            state.status_line = "stub: no real data source".to_string();
        }
    }
}

/// `r` / [`Msg::Refresh`]: manual refresh of the focused pane — exactly one
/// RPC where the pane has a real data source.
async fn refresh_pane(state: &mut AppState, rpc: &dyn MessengerRpc) {
    match state.tab {
        Tab::Identity => refresh_identity(state, rpc).await,
        Tab::Status => refresh_status(state, rpc).await,
        Tab::Contacts => refresh_contacts(state, rpc).await,
        Tab::Send => state.status_line = "send: type an address and text, press Enter".to_string(),
        Tab::Inbox => poll_inbox(state, rpc).await,
        Tab::Read => state.status_line = "read: type a 1-based index, press Enter".to_string(),
        Tab::Dht => refresh_dht(state, rpc).await,
        Tab::Dark => refresh_dark(state, rpc).await,
        Tab::Exchange | Tab::Network => {
            state.status_line = "stub: no real data source".to_string();
        }
    }
}

/// The pure-ish state transition. Issues RPCs only as decided here: a tick
/// polls the inbox only when it is focused; a refresh issues one RPC; the
/// register flow issues register + status re-read, each exactly once.
pub async fn update(msg: Msg, state: &mut AppState, rpc: &dyn MessengerRpc) {
    match msg {
        Msg::Tick => {
            // Rate-limit discipline: zero RPCs unless the inbox tab is
            // focused, then exactly one messenger_inbox call.
            if state.tab == Tab::Inbox {
                poll_inbox(state, rpc).await;
            }
        }
        Msg::Refresh => refresh_pane(state, rpc).await,
        Msg::NextTab => {
            state.tab = state.tab.next();
            // Switching tabs always leaves edit mode (stage 8).
            state.editing = false;
            state.status_line.clear();
        }
        Msg::RemoveContact => {
            // `Delete` on the contacts tab (P0-1): the list selection
            // moves with Up/Down; the removal itself is exactly one
            // `messenger_contacts_remove` call, never retried.
            if state.tab == Tab::Contacts {
                do_contacts_remove(state, rpc).await;
            }
        }
        Msg::Enter => {
            // Submitting the focused pane's action always returns to
            // view mode (stage 8).
            activate(state, rpc).await;
            state.editing = false;
        }
        Msg::Esc => {
            if let Some(line) = active_input_mut(state) {
                line.clear();
            }
            state.send_result = None;
            state.read_result = None;
            state.dark_check = None;
            state.editing = false;
            state.status_line.clear();
        }
        Msg::Char(c) => {
            if state.editing {
                // Edit mode (stage 8 / P1-1): every printable character —
                // `q`, `?`, `r` included — goes into the focused field
                // verbatim; no global key acts while a field is edited.
                if let Some(line) = active_input_mut(state) {
                    line.push(c);
                }
            } else {
                match c {
                    'q' => state.quit = true,
                    '?' => state.show_help = !state.show_help,
                    // 'r' refreshes while the focused pane's input is
                    // idle, so the letter can still be typed into
                    // messages/names/domains.
                    'r' => {
                        let idle = match state.tab {
                            Tab::Identity => state.inputs.identity_name.is_empty(),
                            Tab::Send => {
                                state.inputs.send_address.is_empty()
                                    && state.inputs.send_text.is_empty()
                            }
                            Tab::Contacts => state.inputs.contact_address.is_empty(),
                            Tab::Read => state.inputs.read_index.is_empty(),
                            Tab::Dark => state.inputs.dark_domain.is_empty(),
                            Tab::Status | Tab::Inbox | Tab::Dht | Tab::Exchange | Tab::Network => {
                                true
                            }
                        };
                        if idle {
                            refresh_pane(state, rpc).await;
                        } else if let Some(line) = active_input_mut(state) {
                            line.push('r');
                        }
                    }
                    _ => {
                        if let Some(line) = active_input_mut(state) {
                            line.push(c);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::{IdentityInfo, NetworkAddress};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Fake [`MessengerRpc`]: per-method scripted outcomes (default: the
    /// node refuses every call) plus per-method call counters. No node, no
    /// ports, no TTY.
    struct FakeRpc {
        calls: Mutex<BTreeMap<String, usize>>,
        identity: Mutex<Result<IdentityInfo, RpcError>>,
        status: Mutex<Result<MessengerStatus, RpcError>>,
        send: Mutex<Result<SendResult, RpcError>>,
        inbox: Mutex<Result<Vec<InboxEntry>, RpcError>>,
        read: Mutex<Result<ReadResult, RpcError>>,
        contacts_list: Mutex<Result<Vec<Contact>, RpcError>>,
        contacts_add: Mutex<Result<Contact, RpcError>>,
        contacts_remove: Mutex<Result<(), RpcError>>,
        dht_metrics: Mutex<Result<DhtMetrics, RpcError>>,
        dark_register: Mutex<Result<DarkStatus, RpcError>>,
        dark_status: Mutex<Result<DarkStatus, RpcError>>,
        dark_check: Mutex<Result<DarkCheckResult, RpcError>>,
    }

    impl FakeRpc {
        fn new() -> Self {
            // Default: every call fails as if the node were unreachable.
            macro_rules! refuse {
                () => {
                    Mutex::new(Err(RpcError::NodeUnreachable))
                };
            }
            Self {
                calls: Mutex::new(BTreeMap::new()),
                identity: refuse!(),
                status: refuse!(),
                send: refuse!(),
                inbox: refuse!(),
                read: refuse!(),
                contacts_list: refuse!(),
                contacts_add: refuse!(),
                contacts_remove: refuse!(),
                dht_metrics: refuse!(),
                dark_register: refuse!(),
                dark_status: refuse!(),
                dark_check: refuse!(),
            }
        }

        fn bump(&self, method: &str) {
            *self
                .calls
                .lock()
                .expect("fake not poisoned")
                .entry(method.to_string())
                .or_insert(0) += 1;
        }

        fn count(&self, method: &str) -> usize {
            *self
                .calls
                .lock()
                .expect("fake not poisoned")
                .get(method)
                .unwrap_or(&0)
        }

        fn total_calls(&self) -> usize {
            self.calls.lock().expect("fake not poisoned").values().sum()
        }
    }

    impl MessengerRpc for FakeRpc {
        fn identity(&self, name: Option<String>) -> RpcFuture<'_, IdentityInfo> {
            Box::pin(async move {
                self.bump("messenger_identity");
                let _ = name;
                self.identity.lock().expect("fake not poisoned").clone()
            })
        }

        fn status(&self) -> RpcFuture<'_, MessengerStatus> {
            Box::pin(async move {
                self.bump("messenger_status");
                self.status.lock().expect("fake not poisoned").clone()
            })
        }

        fn send(&self, address: String, text: String) -> RpcFuture<'_, SendResult> {
            Box::pin(async move {
                self.bump("messenger_send");
                let _ = (address, text);
                self.send.lock().expect("fake not poisoned").clone()
            })
        }

        fn inbox(&self) -> RpcFuture<'_, Vec<InboxEntry>> {
            Box::pin(async move {
                self.bump("messenger_inbox");
                self.inbox.lock().expect("fake not poisoned").clone()
            })
        }

        fn read(&self, index: u64) -> RpcFuture<'_, ReadResult> {
            Box::pin(async move {
                self.bump("messenger_read");
                let _ = index;
                self.read.lock().expect("fake not poisoned").clone()
            })
        }

        fn contacts_list(&self) -> RpcFuture<'_, Vec<Contact>> {
            Box::pin(async move {
                self.bump("messenger_contacts_list");
                self.contacts_list.lock().expect("fake not poisoned").clone()
            })
        }

        fn contacts_add(
            &self,
            address: String,
            display_name: Option<String>,
        ) -> RpcFuture<'_, Contact> {
            Box::pin(async move {
                self.bump("messenger_contacts_add");
                let _ = (address, display_name);
                self.contacts_add.lock().expect("fake not poisoned").clone()
            })
        }

        fn contacts_remove(&self, address: String) -> RpcFuture<'_, ()> {
            Box::pin(async move {
                self.bump("messenger_contacts_remove");
                let _ = address;
                self.contacts_remove.lock().expect("fake not poisoned").clone()
            })
        }

        fn dht_metrics(&self) -> RpcFuture<'_, DhtMetrics> {
            Box::pin(async move {
                self.bump("messenger_dht_metrics");
                self.dht_metrics.lock().expect("fake not poisoned").clone()
            })
        }

        fn dark_register(&self) -> RpcFuture<'_, DarkStatus> {
            Box::pin(async move {
                self.bump("messenger_dark_register");
                self.dark_register.lock().expect("fake not poisoned").clone()
            })
        }

        fn dark_status(&self) -> RpcFuture<'_, DarkStatus> {
            Box::pin(async move {
                self.bump("messenger_dark_status");
                self.dark_status.lock().expect("fake not poisoned").clone()
            })
        }

        fn dark_check(&self, domain: String) -> RpcFuture<'_, DarkCheckResult> {
            Box::pin(async move {
                self.bump("messenger_dark_check");
                let _ = domain;
                self.dark_check.lock().expect("fake not poisoned").clone()
            })
        }
    }

    fn app_error(message: &str) -> RpcError {
        RpcError::App {
            code: -32000,
            message: message.to_string(),
        }
    }

    fn sample_identity() -> IdentityInfo {
        IdentityInfo {
            dark_address: "alice.dark".to_string(),
            app_peer_id: "12D3KooWfake".to_string(),
            signing_key_fingerprint: "396fa40f3546b4c1b717ebf65c7ba6f".to_string(),
            kem_key_length: 1184,
            node_role: "client".to_string(),
        }
    }

    fn sample_dark(registered: bool) -> DarkStatus {
        DarkStatus {
            domain: "test.dark".to_string(),
            registered,
            expires_at: Some(1797234506),
            addresses: vec![NetworkAddress {
                ip: "127.0.0.1".to_string(),
                port: 18110,
            }],
            already: false,
        }
    }

    #[tokio::test]
    async fn cold_start_no_identity_prompts_create() {
        let rpc = FakeRpc::new();
        *rpc.identity.lock().expect("fake not poisoned") = Err(app_error(
            "no messenger identity: create one with `qudag messenger identity --name <name>`",
        ));

        let mut state = AppState::new("127.0.0.1", 19090);
        // Cold start: refreshing the identity pane hits the -32000 error.
        update(Msg::Refresh, &mut state, &rpc).await;
        assert!(state.needs_identity, "must prompt to create an identity");
        assert!(state.status_line.contains("no messenger identity"));
        assert!(state.identity.is_none());
        assert!(!state.quit, "a cold start must never quit or panic");

        // Typing a name and pressing Enter creates it.
        for c in "alice".chars() {
            update(Msg::Char(c), &mut state, &rpc).await;
        }
        assert_eq!(state.inputs.identity_name, "alice");
        *rpc.identity.lock().expect("fake not poisoned") = Ok(sample_identity());
        update(Msg::Enter, &mut state, &rpc).await;
        assert!(!state.needs_identity);
        assert_eq!(
            state.identity.as_ref().expect("identity set").dark_address,
            "alice.dark"
        );
        assert_eq!(rpc.count("messenger_identity"), 2);
    }

    #[tokio::test]
    async fn connect_refused_shows_not_listening() {
        // Every fake call refuses (the default).
        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19099);

        state.tab = Tab::Status;
        update(Msg::Refresh, &mut state, &rpc).await;
        assert_eq!(state.status_line, "node not listening on 127.0.0.1:19099");

        // The identity pane (cold start) also maps to a readable status.
        state.tab = Tab::Identity;
        update(Msg::Refresh, &mut state, &rpc).await;
        assert!(state.status_line.contains("node not listening"));
        assert!(!state.needs_identity, "refusal is not a no-identity error");
        assert!(!state.quit);
    }

    #[tokio::test]
    async fn poll_gating_inbox_only() {
        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19090);

        // Ticks on every non-inbox tab issue zero RPCs.
        for &tab in Tab::ALL.iter() {
            if tab == Tab::Inbox {
                continue;
            }
            state.tab = tab;
            update(Msg::Tick, &mut state, &rpc).await;
        }
        assert_eq!(rpc.total_calls(), 0, "ticks must not poll off-inbox");

        // Focusing the inbox: exactly one messenger_inbox per tick.
        state.tab = Tab::Inbox;
        update(Msg::Tick, &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_inbox"), 1);
        update(Msg::Tick, &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_inbox"), 2);

        // Away again: no more polling.
        state.tab = Tab::Status;
        update(Msg::Tick, &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_inbox"), 2);
        assert_eq!(rpc.total_calls(), 2);
    }

    #[tokio::test]
    async fn send_and_register_never_retry() {
        let rpc = FakeRpc::new();
        *rpc.send.lock().expect("fake not poisoned") =
            Err(app_error("dark domain error: Domain not found"));
        *rpc.dark_register.lock().expect("fake not poisoned") = Err(app_error(
            "dark domain error: DHT operation failed: DHT put failed: \
             QuorumFailed { key: Key(b\"x\"), success: [], quorum: 2 }",
        ));

        let mut state = AppState::new("127.0.0.1", 19090);

        // A failing send issues exactly one request — no retry.
        state.tab = Tab::Send;
        state.inputs.send_address = "bob.dark".to_string();
        state.inputs.send_text = "hello".to_string();
        update(Msg::Enter, &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_send"), 1);
        assert!(state.status_line.contains("not found"));

        // A QuorumFailed register issues exactly one register call, plus
        // the mandated single status re-read — never a register retry.
        state.tab = Tab::Dark;
        update(Msg::Enter, &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_dark_register"), 1);
        assert_eq!(rpc.count("messenger_dark_status"), 1);
        assert_eq!(rpc.count("messenger_send"), 1);
    }

    #[tokio::test]
    async fn dark_register_reports_status_truth() {
        let rpc = FakeRpc::new();
        *rpc.dark_register.lock().expect("fake not poisoned") = Err(app_error(
            "dark domain error: DHT operation failed: DHT put failed: \
             QuorumFailed { key: Key(b\"x\"), success: [], quorum: 2 }",
        ));
        *rpc.dark_status.lock().expect("fake not poisoned") = Ok(sample_dark(true));

        let mut state = AppState::new("127.0.0.1", 19090);
        state.tab = Tab::Dark;
        update(Msg::Enter, &mut state, &rpc).await;

        // The re-read is the source of truth: registered => success note,
        // even though register returned QuorumFailed.
        assert!(state.dark.as_ref().expect("status re-read").registered);
        assert!(state.status_line.contains("registered"));
        assert!(state.status_line.contains("test.dark"));
        assert_eq!(rpc.count("messenger_dark_register"), 1);
        assert_eq!(rpc.count("messenger_dark_status"), 1);
    }

    #[tokio::test]
    async fn error_mapping_covers_the_known_strings() {
        let err = RpcError::NodeUnreachable;
        assert_eq!(map_error(&err, "127.0.0.1", 19090), "node not listening on 127.0.0.1:19090");
        let err = RpcError::ClosedWithoutResponse;
        assert_eq!(
            map_error(&err, "127.0.0.1", 19090),
            "no response (malformed request or rate limit)"
        );
        let err = app_error("message not found at index 5");
        assert_eq!(map_error(&err, "h", 1), "message not found at index 5");
        let err = app_error("contact not found: nosuch.dark");
        assert_eq!(map_error(&err, "h", 1), "contact not found: nosuch.dark");
        let err = app_error("dark domain error: Domain not found");
        assert!(map_error(&err, "h", 1).contains("not registered on the DHT"));
        let err = app_error("no messenger identity: create one with ...");
        assert!(map_error(&err, "h", 1).contains("press Enter to create"));
    }

    #[tokio::test]
    async fn keys_and_tabs_behave() {
        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19090);

        // View mode: '?' toggles help, 'q' quits (stage-4 globals).
        update(Msg::Char('?'), &mut state, &rpc).await;
        assert!(state.show_help);
        update(Msg::Char('?'), &mut state, &rpc).await;
        assert!(!state.show_help);
        update(Msg::Char('q'), &mut state, &rpc).await;
        assert!(state.quit);

        // Tab cycles through all ten panes in order; switching tabs
        // always leaves edit mode (stage 8).
        state.quit = false;
        state.editing = true;
        let mut seen = Vec::new();
        for _ in 0..10 {
            seen.push(state.tab);
            update(Msg::NextTab, &mut state, &rpc).await;
        }
        assert_eq!(seen, Tab::ALL.to_vec());
        assert!(!state.editing, "switching tabs leaves edit mode");

        // 'r' refreshes the identity pane with exactly one RPC when idle.
        state.tab = Tab::Identity;
        update(Msg::Char('r'), &mut state, &rpc).await;
        assert_eq!(rpc.count("messenger_identity"), 1);

        // Esc clears the focused input line and transient results, and
        // exits edit mode.
        state.tab = Tab::Read;
        state.editing = true;
        state.inputs.read_index = "3".to_string();
        state.read_result = Some(ReadResult {
            id: "m1".to_string(),
            from_address: "alice.dark".to_string(),
            timestamp: 1,
            plaintext: "hi".to_string(),
        });
        update(Msg::Esc, &mut state, &rpc).await;
        assert!(state.inputs.read_index.is_empty());
        assert!(state.read_result.is_none());
        assert!(!state.editing, "Esc cancels edit mode");
    }

    #[tokio::test]
    async fn edit_mode_keys_go_to_field() {
        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19090);

        // P1-1: while editing, `q`/`?`/`r` are ordinary characters.
        // "quad.dark" starts with a 'q' — typing it must not quit the
        // app, and no RPC may be issued.
        state.tab = Tab::Contacts;
        state.editing = true;
        for c in "quad.dark".chars() {
            update(Msg::Char(c), &mut state, &rpc).await;
        }
        assert_eq!(state.inputs.contact_address, "quad.dark");
        assert!(!state.quit, "'q' must not quit while editing");
        assert!(!state.show_help, "'?' must not open help while editing");
        assert_eq!(rpc.total_calls(), 0, "typing must issue no RPC");

        // "relay.dark" starts with an 'r' — the first character must
        // survive into the field instead of triggering a refresh.
        state.tab = Tab::Send;
        state.editing = true;
        for c in "relay.dark".chars() {
            update(Msg::Char(c), &mut state, &rpc).await;
        }
        assert_eq!(state.inputs.send_address, "relay.dark");
        assert!(!state.quit);
        assert!(!state.show_help);
        assert_eq!(rpc.total_calls(), 0, "an 'r'-initial value must not refresh");

        // '?' also lands in the field verbatim.
        state.tab = Tab::Read;
        state.editing = true;
        update(Msg::Char('?'), &mut state, &rpc).await;
        assert_eq!(state.inputs.read_index, "?");
        assert!(!state.show_help);
        assert_eq!(rpc.total_calls(), 0);

        // Enter in edit mode submits the pane's action and returns to
        // view mode — exactly one send, never retried.
        state.tab = Tab::Send;
        state.editing = true;
        state.inputs.send_text = "hello".to_string();
        *rpc.send.lock().expect("fake not poisoned") = Ok(SendResult {
            message_id: "m1".to_string(),
            circuit_hops: vec!["hop1".to_string()],
        });
        update(Msg::Enter, &mut state, &rpc).await;
        assert!(!state.editing, "Enter submits and returns to view mode");
        assert_eq!(rpc.count("messenger_send"), 1);
    }

    #[tokio::test]
    async fn view_mode_globals_still_work() {
        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19090);

        // View mode (editing = false): the stage-4 globals keep their
        // meanings — scope decision 7 preserved.
        update(Msg::Char('?'), &mut state, &rpc).await;
        assert!(state.show_help);
        update(Msg::Char('?'), &mut state, &rpc).await;
        assert!(!state.show_help);

        update(Msg::Char('r'), &mut state, &rpc).await;
        assert_eq!(
            rpc.count("messenger_identity"),
            1,
            "'r' refreshes the focused pane"
        );

        update(Msg::Char('q'), &mut state, &rpc).await;
        assert!(state.quit, "'q' quits in view mode");
    }

    #[tokio::test]
    async fn manual_refresh_respects_budget() {
        use std::cell::Cell;

        // P2-3: a deterministic clock — the test advances it explicitly,
        // no sleeping. The budget window reads [`BudgetClock`] in ms.
        let now = Rc::new(Cell::new(0u64));
        let clock: BudgetClock = {
            let now = Rc::clone(&now);
            Rc::new(move || now.get())
        };

        let rpc = FakeRpc::new();
        let mut state = AppState::new("127.0.0.1", 19090);
        state.budget_clock = clock;
        state.tab = Tab::Identity;

        // The first 50 manual refreshes each issue exactly one RPC.
        for expected in 1..=BUDGET_MAX_REQUESTS {
            update(Msg::Refresh, &mut state, &rpc).await;
            assert_eq!(
                rpc.count("messenger_identity"),
                expected,
                "refresh {expected} must reach the node"
            );
        }

        // The 51st is refused with the budget note — zero new RPCs.
        update(Msg::Refresh, &mut state, &rpc).await;
        assert_eq!(
            rpc.count("messenger_identity"),
            BUDGET_MAX_REQUESTS,
            "the budget must refuse the 51st request"
        );
        assert!(state.status_line.contains("rate-limit budget reached"));

        // Advance the fake clock past the 60 s window: the timestamps
        // fall out of the rolling window and requests flow again.
        now.set(BUDGET_WINDOW_MS + 1);
        update(Msg::Refresh, &mut state, &rpc).await;
        assert_eq!(
            rpc.count("messenger_identity"),
            BUDGET_MAX_REQUESTS + 1,
            "a cleared window must let requests through again"
        );
        assert!(
            !state.status_line.contains("rate-limit budget reached"),
            "the refusal note must be replaced once the window clears"
        );
    }
}