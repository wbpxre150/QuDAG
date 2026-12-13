//! Headless one-frame rendering for `--dump <tab>` (stage 5).
//!
//! The dump path builds an [`AppState`] focused on the requested tab,
//! loads ONLY that tab — exactly one RPC via [`app::update`] with
//! [`Msg::Refresh`], tolerant of errors: no panic, no poller, no second
//! request — then renders one frame through the very same [`ui::draw`]
//! the interactive loop uses, into a ratatui `TestBackend` (100x30). The
//! buffer becomes plain-text rows with trailing spaces trimmed.
//!
//! It works with no TTY and with no node: a refused connection lands in
//! the persistent status line ("node not listening on ...") and the frame
//! is still printed. Stub panes (send/read inputs, exchange, network)
//! issue no RPC at all, respecting the node's 60 req/min/IP limit.

use ratatui::{backend::TestBackend, Terminal};

use crate::app::{self, AppState, MessengerRpc, Msg, Tab};
use crate::ui;

/// Frame width of a dump (the plan fixes 100x30).
pub const WIDTH: u16 = 100;
/// Frame height of a dump.
pub const HEIGHT: u16 = 30;

/// Render one headless frame for `tab` against `rpc`.
///
/// Builds the state focused on `tab`, issues AT MOST ONE RPC (the focused
/// pane's load via [`Msg::Refresh`]; stub panes issue none), renders one
/// 100x30 frame via [`ui::draw`], and returns plain-text rows with
/// trailing spaces trimmed. Errors never panic and never propagate: they
/// are recorded in the status line by [`app::update`].
pub async fn render(rpc: &dyn MessengerRpc, tab: Tab, host: &str, port: u16) -> String {
    let mut state = AppState::new(host, port);
    state.tab = tab;
    // Exactly one RPC for the focused pane (zero on stub panes); every
    // failure maps to the persistent status line instead of escaping.
    app::update(Msg::Refresh, &mut state, rpc).await;

    let mut terminal =
        Terminal::new(TestBackend::new(WIDTH, HEIGHT)).expect("TestBackend never fails");
    terminal
        .draw(|frame| ui::draw(&state, frame))
        .expect("TestBackend draw never fails");
    let buffer = terminal.backend().buffer();
    buffer
        .content()
        .chunks(WIDTH as usize)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{MessengerRpc, RpcAdapter, RpcFuture};
    use crate::dto::{
        Contact, DarkCheckResult, DarkStatus, DhtMetrics, IdentityInfo, InboxEntry,
        MessengerStatus, ReadResult, SendResult,
    };
    use crate::rpc::RpcError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fake [`MessengerRpc`]: refuses every call like a node that is not
    /// listening, and counts calls so the dump path's "at most one RPC"
    /// rule is asserted, not assumed.
    struct RefuseRpc {
        calls: AtomicUsize,
    }

    impl RefuseRpc {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl MessengerRpc for RefuseRpc {
        fn identity(&self, _name: Option<String>) -> RpcFuture<'_, IdentityInfo> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn status(&self) -> RpcFuture<'_, MessengerStatus> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn send(&self, _address: String, _text: String) -> RpcFuture<'_, SendResult> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn inbox(&self) -> RpcFuture<'_, Vec<InboxEntry>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn read(&self, _index: u64) -> RpcFuture<'_, ReadResult> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn contacts_list(&self) -> RpcFuture<'_, Vec<Contact>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn contacts_add(
            &self,
            _address: String,
            _display_name: Option<String>,
        ) -> RpcFuture<'_, Contact> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn contacts_remove(&self, _address: String) -> RpcFuture<'_, ()> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn dht_metrics(&self) -> RpcFuture<'_, DhtMetrics> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn dark_register(&self) -> RpcFuture<'_, DarkStatus> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn dark_status(&self) -> RpcFuture<'_, DarkStatus> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }

        fn dark_check(&self, _domain: String) -> RpcFuture<'_, DarkCheckResult> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(RpcError::NodeUnreachable)
            })
        }
    }

    /// The RPCs each pane's `Msg::Refresh` load may issue: exactly one for
    /// the real panes, none for the input-only and stub panes.
    const EXPECTED_REFRESH_CALLS: &[(Tab, usize)] = &[
        (Tab::Identity, 1),
        (Tab::Status, 1),
        (Tab::Contacts, 1),
        (Tab::Send, 0),
        (Tab::Inbox, 1),
        (Tab::Read, 0),
        (Tab::Dht, 1),
        (Tab::Dark, 1),
        (Tab::Exchange, 0),
        (Tab::Network, 0),
    ];

    #[tokio::test]
    async fn dump_renders_non_empty_text_for_every_tab() {
        for &(tab, expected_calls) in EXPECTED_REFRESH_CALLS {
            let rpc = RefuseRpc::new();
            let text = render(&rpc, tab, "127.0.0.1", 19099).await;
            assert!(
                !text.is_empty(),
                "tab {} must render non-empty text",
                tab.as_str()
            );
            assert_eq!(
                text.lines().count(),
                HEIGHT as usize,
                "tab {} renders a full 30-row frame",
                tab.as_str()
            );
            assert!(
                text.lines().all(|line| line == line.trim_end()),
                "tab {} rows carry no trailing spaces",
                tab.as_str()
            );
            assert_eq!(
                rpc.calls.load(Ordering::SeqCst),
                expected_calls,
                "tab {} issues at most one RPC (the focused pane's load)",
                tab.as_str()
            );
        }
    }

    #[tokio::test]
    async fn no_node_path_yields_the_not_listening_status() {
        // A port nothing listens on: bind :0, keep the port, drop the
        // socket, so the REAL client's connect is refused.
        let port = {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
            listener.local_addr().expect("local addr").port()
        };
        let rpc = RpcAdapter::new("127.0.0.1", port);
        let text = render(&rpc, Tab::Status, "127.0.0.1", port).await;
        assert!(
            text.contains("node not listening on 127.0.0.1:"),
            "the no-node frame must carry the connection status line, got:\n{text}"
        );
    }
}