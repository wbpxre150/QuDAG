//! Pure ratatui rendering for the messenger TUI.
//!
//! [`draw`] renders one complete frame from an [`AppState`]: the tab bar,
//! the focused pane, the persistent status line on the last row, and the
//! `?`-toggleable help overlay. It owns no state and issues no RPCs, so
//! the headless `--dump` path and the unit tests at the bottom of this
//! file render the very same frame into a ratatui `TestBackend` without
//! a TTY.
//!
//! Pane rules (plan, stage 4):
//! - contacts show the 16-byte hex [`dto::key_fingerprint`], never the
//!   raw key arrays;
//! - read-only panes carry a `read-only` hint;
//! - the exchange and network panes are honest stubs and say `stub`;
//! - while a two-field pane (send / contacts) is edited, the active
//!   field is marked with a `>` title marker and bold style, and the
//!   terminal cursor sits in it, so the Up/Down field toggle is
//!   visible (stage 10, P2-7).

use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Clear, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use crate::app::{AppState, Tab};
use crate::dto;

/// Render one frame: tab bar, focused pane, status line, help overlay.
pub fn draw(app: &AppState, frame: &mut Frame) {
    draw_with_focus(app, frame, false);
}

/// Render one frame with the two-field pane focus known: while the
/// Send/Contacts pane is being edited, the active field is marked and
/// the terminal cursor is placed inside it (stage 10, P2-7), so the
/// Up/Down field toggle is visible. `secondary_field` selects the
/// second field of a two-field pane; it is meaningless everywhere else
/// and inert unless [`AppState::editing`].
pub fn draw_with_focus(app: &AppState, frame: &mut Frame, secondary_field: bool) {
    let rows = Layout::vertical([
        Constraint::Length(1), // tab bar
        Constraint::Min(0),    // focused pane
        Constraint::Length(1), // persistent status line
    ])
    .split(frame.area());

    draw_tab_bar(app, frame, rows[0]);
    match app.tab {
        Tab::Identity => draw_identity(app, frame, rows[1]),
        Tab::Status => draw_status(app, frame, rows[1]),
        Tab::Contacts => draw_contacts(app, frame, rows[1], app.editing, secondary_field),
        Tab::Send => draw_send(app, frame, rows[1], app.editing, secondary_field),
        Tab::Inbox => draw_inbox(app, frame, rows[1]),
        Tab::Read => draw_read(app, frame, rows[1]),
        Tab::Dht => draw_dht(app, frame, rows[1]),
        Tab::Dark => draw_dark(app, frame, rows[1]),
        Tab::Exchange => draw_exchange(app, frame, rows[1]),
        Tab::Network => draw_network(app, frame, rows[1]),
    }
    draw_status_line(app, frame, rows[2]);
    if app.show_help {
        draw_help_overlay(frame);
    }
}

/// The tab bar: the ten pane names, the focused one highlighted.
fn draw_tab_bar(app: &AppState, frame: &mut Frame, area: Rect) {
    let selected = Tab::ALL
        .iter()
        .position(|&tab| tab == app.tab)
        .unwrap_or_default();
    let tabs = Tabs::new(Tab::ALL.iter().map(|tab| tab.as_str()))
        .select(selected)
        .highlight_style(
            Style::new()
                .add_modifier(Modifier::BOLD)
                .add_modifier(Modifier::REVERSED),
        );
    frame.render_widget(tabs, area);
}

/// The persistent status line on the last row. With nothing to report it
/// falls back to the key hints, so the row is never blank.
fn draw_status_line(app: &AppState, frame: &mut Frame, area: Rect) {
    let text = if app.status_line.is_empty() {
        "Tab: next tab | Enter: act | r: refresh | ?: help | q: quit"
    } else {
        app.status_line.as_str()
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::new().add_modifier(Modifier::REVERSED)),
        area,
    );
}

/// The `?`-toggleable help overlay: a centered popup over the whole frame.
fn draw_help_overlay(frame: &mut Frame) {
    let area = centered_rect(64, 70, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("qudag-tui"),
        Line::from(""),
        Line::from("Tab        next tab"),
        Line::from("Enter      edit the focused input / run the pane action"),
        Line::from("Esc        clear the focused input / cancel"),
        Line::from("r          refresh the focused pane (view mode)"),
        Line::from("?          toggle this help"),
        Line::from("q          quit (Ctrl+C also quits)"),
        Line::from(""),
        Line::from("contacts: Up/Down select a row, Delete removes it"),
        Line::from("send / contacts: while editing, Up/Down switch fields"),
        Line::from(""),
        Line::from("press Enter to start typing: q, ? and r then type"),
        Line::from("into the field instead of acting as shortcuts."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::bordered().title(" help "))
            .wrap(Wrap { trim: true }),
        area,
    );
}

/// A rectangle centered in `r`, sized by percentages (standard ratatui
/// popup idiom).
fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(r);
    let horizontal = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1]);
    horizontal[1]
}

/// A bordered one-line input field showing the current value. The
/// active field — while a two-field pane is edited (stage 10, P2-7) —
/// carries a `>` marker on its title and a bold style, so the Up/Down
/// field toggle is visible at a glance.
fn input_field<'a>(label: &'a str, value: &'a str, active: bool) -> Paragraph<'a> {
    let title = if active {
        format!(" > {label} ")
    } else {
        format!(" {label} ")
    };
    let mut field = Paragraph::new(Line::from(value.to_string()))
        .block(Block::bordered().title(title));
    if active {
        field = field.style(Style::new().add_modifier(Modifier::BOLD));
    }
    field
}

/// Place the terminal cursor at the end of `value` inside the bordered
/// input field occupying `area` (stage 10, P2-7): the border consumes
/// the first row and column, and the caret follows the text, clamped
/// to the field's inner width. ratatui shows the cursor after the
/// frame when a position is set (and hides it otherwise).
fn set_field_cursor(frame: &mut Frame, area: Rect, value: &str) {
    let inner_width = area.width.saturating_sub(2);
    let offset = (value.chars().count() as u16).min(inner_width.saturating_sub(1));
    frame.set_cursor_position(Position {
        x: area.x.saturating_add(1).saturating_add(offset),
        y: area.y.saturating_add(1),
    });
}

/// Render `lines` as a wrapped paragraph filling `area`.
fn render_lines(frame: &mut Frame, area: Rect, lines: Vec<Line>) {
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
}

/// Identity pane: the existing identity, or the create-identity prompt
/// when the node has none yet. Never shows raw key material — the DTO
/// carries only a fingerprint and a key length.
fn draw_identity(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" identity ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).split(inner);

    let mut lines = Vec::new();
    match &app.identity {
        Some(id) => {
            lines.push(Line::from("existing identity:"));
            lines.push(Line::from(format!("  dark address: {}", id.dark_address)));
            lines.push(Line::from(format!("  peer id: {}", id.app_peer_id)));
            lines.push(Line::from(format!(
                "  signing key fingerprint: {}",
                id.signing_key_fingerprint
            )));
            lines.push(Line::from(format!(
                "  kem key length: {} bytes",
                id.kem_key_length
            )));
            lines.push(Line::from(format!("  node role: {}", id.node_role)));
        }
        None if app.needs_identity => {
            lines.push(Line::from(
                "no messenger identity yet: type a name below and press Enter to create one.",
            ));
        }
        None => {
            lines.push(Line::from(
                "no identity loaded yet: press r to fetch it, or type a name below and press Enter to create one.",
            ));
        }
    }
    render_lines(frame, rows[0], lines);
    frame.render_widget(
        input_field("new identity name", &app.inputs.identity_name, false),
        rows[1],
    );
}

/// Status pane: messenger status over a real RPC (read-only view).
fn draw_status(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" status (read-only) ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    match &app.status {
        Some(st) => {
            match &st.identity {
                Some(id) => lines.push(Line::from(format!("identity: {}", id.dark_address))),
                None => lines.push(Line::from("identity: none")),
            }
            lines.push(Line::from(format!("node role: {}", st.node_role)));
            lines.push(Line::from(format!(
                "connected peers: {}",
                st.connected_peers.len()
            )));
            for peer in &st.connected_peers {
                lines.push(Line::from(format!("  {peer}")));
            }
            lines.push(Line::from(format!("circuits: {}", st.circuit_count)));
            lines.push(Line::from(format!(
                "dropped incoming: {}",
                st.dropped_incoming
            )));
        }
        None => {
            lines.push(Line::from(
                "no status loaded yet: press r to refresh from the node.",
            ));
        }
    }
    render_lines(frame, inner, lines);
}

/// Contacts pane: fingerprint per contact, never the raw key arrays.
/// While editing (stage 10, P2-7) the active input field — address or
/// display name — is marked and carries the terminal cursor.
fn draw_contacts(app: &AppState, frame: &mut Frame, area: Rect, editing: bool, secondary: bool) {
    let block = Block::bordered().title(" contacts ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([
        Constraint::Min(0),    // the list
        Constraint::Length(3), // address input
        Constraint::Length(3), // display-name input
    ])
    .split(inner);

    let mut lines = Vec::new();
    if app.contacts.is_empty() {
        lines.push(Line::from(
            "no contacts yet: add one below (address + optional display name).",
        ));
    } else {
        for (index, contact) in app.contacts.iter().enumerate() {
            // `>` marks the contact Up/Down selects and `Delete` removes
            // (stage 7, P0-1).
            let marker = if index == app.contacts_selected {
                ">"
            } else {
                " "
            };
            lines.push(Line::from(format!(
                "{marker} {} <{}>",
                contact.display_name, contact.dark_address
            )));
            lines.push(Line::from(format!(
                "  fingerprint: {}",
                dto::key_fingerprint(&contact.public_signing_key)
            )));
            lines.push(Line::from(format!("  peer id: {}", contact.peer_id)));
        }
        lines.push(Line::from("Up/Down: select | Del: remove"));
    }
    render_lines(frame, rows[0], lines);
    // P2-7: while editing, the active field is marked and the cursor
    // sits in it, so the Up/Down field toggle is visible.
    frame.render_widget(
        input_field(
            "dark address to add",
            &app.inputs.contact_address,
            editing && !secondary,
        ),
        rows[1],
    );
    frame.render_widget(
        input_field(
            "display name (optional)",
            &app.inputs.contact_name,
            editing && secondary,
        ),
        rows[2],
    );
    if editing {
        let (field_area, field_value) = if secondary {
            (rows[2], app.inputs.contact_name.as_str())
        } else {
            (rows[1], app.inputs.contact_address.as_str())
        };
        set_field_cursor(frame, field_area, field_value);
    }
}

/// Send pane: address + text inputs; the result shows `circuit_hops`.
/// While editing (stage 10, P2-7) the active input field — address or
/// text — is marked and carries the terminal cursor.
fn draw_send(app: &AppState, frame: &mut Frame, area: Rect, editing: bool, secondary: bool) {
    let block = Block::bordered().title(" send ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([
        Constraint::Min(0),    // result
        Constraint::Length(3), // address input
        Constraint::Length(3), // text input
    ])
    .split(inner);

    let mut lines = Vec::new();
    match &app.send_result {
        Some(result) => {
            lines.push(Line::from(format!("message id: {}", result.message_id)));
            let hops = if result.circuit_hops.is_empty() {
                "(none)".to_string()
            } else {
                result.circuit_hops.join(" -> ")
            };
            lines.push(Line::from(format!("circuit hops: {hops}")));
        }
        None => {
            lines.push(Line::from(
                "type the recipient dark address and the message text, then press Enter.",
            ));
        }
    }
    render_lines(frame, rows[0], lines);
    // P2-7: while editing, the active field is marked and the cursor
    // sits in it, so the Up/Down field toggle is visible.
    frame.render_widget(
        input_field(
            "recipient dark address",
            &app.inputs.send_address,
            editing && !secondary,
        ),
        rows[1],
    );
    frame.render_widget(
        input_field("message text", &app.inputs.send_text, editing && secondary),
        rows[2],
    );
    if editing {
        let (field_area, field_value) = if secondary {
            (rows[2], app.inputs.send_text.as_str())
        } else {
            (rows[1], app.inputs.send_address.as_str())
        };
        set_field_cursor(frame, field_area, field_value);
    }
}

/// Inbox pane: oldest first (the order the node returns), numbered with
/// the 1-based index the read pane uses. Read-only view.
fn draw_inbox(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" inbox (read-only) ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    if app.inbox.is_empty() {
        lines.push(Line::from("inbox is empty."));
    } else {
        for (index, entry) in app.inbox.iter().enumerate() {
            let read = if entry.read { "read" } else { "unread" };
            lines.push(Line::from(format!(
                "{}. {} @ {} [{read}]",
                index + 1,
                entry.from_address,
                entry.timestamp
            )));
        }
    }
    render_lines(frame, inner, lines);
}

/// Read pane: 1-based index input -> `plaintext`.
fn draw_read(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" read ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).split(inner);

    let mut lines = Vec::new();
    match &app.read_result {
        Some(result) => {
            lines.push(Line::from(format!("message id: {}", result.id)));
            lines.push(Line::from(format!("from: {}", result.from_address)));
            lines.push(Line::from(format!("at: {}", result.timestamp)));
            lines.push(Line::from("plaintext:"));
            if result.plaintext.is_empty() {
                lines.push(Line::from("  (empty)"));
            } else {
                for line in result.plaintext.lines() {
                    lines.push(Line::from(format!("  {line}")));
                }
            }
        }
        None => {
            lines.push(Line::from(
                "type a 1-based index (see the inbox numbering) and press Enter.",
            ));
        }
    }
    render_lines(frame, rows[0], lines);
    frame.render_widget(
        input_field("1-based index", &app.inputs.read_index, false),
        rows[1],
    );
}

/// DHT pane: metrics over a real RPC (read-only view).
fn draw_dht(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" dht (read-only) ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    match &app.dht {
        Some(metrics) => {
            lines.push(Line::from(format!(
                "domains registered: {}",
                metrics.domains_registered
            )));
            lines.push(Line::from(format!("quorum: {}", metrics.quorum)));
            match &metrics.last_resolve_domain {
                Some(domain) => lines.push(Line::from(format!("last resolve: {domain}"))),
                None => lines.push(Line::from("last resolve: none yet")),
            }
            match metrics.last_resolve_found {
                Some(true) => lines.push(Line::from("last resolve found: yes")),
                Some(false) => lines.push(Line::from("last resolve found: no")),
                None => lines.push(Line::from("last resolve found: n/a")),
            }
        }
        None => {
            lines.push(Line::from(
                "no DHT metrics loaded yet: press r to refresh from the node.",
            ));
        }
    }
    render_lines(frame, inner, lines);
}

/// Dark pane: registration status, the domain check input with its real
/// `found` result, and an honest revoke-warning stub.
fn draw_dark(app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" dark ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([
        Constraint::Min(0),    // status + check result + warning
        Constraint::Length(3), // domain input
    ])
    .split(inner);

    let mut lines = Vec::new();
    match &app.dark {
        Some(status) => {
            lines.push(Line::from(format!("domain: {}", status.domain)));
            lines.push(Line::from(format!(
                "registered: {}",
                if status.registered { "yes" } else { "no" }
            )));
            match status.expires_at {
                Some(expires) => lines.push(Line::from(format!("expires at: {expires}"))),
                None => lines.push(Line::from("expires at: n/a")),
            }
            for address in &status.addresses {
                lines.push(Line::from(format!("  {}:{}", address.ip, address.port)));
            }
        }
        None => {
            lines.push(Line::from(
                "no dark status loaded yet: press r to read messenger_dark_status.",
            ));
        }
    }
    if let Some(check) = &app.dark_check {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "dark check {}: {}",
            check.domain,
            if check.found { "found" } else { "not found" }
        )));
        if let Some(peer_id) = &check.peer_id {
            lines.push(Line::from(format!("  owner peer id: {peer_id}")));
        }
        if let Some(fingerprint) = &check.signing_key_fingerprint {
            lines.push(Line::from(format!("  owner fingerprint: {fingerprint}")));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(
        "revoke is a stub: messenger_dark_revoke is not wired up in this TUI.",
    ));
    render_lines(frame, rows[0], lines);
    frame.render_widget(
        input_field(
            "domain to check (empty = register)",
            &app.inputs.dark_domain,
            false,
        ),
        rows[1],
    );
}

/// Exchange pane: an honest stub — the upstream CLI prints hardcoded
/// balances; the node exposes no real accounting over RPC.
fn draw_exchange(_app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" exchange (stub) ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from("stub: no real data source."),
        Line::from(""),
        Line::from("The upstream `qudag exchange` CLI prints hardcoded balances"),
        Line::from("(alice=1000, bob=500); the node exposes no real accounting"),
        Line::from("over RPC. This pane issues no RPCs and shows no balances."),
    ];
    render_lines(frame, inner, lines);
}

/// Network pane: an honest stub — the node never attaches a
/// NetworkManager, so there is no real loopback source for peers.
fn draw_network(_app: &AppState, frame: &mut Frame, area: Rect) {
    let block = Block::bordered().title(" network (stub) ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from("stub: no real data source."),
        Line::from(""),
        Line::from("The node never attaches a NetworkManager, so there is no"),
        Line::from("real loopback source for peers/network data. This pane"),
        Line::from("issues no RPCs."),
    ];
    render_lines(frame, inner, lines);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::{
        Contact, DarkCheckResult, DarkStatus, DhtMetrics, IdentityInfo, InboxEntry,
        MessengerStatus, NetworkAddress, ReadResult, SendResult,
    };
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    const WIDTH: u16 = 100;
    const HEIGHT: u16 = 30;

    /// Render `app` into a 100x30 TestBackend and return the buffer as one
    /// string per row — no TTY, no node.
    fn render_rows(app: &AppState) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(WIDTH, HEIGHT)).expect("TestBackend");
        terminal
            .draw(|frame| draw(app, frame))
            .expect("draw into TestBackend");
        let buffer = terminal.backend().buffer();
        buffer
            .content()
            .chunks(WIDTH as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    fn render(app: &AppState) -> String {
        render_rows(app).join("\n")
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

    #[test]
    fn identity_pane_shows_the_dark_address() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Identity;
        app.identity = Some(sample_identity());
        let text = render(&app);
        assert!(text.contains("alice.dark"));
        assert!(text.contains("396fa40f3546b4c1b717ebf65c7ba6f"));
    }

    #[test]
    fn identity_pane_prompts_to_create_without_an_identity() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Identity;
        app.needs_identity = true;
        let text = render(&app);
        assert!(text.contains("create one"));
        assert!(text.contains("new identity name"));
    }

    #[test]
    fn stub_panes_say_stub() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Exchange;
        let text = render(&app);
        assert!(text.contains("stub"));
        assert!(
            text.contains("alice=1000"),
            "the exchange stub must name the hardcoded upstream balances"
        );
        assert!(text.contains("bob=500"));

        app.tab = Tab::Network;
        let text = render(&app);
        assert!(text.contains("stub"));
        assert!(text.contains("NetworkManager"));
    }

    #[test]
    fn status_line_sits_on_the_last_row() {
        let mut app = AppState::new("127.0.0.1", 19099);
        app.status_line = "node not listening on 127.0.0.1:19099".to_string();
        let rows = render_rows(&app);
        assert_eq!(rows.len(), HEIGHT as usize);
        assert!(rows[HEIGHT as usize - 1].contains("node not listening on 127.0.0.1:19099"));
    }

    #[test]
    fn read_only_panes_carry_the_hint() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Status;
        assert!(render(&app).contains("read-only"));
        app.tab = Tab::Inbox;
        assert!(render(&app).contains("read-only"));
        app.tab = Tab::Dht;
        assert!(render(&app).contains("read-only"));
    }

    #[test]
    fn contacts_show_the_fingerprint_not_raw_keys() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Contacts;
        let signing_key: Vec<u8> = (0..32u8).collect();
        app.contacts = vec![Contact {
            dark_address: "bob.dark".to_string(),
            display_name: "bob".to_string(),
            peer_id: "12D3KooWbob".to_string(),
            public_signing_key: signing_key.clone(),
            public_kem_key: vec![0u8; 8],
            addresses: Vec::new(),
            reputation: 0.5,
            first_contact: 1,
            last_seen: None,
        }];
        let text = render(&app);
        assert!(text.contains("bob"));
        assert!(text.contains(dto::key_fingerprint(&signing_key).as_str()));
        // The fingerprint is the hex of the first 16 key bytes; the raw
        // arrays (1952/1184 numbers) are never rendered.
        assert!(text.contains("000102030405060708090a0b0c0d0e0f"));
    }

    #[test]
    fn send_result_shows_circuit_hops() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Send;
        app.send_result = Some(SendResult {
            message_id: "msg-1".to_string(),
            circuit_hops: vec!["hop1".to_string(), "hop2".to_string()],
        });
        let text = render(&app);
        assert!(text.contains("circuit hops"));
        assert!(text.contains("hop1"));
        assert!(text.contains("hop2"));
    }

    #[test]
    fn inbox_renders_oldest_first_with_read_state() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Inbox;
        app.inbox = vec![
            InboxEntry {
                id: "m1".to_string(),
                from_address: "alice.dark".to_string(),
                to_address: "bob.dark".to_string(),
                timestamp: 100,
                read: false,
                read_at: None,
            },
            InboxEntry {
                id: "m2".to_string(),
                from_address: "carol.dark".to_string(),
                to_address: "bob.dark".to_string(),
                timestamp: 200,
                read: true,
                read_at: Some(300),
            },
        ];
        let text = render(&app);
        let alice_at = text.find("alice.dark").expect("alice entry rendered");
        let carol_at = text.find("carol.dark").expect("carol entry rendered");
        assert!(alice_at < carol_at, "oldest entry must render first");
        assert!(text.contains("[unread]"));
        assert!(text.contains("[read]"));
    }

    #[test]
    fn read_pane_renders_plaintext() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Read;
        app.read_result = Some(ReadResult {
            id: "m1".to_string(),
            from_address: "alice.dark".to_string(),
            timestamp: 100,
            plaintext: "hello from tui".to_string(),
        });
        let text = render(&app);
        assert!(text.contains("plaintext"));
        assert!(text.contains("hello from tui"));
    }

    #[test]
    fn dark_pane_carries_the_revoke_warning_stub() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Dark;
        app.dark = Some(DarkStatus {
            domain: "alice.dark".to_string(),
            registered: true,
            expires_at: Some(1797234506),
            addresses: vec![NetworkAddress {
                ip: "127.0.0.1".to_string(),
                port: 18110,
            }],
            already: false,
        });
        app.dark_check = Some(DarkCheckResult {
            domain: "alice.dark".to_string(),
            found: true,
            peer_id: Some("12D3KooWfake".to_string()),
            signing_key_fingerprint: Some("396fa40f3546b4c1".to_string()),
            kem_key_length: Some(1184),
            expires_at: Some(1797234506),
        });
        let text = render(&app);
        assert!(text.contains("registered: yes"));
        assert!(text.contains("found"));
        assert!(text.contains("revoke"));
        assert!(text.contains("stub"));
    }

    #[test]
    fn status_and_dht_panes_render_populated_results() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Status;
        app.status = Some(MessengerStatus {
            identity: Some(sample_identity()),
            connected_peers: vec!["12D3KooWpeer".to_string()],
            circuit_count: 2,
            dropped_incoming: 0,
            node_role: "client".to_string(),
        });
        let text = render(&app);
        assert!(text.contains("alice.dark"));
        assert!(text.contains("connected peers: 1"));

        app.tab = Tab::Dht;
        app.dht = Some(DhtMetrics {
            domains_registered: 3,
            last_resolve_domain: Some("bob.dark".to_string()),
            last_resolve_found: Some(true),
            quorum: 2,
        });
        let text = render(&app);
        assert!(text.contains("domains registered: 3"));
        assert!(text.contains("last resolve found: yes"));
    }

    #[test]
    fn every_tab_renders_in_the_cold_empty_state() {
        // Stage 5's headless dumps rely on `draw` never panicking with an
        // empty state and no node: every tab must render a full frame.
        let mut app = AppState::new("127.0.0.1", 19099);
        app.status_line = "node not listening on 127.0.0.1:19099".to_string();
        for &tab in Tab::ALL.iter() {
            app.tab = tab;
            let rows = render_rows(&app);
            assert_eq!(
                rows.len(),
                HEIGHT as usize,
                "tab {} renders a full frame",
                tab.as_str()
            );
            assert!(
                rows[HEIGHT as usize - 1].contains("node not listening"),
                "tab {} keeps the status line on the last row",
                tab.as_str()
            );
        }
    }

    #[test]
    fn help_overlay_toggles() {
        let mut app = AppState::new("127.0.0.1", 19090);
        app.show_help = true;
        let text = render(&app);
        assert!(text.contains("toggle this help"));

        app.show_help = false;
        let text = render(&app);
        assert!(!text.contains("toggle this help"));
    }

    /// Render `app` with a known two-field focus into a 100x30
    /// TestBackend and return the buffer rows (stage 10, P2-7).
    fn render_rows_focused(app: &AppState, secondary: bool) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(WIDTH, HEIGHT)).expect("TestBackend");
        terminal
            .draw(|frame| draw_with_focus(app, frame, secondary))
            .expect("draw into TestBackend");
        let buffer = terminal.backend().buffer();
        buffer
            .content()
            .chunks(WIDTH as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    #[test]
    fn active_field_is_marked_while_editing() {
        // P2-7: on the two-field panes the active field carries a `>`
        // title marker while editing; the inactive field stays
        // unmarked, and view mode (editing = false) marks nothing — so
        // `--dump` frames and the plain `draw` path are unchanged.
        let mut app = AppState::new("127.0.0.1", 19090);
        app.tab = Tab::Send;
        app.editing = true;

        let text = render_rows_focused(&app, false).join("\n");
        assert!(
            text.contains("> recipient dark address"),
            "the primary field must be marked while it is active"
        );
        assert!(
            !text.contains("> message text"),
            "the inactive field must not be marked"
        );

        let text = render_rows_focused(&app, true).join("\n");
        assert!(
            text.contains("> message text"),
            "the secondary field must be marked while it is active"
        );
        assert!(!text.contains("> recipient dark address"));

        // View mode marks nothing, even with the focus flag set.
        app.editing = false;
        let text = render_rows_focused(&app, true).join("\n");
        assert!(!text.contains("> recipient dark address"));
        assert!(!text.contains("> message text"));

        // The contacts pane marks the same way: address first, name
        // second.
        app.tab = Tab::Contacts;
        app.editing = true;
        let text = render_rows_focused(&app, false).join("\n");
        assert!(text.contains("> dark address to add"));
        assert!(!text.contains("> display name"));
        let text = render_rows_focused(&app, true).join("\n");
        assert!(text.contains("> display name"));
        assert!(!text.contains("> dark address to add"));
    }
}
