//! `qudag-tui` entry point: a crossterm raw-mode terminal with an event
//! loop that feeds every key event to [`qudag_tui::app::update`] plus a
//! 2 s tokio interval tick.
//!
//! The loop stays thin on purpose: state transitions live in
//! [`qudag_tui::app::update`]. The extra wiring is the contacts-tab list
//! selection (Up/Down move it, `Delete` removes the selection) and the
//! secondary input fields (send text, contact display name), which
//! `crate::app` documents as "set by the stage-4 UI directly": the
//! focused field is switched with the arrow keys (Left/Right on contacts,
//! any arrow on send) and printable characters then go straight into it.
//!
//! The terminal is restored on every exit path — normal quit, error, and
//! panic (a panic hook restores it before the default hook prints).

use std::io::{self, Stdout};
use std::time::Duration;

use clap::Parser;
use crossterm::{
    cursor::{Hide, Show},
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

use qudag_tui::app::{self, AppState, Msg, Tab};
use qudag_tui::{dump, ui};

/// Command-line arguments for the QuDAG terminal UI.
#[derive(Parser)]
struct Args {
    /// Host of the node's loopback RPC socket.
    #[arg(long, default_value = "127.0.0.1")]
    rpc_host: String,

    /// Port of the node's RPC socket.
    #[arg(long, default_value_t = 9090)]
    rpc_port: u16,

    /// Render one headless frame of the given tab (no TTY) and exit 0.
    #[arg(long)]
    dump: Option<TabArg>,
}

/// One `--dump` target pane: the ten tab names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum TabArg {
    Identity,
    Status,
    Contacts,
    Send,
    Inbox,
    Read,
    Dht,
    Dark,
    Exchange,
    Network,
}

impl From<TabArg> for Tab {
    fn from(arg: TabArg) -> Self {
        match arg {
            TabArg::Identity => Tab::Identity,
            TabArg::Status => Tab::Status,
            TabArg::Contacts => Tab::Contacts,
            TabArg::Send => Tab::Send,
            TabArg::Inbox => Tab::Inbox,
            TabArg::Read => Tab::Read,
            TabArg::Dht => Tab::Dht,
            TabArg::Dark => Tab::Dark,
            TabArg::Exchange => Tab::Exchange,
            TabArg::Network => Tab::Network,
        }
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    // `--dump <tab>`: headless one-frame render. No terminal, no panic
    // hook, no poller — node errors land in the frame's status line and
    // the process still exits 0.
    if let Some(tab) = args.dump {
        let rpc = app::RpcAdapter::new(args.rpc_host.clone(), args.rpc_port);
        let text = dump::render(&rpc, tab.into(), &args.rpc_host, args.rpc_port).await;
        println!("{text}");
        return;
    }
    if let Err(err) = run(&args).await {
        eprintln!("qudag-tui: {err}");
        std::process::exit(1);
    }
}

/// The interactive path: install the panic hook, set the terminal up,
/// run the event loop, and restore the terminal on EVERY exit path (the
/// panic hook covers panics inside the loop).
async fn run(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));

    let result = run_interactive(args).await;
    restore_terminal();
    result
}

/// Raw mode + alternate screen around the event loop.
async fn run_interactive(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen, Hide)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    event_loop(&mut terminal, args).await
}

/// Leave raw mode, the alternate screen, and show the cursor again.
/// Best effort: used by the error path and by the panic hook, where a
/// failure to clean up must not mask the original problem.
fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
}

/// The event loop: draw, then handle one crossterm event (if any) and the
/// 2 s tick (if due). [`app::update`] owns every state transition; the
/// tick issues zero RPCs unless the inbox tab is focused (enforced there).
async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    args: &Args,
) -> Result<(), Box<dyn std::error::Error>> {
    let rpc = app::RpcAdapter::new(args.rpc_host.clone(), args.rpc_port);
    let mut state = AppState::new(args.rpc_host.clone(), args.rpc_port);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    // Rate-limit discipline: after a slow RPC a burst of missed ticks
    // must not fire — skip them instead.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Cold start: exactly one fetch so the identity pane opens with the
    // real identity — or the create prompt / "node not listening" status.
    app::update(Msg::Refresh, &mut state, &rpc).await;

    // Which secondary input field is focused (send text / contact
    // display name). Only meaningful on the send/contacts panes.
    let mut secondary_field = false;

    loop {
        terminal.draw(|frame| ui::draw(&state, frame))?;
        if state.quit {
            break;
        }

        tokio::select! {
            // The 2 s tick. `app::update` gates it: zero RPCs unless the
            // inbox tab is focused.
            _ = tick.tick() => {
                app::update(Msg::Tick, &mut state, &rpc).await;
            }
            // Keyboard: crossterm's event API is synchronous, so the
            // short-timeout poll runs off the worker thread; `None`
            // means no key arrived and the loop simply redraws.
            key = wait_for_key() => {
                if let Some(key) = key {
                    let tab_before = state.tab;
                    handle_key(key, &mut state, &mut secondary_field, &rpc).await;
                    if state.tab != tab_before {
                        // Field focus belongs to the previous pane only.
                        secondary_field = false;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Wait up to 100 ms for a key press. crossterm's `event::poll`/`read`
/// are synchronous syscalls, so they run in a blocking task; Windows
/// reports Release events too — only Press counts.
async fn wait_for_key() -> Option<KeyEvent> {
    let pressed = tokio::task::spawn_blocking(|| {
        if event::poll(Duration::from_millis(100)).unwrap_or(false) {
            event::read().ok()
        } else {
            None
        }
    })
    .await
    .ok();
    match pressed {
        Some(Some(Event::Key(key))) if key.kind == KeyEventKind::Press => Some(key),
        _ => None,
    }
}

/// Map one key press to [`app::update`], plus the contacts-tab list
/// selection (Up/Down move it, `Delete` removes the selection) and the
/// secondary-field routing the send/contacts panes need (Left/Right on
/// contacts, any arrow on send switches the focused field; printable
/// characters then type into it; `q`/`?` stay global).
async fn handle_key(
    key: KeyEvent,
    state: &mut AppState,
    secondary_field: &mut bool,
    rpc: &dyn app::MessengerRpc,
) {
    // Ctrl+C is a safety exit: raw mode removes the default signal.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        state.quit = true;
        return;
    }
    match key.code {
        KeyCode::Char(c) if *secondary_field && !matches!(c, 'q' | '?') => {
            push_secondary(state, c);
        }
        KeyCode::Char(c) => app::update(Msg::Char(c), state, rpc).await,
        KeyCode::Enter => app::update(Msg::Enter, state, rpc).await,
        KeyCode::Esc => {
            app::update(Msg::Esc, state, rpc).await;
            if *secondary_field {
                clear_secondary(state);
            }
        }
        KeyCode::Tab => app::update(Msg::NextTab, state, rpc).await,
        KeyCode::Delete => {
            // The contacts tab's remove affordance (P0-1): exactly one
            // `messenger_contacts_remove` per press — no retry.
            if state.tab == Tab::Contacts {
                app::update(Msg::RemoveContact, state, rpc).await;
            }
        }
        KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right => {
            match state.tab {
                // Stage 7 interim rule (before edit mode): Up/Down move
                // the contacts list selection; Left/Right switch the
                // focused input field.
                Tab::Contacts => {
                    if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                        move_contact_selection(state, key.code == KeyCode::Down);
                    } else {
                        *secondary_field = !*secondary_field;
                    }
                }
                // The send pane keeps toggling its two fields on every
                // arrow key until stage 8's edit mode.
                Tab::Send => *secondary_field = !*secondary_field,
                _ => {}
            }
        }
        _ => {}
    }
}

/// Push a character into the focused secondary field (send text or the
/// contact display name) — the fields `crate::app` documents as set by
/// the stage-4 UI directly.
fn push_secondary(state: &mut AppState, c: char) {
    match state.tab {
        Tab::Send => state.inputs.send_text.push(c),
        Tab::Contacts => state.inputs.contact_name.push(c),
        _ => {}
    }
}

/// Clear the focused secondary field (Esc symmetry with `crate::app`,
/// which clears the primary line).
fn clear_secondary(state: &mut AppState) {
    match state.tab {
        Tab::Send => state.inputs.send_text.clear(),
        Tab::Contacts => state.inputs.contact_name.clear(),
        _ => {}
    }
}

/// Move the contacts list selection up/down, clamped to the list bounds
/// (stage 7: Up/Down pick the contact `Delete` removes).
fn move_contact_selection(state: &mut AppState, down: bool) {
    if state.contacts.is_empty() {
        return;
    }
    let last = state.contacts.len() - 1;
    state.contacts_selected = if down {
        state.contacts_selected.saturating_add(1).min(last)
    } else {
        state.contacts_selected.saturating_sub(1)
    };
}