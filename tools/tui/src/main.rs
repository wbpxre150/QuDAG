#![deny(unsafe_code)]

//! `qudag-tui` entry point: a crossterm raw-mode terminal with an event
//! loop that feeds every key event to [`qudag_tui::app::update`] plus a
//! 2 s tokio interval tick. Keys arrive through ONE long-lived reader
//! task (P2-2), so no consumed key is ever dropped, and one frame is
//! drawn BEFORE the cold-start refresh (P2-1) so a blackholed port
//! never shows a blank alternate screen.
//!
//! The loop stays thin on purpose: state transitions live in
//! [`qudag_tui::app::update`]. The extra wiring is the contacts-tab list
//! selection (Up/Down move it in view mode, `Delete` removes the
//! selection) and the stage-8 edit mode: `Enter` on a pane with an input
//! activates it, every printable character — `q`, `?`, `r` included —
//! then goes into the focused field verbatim (Up/Down toggle between a
//! pane's two fields while editing), `Enter` submits and `Esc` cancels
//! back to view mode.
//!
//! The terminal is restored on every exit path — normal quit, error,
//! panic (a panic hook restores it before the default hook prints), and
//! external SIGINT/SIGTERM (stage 10, P2-5).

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

/// The event loop: draw, then handle one key event (if any) and the
/// 2 s tick (if due). [`app::update`] owns every state transition; the
/// tick issues zero RPCs unless the inbox tab is focused (enforced
/// there). Keys arrive through ONE long-lived reader task (P2-2), so a
/// key already consumed by `event::poll` waits in a channel instead of
/// being dropped when the tick branch wins `select!`.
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

    // P2-2: ONE long-lived reader task replaces the per-iteration
    // `wait_for_key`. It loops `event::poll(100 ms)` / `event::read()`
    // (synchronous syscalls, off the worker thread) and sends every
    // Press `KeyEvent` into an mpsc channel; the select loop reads the
    // receiver, so a key consumed while the tick branch runs is never
    // lost. The reader exits when the channel closes (quit) or stdin
    // fails — no key is ever consumed-then-dropped.
    let (key_tx, mut key_rx) = tokio::sync::mpsc::unbounded_channel::<KeyEvent>();
    let key_reader = tokio::task::spawn_blocking(move || {
        let tx = key_tx;
        loop {
            // The channel closes when the loop drops the receiver
            // (quit): exit within one poll cycle.
            if tx.is_closed() {
                break;
            }
            match event::poll(Duration::from_millis(100)) {
                Ok(true) => match event::read() {
                    // Windows reports Release events too — only Press
                    // counts. Non-key events (resize, focus, mouse)
                    // carry no meaning for this UI: skip them.
                    Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                        if tx.send(key).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                },
                Ok(false) => {}
                Err(_) => break,
            }
        }
    });

    // P2-5: an external SIGINT/SIGTERM must take the same exit path as
    // the Ctrl+C key, or the terminal stays in raw mode + the alternate
    // screen. A unix-only task watches both signals and pings
    // `signal_notify`; the select! branch in the loop below turns the
    // ping into `state.quit`, so `run` restores the terminal as usual.
    // On non-unix targets nothing ever pings the notify and the branch
    // stays inert.
    let signal_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // Registration failure must not leave the terminal behind: it
        // propagates through the error path, which restores it.
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let notify = std::sync::Arc::clone(&signal_notify);
        // Single-shot: the first signal wins — after quit the loop
        // exits anyway. The task is cancelled at runtime drop, which
        // happens after `run` has restored the terminal.
        let _signal_task = tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => { notify.notify_one(); }
                _ = terminate.recv() => { notify.notify_one(); }
            }
        });
    }

    // P2-1: draw ONE frame BEFORE the cold-start refresh — against a
    // blackholed (non-refusing) port the refresh can take the full 30 s
    // deadline, and the user must see the UI with its status line
    // immediately instead of a blank alternate screen.
    terminal.draw(|frame| ui::draw(&state, frame))?;

    // Cold start: exactly one fetch so the identity pane opens with the
    // real identity — or the create prompt / "node not listening" status.
    app::update(Msg::Refresh, &mut state, &rpc).await;

    // Which secondary input field is focused (send text / contact
    // display name). Only meaningful on the send/contacts panes.
    let mut secondary_field = false;

    loop {
        // P2-7: pass the two-field focus so the active input field is
        // marked and the cursor sits in it while editing.
        terminal.draw(|frame| ui::draw_with_focus(&state, frame, secondary_field))?;
        if state.quit {
            break;
        }

        tokio::select! {
            // The 2 s tick. `app::update` gates it: zero RPCs unless the
            // inbox tab is focused.
            _ = tick.tick() => {
                app::update(Msg::Tick, &mut state, &rpc).await;
            }
            // Keyboard (P2-2): the reader task feeds the channel, so
            // keys consumed while the tick branch runs are never lost.
            key = key_rx.recv() => {
                // `None` means the reader exited (stdin failed): the
                // loop can no longer receive keys — stop.
                let Some(key) = key else { break };
                let tab_before = state.tab;
                handle_key(key, &mut state, &mut secondary_field, &rpc).await;
                if state.tab != tab_before {
                    // Field focus belongs to the previous pane only.
                    secondary_field = false;
                }
            }
            // P2-5: external SIGINT/SIGTERM (unix) — quit through the
            // normal path so `run` restores the terminal. On non-unix
            // the notify is never pinged and this branch never fires.
            _ = signal_notify.notified() => {
                state.quit = true;
            }
        }
    }

    // P2-2: close the channel and reap the reader — it notices the
    // closed channel within one 100 ms poll cycle and exits.
    drop(key_rx);
    let _ = key_reader.await;
    Ok(())
}

/// Map one key press to [`app::update`], plus the contacts-tab list
/// selection and the stage-8 edit-mode routing: `Enter` on a pane with
/// an input activates edit mode (printable characters — `q`, `?`, `r`
/// included — then go into the focused field verbatim, Up/Down toggle
/// between its two fields, `Enter` submits, `Esc` cancels); in view
/// mode `q`/`?`/`r`/Tab keep their global meanings and Up/Down move the
/// contacts list selection.
async fn handle_key(
    key: KeyEvent,
    state: &mut AppState,
    secondary_field: &mut bool,
    rpc: &dyn app::MessengerRpc,
) {
    // Ctrl+C is a safety exit from BOTH modes: raw mode removes the
    // default signal.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        state.quit = true;
        return;
    }
    if state.editing {
        // Edit mode (P1-1): the global keys are inert; every printable
        // character goes into the focused field verbatim.
        match key.code {
            KeyCode::Char(c) => {
                if *secondary_field {
                    push_secondary(state, c);
                } else {
                    app::update(Msg::Char(c), state, rpc).await;
                }
            }
            // `app::update` submits the action and leaves edit mode.
            KeyCode::Enter => app::update(Msg::Enter, state, rpc).await,
            KeyCode::Esc => {
                app::update(Msg::Esc, state, rpc).await;
                if *secondary_field {
                    clear_secondary(state);
                }
            }
            // While editing, Up/Down toggle the primary/secondary field
            // on two-field panes (stage 8 replaces the stage-7 interim
            // Left/Right rule).
            KeyCode::Up | KeyCode::Down => {
                if matches!(state.tab, Tab::Send | Tab::Contacts) {
                    *secondary_field = !*secondary_field;
                }
            }
            // q / ? / r / Tab / Delete have no meaning while editing.
            _ => {}
        }
        return;
    }
    // View mode: the stage-4 globals keep working.
    match key.code {
        KeyCode::Char(c) => app::update(Msg::Char(c), state, rpc).await,
        KeyCode::Enter => {
            // Enter on a pane with an input activates edit mode; on a
            // pane without one it runs the action directly.
            if app::pane_has_input(state.tab) {
                state.editing = true;
                *secondary_field = false;
            } else {
                app::update(Msg::Enter, state, rpc).await;
            }
        }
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
        // View mode keeps the stage-7 meaning: Up/Down move the
        // contacts list selection that `Delete` removes.
        KeyCode::Up | KeyCode::Down if state.tab == Tab::Contacts => {
            move_contact_selection(state, key.code == KeyCode::Down);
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