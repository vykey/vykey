//! `vykey-proxy` — native messaging host of the vykey browser extension.
//!
//! The browser starts it and talks to it over stdin/stdout; it relays each
//! frame unchanged to the running vykey app over a local socket and back.
//! It never sees anything in clear: requests are encrypted end to end
//! between the extension and the app (see `vykey_bridge::crypto`). If the
//! app is not running, it answers `{"type":"error","code":"not_running"}`
//! and tries again on the next message.
//!
//! `vykey-proxy install` / `uninstall` register it with the browsers of the
//! current user (the desktop app does the same from its settings).

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use vykey_bridge::frame;
use vykey_bridge::protocol::{AppMessage, ErrorCode};

/// Relayed messages include passwords: wipe them from freed memory.
#[global_allocator]
static ALLOC: vykey_harden::ZeroingAlloc = vykey_harden::ZeroingAlloc;

const USAGE: &str = "\
vykey-proxy — native messaging host of the vykey browser extension

Started by the browser; not meant to be run by hand.

  vykey-proxy install     register with the browsers of this user
  vykey-proxy uninstall   remove that registration";

fn main() -> ExitCode {
    vykey_harden::harden_process();
    // Browsers pass the extension origin (Chromium) or the manifest path
    // and extension id (Firefox); only our own subcommands are words.
    match std::env::args().nth(1).as_deref() {
        Some("install") => install(),
        Some("uninstall") => match vykey_bridge::install::uninstall() {
            Ok(()) => {
                println!("Removed the vykey native messaging host.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => match relay() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vykey-proxy: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn install() -> ExitCode {
    let exe = match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    match vykey_bridge::install::install(&exe) {
        Ok(browsers) if browsers.is_empty() => {
            println!("No supported browser found for this user.");
            ExitCode::SUCCESS
        }
        Ok(browsers) => {
            println!("Registered {} for: {}", exe.display(), browsers.join(", "));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn fail(e: &io::Error) -> ExitCode {
    eprintln!("vykey-proxy: {e}");
    ExitCode::FAILURE
}

type Out = Arc<Mutex<io::Stdout>>;

fn send(out: &Out, data: &[u8]) -> io::Result<()> {
    let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
    frame::write(&mut *out, data)
}

fn not_running(out: &Out) -> io::Result<()> {
    let msg = serde_json::to_vec(&AppMessage::Error {
        code: ErrorCode::NotRunning,
    })
    .map_err(io::Error::other)?;
    send(out, &msg)
}

/// A connection to the app, and whether its reader thread has ended.
/// `&Stream` reads and writes, so the reader thread shares it.
struct Link {
    stream: Arc<vykey_bridge::socket::Stream>,
    closed: Arc<AtomicBool>,
}

/// Connects and starts copying app → browser on a thread.
fn connect(out: &Out) -> Option<Link> {
    let stream = Arc::new(vykey_bridge::socket::connect().ok()?);
    let closed = Arc::new(AtomicBool::new(false));
    let (reader, flag, out) = (stream.clone(), closed.clone(), out.clone());
    std::thread::spawn(move || {
        while let Ok(Some(msg)) = frame::read(&mut &*reader) {
            if send(&out, &msg).is_err() {
                // The browser is gone; so are we, soon.
                break;
            }
        }
        flag.store(true, Ordering::SeqCst);
    });
    Some(Link { stream, closed })
}

/// Browser → app, until the browser closes stdin.
fn relay() -> io::Result<()> {
    let out: Out = Arc::new(Mutex::new(io::stdout()));
    let mut stdin = io::stdin().lock();
    let mut link: Option<Link> = None;
    while let Some(msg) = frame::read(&mut stdin)? {
        if link
            .as_ref()
            .is_some_and(|l| l.closed.load(Ordering::SeqCst))
        {
            link = None;
        }
        if link.is_none() {
            link = connect(&out);
        }
        let sent = match &link {
            Some(l) => frame::write(&mut &*l.stream, &msg).is_ok(),
            None => false,
        };
        if !sent {
            link = None;
            not_running(&out)?;
        }
    }
    io::stdout().flush()
}
