//! The real `vykey-proxy` binary between a "browser" (its stdin/stdout)
//! and a bridge server on a temporary socket.
#![cfg(target_os = "linux")]

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use vykey_bridge::frame;
use vykey_bridge::protocol::{AppMessage, ErrorCode, RequestError, ResponseResult};
use vykey_bridge::server::{Handler, Pairing, Server};

struct Nothing;

impl Handler for Nothing {
    fn command(&self, _: vykey_bridge::protocol::Command) -> ResponseResult {
        ResponseResult::Error(RequestError::Locked)
    }
    fn confirm_pairing(&self, _: &str, _: &str) -> Pairing {
        Pairing::Denied
    }
}

fn hello_twice(runtime_dir: &std::path::Path) -> Vec<AppMessage> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vykey-proxy"))
        // What Chromium passes: the extension origin.
        .arg("chrome-extension://balnjlpkceljlikpdhhchlpgengbfmel/")
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut replies = Vec::new();
    for _ in 0..2 {
        frame::write(&mut stdin, br#"{"type":"hello"}"#).unwrap();
        let reply = frame::read(&mut stdout).unwrap().unwrap();
        replies.push(serde_json::from_slice(&reply).unwrap());
    }
    stdin.flush().unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    replies
}

#[test]
fn relays_and_reports_a_missing_app() {
    let dir = tempfile::tempdir().unwrap();

    // No app yet.
    let replies = hello_twice(dir.path());
    assert!(replies.iter().all(|r| *r
        == AppMessage::Error {
            code: ErrorCode::NotRunning
        }));

    // The app starts listening.
    let server = Server::open(dir.path().join("browser.json")).unwrap();
    let listener = vykey_bridge::socket::listen_at(&dir.path().join("vykey-bridge.sock")).unwrap();
    server.serve(listener, Arc::new(Nothing));
    server.set_enabled(true);
    let replies = hello_twice(dir.path());
    for r in replies {
        assert!(matches!(r, AppMessage::Hello { protocol: 1, .. }), "{r:?}");
    }
}
