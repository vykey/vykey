//! The bridge server over a real local socket, with a client doing what
//! the extension does: hello, pairing, encrypted requests.
#![cfg(unix)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use vykey_bridge::crypto::{self, Direction, KeyPair, Session};
use vykey_bridge::frame;
use vykey_bridge::protocol::{
    AppMessage, ClientMessage, Command, ErrorCode, Login, Reply, Request, RequestError, Response,
    ResponseResult,
};
use vykey_bridge::server::{Handler, Pairing, Server};
use vykey_bridge::socket::{self, Stream};

struct Fake {
    accept: AtomicBool,
    locked: AtomicBool,
}

impl Handler for Fake {
    fn command(&self, command: Command) -> ResponseResult {
        if self.locked.load(Ordering::SeqCst) && command != Command::Status {
            return ResponseResult::Error(RequestError::Locked);
        }
        ResponseResult::Ok(match command {
            Command::Status => Reply::Status {
                locked: self.locked.load(Ordering::SeqCst),
                vault: Some("main".into()),
                unlock: None,
            },
            Command::Logins { url } => Reply::Logins {
                logins: vec![Login {
                    id: "e1".into(),
                    title: url,
                    username: "me".into(),
                    has_totp: false,
                }],
            },
            Command::Fill { .. } => Reply::Credentials {
                username: "me".into(),
                password: "hunter2".into(),
            },
            Command::Totp { .. }
            | Command::Show
            | Command::UnlockFingerprint
            | Command::UnlockPassword { .. } => Reply::Done {},
        })
    }

    fn confirm_pairing(&self, name: &str, code: &str) -> Pairing {
        assert_eq!(name, "Test browser");
        assert_eq!(code.len(), 9);
        if self.accept.load(Ordering::SeqCst) {
            Pairing::Accepted
        } else {
            Pairing::Denied
        }
    }
}

fn call(stream: &Stream, msg: &ClientMessage) -> AppMessage {
    let mut s = stream;
    frame::write_json(&mut s, msg).unwrap();
    serde_json::from_slice(&frame::read(&mut s).unwrap().unwrap()).unwrap()
}

fn request(stream: &Stream, session: &Session, client_id: &str, id: u64, cmd: Command) -> Response {
    let json = serde_json::to_vec(&Request { id, command: cmd }).unwrap();
    let (nonce, data) = session.seal(Direction::ToApp, &json);
    let reply = call(
        stream,
        &ClientMessage::Enc {
            client_id: client_id.into(),
            nonce,
            data,
        },
    );
    let AppMessage::Enc { nonce, data } = reply else {
        panic!("expected enc, got {reply:?}");
    };
    serde_json::from_slice(&session.open(Direction::ToClient, &nonce, &data).unwrap()).unwrap()
}

fn setup() -> (tempfile::TempDir, Server, Arc<Fake>, Stream) {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::open(dir.path().join("browser.json")).unwrap();
    let fake = Arc::new(Fake {
        accept: AtomicBool::new(true),
        locked: AtomicBool::new(false),
    });
    let sock = dir.path().join("s.sock");
    server.serve(socket::listen_at(&sock).unwrap(), fake.clone());
    server.set_enabled(true);
    let stream = socket::connect_at(&sock).unwrap();
    (dir, server, fake, stream)
}

fn pair(stream: &Stream, client: &KeyPair) -> AppMessage {
    call(
        stream,
        &ClientMessage::Pair {
            client_key: crypto::encode(&client.public()),
            name: "Test browser".into(),
        },
    )
}

#[test]
fn pair_and_request() {
    let (dir, server, fake, stream) = setup();

    let AppMessage::Hello { protocol, app_key } = call(&stream, &ClientMessage::Hello) else {
        panic!("no hello");
    };
    assert_eq!(protocol, 1);
    let app_pub = crypto::decode_key(&app_key).unwrap();

    let client = KeyPair::generate();
    let AppMessage::Paired { client_id } = pair(&stream, &client) else {
        panic!("not paired");
    };
    assert_eq!(server.clients().len(), 1);
    let session = Session::for_client(&client, &app_pub, &client_id).unwrap();

    let r = request(
        &stream,
        &session,
        &client_id,
        5,
        Command::Fill {
            entry: "e1".into(),
            url: "https://a.com".into(),
        },
    );
    assert_eq!(r.id, 5);
    assert_eq!(
        r.result,
        ResponseResult::Ok(Reply::Credentials {
            username: "me".into(),
            password: "hunter2".into()
        })
    );

    fake.locked.store(true, Ordering::SeqCst);
    let r = request(
        &stream,
        &session,
        &client_id,
        6,
        Command::Logins {
            url: "https://a.com".into(),
        },
    );
    assert_eq!(r.result, ResponseResult::Error(RequestError::Locked));

    // The pairing survives a restart: same app key, same client.
    let reopened = Server::open(dir.path().join("browser.json")).unwrap();
    assert_eq!(reopened.clients(), server.clients());

    // The state file is private.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.path().join("browser.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);

    // Forgotten: the next request is refused.
    server.forget(&client_id).unwrap();
    let json = serde_json::to_vec(&Request {
        id: 7,
        command: Command::Status,
    })
    .unwrap();
    let (nonce, data) = session.seal(Direction::ToApp, &json);
    assert_eq!(
        call(
            &stream,
            &ClientMessage::Enc {
                client_id,
                nonce,
                data
            }
        ),
        AppMessage::Error {
            code: ErrorCode::NotPaired
        }
    );
}

#[test]
fn refusals() {
    let (_dir, server, fake, stream) = setup();
    let client = KeyPair::generate();

    fake.accept.store(false, Ordering::SeqCst);
    assert_eq!(
        pair(&stream, &client),
        AppMessage::Error {
            code: ErrorCode::Denied
        }
    );
    assert!(server.clients().is_empty());

    // A forged request with a made-up id or key.
    assert_eq!(
        call(
            &stream,
            &ClientMessage::Enc {
                client_id: "nope".into(),
                nonce: "AAAAAAAAAAAAAAAA".into(),
                data: "AAAA".into()
            }
        ),
        AppMessage::Error {
            code: ErrorCode::NotPaired
        }
    );

    // A paired client id with a message under the wrong key.
    fake.accept.store(true, Ordering::SeqCst);
    let AppMessage::Paired { client_id } = pair(&stream, &client) else {
        panic!("not paired");
    };
    let AppMessage::Hello { app_key, .. } = call(&stream, &ClientMessage::Hello) else {
        panic!();
    };
    let impostor = Session::for_client(
        &KeyPair::generate(),
        &crypto::decode_key(&app_key).unwrap(),
        &client_id,
    )
    .unwrap();
    let (nonce, data) = impostor.seal(Direction::ToApp, b"{\"id\":1,\"cmd\":\"status\"}");
    assert_eq!(
        call(
            &stream,
            &ClientMessage::Enc {
                client_id,
                nonce,
                data
            }
        ),
        AppMessage::Error {
            code: ErrorCode::BadRequest
        }
    );

    // Garbage and a low-order key.
    let mut s = &stream;
    frame::write(&mut s, b"not json").unwrap();
    let reply: AppMessage = serde_json::from_slice(&frame::read(&mut s).unwrap().unwrap()).unwrap();
    assert_eq!(
        reply,
        AppMessage::Error {
            code: ErrorCode::BadRequest
        }
    );
    assert_eq!(
        call(
            &stream,
            &ClientMessage::Pair {
                client_key: crypto::encode(&[0u8; 32]),
                name: "Test browser".into()
            }
        ),
        AppMessage::Error {
            code: ErrorCode::BadRequest
        }
    );

    // Turned off in settings.
    server.set_enabled(false);
    assert_eq!(
        call(&stream, &ClientMessage::Hello),
        AppMessage::Error {
            code: ErrorCode::Disabled
        }
    );
}
