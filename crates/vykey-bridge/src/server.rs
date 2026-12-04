//! The app's side of the bridge: listens on the local socket, pairs
//! extensions and answers their encrypted requests through a [`Handler`]
//! the app implements (it owns the vault; this module never sees it).
//!
//! The app's key pair and the paired extensions are kept in a JSON file
//! (`<config>/vykey/browser.json`, mode 0600). It holds no vault data: the
//! worst its theft allows is to impersonate the app to the extension, or a
//! paired extension to the app — and the app still answers only with
//! logins matching the page, only while a vault is unlocked.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::crypto::{self, Direction, KeyPair, Session};
use crate::protocol::{
    AppMessage, ClientMessage, Command, ErrorCode, Request, Response, ResponseResult,
};
use crate::socket::{Listener, Stream};
use crate::{PROTOCOL_VERSION, frame};

/// What the app does for the bridge. Called on connection threads; may
/// block (e.g. while the pairing dialog is open).
pub trait Handler: Send + Sync + 'static {
    /// Answers a request of a paired extension.
    fn command(&self, command: Command) -> ResponseResult;
    /// Asks the user whether to pair `name`, showing `code`.
    fn confirm_pairing(&self, name: &str, code: &str) -> Pairing;
}

/// The user's answer to a pairing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pairing {
    Accepted,
    Denied,
    /// Another pairing dialog is open.
    Busy,
}

/// A paired extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub name: String,
    /// X25519 public key, base64.
    pub key: String,
    /// Unix seconds.
    pub paired_at: i64,
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    /// The app's X25519 private key, base64.
    app_key: String,
    #[serde(default)]
    clients: Vec<Client>,
}

struct State {
    key: KeyPair,
    clients: Vec<Client>,
}

struct Shared {
    path: PathBuf,
    state: Mutex<State>,
    enabled: AtomicBool,
    listening: AtomicBool,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Bridge server. Cheap to clone; all clones share the state.
#[derive(Clone)]
pub struct Server {
    shared: Arc<Shared>,
}

impl Server {
    /// Loads the key and paired extensions from `path`, creating a new key
    /// if the file is missing or unreadable (extensions then pair again).
    /// Starts disabled.
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let loaded = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<StateFile>(&b).ok())
            .and_then(|f| {
                let key = crypto::decode_key(&f.app_key).ok()?;
                Some(State {
                    key: KeyPair::from_bytes(key),
                    clients: f.clients,
                })
            });
        let fresh = loaded.is_none();
        let state = loaded.unwrap_or_else(|| State {
            key: KeyPair::generate(),
            clients: Vec::new(),
        });
        let server = Self {
            shared: Arc::new(Shared {
                path,
                state: Mutex::new(state),
                enabled: AtomicBool::new(false),
                listening: AtomicBool::new(false),
            }),
        };
        if fresh {
            server.save(&server.shared.state())?;
        }
        Ok(server)
    }

    fn save(&self, state: &State) -> io::Result<()> {
        let file = StateFile {
            app_key: crypto::encode(state.key.to_bytes().as_slice()),
            clients: state.clients.clone(),
        };
        let json =
            zeroize::Zeroizing::new(serde_json::to_vec_pretty(&file).map_err(io::Error::other)?);
        write_private(&self.shared.path, &json)
    }

    /// Turns answering on or off; while off, every message gets
    /// [`ErrorCode::Disabled`].
    pub fn set_enabled(&self, on: bool) {
        self.shared.enabled.store(on, Ordering::SeqCst);
    }

    pub fn clients(&self) -> Vec<Client> {
        self.shared.state().clients.clone()
    }

    /// Forgets a paired extension; its next request gets
    /// [`ErrorCode::NotPaired`].
    pub fn forget(&self, id: &str) -> io::Result<()> {
        let mut state = self.shared.state();
        state.clients.retain(|c| c.id != id);
        self.save(&state)
    }

    /// Listens on the app's socket ([`crate::socket::listen`]) on a
    /// background thread. Does nothing if already listening.
    pub fn start(&self, handler: Arc<dyn Handler>) -> io::Result<()> {
        if self.shared.listening.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.serve(crate::socket::listen()?, handler);
        Ok(())
    }

    /// Accepts connections from `listener` on a background thread.
    pub fn serve(&self, listener: Listener, handler: Arc<dyn Handler>) {
        use interprocess::local_socket::prelude::*;

        self.shared.listening.store(true, Ordering::SeqCst);
        let server = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().filter_map(Result::ok) {
                let (server, handler) = (server.clone(), handler.clone());
                std::thread::spawn(move || server.connection(&stream, handler.as_ref()));
            }
            server.shared.listening.store(false, Ordering::SeqCst);
        });
    }

    fn connection(&self, stream: &Stream, handler: &dyn Handler) {
        let mut conn = stream;
        while let Ok(Some(msg)) = frame::read(&mut conn) {
            let reply = match serde_json::from_slice::<ClientMessage>(&msg) {
                Ok(msg) => self.message(msg, handler),
                Err(_) => error(ErrorCode::BadRequest),
            };
            if frame::write_json(&mut conn, &reply).is_err() {
                return;
            }
        }
    }

    fn message(&self, msg: ClientMessage, handler: &dyn Handler) -> AppMessage {
        if !self.shared.enabled.load(Ordering::SeqCst) {
            return error(ErrorCode::Disabled);
        }
        match msg {
            ClientMessage::Hello => AppMessage::Hello {
                protocol: PROTOCOL_VERSION,
                app_key: crypto::encode(&self.shared.state().key.public()),
            },
            ClientMessage::Pair { client_key, name } => self.pair(&client_key, &name, handler),
            ClientMessage::Enc {
                client_id,
                nonce,
                data,
            } => self.request(&client_id, &nonce, &data, handler),
        }
    }

    fn pair(&self, client_key: &str, name: &str, handler: &dyn Handler) -> AppMessage {
        let Ok(client_pub) = crypto::decode_key(client_key) else {
            return error(ErrorCode::BadRequest);
        };
        let app_pub = self.shared.state().key.public();
        // Reject keys no session can be made with before asking anyone.
        if Session::for_app(&self.shared.state().key, &client_pub, "").is_err() {
            return error(ErrorCode::BadRequest);
        }
        let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
        let code = crypto::pairing_code(&client_pub, &app_pub);
        match handler.confirm_pairing(&name, &code) {
            Pairing::Accepted => {}
            Pairing::Denied => return error(ErrorCode::Denied),
            Pairing::Busy => return error(ErrorCode::Busy),
        }
        let mut id = [0u8; 16];
        rand::fill(&mut id);
        let client = Client {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            name,
            key: client_key.to_owned(),
            paired_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64),
        };
        let mut state = self.shared.state();
        state.clients.push(client.clone());
        if self.save(&state).is_err() {
            state.clients.retain(|c| c.id != client.id);
            return error(ErrorCode::Denied);
        }
        AppMessage::Paired {
            client_id: client.id,
        }
    }

    fn request(
        &self,
        client_id: &str,
        nonce: &str,
        data: &str,
        handler: &dyn Handler,
    ) -> AppMessage {
        let session = {
            let state = self.shared.state();
            let Some(client) = state.clients.iter().find(|c| c.id == client_id) else {
                return error(ErrorCode::NotPaired);
            };
            let Ok(key) = crypto::decode_key(&client.key) else {
                return error(ErrorCode::NotPaired);
            };
            match Session::for_app(&state.key, &key, client_id) {
                Ok(s) => s,
                Err(_) => return error(ErrorCode::NotPaired),
            }
        };
        let Ok(plain) = session.open(Direction::ToApp, nonce, data) else {
            return error(ErrorCode::BadRequest);
        };
        let Ok(request) = serde_json::from_slice::<Request>(&plain) else {
            return error(ErrorCode::BadRequest);
        };
        let response = Response {
            id: request.id,
            result: handler.command(request.command),
        };
        let json = zeroize::Zeroizing::new(serde_json::to_vec(&response).expect("JSON value"));
        let (nonce, data) = session.seal(Direction::ToClient, &json);
        AppMessage::Enc { nonce, data }
    }
}

fn error(code: ErrorCode) -> AppMessage {
    AppMessage::Error { code }
}

/// Writes `data` atomically, readable only by the user.
fn write_private(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}
