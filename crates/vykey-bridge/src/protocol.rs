//! Messages between the extension and the app, as JSON.
//!
//! The outer messages ([`ClientMessage`], [`AppMessage`]) travel in clear:
//! they only say hello, pair, or carry an encrypted [`Request`] /
//! [`Response`] (`enc`). Secrets are only ever inside `enc`.

use serde::{Deserialize, Serialize};

/// Extension → app, in clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Is the app there? Answered with [`AppMessage::Hello`].
    Hello,
    /// Asks to be paired; the app shows a dialog with the pairing code
    /// (see [`crate::crypto::pairing_code`]) for the user to compare.
    Pair {
        /// X25519 public key of the extension, base64.
        client_key: String,
        /// Shown in the app, e.g. "Chrome".
        name: String,
    },
    /// An encrypted [`Request`] of a paired extension.
    Enc {
        client_id: String,
        /// 12 bytes, base64.
        nonce: String,
        /// AES-256-GCM ciphertext and tag, base64.
        data: String,
    },
}

/// App → extension, in clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMessage {
    Hello {
        protocol: u32,
        /// X25519 public key of the app, base64.
        app_key: String,
    },
    /// The user accepted the pairing.
    Paired {
        client_id: String,
    },
    /// An encrypted [`Response`].
    Enc {
        nonce: String,
        data: String,
    },
    Error {
        code: ErrorCode,
    },
}

/// Why a clear-text message failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Sent by the proxy: vykey is not running.
    NotRunning,
    /// Browser integration is turned off in the app's settings.
    Disabled,
    /// Unknown client id: pair again (the app forgot the browser).
    NotPaired,
    /// The user declined the pairing, or did not answer in time.
    Denied,
    /// Another pairing dialog is already open.
    Busy,
    /// Not valid JSON, unknown type, or a message that failed to decrypt.
    BadRequest,
}

/// Decrypted request of a paired extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Echoed in the [`Response`].
    pub id: u64,
    #[serde(flatten)]
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Locked or not, and which vault is open: [`Reply::Status`].
    Status,
    /// Brings the app window to the front (to unlock it): [`Reply::Done`].
    Show,
    /// Logins for the page at `url`, best match first: [`Reply::Logins`].
    /// No passwords.
    Logins { url: String },
    /// Username and password of one login, if it matches `url`:
    /// [`Reply::Credentials`].
    Fill { entry: String, url: String },
    /// Current 2FA code of one login, if it matches `url`: [`Reply::Totp`].
    Totp { entry: String, url: String },
    /// Starts the app's fingerprint check for the vault on its unlock
    /// screen ([`UnlockOptions::fingerprint`]); [`Reply::Done`] at once, the
    /// vault opens when a finger matches (poll [`Command::Status`]).
    UnlockFingerprint,
    /// Unlocks the vault on the app's unlock screen with its master
    /// password, if the user allowed it ([`UnlockOptions::password`]):
    /// [`Reply::Done`] once open.
    UnlockPassword { password: Secret },
}

/// A secret string: hidden from `Debug`, wiped on drop.
#[derive(
    Clone, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// How the extension may unlock the app (see [`Reply::Status`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockOptions {
    /// Vault selected on the app's unlock screen.
    pub vault: String,
    /// A fingerprint can open it now.
    pub fingerprint: bool,
    /// The user allows typing its master password in the extension.
    pub password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub result: ResponseResult,
}

/// `{"ok": …}` or `{"error": "locked"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseResult {
    Ok(Reply),
    Error(RequestError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reply {
    Status {
        locked: bool,
        /// Name of the open vault.
        vault: Option<String>,
        /// While locked: what can unlock it from the browser.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unlock: Option<UnlockOptions>,
    },
    Logins {
        logins: Vec<Login>,
    },
    Credentials {
        username: String,
        password: String,
    },
    Totp {
        code: String,
        /// Seconds the code stays valid.
        remaining: u64,
    },
    Done {},
}

/// A login offered for a page: what the menu shows, no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    pub id: String,
    pub title: String,
    pub username: String,
    pub has_totp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestError {
    /// No vault is unlocked.
    Locked,
    /// No such login, or it does not match the page.
    NotFound,
    /// The app could not answer (e.g. a database error).
    Failed,
    /// Unlocking from the browser is not possible or not allowed now.
    NotAllowed,
    WrongPassword,
    /// Too many wrong passwords from the browser; wait and retry.
    TooManyAttempts,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_format() {
        let m: ClientMessage = serde_json::from_value(json!({"type": "hello"})).unwrap();
        assert_eq!(m, ClientMessage::Hello);
        assert_eq!(
            serde_json::to_value(AppMessage::Error {
                code: ErrorCode::NotPaired
            })
            .unwrap(),
            json!({"type": "error", "code": "not_paired"})
        );
        let r: Request = serde_json::from_value(
            json!({"id": 7, "cmd": "fill", "entry": "e1", "url": "https://a.b"}),
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::Fill {
                entry: "e1".into(),
                url: "https://a.b".into()
            }
        );
        let ok = Response {
            id: 7,
            result: ResponseResult::Ok(Reply::Credentials {
                username: "u".into(),
                password: "p".into(),
            }),
        };
        assert_eq!(
            serde_json::to_value(&ok).unwrap(),
            json!({"id": 7, "ok": {"username": "u", "password": "p"}})
        );
        let err = Response {
            id: 8,
            result: ResponseResult::Error(RequestError::Locked),
        };
        assert_eq!(
            serde_json::to_value(&err).unwrap(),
            json!({"id": 8, "error": "locked"})
        );
        assert_eq!(serde_json::to_value(Reply::Done {}).unwrap(), json!({}));
        // The password never shows in debug output.
        let r: Request = serde_json::from_value(
            json!({"id": 9, "cmd": "unlock_password", "password": "hunter2"}),
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::UnlockPassword {
                password: Secret("hunter2".into())
            }
        );
        assert!(!format!("{r:?}").contains("hunter2"));
        assert_eq!(
            serde_json::to_value(Response {
                id: 9,
                result: ResponseResult::Error(RequestError::TooManyAttempts)
            })
            .unwrap(),
            json!({"id": 9, "error": "too_many_attempts"})
        );
    }
}
