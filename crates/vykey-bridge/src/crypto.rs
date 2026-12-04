//! End-to-end encryption between a paired extension and the app.
//!
//! Each side has a static X25519 key pair; the extension keeps its private
//! key non-extractable in the browser (WebCrypto), the app in its config
//! directory. The session key is
//! `HKDF-SHA256(ikm = X25519(own, theirs), salt = client_pub || app_pub,
//! info = "vykey-bridge/1")`, and every message is AES-256-GCM with a random
//! nonce and the direction plus client id as associated data, so a message
//! cannot be replayed in the other direction or for another client. Only
//! WebCrypto primitives, so the extension needs no crypto library.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use data_encoding::BASE64;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HKDF_INFO: &[u8] = b"vykey-bridge/1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid public key")]
    BadKey,
    #[error("invalid base64")]
    BadEncoding,
    #[error("decryption failed")]
    Decrypt,
}

/// Direction of a message; part of the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToApp,
    ToClient,
}

impl Direction {
    fn label(self) -> &'static [u8] {
        match self {
            Self::ToApp => b"vykey-bridge/1 to-app ",
            Self::ToClient => b"vykey-bridge/1 to-client ",
        }
    }
}

/// A static X25519 key pair (the app's; tests also use one as a client).
pub struct KeyPair(StaticSecret);

impl KeyPair {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        rand::fill(bytes.as_mut_slice());
        Self(StaticSecret::from(*bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// Private key, for saving.
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public(&self) -> [u8; KEY_LEN] {
        PublicKey::from(&self.0).to_bytes()
    }
}

/// Decodes a base64 X25519 public key.
pub fn decode_key(b64: &str) -> Result<[u8; KEY_LEN], CryptoError> {
    BASE64
        .decode(b64.as_bytes())
        .map_err(|_| CryptoError::BadEncoding)?
        .try_into()
        .map_err(|_| CryptoError::BadKey)
}

pub fn encode(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Eight digits both sides show during pairing, "1234 5678": the first 32
/// bits of `SHA-256(client_pub || app_pub)`. If they match, no one sits
/// between the extension and the app.
pub fn pairing_code(client_pub: &[u8; KEY_LEN], app_pub: &[u8; KEY_LEN]) -> String {
    let digest = Sha256::new()
        .chain_update(client_pub)
        .chain_update(app_pub)
        .finalize();
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 100_000_000;
    format!("{:04} {:04}", n / 10_000, n % 10_000)
}

/// Encryption between the app and one paired extension.
pub struct Session {
    cipher: Aes256Gcm,
    client_id: String,
}

impl Session {
    /// The app's side of a session with the extension whose public key is
    /// `client_pub`.
    pub fn for_app(
        app: &KeyPair,
        client_pub: &[u8; KEY_LEN],
        client_id: &str,
    ) -> Result<Self, CryptoError> {
        let shared = app.0.diffie_hellman(&PublicKey::from(*client_pub));
        // An all-zero shared secret means a low-order (malicious) key.
        if !shared.was_contributory() {
            return Err(CryptoError::BadKey);
        }
        Ok(Self::from_shared(
            shared.as_bytes(),
            client_pub,
            &app.public(),
            client_id,
        ))
    }

    /// The extension's side, for tests and Rust clients: the same key from
    /// the client's private key and the app's public key.
    pub fn for_client(
        client: &KeyPair,
        app_pub: &[u8; KEY_LEN],
        client_id: &str,
    ) -> Result<Self, CryptoError> {
        let shared = client.0.diffie_hellman(&PublicKey::from(*app_pub));
        if !shared.was_contributory() {
            return Err(CryptoError::BadKey);
        }
        Ok(Self::from_shared(
            shared.as_bytes(),
            &client.public(),
            app_pub,
            client_id,
        ))
    }

    fn from_shared(
        shared: &[u8; KEY_LEN],
        client_pub: &[u8; KEY_LEN],
        app_pub: &[u8; KEY_LEN],
        client_id: &str,
    ) -> Self {
        let mut salt = [0u8; 2 * KEY_LEN];
        salt[..KEY_LEN].copy_from_slice(client_pub);
        salt[KEY_LEN..].copy_from_slice(app_pub);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(Some(&salt), shared)
            .expand(HKDF_INFO, key.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA256 length");
        Self {
            cipher: Aes256Gcm::new((&*key).into()),
            client_id: client_id.to_owned(),
        }
    }

    fn aad(&self, dir: Direction) -> Vec<u8> {
        [dir.label(), self.client_id.as_bytes()].concat()
    }

    /// Encrypts `plain`; returns base64 (nonce, ciphertext).
    pub fn seal(&self, dir: Direction, plain: &[u8]) -> (String, String) {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce);
        let aad = self.aad(dir);
        let ct = self
            .cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .expect("AES-GCM encryption of an in-memory buffer");
        (BASE64.encode(&nonce), BASE64.encode(&ct))
    }

    pub fn open(
        &self,
        dir: Direction,
        nonce: &str,
        data: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let nonce: [u8; NONCE_LEN] = BASE64
            .decode(nonce.as_bytes())
            .map_err(|_| CryptoError::BadEncoding)?
            .try_into()
            .map_err(|_| CryptoError::Decrypt)?;
        let data = BASE64
            .decode(data.as_bytes())
            .map_err(|_| CryptoError::BadEncoding)?;
        let aad = self.aad(dir);
        self.cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &data,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_session(client: &KeyPair, app_pub: &[u8; 32], id: &str) -> Session {
        Session::for_client(client, app_pub, id).unwrap()
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let app = KeyPair::generate();
        let client = KeyPair::generate();
        let a = Session::for_app(&app, &client.public(), "c1").unwrap();
        let c = client_session(&client, &app.public(), "c1");
        let (n, d) = c.seal(Direction::ToApp, b"hello");
        assert_eq!(
            a.open(Direction::ToApp, &n, &d).unwrap().as_slice(),
            b"hello"
        );
        let (n, d) = a.seal(Direction::ToClient, b"back");
        assert_eq!(
            c.open(Direction::ToClient, &n, &d).unwrap().as_slice(),
            b"back"
        );
    }

    #[test]
    fn direction_and_client_are_bound() {
        let app = KeyPair::generate();
        let client = KeyPair::generate();
        let a = Session::for_app(&app, &client.public(), "c1").unwrap();
        let (n, d) = a.seal(Direction::ToClient, b"x");
        // Reflected back to the app.
        assert_eq!(a.open(Direction::ToApp, &n, &d), Err(CryptoError::Decrypt));
        // Same key, other client id.
        let other = client_session(&client, &app.public(), "c2");
        assert_eq!(
            other.open(Direction::ToClient, &n, &d),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn rejects_low_order_keys() {
        let app = KeyPair::generate();
        assert!(Session::for_app(&app, &[0u8; 32], "c").is_err());
    }

    #[test]
    fn pairing_code_format() {
        let code = pairing_code(&[1; 32], &[2; 32]);
        assert_eq!(code.len(), 9);
        assert_eq!(code.as_bytes()[4], b' ');
        assert_ne!(code, pairing_code(&[2; 32], &[1; 32]));
    }

    /// Fixed vector computed with WebCrypto (the extension's side, from the
    /// client's private key) and checked again by the extension's own test:
    /// the Rust and browser sides derive the same key.
    #[test]
    fn interop_vector() {
        let app = KeyPair::from_bytes([0x11; 32]);
        let client = KeyPair::from_bytes([0x22; 32]);
        let session = Session::for_app(&app, &client.public(), "client-1").unwrap();
        let nonce = [0x33u8; 12];
        let aad = session.aad(Direction::ToApp);
        let ct = session
            .cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: b"{\"id\":1,\"cmd\":\"status\"}",
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(encode(&app.public()), APP_PUB);
        assert_eq!(encode(&client.public()), CLIENT_PUB);
        assert_eq!(encode(&ct), CIPHERTEXT);
        assert_eq!(pairing_code(&client.public(), &app.public()), PAIRING_CODE);
    }

    const APP_PUB: &str = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM=";
    const CLIENT_PUB: &str = "D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA=";
    const CIPHERTEXT: &str = "yesXnwndT026WhJ9b7ulobU6NNRBBPiEO9mnNJ6urH4+qoxsoqZP";
    const PAIRING_CODE: &str = "2895 8067";
}
