//! Browser integration of vykey: everything the desktop app, the native
//! messaging host (`vykey-proxy`) and the browser extension agree on.
//!
//! ```text
//! page ─ content script ─ extension ──native messaging──▶ vykey-proxy ──local socket──▶ vykey
//! ```
//!
//! The proxy only relays frames ([`frame`]); the extension and the app talk
//! end to end: after a one-time pairing confirmed in the app, every request
//! is encrypted with a key only the two of them hold ([`crypto`]), so another
//! process that connects to the socket learns nothing. The app answers only
//! with logins whose site matches the page ([`matching`]). See
//! `docs/browser-extension.md` for the whole protocol.

pub mod crypto;
pub mod frame;
pub mod install;
pub mod matching;
pub mod protocol;
pub mod server;
pub mod socket;

/// Version of the protocol in [`protocol`]; bumped on incompatible changes.
pub const PROTOCOL_VERSION: u32 = 1;

/// Name of the native messaging host, as the extension connects to it.
pub const HOST_NAME: &str = "io.github.vykey.bridge";

/// Chromium extension ids allowed to start the host (`allowed_origins`).
/// The first is fixed by the `key` in the extension's manifest.json (dev
/// and self-hosted builds); a Chrome Web Store id is added here once the
/// extension is published.
pub const CHROMIUM_EXTENSION_IDS: &[&str] = &["balnjlpkceljlikpdhhchlpgengbfmel"];

/// Firefox extension id (`browser_specific_settings.gecko.id`).
pub const FIREFOX_EXTENSION_ID: &str = "browser@vykey";
