//! Browser extension support: runs the `vykey-bridge` server while the
//! setting is on, answers the extension's requests from the open vault and
//! asks the user to confirm new browsers.
//!
//! Requests arrive on connection threads; they are answered on the UI
//! thread (where the vault lives) through [`on_ui`].

use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, Timer, VecModel};
use vykey_biometric::{self as biometric, Availability};
use vykey_bridge::matching;
use vykey_bridge::protocol::{
    Command, Login, Reply, RequestError, ResponseResult, Secret, UnlockOptions,
};
use vykey_bridge::server::{Handler, Pairing, Server};
use vykey_core::{EntryKind, Vault, VaultMeta, totp};

use super::{APP, App, BrowserClient, Screen, now_unix};

/// Longest wait for the UI thread to answer a request.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the pairing dialog waits for the user.
const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);
/// Wrong master passwords from the browser allowed before each further
/// attempt has to wait (doubling, up to [`MAX_PASSWORD_DELAY`]).
const FREE_PASSWORD_ATTEMPTS: u32 = 3;
const MAX_PASSWORD_DELAY: Duration = Duration::from_secs(300);

/// Runs `f` with the app state on the UI thread and waits for its result;
/// `None` if the app is gone or does not answer in `timeout`.
fn on_ui<R: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce(&mut App) -> R + Send + 'static,
) -> Option<R> {
    let (tx, rx) = mpsc::channel();
    slint::invoke_from_event_loop(move || {
        if let Some(r) = APP.with_borrow_mut(|app| app.as_mut().map(f)) {
            let _ = tx.send(r);
        }
    })
    .ok()?;
    rx.recv_timeout(timeout).ok()
}

struct DesktopHandler;

impl Handler for DesktopHandler {
    fn command(&self, command: Command) -> ResponseResult {
        if let Command::UnlockPassword { password } = command {
            return unlock_with_password(password);
        }
        on_ui(COMMAND_TIMEOUT, move |app| app.browser_command(command))
            .unwrap_or(ResponseResult::Error(RequestError::Failed))
    }

    fn confirm_pairing(&self, name: &str, code: &str) -> Pairing {
        let (name, code) = (name.to_owned(), code.to_owned());
        let Some(Some(answer)) = on_ui(COMMAND_TIMEOUT, move |app| app.ask_pairing(&name, &code))
        else {
            return Pairing::Busy;
        };
        match answer.recv_timeout(PAIRING_TIMEOUT) {
            Ok(true) => Pairing::Accepted,
            Ok(false) => Pairing::Denied,
            Err(_) => {
                // Nobody answered: close the dialog.
                let _ = on_ui(COMMAND_TIMEOUT, |app| app.answer_pairing(false));
                Pairing::Denied
            }
        }
    }
}

/// Master password typed in the extension: checked here, on the
/// connection thread (Argon2 takes a while), the vault opened on the UI
/// thread.
fn unlock_with_password(password: Secret) -> ResponseResult {
    let target = on_ui(COMMAND_TIMEOUT, App::password_unlock_target);
    let meta = match target {
        Some(Ok(Some(meta))) => meta,
        // Opened meanwhile.
        Some(Ok(None)) => return ResponseResult::Ok(Reply::Done {}),
        Some(Err(e)) => return ResponseResult::Error(e),
        None => return ResponseResult::Error(RequestError::Failed),
    };
    let result = Vault::unlock(meta, &password.0);
    drop(password);
    match result {
        Ok(vault) => {
            let _ = on_ui(COMMAND_TIMEOUT, move |app| app.browser_unlocked(vault));
            ResponseResult::Ok(Reply::Done {})
        }
        Err(vykey_core::Error::WrongPassword) => {
            let _ = on_ui(COMMAND_TIMEOUT, App::browser_password_failed);
            ResponseResult::Error(RequestError::WrongPassword)
        }
        Err(_) => ResponseResult::Error(RequestError::Failed),
    }
}

/// Wait before the next password from the browser after `failures` wrong
/// ones in a row: none for the first few, then 2 s, 4 s, … up to 5 min.
fn password_delay(failures: u32) -> Option<Duration> {
    let over = failures.checked_sub(FREE_PASSWORD_ATTEMPTS)?;
    Some(Duration::from_secs(2u64 << over.min(8)).min(MAX_PASSWORD_DELAY))
}

/// Bridge state kept in [`App`].
#[derive(Default)]
pub(crate) struct BrowserState {
    server: Option<Server>,
    /// Answers the open pairing dialog.
    pairing: Option<mpsc::Sender<bool>>,
    /// Refreshes the list of browsers once a pairing is saved.
    refresh: Timer,
    /// Wrong master passwords from the browser in a row.
    failures: u32,
    /// No password from the browser is checked before this.
    retry_after: Option<Instant>,
}

impl App {
    fn browser_state_path(&self) -> Option<PathBuf> {
        Some(
            self.settings_path
                .as_deref()?
                .parent()?
                .join("browser.json"),
        )
    }

    /// At start: serve the extension if the setting is on. Failures are
    /// silent here; the settings page shows the switch as it is saved.
    pub(crate) fn init_browser(&mut self) {
        if self.settings.browser_integration {
            let _ = self.enable_browser();
        }
        self.update_browser_ui();
    }

    /// Registers the native messaging host (again: the app may have moved)
    /// and starts answering.
    fn enable_browser(&mut self) -> Result<(), String> {
        if self.browser.server.is_none() {
            let path = self
                .browser_state_path()
                .ok_or_else(|| self.say(|tr| tr.invoke_settings_save_failed()))?;
            let server = Server::open(path).map_err(|e| e.to_string())?;
            self.browser.server = Some(server);
        }
        let proxy = vykey_bridge::install::proxy_next_to_exe()
            .ok_or_else(|| self.say(|tr| tr.invoke_browser_no_proxy()))?;
        vykey_bridge::install::install(&proxy).map_err(|e| e.to_string())?;
        let server = self.browser.server.as_ref().expect("opened above");
        match server.start(Arc::new(DesktopHandler)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(self.say(|tr| tr.invoke_browser_in_use()));
            }
            Err(e) => return Err(e.to_string()),
        }
        server.set_enabled(true);
        Ok(())
    }

    /// Settings switch.
    pub(crate) fn set_browser(&mut self, on: bool) {
        if on {
            if let Err(details) = self.enable_browser() {
                self.update_browser_ui();
                let text = self.say(|tr| tr.invoke_browser_failed(details.as_str().into()));
                self.toast(&text);
                return;
            }
        } else {
            if let Some(server) = &self.browser.server {
                server.set_enabled(false);
            }
            let _ = vykey_bridge::install::uninstall();
        }
        self.settings.browser_integration = on;
        self.save_settings();
        self.update_browser_ui();
        let text = self.say(|tr| {
            if on {
                tr.invoke_browser_on()
            } else {
                tr.invoke_browser_off()
            }
        });
        self.toast(&text);
    }

    /// Settings switch: master password from the extension's popup.
    pub(crate) fn set_browser_password(&mut self, on: bool) {
        self.settings.browser_password_unlock = on;
        self.save_settings();
        self.update_browser_ui();
    }

    pub(crate) fn update_browser_ui(&self) {
        let ui = self.ui();
        ui.set_browser_enabled(self.settings.browser_integration);
        ui.set_browser_password(self.settings.browser_password_unlock);
        let clients: Vec<BrowserClient> = self
            .browser
            .server
            .as_ref()
            .map(Server::clients)
            .unwrap_or_default()
            .into_iter()
            .map(|c| BrowserClient {
                id: c.id.into(),
                name: c.name.into(),
            })
            .collect();
        ui.set_browser_clients(ModelRc::new(VecModel::from(clients)));
    }

    pub(crate) fn forget_browser(&mut self, id: &str) {
        let Some(server) = &self.browser.server else {
            return;
        };
        let name = server
            .clients()
            .into_iter()
            .find(|c| c.id == id)
            .map(|c| c.name)
            .unwrap_or_default();
        match server.forget(id) {
            Ok(()) => {
                let text = self.say(|tr| tr.invoke_browser_forgotten(name.as_str().into()));
                self.toast(&text);
            }
            Err(_) => self.toast(&self.say(|tr| tr.invoke_settings_save_failed())),
        }
        self.update_browser_ui();
    }

    /// Opens the pairing dialog; `None` if one is already open.
    fn ask_pairing(&mut self, name: &str, code: &str) -> Option<mpsc::Receiver<bool>> {
        if self.browser.pairing.is_some() {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        self.browser.pairing = Some(tx);
        let ui = self.ui();
        ui.set_pair_name(name.into());
        ui.set_pair_code(code.into());
        ui.set_pair_open(true);
        self.raise_window();
        Some(rx)
    }

    /// The user's answer (or a timeout) closes the dialog.
    pub(crate) fn answer_pairing(&mut self, accepted: bool) {
        self.ui().set_pair_open(false);
        if let Some(tx) = self.browser.pairing.take() {
            let _ = tx.send(accepted);
        }
        if accepted {
            let name = self.ui().get_pair_name();
            self.toast(&self.say(|tr| tr.invoke_browser_connected(name.clone())));
            // The server saves the new browser right after the answer.
            self.browser.refresh.start(
                slint::TimerMode::SingleShot,
                Duration::from_millis(300),
                || {
                    let _ = APP.with_borrow(|app| app.as_ref().map(App::update_browser_ui));
                },
            );
        }
    }

    fn raise_window(&self) {
        let ui = self.ui();
        ui.window().set_minimized(false);
        let _ = ui.show();
    }

    /// The vault the unlock screen offers, if it is showing.
    fn unlock_target(&self) -> Option<VaultMeta> {
        let ui = self.ui();
        if self.vault.is_some() || ui.get_screen() != Screen::Unlock || ui.get_create_mode() {
            return None;
        }
        let i = usize::try_from(ui.get_vault_index()).ok()?;
        self.vaults.get(i).cloned()
    }

    /// Whether a finger can open `meta` now: reader ready, fingerprint
    /// unlock on for it, its key still stored.
    fn fingerprint_ready(&self, meta: &VaultMeta) -> bool {
        self.fp_support == Availability::Ready
            && self.settings.fingerprint(&meta.id)
            && biometric::has_key(&meta.id)
    }

    fn unlock_options(&self) -> Option<UnlockOptions> {
        let meta = self.unlock_target()?;
        Some(UnlockOptions {
            fingerprint: self.fingerprint_ready(&meta),
            password: self.settings.browser_password_unlock,
            vault: meta.name,
        })
    }

    /// What a password from the browser is checked against; `Ok(None)` if
    /// a vault is already open.
    fn password_unlock_target(&mut self) -> Result<Option<VaultMeta>, RequestError> {
        if self.vault.is_some() {
            return Ok(None);
        }
        if !self.settings.browser_password_unlock {
            return Err(RequestError::NotAllowed);
        }
        if self.browser.retry_after.is_some_and(|t| Instant::now() < t) {
            return Err(RequestError::TooManyAttempts);
        }
        self.unlock_target()
            .map(Some)
            .ok_or(RequestError::NotAllowed)
    }

    fn browser_password_failed(&mut self) {
        self.browser.failures = self.browser.failures.saturating_add(1);
        self.browser.retry_after =
            password_delay(self.browser.failures).map(|d| Instant::now() + d);
    }

    fn browser_unlocked(&mut self, vault: Vault) {
        self.browser.failures = 0;
        self.browser.retry_after = None;
        // Typed by the user: renews the fingerprint key like any password.
        self.finish_unlock(Ok(vault), true);
    }

    /// Answers one request of a paired extension.
    fn browser_command(&mut self, command: Command) -> ResponseResult {
        match command {
            Command::Status => {
                return ResponseResult::Ok(Reply::Status {
                    locked: self.vault.is_none(),
                    vault: self.vault.as_ref().map(|v| v.meta().name.clone()),
                    unlock: self.unlock_options(),
                });
            }
            Command::Show => {
                self.raise_window();
                return ResponseResult::Ok(Reply::Done {});
            }
            Command::UnlockFingerprint => {
                if self.vault.is_some() {
                    return ResponseResult::Ok(Reply::Done {});
                }
                if !self
                    .unlock_target()
                    .is_some_and(|m| self.fingerprint_ready(&m))
                {
                    return ResponseResult::Error(RequestError::NotAllowed);
                }
                // The unlock screen's own check: restarted if it timed out,
                // left alone if it is already waiting.
                self.start_fingerprint();
                return ResponseResult::Ok(Reply::Done {});
            }
            _ => {}
        }
        if self.vault.is_none() {
            return ResponseResult::Error(RequestError::Locked);
        }
        let result = match command {
            Command::Status
            | Command::Show
            | Command::UnlockFingerprint
            | Command::UnlockPassword { .. } => unreachable!("answered above"),
            Command::Logins { url } => {
                let mut found: Vec<_> = self
                    .entries
                    .iter()
                    .filter(|e| e.kind == EntryKind::Login)
                    .filter_map(|e| {
                        let quality = matching::matches(e.url.as_deref()?, &url)?;
                        Some((quality, e.title.to_lowercase(), e))
                    })
                    .collect();
                found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
                Some(Reply::Logins {
                    logins: found
                        .into_iter()
                        .map(|(_, _, e)| Login {
                            id: e.id.clone(),
                            title: e.title.clone(),
                            username: e.username.clone().unwrap_or_default(),
                            has_totp: e.totp_secret.is_some(),
                        })
                        .collect(),
                })
            }
            Command::Fill { entry, url } => {
                self.matching_login(&entry, &url)
                    .map(|e| Reply::Credentials {
                        username: e.username.clone().unwrap_or_default(),
                        password: e.password.clone().unwrap_or_default(),
                    })
            }
            Command::Totp { entry, url } => self.matching_login(&entry, &url).and_then(|e| {
                let now = now_unix().max(0) as u64;
                let code = totp::code(e.totp_secret.as_deref()?, now, e.totp_digits, e.totp_period)
                    .ok()?;
                Some(Reply::Totp {
                    code,
                    remaining: u64::from(totp::remaining(now, e.totp_period)),
                })
            }),
        };
        match result {
            Some(reply) => ResponseResult::Ok(reply),
            None => ResponseResult::Error(RequestError::NotFound),
        }
    }

    /// The login `id`, if it may be filled on `url`.
    fn matching_login(&self, id: &str, url: &str) -> Option<&vykey_core::Entry> {
        self.entries.iter().find(|e| {
            e.id == id
                && e.kind == EntryKind::Login
                && e.url
                    .as_deref()
                    .is_some_and(|site| matching::matches(site, url).is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_delays_grow() {
        assert_eq!(password_delay(0), None);
        assert_eq!(password_delay(2), None);
        assert_eq!(password_delay(3), Some(Duration::from_secs(2)));
        assert_eq!(password_delay(4), Some(Duration::from_secs(4)));
        assert_eq!(password_delay(9), Some(Duration::from_secs(128)));
        assert_eq!(password_delay(10), Some(Duration::from_secs(256)));
        assert_eq!(password_delay(11), Some(MAX_PASSWORD_DELAY));
        assert_eq!(password_delay(u32::MAX), Some(MAX_PASSWORD_DELAY));
    }
}
