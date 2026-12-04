//! Registers `vykey-proxy` as a native messaging host with the browsers of
//! the current user, so the extension can start it.
//!
//! - Linux and macOS: a manifest file in each installed browser's
//!   `NativeMessagingHosts` directory (browsers whose profile directory does
//!   not exist are skipped).
//! - Windows: manifest files in `%APPDATA%\vykey\native-messaging`, and a
//!   registry key per browser under `HKCU\Software\…\NativeMessagingHosts`
//!   pointing at them.
//!
//! Browsers installed as Flatpak or Snap packages cannot start programs
//! outside their sandbox and are not supported.

use std::io;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::{CHROMIUM_EXTENSION_IDS, FIREFOX_EXTENSION_ID, HOST_NAME};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Chromium,
    Firefox,
}

/// Manifest telling a browser how to start the host at `proxy`.
pub fn manifest(family: Family, proxy: &Path) -> String {
    let mut m = json!({
        "name": HOST_NAME,
        "description": "vykey password manager",
        "path": proxy,
        "type": "stdio",
    });
    match family {
        Family::Chromium => {
            m["allowed_origins"] = CHROMIUM_EXTENSION_IDS
                .iter()
                .map(|id| format!("chrome-extension://{id}/"))
                .collect();
        }
        Family::Firefox => m["allowed_extensions"] = json!([FIREFOX_EXTENSION_ID]),
    }
    serde_json::to_string_pretty(&m).expect("JSON value")
}

/// A browser and where its manifest goes.
#[cfg(unix)]
struct Browser {
    name: &'static str,
    family: Family,
    /// Profile root: the browser counts as installed if it exists.
    root: PathBuf,
    /// Directory for the manifest.
    hosts: PathBuf,
}

#[cfg(unix)]
fn browsers() -> Vec<Browser> {
    let Some(home) = std::env::home_dir() else {
        return Vec::new();
    };
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|d| !d.is_empty())
        .map_or_else(|| home.join(".config"), PathBuf::from);
    browsers_at(&home, &config)
}

/// Browsers for the home directory `home` and, on Linux, the config
/// directory `config`.
#[cfg(unix)]
fn browsers_at(home: &Path, config: &Path) -> Vec<Browser> {
    let chromium = |name, root: PathBuf| Browser {
        name,
        family: Family::Chromium,
        hosts: root.join("NativeMessagingHosts"),
        root,
    };
    if cfg!(target_os = "macos") {
        let support = home.join("Library/Application Support");
        vec![
            chromium("Google Chrome", support.join("Google/Chrome")),
            chromium("Chromium", support.join("Chromium")),
            chromium("Brave", support.join("BraveSoftware/Brave-Browser")),
            chromium("Microsoft Edge", support.join("Microsoft Edge")),
            chromium("Vivaldi", support.join("Vivaldi")),
            Browser {
                name: "Firefox",
                family: Family::Firefox,
                root: support.join("Firefox"),
                hosts: support.join("Mozilla/NativeMessagingHosts"),
            },
        ]
    } else {
        vec![
            chromium("Google Chrome", config.join("google-chrome")),
            chromium("Chromium", config.join("chromium")),
            chromium("Brave", config.join("BraveSoftware/Brave-Browser")),
            chromium("Microsoft Edge", config.join("microsoft-edge")),
            chromium("Vivaldi", config.join("vivaldi")),
            Browser {
                name: "Firefox",
                family: Family::Firefox,
                root: home.join(".mozilla"),
                hosts: home.join(".mozilla/native-messaging-hosts"),
            },
            Browser {
                name: "LibreWolf",
                family: Family::Firefox,
                root: home.join(".librewolf"),
                hosts: home.join(".librewolf/native-messaging-hosts"),
            },
        ]
    }
}

#[cfg(unix)]
fn manifest_file() -> String {
    format!("{HOST_NAME}.json")
}

/// Installs the host for every browser found; returns their names.
#[cfg(unix)]
pub fn install(proxy: &Path) -> io::Result<Vec<&'static str>> {
    install_into(browsers(), proxy)
}

#[cfg(unix)]
fn install_into(browsers: Vec<Browser>, proxy: &Path) -> io::Result<Vec<&'static str>> {
    let mut done = Vec::new();
    for b in browsers.into_iter().filter(|b| b.root.is_dir()) {
        std::fs::create_dir_all(&b.hosts)?;
        std::fs::write(b.hosts.join(manifest_file()), manifest(b.family, proxy))?;
        done.push(b.name);
    }
    Ok(done)
}

/// Removes what [`install`] wrote.
#[cfg(unix)]
pub fn uninstall() -> io::Result<()> {
    uninstall_from(browsers())
}

#[cfg(unix)]
fn uninstall_from(browsers: Vec<Browser>) -> io::Result<()> {
    for b in browsers {
        match std::fs::remove_file(b.hosts.join(manifest_file())) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether the host is registered with at least one browser.
#[cfg(unix)]
pub fn is_installed() -> bool {
    installed_in(&browsers())
}

#[cfg(unix)]
fn installed_in(browsers: &[Browser]) -> bool {
    browsers
        .iter()
        .any(|b| b.hosts.join(manifest_file()).is_file())
}

#[cfg(windows)]
const REGISTRY: &[(&str, Family)] = &[
    (
        r"Software\Google\Chrome\NativeMessagingHosts",
        Family::Chromium,
    ),
    (r"Software\Chromium\NativeMessagingHosts", Family::Chromium),
    (
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        Family::Chromium,
    ),
    (
        r"Software\Microsoft\Edge\NativeMessagingHosts",
        Family::Chromium,
    ),
    (r"Software\Mozilla\NativeMessagingHosts", Family::Firefox),
];

#[cfg(windows)]
fn manifest_dir() -> io::Result<PathBuf> {
    let appdata = std::env::var_os("APPDATA")
        .filter(|d| !d.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "%APPDATA% is not set"))?;
    Ok(PathBuf::from(appdata)
        .join("vykey")
        .join("native-messaging"))
}

#[cfg(windows)]
pub fn install(proxy: &Path) -> io::Result<Vec<&'static str>> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let dir = manifest_dir()?;
    std::fs::create_dir_all(&dir)?;
    let file = |family| {
        dir.join(match family {
            Family::Chromium => "chromium.json",
            Family::Firefox => "firefox.json",
        })
    };
    for family in [Family::Chromium, Family::Firefox] {
        std::fs::write(file(family), manifest(family, proxy))?;
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for (path, family) in REGISTRY {
        let (key, _) = hkcu.create_subkey(format!(r"{path}\{HOST_NAME}"))?;
        key.set_value("", &file(*family).as_os_str())?;
    }
    Ok(vec![
        "Google Chrome",
        "Chromium",
        "Brave",
        "Microsoft Edge",
        "Firefox",
    ])
}

#[cfg(windows)]
pub fn uninstall() -> io::Result<()> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for (path, _) in REGISTRY {
        match hkcu.delete_subkey(format!(r"{path}\{HOST_NAME}")) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    match std::fs::remove_dir_all(manifest_dir()?) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
pub fn is_installed() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    REGISTRY
        .iter()
        .any(|(path, _)| hkcu.open_subkey(format!(r"{path}\{HOST_NAME}")).is_ok())
}

/// The proxy binary installed next to the running executable (`vykey`
/// and `vykey-proxy` ship together).
pub fn proxy_next_to_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = if cfg!(windows) {
        "vykey-proxy.exe"
    } else {
        "vykey-proxy"
    };
    let proxy = exe.parent()?.join(name);
    proxy.is_file().then_some(proxy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests() {
        let chromium: serde_json::Value =
            serde_json::from_str(&manifest(Family::Chromium, Path::new("/opt/vykey-proxy")))
                .unwrap();
        assert_eq!(chromium["name"], HOST_NAME);
        assert_eq!(chromium["path"], "/opt/vykey-proxy");
        assert_eq!(
            chromium["allowed_origins"][0],
            "chrome-extension://balnjlpkceljlikpdhhchlpgengbfmel/"
        );
        let firefox: serde_json::Value =
            serde_json::from_str(&manifest(Family::Firefox, Path::new("/opt/vykey-proxy")))
                .unwrap();
        assert_eq!(firefox["allowed_extensions"][0], FIREFOX_EXTENSION_ID);
        assert!(firefox.get("allowed_origins").is_none());
    }

    /// Only browsers that are there get a manifest, and uninstall removes
    /// them again.
    #[cfg(target_os = "linux")]
    #[test]
    fn install_into_found_browsers() {
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        std::fs::create_dir_all(config.join("chromium")).unwrap();
        std::fs::create_dir_all(home.path().join(".mozilla")).unwrap();
        let browsers = || browsers_at(home.path(), &config);
        let done = install_into(browsers(), Path::new("/usr/bin/vykey-proxy")).unwrap();
        assert_eq!(done, ["Chromium", "Firefox"]);
        assert!(installed_in(&browsers()));
        assert!(
            config
                .join("chromium/NativeMessagingHosts/io.github.vykey.bridge.json")
                .is_file()
        );
        assert!(
            home.path()
                .join(".mozilla/native-messaging-hosts/io.github.vykey.bridge.json")
                .is_file()
        );
        assert!(!config.join("google-chrome").exists());
        uninstall_from(browsers()).unwrap();
        assert!(!installed_in(&browsers()));
    }
}
