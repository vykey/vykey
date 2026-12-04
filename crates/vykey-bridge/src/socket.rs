//! Where the app listens for the proxy.
//!
//! - Linux: `$XDG_RUNTIME_DIR/vykey-bridge.sock`, else
//!   `/tmp/vykey-<uid>/vykey-bridge.sock` in a directory only we may enter.
//! - macOS: the per-user `$TMPDIR`.
//! - Windows: the named pipe `\\.\pipe\vykey-bridge-<user>`.
//!
//! Who can reach the socket matters less than it seems: nothing secret is
//! said without the pairing key ([`crate::crypto`]).

use std::io;

use interprocess::local_socket::{ConnectOptions, ListenerOptions, Name, prelude::*};
pub use interprocess::local_socket::{Listener, Stream};

#[cfg(unix)]
const FILE_NAME: &str = "vykey-bridge.sock";

/// Path of the socket file.
#[cfg(unix)]
pub fn path() -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if cfg!(target_os = "linux")
        && let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty())
    {
        return Ok(std::path::PathBuf::from(dir).join(FILE_NAME));
    }
    let tmp = std::env::temp_dir();
    if cfg!(target_os = "macos") {
        // $TMPDIR is per user (/var/folders/…) and mode 0700.
        return Ok(tmp.join(FILE_NAME));
    }
    let uid = rustix::process::getuid().as_raw();
    let dir = tmp.join(format!("vykey-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // Someone else may have created it first in the shared /tmp.
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a private directory of this user", dir.display()),
        ));
    }
    Ok(dir.join(FILE_NAME))
}

fn name() -> io::Result<Name<'static>> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::GenericFilePath;
        path()?.to_fs_name::<GenericFilePath>()
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::GenericNamespaced;
        let user = std::env::var("USERNAME").unwrap_or_default();
        let user: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        format!("vykey-bridge-{user}").to_ns_name::<GenericNamespaced>()
    }
}

/// Connects to a running app.
pub fn connect() -> io::Result<Stream> {
    ConnectOptions::new().name(name()?).connect_sync()
}

/// Starts listening. Fails with `AddrInUse` if another vykey already does;
/// a stale socket file of a crashed one is replaced.
pub fn listen() -> io::Result<Listener> {
    if connect().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another vykey is listening",
        ));
    }
    ListenerOptions::new()
        .name(name()?)
        .try_overwrite(true)
        .create_sync()
}

/// [`listen`] on another socket file (tests, custom setups).
#[cfg(unix)]
pub fn listen_at(path: &std::path::Path) -> io::Result<Listener> {
    use interprocess::local_socket::GenericFilePath;
    ListenerOptions::new()
        .name(path.to_fs_name::<GenericFilePath>()?)
        .try_overwrite(true)
        .create_sync()
}

/// [`connect`] to another socket file (tests, custom setups).
#[cfg(unix)]
pub fn connect_at(path: &std::path::Path) -> io::Result<Stream> {
    use interprocess::local_socket::GenericFilePath;
    ConnectOptions::new()
        .name(path.to_fs_name::<GenericFilePath>()?)
        .connect_sync()
}
