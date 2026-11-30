#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Wipes freed memory: the master password and entries are copied into
/// Slint's strings, which are freed (not wiped) as the user types.
#[global_allocator]
static ALLOC: vykey_harden::ZeroingAlloc = vykey_harden::ZeroingAlloc;

fn main() -> Result<(), slint::PlatformError> {
    vykey_harden::harden_process();
    vykey_desktop::run()
}
