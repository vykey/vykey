//! Makes the master password and vault data hard to read out of a client
//! process's memory, on every platform:
//!
//! - [`ZeroingAlloc`]: a global allocator that wipes every block when it is
//!   freed. Secrets get copied in places we do not control (the GUI
//!   toolkit's strings, a `String` growing while a password is typed,
//!   terminal prompt buffers); with this, a freed copy no longer lingers in
//!   the heap until reused.
//! - [`harden_process`]: no core dumps, and no memory reads from other
//!   processes of the same user where the OS allows denying them.
//!
//! Neither stops an attacker with root / administrator rights or one that
//! reads memory while a secret is live; they remove the cheap ways (a
//! `gcore`, a crash dump, a heap scan after unlock).

use std::alloc::{GlobalAlloc, Layout, System};

/// System allocator that zeroes each block before freeing it (also the old
/// block on `realloc`). Install it in a binary:
///
/// ```ignore
/// #[global_allocator]
/// static ALLOC: vykey_harden::ZeroingAlloc = vykey_harden::ZeroingAlloc;
/// ```
pub struct ZeroingAlloc;

/// Zeroes `len` bytes at `ptr` in a way the optimiser cannot drop as a dead
/// store before `free`.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
#[inline]
unsafe fn wipe(ptr: *mut u8, len: usize) {
    // SAFETY: guaranteed by the caller.
    unsafe { std::ptr::write_bytes(ptr, 0, len) };
    // The pointer escapes into an opaque barrier, so the zeroing above has
    // an observer and is kept.
    std::hint::black_box(ptr);
}

// SAFETY: every method forwards to `System` with the same layout contract;
// the extra work only writes inside blocks this allocator owns.
unsafe impl GlobalAlloc for ZeroingAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes.
        unsafe {
            wipe(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }

    /// Always allocates a new block and wipes the old one: the system
    /// `realloc` may move the data and free the old block unwiped.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `new_size` with `layout.align()` is a
        // valid layout.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has non-zero size (contract of `realloc`).
        let new = unsafe { System.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: both blocks are live, distinct and at least this long.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new
    }
}

/// Applies the OS-level protections. Call first thing in `main`. Failures
/// are ignored: the app works without them, just less protected.
pub fn harden_process() {
    platform::harden();
}

#[cfg(unix)]
mod platform {
    use rustix::process::{Resource, Rlimit, setrlimit};

    pub fn harden() {
        // No core file on a crash, so the heap (data key, open entries)
        // never lands on disk.
        let _ = setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
        // Linux/Android: not dumpable also means other processes of the
        // same user cannot ptrace us or read /proc/<pid>/mem, and
        // systemd-coredump skips us. macOS gets the same from the hardened
        // runtime (codesign --options runtime, no get-task-allow).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = rustix::process::set_dumpable_behavior(
            rustix::process::DumpableBehavior::NotDumpable,
        );
    }
}

#[cfg(windows)]
mod platform {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// Protected DACL for our process object: SYSTEM keeps full access; the
    /// owner (OW, which also replaces the owner's implicit READ_CONTROL and
    /// WRITE_DAC, so it cannot loosen this again) may only wait on, query
    /// and terminate the process — no PROCESS_VM_READ, no handle
    /// duplication, no thread injection. 0x101001 = SYNCHRONIZE |
    /// PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE. Administrators
    /// with SeDebugPrivilege bypass DACLs.
    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)";

    pub fn harden() {
        let sddl: Vec<u16> = SDDL.encode_utf16().chain([0]).collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd
        // descriptor, freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return;
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = null_mut();
        // SAFETY: `sd` is a valid descriptor; `dacl` points into it.
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        if ok != 0 && present != 0 {
            // SAFETY: the pseudo-handle of our own process has full access;
            // `dacl` is valid while `sd` lives.
            unsafe {
                SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                );
            }
        }
        // SAFETY: allocated by the conversion above, not used afterwards.
        unsafe { LocalFree(sd as HLOCAL) };
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    pub fn harden() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realloc_keeps_contents() {
        let a = ZeroingAlloc;
        let layout = Layout::from_size_align(8, 1).unwrap();
        // SAFETY: plain allocate / grow / shrink / free cycle.
        unsafe {
            let p = a.alloc(layout);
            assert!(!p.is_null());
            std::ptr::copy_nonoverlapping(b"hunter22".as_ptr(), p, 8);
            let p = a.realloc(p, layout, 64);
            assert_eq!(std::slice::from_raw_parts(p, 8), b"hunter22");
            let p = a.realloc(p, Layout::from_size_align(64, 1).unwrap(), 4);
            assert_eq!(std::slice::from_raw_parts(p, 4), b"hunt");
            a.dealloc(p, Layout::from_size_align(4, 1).unwrap());
        }
    }

    #[test]
    fn harden_is_harmless() {
        harden_process();
        harden_process();
    }
}
