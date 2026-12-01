//! Password-recovery oracle for a memory dump. NOT shipped — a security-test
//! helper. For each printable string in the dump it tries `Vault::unlock`
//! against a vault's stored salt + verifier; the one that succeeds is the
//! master password. This is the robust alternative to grepping: it tells a
//! real password apart from any look-alike UI string.
//!
//!   cargo run -p vykey-core --release --example pwfind -- <dump> <vault-name> [db-path]
//!
//! `db-path` defaults to the app's DB (`$VYKEY_DB_PATH` or the per-user path).
//! Argon2id runs once per distinct candidate, so this is slow by design; the
//! candidate set is filtered to plausible passwords first.

use std::collections::HashSet;
use std::path::PathBuf;

use vykey_core::{Store, Vault};

fn main() {
    let mut args = std::env::args().skip(1);
    let dump = args
        .next()
        .expect("usage: pwfind <dump> <vault-name> [db-path]");
    let vault_name = args
        .next()
        .expect("usage: pwfind <dump> <vault-name> [db-path]");
    let db_path = args
        .next()
        .map(PathBuf::from)
        .or_else(vykey_core::paths::default_db_path)
        .expect("no db path given and no default could be resolved");

    let store = Store::open(&db_path).expect("open db");
    let meta = store.vault_meta(&vault_name).expect("vault not found");

    let bytes = std::fs::read(&dump).expect("read dump");
    let candidates = extract_candidates(&bytes);
    eprintln!("{} distinct candidate strings", candidates.len());

    for (i, cand) in candidates.iter().enumerate() {
        if i % 200 == 0 {
            eprintln!("  tried {i}/{}", candidates.len());
        }
        if Vault::unlock(meta.clone(), cand).is_ok() {
            println!("FOUND master password: {cand:?}");
            return;
        }
    }
    println!("not found among {} candidates", candidates.len());
}

/// Printable-ASCII and UTF-8 runs that look like a password: length 1..=128,
/// no whitespace. Kept as a set so Argon2 runs once per distinct string.
fn extract_candidates(bytes: &[u8]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        let printable = b.is_ascii_graphic();
        match (printable, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                push_run(&bytes[s..i], &mut seen, &mut out);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        push_run(&bytes[s..], &mut seen, &mut out);
    }
    out
}

fn push_run(run: &[u8], seen: &mut HashSet<String>, out: &mut Vec<String>) {
    if let Ok(s) = std::str::from_utf8(run)
        && (1..=128).contains(&s.chars().count())
        && seen.insert(s.to_owned())
    {
        out.push(s.to_owned());
    }
}
