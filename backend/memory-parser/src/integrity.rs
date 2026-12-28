//! Module integrity: verify the on-disk files behind loaded modules against a
//! known-good SHA-256 set. Detects trojanized / replaced libraries — a module
//! that is mapped into the process but whose file on disk no longer matches the
//! vendor's hash.
//!
//! Scope note: this checks the *file on disk* (hash DB + backing files), which
//! is hash-comparable and catches supply-chain tampering. Detecting an *in-memory*
//! inline hook (code patched after load) is a separate, relocation-aware diff and
//! is not attempted here — a raw memory-vs-file byte hash would false-positive on
//! every ASLR relocation. Files are only read when the DB references them (or in
//! strict mode), so analysis stays off-disk unless `--known-good` is given.

use crate::anomaly::{Anomaly, Confidence};
use crate::sha256::sha256_hex;
use std::collections::{HashMap, HashSet};

pub struct HashDb {
    by_key: HashMap<String, String>, // lowercased path or basename -> expected sha256
}

impl HashDb {
    fn get(&self, path: &str) -> Option<&String> {
        self.by_key
            .get(&path.to_ascii_lowercase())
            .or_else(|| self.by_key.get(&basename(path).to_ascii_lowercase()))
    }
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_module(p: &str) -> bool {
    let b = basename(p).to_ascii_lowercase();
    b.ends_with(".so") || b.contains(".so.") || b.ends_with(".dll")
        || p.contains("/site-packages/") || p.contains("/dist-packages/")
}

/// Parse a hash set. Accepts both orders — `sha256  path` (sha256sum output) and
/// `path  sha256`. Blank lines and `#` comments are ignored.
pub fn parse_hashdb(text: &str) -> HashDb {
    let mut by_key = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let (hash, path) = if is_hex64(parts[0]) {
            (parts[0], parts[parts.len() - 1])
        } else if is_hex64(parts[parts.len() - 1]) {
            (parts[parts.len() - 1], parts[0])
        } else {
            continue;
        };
        let h = hash.to_ascii_lowercase();
        by_key.insert(path.to_ascii_lowercase(), h.clone());
        by_key.insert(basename(path).to_ascii_lowercase(), h);
    }
    HashDb { by_key }
}

/// Verify backing files behind `paths`. A mismatch is `module_tampering`; in
/// `strict` mode, a loaded module not present in the set is `unknown_module`.
/// Files resolve from `module_root` (e.g. a mounted image) before the host.
pub fn check(paths: &[String], db: &HashDb, strict: bool, module_root: Option<&std::path::Path>) -> Vec<Anomaly> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in paths {
        let path = raw.trim_end_matches(" (deleted)").trim();
        if !seen.insert(path.to_string()) {
            continue;
        }
        let expected = db.get(path);
        if expected.is_none() && !(strict && is_module(path)) {
            continue; // nothing to check against
        }
        let bytes = match crate::core::read_module(path, module_root) {
            Some(b) => b,
            None => continue, // file not on the analysis host / image -> can't verify
        };
        let got = sha256_hex(&bytes);
        match expected {
            Some(exp) if *exp != got => out.push(Anomaly {
                kind: "module_tampering",
                start: 0,
                end: 0,
                confidence: Confidence::High,
                detail: format!(
                    "on-disk module {} does not match its known-good hash (expected {}…, got {}…) — replaced or tampered",
                    path, &exp[..12], &got[..12]
                ),
            }),
            Some(_) => {} // verified good
            None => out.push(Anomaly {
                kind: "unknown_module",
                start: 0,
                end: 0,
                confidence: Confidence::Low,
                detail: format!("{} is loaded but is not in the known-good set", path),
            }),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn tmp(content: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("sentinel-int-{}-{}.bin", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn verified_file_raises_nothing_tampered_file_flags() {
        let good = tmp(b"legit library bytes");
        let good_hash = sha256_hex(b"legit library bytes");
        let path = good.to_string_lossy().to_string();

        let db = parse_hashdb(&format!("{good_hash}  {path}"));
        assert!(check(&[path.clone()], &db, false, None).is_empty()); // matches -> clean

        let bad_db = parse_hashdb(&format!("{}  {path}", "0".repeat(64)));
        let a = check(&[path.clone()], &bad_db, false, None);
        assert!(a.iter().any(|x| x.kind == "module_tampering" && x.confidence == Confidence::High));

        std::fs::remove_file(&good).ok();
    }

    #[test]
    fn strict_flags_unknown_module() {
        let f = tmp(b"\x7fELF some .so");
        let path = format!("{}.so", f.to_string_lossy()); // make it look like a module
        std::fs::rename(&f, &path).unwrap();
        let empty = parse_hashdb("");
        let a = check(&[path.clone()], &empty, true, None);
        assert!(a.iter().any(|x| x.kind == "unknown_module"));
        // without strict, an unknown module is silent
        assert!(check(&[path.clone()], &empty, false, None).is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn basename_match_and_deleted_suffix() {
        let f = tmp(b"libc impl");
        let path = f.to_string_lossy().to_string();
        let base = basename(&path);
        let db = parse_hashdb(&format!("{}  {}", "0".repeat(64), base)); // keyed by basename
        // path carries the kernel's "(deleted)" marker; we still resolve the file
        let a = check(&[format!("{path} (deleted)")], &db, false, None);
        assert!(a.iter().any(|x| x.kind == "module_tampering"));
        std::fs::remove_file(&f).ok();
    }
}
