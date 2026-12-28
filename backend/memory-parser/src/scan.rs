//! Content hunting over raw memory bytes — two passes an analyst actually uses:
//!
//!  - [`iocs`]: carve candidate indicators (IPv4 literals, URLs, `.onion`
//!    hosts, shell one-liners) to pivot on.
//!  - [`scan_signatures`]: match caller-supplied byte patterns. This is the
//!    YARA-compatible hook: patterns come from a plain `name hex` rules file, so
//!    a full `yara-x` engine can replace the matcher without touching callers.
//!
//! Both are pure functions over a byte slice; the streaming sources feed them
//! bounded windows so memory stays flat on multi-GB dumps.

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ioc {
    pub kind: &'static str, // "url" | "ipv4" | "onion" | "command"
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct Signature {
    pub name: String,
    pub bytes: Vec<u8>,
}

// Default, low-false-positive string signatures of post-exploitation tooling.
// Matching any of these in a process's memory is strong evidence on its own.
const DEFAULT_RULES: &[(&str, &[u8])] = &[
    ("meterpreter", b"meterpreter"),
    ("cobalt_strike_beacon", b"beacon.dll"),
    ("cobalt_strike_pipe", b"\\\\.\\pipe\\MSSE-"),
    ("powershell_amsi_bypass", b"amsiInitFailed"),
    ("mimikatz", b"sekurlsa"),
    ("reflective_loader", b"ReflectiveLoader"),
];

pub fn default_signatures() -> Vec<Signature> {
    DEFAULT_RULES
        .iter()
        .map(|(n, b)| Signature { name: (*n).to_string(), bytes: b.to_vec() })
        .collect()
}

/// Parse a rules file: one `name  deadbeef` per line (name, then a hex pattern).
/// Blank lines and `#` comments are ignored. Bad lines are skipped, not fatal.
pub fn parse_rules(text: &str) -> Vec<Signature> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(name), Some(hex)) = (parts.next(), parts.next()) else { continue };
        if let Some(bytes) = parse_hex(hex.trim()) {
            if !bytes.is_empty() {
                out.push(Signature { name: name.to_string(), bytes });
            }
        }
    }
    out
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

/// Run both signature engines over a whole buffer: the built-in byte matcher
/// plus, when built with `--features yara`, the real yara-x engine on a bundled
/// rule set. Results are merged and de-duplicated. (The streaming core path uses
/// `scan_signatures` directly, per-window; yara-x scans whole buffers.)
pub fn run_signatures(data: &[u8], sigs: &[Signature], yara_corpus: Option<&std::path::Path>) -> Vec<String> {
    let mut out = scan_signatures(data, sigs);
    #[cfg(feature = "yara")]
    for name in yara_scan(data, yara_corpus) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    #[cfg(not(feature = "yara"))]
    let _ = yara_corpus;
    out
}

#[cfg(feature = "yara")]
const YARA_RULES: &str = r#"
rule meterpreter { strings: $a = "meterpreter" nocase condition: $a }
rule cobalt_strike_beacon { strings: $a = "beacon.dll" nocase condition: $a }
rule cobalt_strike_pipe { strings: $a = "\\\\.\\pipe\\MSSE-" condition: $a }
rule mimikatz { strings: $a = "sekurlsa" nocase condition: $a }
rule amsi_bypass { strings: $a = "amsiInitFailed" condition: $a }
rule reflective_loader { strings: $a = "ReflectiveLoader" condition: $a }
"#;

/// Real YARA matching via the pure-Rust yara-x engine (feature-gated so the
/// default build stays dependency-free). Scans the bundled rules plus any
/// external corpus, compiled separately so a parse error in one doesn't disable
/// the other. A large corpus is compiled once and cached (serialized) next to
/// the rules file, so it isn't recompiled on every run.
#[cfg(feature = "yara")]
fn yara_scan(data: &[u8], corpus: Option<&std::path::Path>) -> Vec<String> {
    let mut out = match yara_x::compile(YARA_RULES) {
        Ok(r) => scan_rules(data, &r),
        Err(_) => Vec::new(),
    };
    if let Some(path) = corpus {
        if let Some(rules) = compile_corpus(path) {
            for name in scan_rules(data, &rules) {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
    }
    out
}

#[cfg(feature = "yara")]
fn scan_rules(data: &[u8], rules: &yara_x::Rules) -> Vec<String> {
    let mut scanner = yara_x::Scanner::new(rules);
    match scanner.scan(data) {
        Ok(res) => res.matching_rules().map(|r| r.identifier().to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Compile a corpus file, reusing a serialized cache (`<file>.yrc`) when it is at
/// least as new as the source — so a big ruleset is compiled once, not per run.
#[cfg(feature = "yara")]
fn compile_corpus(path: &std::path::Path) -> Option<yara_x::Rules> {
    let cache = path.with_extension("yrc");
    let fresh = |a: &std::path::Path, b: &std::path::Path| -> bool {
        match (std::fs::metadata(a).and_then(|m| m.modified()), std::fs::metadata(b).and_then(|m| m.modified())) {
            (Ok(am), Ok(bm)) => am >= bm, // cache (a) at least as new as source (b)
            _ => false,
        }
    };
    if fresh(&cache, path) {
        if let Ok(bytes) = std::fs::read(&cache) {
            if let Ok(rules) = yara_x::Rules::deserialize(&bytes[..]) {
                return Some(rules);
            }
        }
    }
    let text = std::fs::read_to_string(path).ok()?;
    let rules = yara_x::compile(text.as_str()).ok()?;
    if let Ok(f) = std::fs::File::create(&cache) {
        let _ = rules.serialize_into(f); // best-effort; a failed cache write is non-fatal
    }
    Some(rules)
}

/// Signature names whose byte pattern occurs in `data` (built-in matcher).
pub fn scan_signatures(data: &[u8], sigs: &[Signature]) -> Vec<String> {
    let mut out = Vec::new();
    for s in sigs {
        if !s.bytes.is_empty() && contains(data, &s.bytes) {
            out.push(s.name.clone());
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Longest signature — the streaming sources carry this many bytes across chunk
/// boundaries so a pattern split across two reads is still found.
pub fn max_pattern_len(sigs: &[Signature]) -> usize {
    sigs.iter().map(|s| s.bytes.len()).max().unwrap_or(0)
}

/// Carve candidate indicators from raw bytes.
pub fn iocs(data: &[u8]) -> Vec<Ioc> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for run in ascii_runs(data, 6) {
        for ioc in classify(&run) {
            if seen.insert(ioc.clone()) {
                out.push(ioc);
            }
        }
    }
    out
}

/// Printable-ASCII runs of at least `min` chars.
fn ascii_runs(data: &[u8], min: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = Vec::new();
    for &b in data {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b);
        } else {
            if cur.len() >= min {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    runs.push(s.to_string());
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min {
        if let Ok(s) = std::str::from_utf8(&cur) {
            runs.push(s.to_string());
        }
    }
    runs
}

// Shell / download-cradle markers — specific enough to keep noise low.
const CMD_MARKERS: &[&str] = &[
    "powershell -enc", "-encodedcommand", "invoke-expression", "iex(", "iex (",
    "/bin/sh -c", "/bin/bash -c", "curl ", "wget ", "| sh", "|sh", "base64 -d",
    "certutil -urlcache", "bitsadmin /transfer", "nc -e", "chmod +x",
];

fn classify(s: &str) -> Vec<Ioc> {
    let mut out = Vec::new();
    let low = s.to_ascii_lowercase();

    for scheme in ["https://", "http://", "ftp://"] {
        let mut from = 0;
        while let Some(p) = low[from..].find(scheme) {
            let start = from + p;
            let end = s[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
                .map(|e| start + e)
                .unwrap_or(s.len());
            let url = s[start..end].to_string();
            let kind = if url.contains(".onion") { "onion" } else { "url" };
            out.push(Ioc { kind, value: url });
            from = end.max(start + scheme.len());
        }
    }

    for ip in find_ipv4(s) {
        out.push(Ioc { kind: "ipv4", value: ip });
    }

    if CMD_MARKERS.iter().any(|m| low.contains(m)) {
        out.push(Ioc { kind: "command", value: s.trim().chars().take(160).collect() });
    }
    out
}

/// Find dotted-quad IPv4 literals with valid 0-255 octets. Skips the common
/// `0.0.0.0` / `127.0.0.1` noise so results are worth looking at.
fn find_ipv4(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut octets = 0;
        let mut ok = true;
        let mut j = i;
        while octets < 4 {
            let seg_start = j;
            let mut val: u32 = 0;
            while j < b.len() && b[j].is_ascii_digit() && j - seg_start < 3 {
                val = val * 10 + (b[j] - b'0') as u32;
                j += 1;
            }
            if j == seg_start || val > 255 {
                ok = false;
                break;
            }
            octets += 1;
            if octets < 4 {
                if j < b.len() && b[j] == b'.' {
                    j += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
        // reject if the run continues into a longer number/version
        if ok && octets == 4 && !(j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.')) {
            let ip = s[start..j].to_string();
            if ip != "0.0.0.0" && ip != "127.0.0.1" {
                out.push(ip);
            }
            i = j;
        } else {
            i = start + 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_urls_ips_and_onion() {
        let data = b"junk\x00GET http://203.0.113.9/payload.bin HTTP\x00xmr.onionpool\x00http://abcdefghij234567.onion/cfg\x00";
        let got = iocs(data);
        assert!(got.iter().any(|i| i.kind == "url" && i.value == "http://203.0.113.9/payload.bin"));
        assert!(got.iter().any(|i| i.kind == "ipv4" && i.value == "203.0.113.9"));
        assert!(got.iter().any(|i| i.kind == "onion"));
    }

    #[test]
    fn flags_download_cradles() {
        let data = b"\x00powershell -enc SQBFAFgA...\x00harmless text here\x00";
        let got = iocs(data);
        assert!(got.iter().any(|i| i.kind == "command"));
    }

    #[test]
    fn ignores_version_strings_and_localhost() {
        let got = iocs(b"\x00app version 1.2.3.4567 build on 127.0.0.1 localhost\x00");
        assert!(!got.iter().any(|i| i.kind == "ipv4" && i.value == "1.2.3.456"));
        assert!(!got.iter().any(|i| i.value == "127.0.0.1"));
    }

    #[test]
    fn signatures_match_known_tooling() {
        let sigs = default_signatures();
        let hits = scan_signatures(b"....meterpreter stager....", &sigs);
        assert!(hits.iter().any(|h| h == "meterpreter"));
        assert!(scan_signatures(b"clean benign process memory", &sigs).is_empty());
    }

    #[test]
    fn parses_hex_rules() {
        let sigs = parse_rules("# comment\nmy_rule  deadbeef\nnop_sled 90909090\n");
        let r = sigs.iter().find(|s| s.name == "my_rule").expect("rule parsed");
        assert_eq!(r.bytes, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(scan_signatures(&[0x11, 0xde, 0xad, 0xbe, 0xef, 0x22], &sigs).contains(&"my_rule".to_string()));
    }

    // Only runs under `cargo test --features yara`: proves the real engine, not
    // the built-in matcher, produces the hits (in-house signature list is empty).
    #[cfg(feature = "yara")]
    #[test]
    fn yara_engine_matches_bundled_rules() {
        let hits = run_signatures(b"....meterpreter stager....sekurlsa....", &[], None);
        assert!(hits.iter().any(|h| h == "meterpreter"));
        assert!(hits.iter().any(|h| h == "mimikatz"));
    }

    // Proves an external corpus file compiles under yara-x, matches, and caches.
    #[cfg(feature = "yara")]
    #[test]
    fn external_corpus_rules_match_and_cache() {
        let corpus = include_str!("../rules/community.yar");
        let path = std::env::temp_dir().join(format!("sentinel-corpus-{}.yar", std::process::id()));
        std::fs::write(&path, corpus).unwrap();
        let data = b"....sekurlsa::logonpasswords....gentilkiwi....";

        let hits = run_signatures(data, &[], Some(path.as_path()));
        assert!(hits.iter().any(|h| h == "HACKTOOL_Mimikatz_Strings"));

        // the first run serializes a compiled-rule cache; the second reuses it
        let cache = path.with_extension("yrc");
        assert!(cache.exists(), "compiled-rule cache written");
        let hits2 = run_signatures(data, &[], Some(path.as_path()));
        assert!(hits2.iter().any(|h| h == "HACKTOOL_Mimikatz_Strings"));

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&cache).ok();
    }

    #[test]
    fn run_signatures_without_yara_uses_builtin() {
        // The built-in matcher still works when the yara feature is off.
        let hits = run_signatures(b"....meterpreter....", &default_signatures(), None);
        assert!(hits.iter().any(|h| h == "meterpreter"));
    }
}
