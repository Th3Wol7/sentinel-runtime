//! sentinel-memory-parser: recover loaded dependencies from a process's memory
//! map, without injecting into it. Chosen for Rust's speed + memory safety when
//! this grows to parsing full core dumps.
//!
//!   sentinel-memory-parser [PID]                 # default PID: self
//!   sentinel-memory-parser --maps FILE           # a saved /proc/<pid>/maps
//!   sentinel-memory-parser --core FILE           # an ELF core dump (crash forensics)
//!   sentinel-memory-parser 1234 --format agent   # JSON array for `sentinel-agent scan --snapshot`
//!   sentinel-memory-parser 1234 --format json    # full recovery object
//!
//! Pipeline: `sentinel-memory-parser 1234 --format agent > t.json`
//!           `sentinel-agent scan --snapshot t.json`

mod core;
mod maps;
mod minidump;
mod recover;
#[cfg(windows)]
mod win;

use std::fs;
use std::process::ExitCode;

enum Format {
    Human,
    Json,
    Agent,
    Paths,
    Digest,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut pid = String::from("self");
    let mut maps_file: Option<String> = None;
    let mut core_file: Option<String> = None;
    let mut dump_file: Option<String> = None;
    let mut capture_dump: Option<String> = None;
    let mut scan_memory = false;
    let mut threads: usize = 0; // 0 = auto
    let mut baseline: Option<String> = None;
    let mut resume: Option<String> = None;
    let mut diff: Option<String> = None;
    let mut format = Format::Human;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--maps" => {
                i += 1;
                match args.get(i) {
                    Some(f) => maps_file = Some(f.clone()),
                    None => return fail("--maps needs a file path"),
                }
            }
            "--core" => {
                i += 1;
                match args.get(i) {
                    Some(f) => core_file = Some(f.clone()),
                    None => return fail("--core needs a file path"),
                }
            }
            "--dump" => {
                i += 1;
                match args.get(i) {
                    Some(f) => dump_file = Some(f.clone()),
                    None => return fail("--dump needs a file path"),
                }
            }
            "--capture-dump" => {
                i += 1;
                match args.get(i) {
                    Some(f) => capture_dump = Some(f.clone()),
                    None => return fail("--capture-dump needs an output file path"),
                }
            }
            "--threads" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    Some(n) if n > 0 => threads = n,
                    _ => return fail("--threads needs a positive number"),
                }
            }
            "--baseline" => {
                i += 1;
                match args.get(i) {
                    Some(f) => baseline = Some(f.clone()),
                    None => return fail("--baseline needs a file path"),
                }
            }
            "--resume" => {
                i += 1;
                match args.get(i) {
                    Some(f) => resume = Some(f.clone()),
                    None => return fail("--resume needs a file path"),
                }
            }
            "--diff" => {
                i += 1;
                match args.get(i) {
                    Some(f) => diff = Some(f.clone()),
                    None => return fail("--diff needs a file path"),
                }
            }
            "--format" => {
                i += 1;
                format = match args.get(i).map(String::as_str) {
                    Some("human") => Format::Human,
                    Some("json") => Format::Json,
                    Some("agent") => Format::Agent,
                    Some("paths") => Format::Paths,
                    Some("digest") => Format::Digest,
                    _ => return fail("--format must be human|json|agent|paths|digest"),
                };
            }
            "--scan-memory" => scan_memory = true,
            "-h" | "--help" => {
                print!("{}", HELP);
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => return fail(&format!("unknown flag: {other}")),
            other => pid = other.to_string(),
        }
        i += 1;
    }

    // Live native capture (Windows): write a minidump of the target, then analyze it.
    if let Some(out) = &capture_dump {
        #[cfg(windows)]
        {
            if let Err(e) = win::capture(&pid, out) {
                return fail(&format!("capture: {e}"));
            }
            if dump_file.is_none() {
                dump_file = Some(out.clone()); // fall through to analyze what we just captured
            }
        }
        #[cfg(not(windows))]
        {
            let _ = out;
            return fail("--capture-dump is Windows-only (live native capture); use --dump FILE to analyze an existing minidump");
        }
    }

    let (source, mut paths) = if let Some(df) = dump_file {
        // Windows minidump: read fully and pull the module list.
        // shortcut: loads the whole .dmp into memory; upgrade to seek-based reads
        // if multi-GB full-memory dumps become a problem.
        match fs::read(&df) {
            Ok(bytes) => match minidump::module_paths(&bytes) {
                Some(p) => (df, p),
                None => return fail(&format!("{df} is not a valid Windows minidump")),
            },
            Err(e) => return fail(&format!("cannot read {df}: {e}")),
        }
    } else if let Some(cf) = core_file {
        // Stream the core from disk (bounded memory) so 32-64 GB dumps are fine.
        let t = if threads == 0 {
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
        } else {
            threads
        };
        let cp = resume.as_deref().map(std::path::Path::new);
        match core::mapped_paths_from_core_file(std::path::Path::new(&cf), scan_memory, t, cp) {
            Ok(p) => (cf, p),
            Err(e) => return fail(&format!("core parse: {e}")),
        }
    } else {
        let source = maps_file.unwrap_or_else(|| format!("/proc/{pid}/maps"));
        match fs::read_to_string(&source) {
            Ok(c) => (source, maps::mapped_paths(&c)),
            Err(e) => return fail(&format!("cannot read {source}: {e}")),
        }
    };

    // Incremental: drop anything already seen in a previous run's --format paths.
    if let Some(b) = &baseline {
        match fs::read_to_string(b) {
            Ok(text) => paths = apply_baseline(paths, &text),
            Err(e) => return fail(&format!("cannot read baseline {b}: {e}")),
        }
    }

    // Snapshot diff: what loaded (+) or unloaded (-) since a prior --format paths.
    if let Some(d) = &diff {
        match fs::read_to_string(d) {
            Ok(text) => {
                for line in diff_paths(&paths, &text) {
                    println!("{line}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => return fail(&format!("cannot read diff snapshot {d}: {e}")),
        }
    }

    if let Format::Paths = format {
        for p in &paths {
            println!("{p}");
        }
        return ExitCode::SUCCESS;
    }

    if let Format::Digest = format {
        // Integrity fingerprint: stable across runs for an identical loaded set.
        println!("{}", digest(&paths));
        return ExitCode::SUCCESS;
    }

    let r = recover::recover(&paths);
    match format {
        Format::Agent => println!("{}", json_array(&r.python_top_level)),
        Format::Json => println!("{}", full_json(&pid, &source, &r)),
        Format::Human => print_human(&source, &r),
        Format::Paths | Format::Digest => unreachable!(),
    }
    ExitCode::SUCCESS
}

/// Added (+) and removed (-) paths between a prior snapshot and the current set,
/// each side sorted. Lets an operator see what a service loaded or dropped
/// between two captures.
fn diff_paths(current: &[String], previous_text: &str) -> Vec<String> {
    use std::collections::BTreeSet;
    let now: BTreeSet<&str> = current.iter().map(String::as_str).collect();
    let before: BTreeSet<&str> =
        previous_text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let mut out: Vec<String> = now.difference(&before).map(|p| format!("+ {p}")).collect();
    out.extend(before.difference(&now).map(|p| format!("- {p}")));
    out
}

/// Deterministic FNV-1a fingerprint of the loaded set — order-independent
/// (paths are sorted + de-duplicated first) so the same memory image always
/// hashes the same, and any change in what's loaded changes the digest.
fn digest(paths: &[String]) -> String {
    use std::collections::BTreeSet;
    let uniq: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
    let mut h: u64 = 0xcbf29ce484222325;
    for p in uniq {
        for b in p.bytes().chain(std::iter::once(b'\n')) {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{h:016x}")
}

fn apply_baseline(paths: Vec<String>, baseline_text: &str) -> Vec<String> {
    let seen: std::collections::HashSet<&str> =
        baseline_text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    paths.into_iter().filter(|p| !seen.contains(p.as_str())).collect()
}

fn print_human(source: &str, r: &recover::Recovered) {
    println!("source: {source}");
    println!(
        "loaded: {} python top-level imports, {} shared objects, {} distributions (dist-info)",
        r.python_top_level.len(),
        r.shared_objects.len(),
        r.distributions.len()
    );
    println!("\npython imports actually loaded in memory:");
    for name in &r.python_top_level {
        println!("  {name}");
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("sentinel-memory-parser: {msg}");
    ExitCode::FAILURE
}

const HELP: &str = "sentinel-memory-parser [PID] [--maps FILE | --core FILE | --dump FILE | --capture-dump FILE] \
                    [--scan-memory] [--threads N] [--baseline FILE] [--resume FILE] \
                    [--diff SNAPSHOT] [--format human|json|agent|paths|digest]\n\
                    \n  --dump FILE          analyze a Windows minidump (.dmp)\
                    \n  --capture-dump FILE  (Windows) write a live minidump of PID, then analyze it\n";

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| json_string(s)).collect();
    format!("[{}]", parts.join(","))
}

fn json_object(pairs: &[(String, String)]) -> String {
    let parts: Vec<String> = pairs.iter().map(|(k, v)| format!("{}:{}", json_string(k), json_string(v))).collect();
    format!("{{{}}}", parts.join(","))
}

fn full_json(pid: &str, source: &str, r: &recover::Recovered) -> String {
    format!(
        "{{\"pid\":{},\"source\":{},\"python_top_level\":{},\"shared_objects\":{},\"distributions\":{},\"versions\":{}}}",
        json_string(pid),
        json_string(source),
        json_array(&r.python_top_level),
        json_array(&r.shared_objects),
        json_array(&r.distributions),
        json_object(&r.versions),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_quotes_and_backslashes() {
        assert_eq!(json_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn agent_format_is_a_json_string_array() {
        assert_eq!(
            json_array(&["requests".into(), "yaml".into()]),
            "[\"requests\",\"yaml\"]"
        );
    }

    #[test]
    fn baseline_keeps_only_new_paths() {
        let paths = vec!["/a".to_string(), "/b".to_string(), "/c".to_string()];
        let out = apply_baseline(paths, "/a\n/c\n");
        assert_eq!(out, vec!["/b".to_string()]); // incremental: only the unseen path
    }

    #[test]
    fn diff_reports_added_then_removed() {
        let current = vec!["/a".to_string(), "/c".to_string()];
        let out = diff_paths(&current, "/a\n/b\n");
        assert_eq!(out, vec!["+ /c".to_string(), "- /b".to_string()]);
    }

    #[test]
    fn digest_is_order_independent_and_sensitive() {
        let a = vec!["/x".to_string(), "/y".to_string()];
        let b = vec!["/y".to_string(), "/x".to_string(), "/y".to_string()];
        assert_eq!(digest(&a), digest(&b)); // same set -> same fingerprint
        assert_ne!(digest(&a), digest(&["/x".to_string()])); // a change shows
    }
}
