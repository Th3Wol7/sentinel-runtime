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
mod recover;

use std::fs;
use std::process::ExitCode;

enum Format {
    Human,
    Json,
    Agent,
    Paths,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut pid = String::from("self");
    let mut maps_file: Option<String> = None;
    let mut core_file: Option<String> = None;
    let mut scan_memory = false;
    let mut threads: usize = 0; // 0 = auto
    let mut baseline: Option<String> = None;
    let mut resume: Option<String> = None;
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
            "--format" => {
                i += 1;
                format = match args.get(i).map(String::as_str) {
                    Some("human") => Format::Human,
                    Some("json") => Format::Json,
                    Some("agent") => Format::Agent,
                    Some("paths") => Format::Paths,
                    _ => return fail("--format must be human|json|agent|paths"),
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

    let (source, mut paths) = if let Some(cf) = core_file {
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

    if let Format::Paths = format {
        for p in &paths {
            println!("{p}");
        }
        return ExitCode::SUCCESS;
    }

    let r = recover::recover(&paths);
    match format {
        Format::Agent => println!("{}", json_array(&r.python_top_level)),
        Format::Json => println!("{}", full_json(&pid, &source, &r)),
        Format::Human => print_human(&source, &r),
        Format::Paths => unreachable!(),
    }
    ExitCode::SUCCESS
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

const HELP: &str = "sentinel-memory-parser [PID] [--maps FILE | --core FILE] \
                    [--scan-memory] [--threads N] [--baseline FILE] [--resume FILE] \
                    [--format human|json|agent|paths]\n";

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

fn full_json(pid: &str, source: &str, r: &recover::Recovered) -> String {
    format!(
        "{{\"pid\":{},\"source\":{},\"python_top_level\":{},\"shared_objects\":{},\"distributions\":{}}}",
        json_string(pid),
        json_string(source),
        json_array(&r.python_top_level),
        json_array(&r.shared_objects),
        json_array(&r.distributions),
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
}
