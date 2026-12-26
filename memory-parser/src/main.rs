//! Sentinel Runtime memory parser (skeleton).
//!
//! Direct memory parsing of process/core-dump memory lives here; chosen for
//! Rust's speed + memory safety. Today it only lists a process's mapped regions
//! from /proc/<pid>/maps on Linux — enough to prove the binary builds and runs.
//! Real memory acquisition + runtime module reconstruction is next.

use std::env;
use std::fs;

fn main() {
    let pid = env::args().nth(1).unwrap_or_else(|| "self".to_string());
    let path = format!("/proc/{pid}/maps");
    match fs::read_to_string(&path) {
        Ok(maps) => {
            let count = maps.lines().count();
            println!("sentinel-memory-parser: {count} mapped regions in {path}");
        }
        Err(e) => {
            eprintln!("sentinel-memory-parser: cannot read {path}: {e}");
            eprintln!("(Linux only; pass a PID, e.g. `sentinel-memory-parser 1234`)");
        }
    }
}
