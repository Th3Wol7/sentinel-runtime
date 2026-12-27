//! Parse a process memory map (`/proc/<pid>/maps`) into the file-backed paths
//! mapped into the address space. Those paths are the evidence of what is
//! actually loaded in memory — shared objects and the on-disk files behind
//! imported modules — recoverable without injecting into the target.

use std::collections::HashSet;

/// File-backed pathnames mapped into the process, de-duplicated, in first-seen
/// order. Anonymous regions, `[heap]`, `[stack]`, `[vdso]` etc. are dropped.
pub fn mapped_paths(maps: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in maps.lines() {
        // Line: `address perms offset dev inode  pathname`. The pathname is
        // everything after the inode (6th field).
        // shortcut: a path containing runs of spaces is collapsed to single
        // spaces here; real library paths don't, so upgrade only if needed.
        let path = line.split_whitespace().skip(5).collect::<Vec<_>>().join(" ");
        if path.starts_with('/') && seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
55a8e0000000-55a8e0021000 r-xp 00000000 08:01 131play  /usr/bin/python3.11
7f0b1c000000-7f0b1c021000 r-xp 00000000 08:01 262144   /usr/lib/x86_64-linux-gnu/libc.so.6
7f0b1c021000-7f0b1c022000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0        [stack]
00000000-00000000 r--p 00000000 00:00 0                [heap]";

    #[test]
    fn keeps_only_file_backed_paths() {
        let paths = mapped_paths(SAMPLE);
        assert!(paths.contains(&"/usr/bin/python3.11".to_string()));
        assert!(paths.contains(&"/usr/lib/x86_64-linux-gnu/libc.so.6".to_string()));
        assert!(!paths.iter().any(|p| p.contains("heap") || p.contains("stack")));
    }

    #[test]
    fn de_duplicates() {
        let dup = format!("{SAMPLE}\n{SAMPLE}");
        assert_eq!(mapped_paths(&dup).len(), mapped_paths(SAMPLE).len());
    }
}
