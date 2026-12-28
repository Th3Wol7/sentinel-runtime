//! Parse a process memory map (`/proc/<pid>/maps`) into the file-backed paths
//! mapped into the address space. Those paths are the evidence of what is
//! actually loaded in memory — shared objects and the on-disk files behind
//! imported modules — recoverable without injecting into the target.

use crate::anomaly::Region;
use std::collections::HashSet;

/// Parse every map line into a [`Region`] (address range, permissions, backing
/// path) so anomaly detection sees anonymous/executable regions too — the ones
/// `mapped_paths` deliberately drops. The `/proc` listing has no bytes, so
/// header magic is never known here (`magic: None`).
pub fn regions(maps: &str) -> Vec<Region> {
    let mut out = Vec::new();
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (Some(addr), Some(perms)) = (f.next(), f.next()) else { continue };
        let Some((start, end)) = addr.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16)) else { continue };
        let p = perms.as_bytes();
        let write = p.get(1) == Some(&b'w');
        let exec = p.get(2) == Some(&b'x');
        // pathname is everything after the 5th field (addr perms offset dev inode).
        let name = line.split_whitespace().skip(5).collect::<Vec<_>>().join(" ");
        let path = if name.starts_with('/') || name.contains("(deleted)") || name.contains("memfd:") {
            Some(name)
        } else {
            None // [heap], [stack], [vdso], or a bare anonymous mapping
        };
        out.push(Region { start, end, write, exec, path, magic: None });
    }
    out
}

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

    #[test]
    fn regions_expose_rwx_anonymous_exec_and_temp_backing() {
        let sample = "\
00400000-00401000 r-xp 00000000 08:01 1  /usr/bin/app
0dead000-0deaf000 rwxp 00000000 00:00 0
0beef000-0beff000 r-xp 00000000 00:00 0
0caf0000-0caff000 r-xp 00000000 08:01 7  /tmp/evil.so";
        let a = crate::anomaly::detect(&regions(sample));
        assert!(a.iter().any(|x| x.kind == "rwx"));
        assert!(a.iter().any(|x| x.kind == "unbacked_exec"));
        assert!(a.iter().any(|x| x.kind == "suspicious_backing"));
        // the clean file-backed /usr/bin/app region raises nothing
        assert_eq!(a.iter().filter(|x| x.kind == "rwx").count(), 1);
    }
}
