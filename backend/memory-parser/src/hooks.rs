//! Inline-hook detection: diff a module's in-memory executable segment against
//! the same segment on disk, after masking the relocation sites the dynamic
//! loader legitimately rewrites. Anything left is code changed after load — an
//! inline hook, a trampoline, or a hollowed section.
//!
//! The diff below is pure and segment-relative: callers supply the on-disk
//! segment bytes, the in-memory segment bytes (both indexed from the segment
//! start), and the relocation offsets within the segment. ELF parsing that
//! produces those inputs lives in `core.rs`.

use crate::anomaly::{Anomaly, Confidence};

/// Bytes a single relocation may rewrite. R_X86_64_RELATIVE / _64 patch an
/// 8-byte word; narrower ones (PC32) fit inside it, so 8 is a safe mask width.
const RELOC_WIDTH: usize = 8;

#[derive(Debug, PartialEq)]
pub struct Patch {
    pub offset: usize, // segment-relative
    pub len: usize,
}

/// Contiguous runs where the in-memory code differs from disk and the
/// difference is **not** explained by a relocation.
pub fn diff(disk: &[u8], mem: &[u8], reloc_offsets: &[usize]) -> Vec<Patch> {
    let n = disk.len().min(mem.len());
    let mut masked = vec![false; n];
    for &r in reloc_offsets {
        let end = r.saturating_add(RELOC_WIDTH).min(n);
        for m in masked.iter_mut().take(end).skip(r.min(n)) {
            *m = true;
        }
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if disk[i] != mem[i] && !masked[i] {
            let start = i;
            while i < n && disk[i] != mem[i] && !masked[i] {
                i += 1;
            }
            out.push(Patch { offset: start, len: i - start });
        } else {
            i += 1;
        }
    }
    out
}

/// Whether a set of patches looks like inline hooks — small, localized edits —
/// rather than a wholesale difference. A section that is packed/compressed at
/// rest, or a different build of the module, differs almost everywhere; reporting
/// that as hooks would be a false positive, so it is suppressed.
pub fn looks_like_hooks(patches: &[Patch], seg_len: usize) -> bool {
    if patches.is_empty() {
        return false;
    }
    let total: usize = patches.iter().map(|p| p.len).sum();
    total <= (seg_len / 16).max(256) && patches.len() <= 64
}

/// Turn patches into anomalies, placing each at its in-memory virtual address.
pub fn to_anomalies(patches: &[Patch], seg_vaddr: u64, module: &str) -> Vec<Anomaly> {
    patches
        .iter()
        .map(|p| {
            let at = seg_vaddr + p.offset as u64;
            Anomaly {
                kind: "inline_hook",
                start: at,
                end: at + p.len as u64,
                confidence: Confidence::High,
                detail: format!(
                    "{} byte(s) of executable code at {:#x} in {} differ from the on-disk file and are not a relocation — inline hook or patched code",
                    p.len, at, module
                ),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_code_has_no_patches() {
        let disk = [0x55, 0x48, 0x89, 0xe5, 0x90, 0x90];
        assert!(diff(&disk, &disk, &[]).is_empty());
    }

    #[test]
    fn relocation_difference_is_masked() {
        // Byte 2 differs but a relocation covers [2, 10) -> not a hook.
        let disk = [0x55, 0x48, 0x11, 0x22, 0x33, 0x44];
        let mem = [0x55, 0x48, 0xAA, 0xBB, 0xCC, 0x44]; // 2..5 differ
        assert!(diff(&disk, &mem, &[2]).is_empty());
    }

    #[test]
    fn unexplained_difference_is_a_hook() {
        // A classic prologue patched to a jump; no relocation covers it.
        let disk = [0x55, 0x48, 0x89, 0xe5, 0x90, 0x90];
        let mem = [0xe9, 0x11, 0x22, 0x33, 0x44, 0x90]; // 0..5 overwritten with jmp+disp
        let p = diff(&disk, &mem, &[]);
        assert_eq!(p, vec![Patch { offset: 0, len: 5 }]);
        let a = to_anomalies(&p, 0x401000, "libc.so.6");
        assert_eq!(a[0].kind, "inline_hook");
        assert_eq!(a[0].start, 0x401000);
    }

    #[test]
    fn wholesale_difference_is_not_reported_as_hooks() {
        assert!(!looks_like_hooks(&[], 8192));
        // a couple of small patches in a large section -> real hooks
        assert!(looks_like_hooks(&[Patch { offset: 16, len: 5 }, Patch { offset: 900, len: 8 }], 8192));
        // one giant run (packed / wrong build) -> suppressed
        assert!(!looks_like_hooks(&[Patch { offset: 0, len: 5000 }], 8192));
        // many scattered diffs (different build) -> suppressed
        let many: Vec<Patch> = (0..100).map(|i| Patch { offset: i * 10, len: 2 }).collect();
        assert!(!looks_like_hooks(&many, 8192));
    }

    #[test]
    fn hook_adjacent_to_relocation_is_still_found() {
        let disk = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA];
        // reloc at 0 masks [0,8); a real patch at 9..11
        let mut mem = disk;
        mem[3] = 0xFF; // inside reloc mask -> ignored
        mem[9] = 0xEE; // outside -> hook
        mem[10] = 0xDD;
        let p = diff(&disk, &mem, &[0]);
        assert_eq!(p, vec![Patch { offset: 9, len: 2 }]);
    }
}
