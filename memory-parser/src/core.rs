//! Recover mapped file paths from an ELF **core dump**.
//!
//! A core dump is an ELF file whose `PT_NOTE` segment carries an `NT_FILE`
//! note: the kernel's record of every file-backed mapping (path + address
//! range) at crash time — exactly the evidence `/proc/<pid>/maps` gives for a
//! live process. We extract those paths and hand them to the same
//! [`crate::recover`] logic, so a dump and a live process share one code path.
//!
//! Core dumps are untrusted input, so every read is bounds-checked: malformed
//! or truncated files return an `Err`, never a panic.

const NT_FILE: u32 = 0x4649_4c45; // "FILE"
const PT_NOTE: u32 = 4;
const PT_LOAD: u32 = 1;

fn u16_at(b: &[u8], o: usize, le: bool) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    let a = [s[0], s[1]];
    Some(if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
}

fn u32_at(b: &[u8], o: usize, le: bool) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
}

fn uword_at(b: &[u8], o: usize, is64: bool, le: bool) -> Option<u64> {
    if is64 {
        let s = b.get(o..o + 8)?;
        let a: [u8; 8] = s.try_into().ok()?;
        Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
    } else {
        u32_at(b, o, le).map(u64::from)
    }
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|x| x & !3)
}

/// Extract mapped file paths from ELF core-dump bytes.
///
/// With `scan_memory`, additionally carve path-like strings out of `PT_LOAD`
/// segment contents — a heuristic that surfaces libraries/modules referenced in
/// memory but missing from the `NT_FILE` note (e.g. dlopen'd-then-unlinked, or
/// paths living in anonymous mappings). Noisier and slower; off by default.
pub fn mapped_paths_from_core(bytes: &[u8], scan_memory: bool) -> Result<Vec<String>, String> {
    if bytes.get(0..4) != Some(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let is64 = match bytes.get(4) {
        Some(2) => true,
        Some(1) => false,
        _ => return Err("unsupported ELF class".into()),
    };
    let le = match bytes.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return Err("unsupported ELF data encoding".into()),
    };

    // ELF header field offsets differ between ELF32 and ELF64.
    let (phoff_o, phentsize_o, phnum_o) = if is64 { (32, 54, 56) } else { (28, 42, 44) };
    let phoff = uword_at(bytes, phoff_o, is64, le).ok_or("truncated ELF header")? as usize;
    let phentsize = u16_at(bytes, phentsize_o, le).ok_or("truncated ELF header")? as usize;
    let phnum = u16_at(bytes, phnum_o, le).ok_or("truncated ELF header")? as usize;

    let mut paths = Vec::new();
    for i in 0..phnum {
        let ph = phoff
            .checked_add(i.checked_mul(phentsize).ok_or("program header overflow")?)
            .ok_or("program header overflow")?;
        let p_type = u32_at(bytes, ph, le).ok_or("truncated program header")?;
        if p_type != PT_NOTE && !(scan_memory && p_type == PT_LOAD) {
            continue;
        }
        let (off_o, sz_o) = if is64 { (ph + 8, ph + 32) } else { (ph + 4, ph + 16) };
        let p_offset = uword_at(bytes, off_o, is64, le).ok_or("truncated program header")? as usize;
        let p_filesz = uword_at(bytes, sz_o, is64, le).ok_or("truncated program header")? as usize;
        let end = p_offset.checked_add(p_filesz).ok_or("segment size overflow")?;
        if p_type == PT_NOTE {
            let region = bytes.get(p_offset..end).ok_or("note region out of bounds")?;
            paths.extend(nt_file_paths(region, is64, le));
        } else if let Some(region) = bytes.get(p_offset..end) {
            // PT_LOAD: a corrupt/partial segment is skipped, not fatal.
            paths.extend(carve_paths(region));
        }
    }
    // PT_LOAD carving repeats the same path across many pages; keep uniques.
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| seen.insert(p.clone()));
    Ok(paths)
}

/// Carve path-like ASCII strings out of raw memory. Keeps only runs that start
/// with `/` and look like a library or Python module path, so the downstream
/// [`crate::recover`] logic can parse them the same way as `NT_FILE` paths.
fn carve_paths(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    for &b in data {
        if b.is_ascii_graphic() {
            run.push(b);
        } else {
            flush_run(&mut run, &mut out);
        }
    }
    flush_run(&mut run, &mut out);
    out
}

fn flush_run(run: &mut Vec<u8>, out: &mut Vec<String>) {
    if run.first() == Some(&b'/') && run.len() >= 4 {
        if let Ok(s) = std::str::from_utf8(run) {
            if looks_like_lib(s) {
                out.push(s.to_string());
            }
        }
    }
    run.clear();
}

fn looks_like_lib(s: &str) -> bool {
    s.contains("/site-packages/")
        || s.contains("/dist-packages/")
        || s.ends_with(".so")
        || s.contains(".so.")
}

/// Walk the notes in a `PT_NOTE` region, parsing any `NT_FILE` note.
fn nt_file_paths(region: &[u8], is64: bool, le: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 12 <= region.len() {
        // namesz, descsz, type are each u32 regardless of ELF class.
        let namesz = u32_at(region, pos, le).unwrap() as usize;
        let descsz = u32_at(region, pos + 4, le).unwrap() as usize;
        let ntype = u32_at(region, pos + 8, le).unwrap();
        let (Some(name_pad), Some(desc_pad)) = (align4(namesz), align4(descsz)) else {
            break;
        };
        let name = region.get(pos + 12..pos + 12 + namesz);
        let desc_start = pos + 12 + name_pad;
        if ntype == NT_FILE && name.is_some_and(|n| n.starts_with(b"CORE")) {
            if let Some(desc) = region.get(desc_start..desc_start.saturating_add(descsz)) {
                out.extend(parse_nt_file(desc, is64, le));
            }
        }
        match (12usize).checked_add(name_pad).and_then(|x| x.checked_add(desc_pad)) {
            Some(adv) if adv > 0 => pos += adv,
            _ => break,
        }
    }
    out
}

/// NT_FILE desc layout: `count`, `page_size`, then `count` × (start,end,off)
/// address words, then `count` NUL-terminated file paths. Word size follows the
/// ELF class.
fn parse_nt_file(desc: &[u8], is64: bool, le: bool) -> Vec<String> {
    let w = if is64 { 8 } else { 4 };
    let count = match uword_at(desc, 0, is64, le) {
        Some(c) => c as usize,
        None => return Vec::new(),
    };
    let header = 2 * w;
    let entries = match count.checked_mul(3).and_then(|x| x.checked_mul(w)) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let strings_start = match header.checked_add(entries) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let mut buf = match desc.get(strings_start..) {
        Some(b) => b,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for _ in 0..count {
        let Some(end) = buf.iter().position(|&b| b == 0) else {
            break;
        };
        if let Ok(s) = std::str::from_utf8(&buf[..end]) {
            out.push(s.to_string());
        }
        buf = &buf[end + 1..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode the low `bytes` bytes of `v`, little- or big-endian.
    fn enc(v: u64, bytes: usize, le: bool) -> Vec<u8> {
        let mut out = v.to_le_bytes()[..bytes].to_vec();
        if !le {
            out.reverse();
        }
        out
    }

    /// Synthetic-ELF builder parameterized by class (32/64) and endianness, so
    /// the same round-trip exercises every read path in `core.rs`.
    #[derive(Clone, Copy)]
    struct Elf {
        is64: bool,
        le: bool,
    }

    impl Elf {
        fn word(&self, v: u64) -> Vec<u8> {
            enc(v, if self.is64 { 8 } else { 4 }, self.le)
        }
        fn u32(&self, v: u32) -> Vec<u8> {
            enc(v as u64, 4, self.le)
        }
        fn u16(&self, v: u16) -> Vec<u8> {
            enc(v as u64, 2, self.le)
        }

        fn desc(&self, paths: &[&str]) -> Vec<u8> {
            let mut d = Vec::new();
            d.extend(self.word(paths.len() as u64)); // count
            d.extend(self.word(4096)); // page_size
            for i in 0..paths.len() as u64 {
                d.extend(self.word(i * 0x1000)); // start
                d.extend(self.word(i * 0x1000 + 0x1000)); // end
                d.extend(self.word(0)); // file offset
            }
            for p in paths {
                d.extend_from_slice(p.as_bytes());
                d.push(0);
            }
            d
        }

        fn note(&self, desc: &[u8]) -> Vec<u8> {
            let mut n = Vec::new();
            n.extend(self.u32(5)); // namesz "CORE\0"
            n.extend(self.u32(desc.len() as u32));
            n.extend(self.u32(NT_FILE));
            n.extend_from_slice(b"CORE\0");
            while n.len() % 4 != 0 {
                n.push(0);
            }
            n.extend_from_slice(desc);
            while n.len() % 4 != 0 {
                n.push(0);
            }
            n
        }

        fn core(&self, segments: &[(u32, &[u8])]) -> Vec<u8> {
            let (ehsize, phsize) = if self.is64 { (64, 56) } else { (52, 32) };
            let (phoff_o, phentsize_o, phnum_o) = if self.is64 { (32, 54, 56) } else { (28, 42, 44) };
            let (poff_o, psz_o) = if self.is64 { (8, 32) } else { (4, 16) };

            let mut e = vec![0u8; ehsize];
            e[0..4].copy_from_slice(b"\x7fELF");
            e[4] = if self.is64 { 2 } else { 1 };
            e[5] = if self.le { 1 } else { 2 };
            e[6] = 1;
            e[16..18].copy_from_slice(&self.u16(4)); // ET_CORE
            let phoff = self.word(ehsize as u64);
            e[phoff_o..phoff_o + phoff.len()].copy_from_slice(&phoff);
            e[phentsize_o..phentsize_o + 2].copy_from_slice(&self.u16(phsize as u16));
            e[phnum_o..phnum_o + 2].copy_from_slice(&self.u16(segments.len() as u16));

            let mut data_off = ehsize + segments.len() * phsize;
            let mut phdrs = Vec::new();
            let mut blob = Vec::new();
            for (ptype, seg) in segments {
                let mut ph = vec![0u8; phsize];
                ph[0..4].copy_from_slice(&self.u32(*ptype));
                let off = self.word(data_off as u64);
                ph[poff_o..poff_o + off.len()].copy_from_slice(&off);
                let sz = self.word(seg.len() as u64);
                ph[psz_o..psz_o + sz.len()].copy_from_slice(&sz);
                phdrs.extend_from_slice(&ph);
                blob.extend_from_slice(seg);
                data_off += seg.len();
            }
            e.extend_from_slice(&phdrs);
            e.extend_from_slice(&blob);
            e
        }

        fn note_core(&self, paths: &[&str]) -> Vec<u8> {
            self.core(&[(PT_NOTE, &self.note(&self.desc(paths)))])
        }
    }

    const LE64: Elf = Elf { is64: true, le: true };

    const PATHS: [&str; 2] = [
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/opt/venv/lib/python3.11/site-packages/requests/__init__.py",
    ];

    #[test]
    fn parses_paths_from_synthetic_core() {
        let core = LE64.note_core(&PATHS);
        let got = mapped_paths_from_core(&core, false).expect("parse");
        assert_eq!(got, PATHS);
    }

    #[test]
    fn round_trips_across_class_and_endianness() {
        for is64 in [true, false] {
            for le in [true, false] {
                let elf = Elf { is64, le };
                let core = elf.note_core(&PATHS);
                let got = mapped_paths_from_core(&core, false)
                    .unwrap_or_else(|e| panic!("is64={is64} le={le}: {e}"));
                assert_eq!(got, PATHS, "is64={is64} le={le}");
            }
        }
    }

    #[test]
    fn recovered_paths_flow_into_dependency_recovery() {
        let core = LE64.note_core(&PATHS);
        let paths = mapped_paths_from_core(&core, false).unwrap();
        let r = crate::recover::recover(&paths);
        assert!(r.shared_objects.contains(&"libc.so.6".to_string()));
        assert!(r.python_top_level.contains(&"requests".to_string()));
    }

    #[test]
    fn rejects_non_elf() {
        assert!(mapped_paths_from_core(b"not elf at all", false).is_err());
    }

    #[test]
    fn truncated_core_errors_without_panicking() {
        let core = LE64.note_core(&PATHS);
        assert!(mapped_paths_from_core(&core[..70], false).is_err());
    }

    #[test]
    fn carve_extracts_only_lib_like_paths() {
        let data = b"\x00\x01/opt/venv/lib/python3.11/site-packages/evil/__init__.py\x00\
                     noise/not/absolute\xff/usr/lib/libssl.so.3\x00/etc/passwd\x00";
        let got = carve_paths(data);
        assert!(got.contains(&"/opt/venv/lib/python3.11/site-packages/evil/__init__.py".to_string()));
        assert!(got.contains(&"/usr/lib/libssl.so.3".to_string()));
        assert!(!got.iter().any(|p| p.contains("passwd"))); // not lib-like -> dropped
    }

    #[test]
    fn pt_load_scan_finds_paths_absent_from_nt_file() {
        // NT_FILE lists only libc; an unlinked module path lives in PT_LOAD memory.
        let note = LE64.note(&LE64.desc(&["/usr/lib/x86_64-linux-gnu/libc.so.6"]));
        let mem = b"....\x00/tmp/venv/lib/python3.11/site-packages/stealth/__init__.py\x00....";
        let core = LE64.core(&[(PT_NOTE, &note), (PT_LOAD, mem)]);

        let without = mapped_paths_from_core(&core, false).unwrap();
        assert!(!without.iter().any(|p| p.contains("stealth")));

        let with = mapped_paths_from_core(&core, true).unwrap();
        assert!(with.iter().any(|p| p.contains("stealth")));
        assert!(crate::recover::recover(&with)
            .python_top_level
            .contains(&"stealth".to_string()));
    }

    #[test]
    fn nt_file_with_absurd_count_does_not_overflow() {
        // count = u64::MAX but no string data -> empty, no panic/overflow.
        let mut d = Vec::new();
        d.extend_from_slice(&u64::MAX.to_le_bytes());
        d.extend_from_slice(&4096u64.to_le_bytes());
        assert!(parse_nt_file(&d, true, true).is_empty());
    }
}
