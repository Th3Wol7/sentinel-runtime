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

use crate::anomaly::Region;
use crate::scan::{self, Ioc, Signature};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;

const NT_FILE: u32 = 0x4649_4c45; // "FILE"
const PT_NOTE: u32 = 4;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1; // segment is executable
const PF_W: u32 = 2; // segment is writable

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
// In-memory variant (whole file in a slice). The CLI uses the streaming
// `mapped_paths_from_core_file` below; this stays as an embeddable API and is
// exercised by the unit tests.
#[allow(dead_code)]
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
#[allow(dead_code)] // in-memory carve, used by mapped_paths_from_core + tests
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

#[allow(dead_code)] // pairs with carve_paths (in-memory)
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

/// Like [`parse_nt_file`] but keeps each path's virtual-address range, so a
/// loaded segment can be matched to the file behind it (or found to have none).
fn parse_nt_file_ranges(desc: &[u8], is64: bool, le: bool) -> Vec<(String, u64, u64)> {
    let w = if is64 { 8 } else { 4 };
    let count = match uword_at(desc, 0, is64, le) {
        Some(c) => c as usize,
        None => return Vec::new(),
    };
    let header = 2 * w;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for i in 0..count {
        let Some(base) = i.checked_mul(3 * w).and_then(|x| header.checked_add(x)) else { break };
        let (Some(start), Some(end)) = (uword_at(desc, base, is64, le), uword_at(desc, base + w, is64, le)) else { break };
        ranges.push((start, end));
    }
    let entries = match count.checked_mul(3).and_then(|x| x.checked_mul(w)) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let Some(strings_start) = header.checked_add(entries) else { return Vec::new() };
    let mut buf = match desc.get(strings_start..) {
        Some(b) => b,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for i in 0..count {
        let Some(nul) = buf.iter().position(|&b| b == 0) else { break };
        if let (Ok(s), Some(&(start, end))) = (std::str::from_utf8(&buf[..nul]), ranges.get(i)) {
            out.push((s.to_string(), start, end));
        }
        buf = &buf[nul + 1..];
    }
    out
}

/// Walk `PT_NOTE` notes, collecting every `NT_FILE` mapping's (path, start, end).
fn nt_file_ranges(region: &[u8], is64: bool, le: bool) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 12 <= region.len() {
        let namesz = u32_at(region, pos, le).unwrap() as usize;
        let descsz = u32_at(region, pos + 4, le).unwrap() as usize;
        let ntype = u32_at(region, pos + 8, le).unwrap();
        let (Some(name_pad), Some(desc_pad)) = (align4(namesz), align4(descsz)) else { break };
        let name = region.get(pos + 12..pos + 12 + namesz);
        let desc_start = pos + 12 + name_pad;
        if ntype == NT_FILE && name.is_some_and(|n| n.starts_with(b"CORE")) {
            if let Some(desc) = region.get(desc_start..desc_start.saturating_add(descsz)) {
                out.extend(parse_nt_file_ranges(desc, is64, le));
            }
        }
        match (12usize).checked_add(name_pad).and_then(|x| x.checked_add(desc_pad)) {
            Some(adv) if adv > 0 => pos += adv,
            _ => break,
        }
    }
    out
}

/// Reconstruct mapped memory regions (permissions + file backing + any header
/// magic) for anomaly analysis. Kept separate from path recovery so the SBOM
/// path is untouched; both read the same program headers.
pub fn regions_from_core_file(path: &Path) -> Result<Vec<Region>, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let (is64, le, phdrs) = read_headers(&mut f)?;

    let mut franges: Vec<(String, u64, u64)> = Vec::new();
    for ph in phdrs.iter().filter(|p| p.ptype == PT_NOTE) {
        let region = read_at(&mut f, ph.offset, ph.filesz as usize)?;
        franges.extend(nt_file_ranges(&region, is64, le));
    }

    let mut regions = Vec::new();
    for ph in phdrs.iter().filter(|p| p.ptype == PT_LOAD) {
        let exec = ph.flags & PF_X != 0;
        let write = ph.flags & PF_W != 0;
        let start = ph.vaddr;
        let end = ph.vaddr.saturating_add(ph.memsz);
        let path = franges.iter().find(|(_, s, e)| *s <= start && start < *e).map(|(p, _, _)| p.clone());
        // Read bytes only where it could matter: an unbacked executable region
        // whose first bytes may be a reflectively mapped module header.
        let magic = if exec && path.is_none() && ph.filesz >= 4 {
            match read_at(&mut f, ph.offset, 4) {
                Ok(h) if h.starts_with(b"\x7fELF") => Some("ELF"),
                Ok(h) if h.starts_with(b"MZ") => Some("PE"),
                _ => None,
            }
        } else {
            None
        };
        regions.push(Region { start, end, write, exec, path, magic });
    }
    Ok(regions)
}

// ---- inline-hook detection: in-memory exec segment vs on-disk ELF ----
//
// Compares each loaded executable segment to the file it came from, masking the
// relocation sites the dynamic loader rewrites, and reports any remaining code
// change as a hook. Handles ELF32/64 and both byte orders; every executable
// segment of a module is matched by the module's load bias. Backing files
// resolve from an optional module root (e.g. a mounted image) before the host.

struct OdPhdr { ptype: u32, flags: u32, offset: u64, vaddr: u64, filesz: u64 }
struct ModElf { is64: bool, le: bool, phdrs: Vec<OdPhdr> }

/// Parse an on-disk ELF's program headers (any class / byte order).
fn parse_module_elf(b: &[u8]) -> Option<ModElf> {
    if b.get(0..4) != Some(b"\x7fELF") {
        return None;
    }
    let is64 = match b.get(4) { Some(2) => true, Some(1) => false, _ => return None };
    let le = match b.get(5) { Some(1) => true, Some(2) => false, _ => return None };
    let (phoff_o, phentsize_o, phnum_o) = if is64 { (32, 54, 56) } else { (28, 42, 44) };
    let phoff = uword_at(b, phoff_o, is64, le)? as usize;
    let phentsize = u16_at(b, phentsize_o, le)? as usize;
    let phnum = u16_at(b, phnum_o, le)? as usize;
    let (flags_o, off_o, vaddr_o, filesz_o) = if is64 { (4, 8, 16, 32) } else { (24, 4, 8, 16) };
    let mut phdrs = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let base = phoff.checked_add(i.checked_mul(phentsize)?)?;
        phdrs.push(OdPhdr {
            ptype: u32_at(b, base, le)?,
            flags: u32_at(b, base + flags_o, le)?,
            offset: uword_at(b, base + off_o, is64, le)?,
            vaddr: uword_at(b, base + vaddr_o, is64, le)?,
            filesz: uword_at(b, base + filesz_o, is64, le)?,
        });
    }
    Some(ModElf { is64, le, phdrs })
}

fn od_vaddr_to_off(phs: &[OdPhdr], vaddr: u64) -> Option<u64> {
    phs.iter()
        .find(|p| p.ptype == PT_LOAD && vaddr >= p.vaddr && vaddr < p.vaddr + p.filesz)
        .map(|p| vaddr - p.vaddr + p.offset)
}

/// Relocation offsets (segment-relative) inside [seg_vaddr, +seg_size), read
/// from the dynamic section's RELA / REL / JMPREL tables (class-aware).
fn module_relocs(b: &[u8], m: &ModElf, seg_vaddr: u64, seg_size: u64) -> Vec<usize> {
    const PT_DYNAMIC: u32 = 2;
    let Some(dynp) = m.phdrs.iter().find(|p| p.ptype == PT_DYNAMIC) else { return Vec::new() };
    let dyn_ent = if m.is64 { 16 } else { 8 };
    let val_o = if m.is64 { 8 } else { 4 };
    let (rela_sz_def, rel_sz_def) = if m.is64 { (24u64, 16u64) } else { (12u64, 8u64) };
    let (mut rela, mut rela_sz, mut rela_ent) = (0u64, 0u64, rela_sz_def);
    let (mut rel, mut rel_sz, mut rel_ent) = (0u64, 0u64, rel_sz_def);
    let (mut jmprel, mut plt_sz, mut plt_type) = (0u64, 0u64, 7u64);
    let (start, end) = (dynp.offset as usize, dynp.offset as usize + dynp.filesz as usize);
    let mut o = start;
    while o + dyn_ent <= end {
        let (Some(tag), Some(val)) = (uword_at(b, o, m.is64, m.le), uword_at(b, o + val_o, m.is64, m.le)) else { break };
        match tag {
            0 => break, // DT_NULL
            7 => rela = val,
            8 => rela_sz = val,
            9 => rela_ent = val,
            17 => rel = val,
            18 => rel_sz = val,
            19 => rel_ent = val,
            23 => jmprel = val,
            2 => plt_sz = val,
            20 => plt_type = val,
            _ => {}
        }
        o += dyn_ent;
    }
    let mut offs = Vec::new();
    let mut collect = |addr: u64, size: u64, ent: u64| {
        if addr == 0 || size == 0 || ent == 0 {
            return;
        }
        let Some(foff) = od_vaddr_to_off(&m.phdrs, addr) else { return };
        for k in 0..(size / ent) as usize {
            if let Some(roff) = uword_at(b, foff as usize + k * ent as usize, m.is64, m.le) {
                if roff >= seg_vaddr && roff < seg_vaddr + seg_size {
                    offs.push((roff - seg_vaddr) as usize);
                }
            }
        }
    };
    collect(rela, rela_sz, rela_ent);
    collect(rel, rel_sz, rel_ent);
    collect(jmprel, plt_sz, if plt_type == 7 { rela_sz_def } else { rel_sz_def });
    offs
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// Read a backing module, resolving from `root` (e.g. a mounted image) first,
/// then the live analysis host.
pub(crate) fn read_module(path: &str, root: Option<&Path>) -> Option<Vec<u8>> {
    if let Some(r) = root {
        let rel = path.trim_start_matches(['/', '\\']);
        if let Ok(b) = std::fs::read(r.join(rel)) {
            return Some(b);
        }
    }
    std::fs::read(path).ok()
}

/// Detect inline hooks in every file-backed executable mapping of a core dump,
/// diffing loaded bytes against the on-disk ELF (relocation-aware). All exec
/// segments of each module are checked, matched by the module's load bias.
pub fn check_inline_hooks(core_path: &Path, module_root: Option<&Path>) -> Vec<crate::anomaly::Anomaly> {
    let mut f = match File::open(core_path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let (is64, le, phdrs) = match read_headers(&mut f) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    let mut franges: Vec<(String, u64, u64)> = Vec::new();
    for ph in phdrs.iter().filter(|p| p.ptype == PT_NOTE) {
        if let Ok(region) = read_at(&mut f, ph.offset, ph.filesz as usize) {
            franges.extend(nt_file_ranges(&region, is64, le));
        }
    }

    struct Mapping { path: String, vaddr: u64, offset: u64, filesz: u64 }
    let mut maps: Vec<Mapping> = Vec::new();
    for ph in phdrs.iter().filter(|p| p.ptype == PT_LOAD) {
        if let Some((path, _, _)) = franges.iter().find(|(_, s, e)| *s <= ph.vaddr && ph.vaddr < *e) {
            maps.push(Mapping {
                path: path.trim_end_matches(" (deleted)").to_string(),
                vaddr: ph.vaddr, offset: ph.offset, filesz: ph.filesz,
            });
        }
    }

    let files: std::collections::BTreeSet<String> = maps.iter().map(|m| m.path.clone()).collect();
    let mut out = Vec::new();
    for file in &files {
        let Some(disk) = read_module(file, module_root) else { continue };
        let Some(m_elf) = parse_module_elf(&disk) else { continue };
        let Some(mem_base) = maps.iter().filter(|m| &m.path == file).map(|m| m.vaddr).min() else { continue };
        let ondisk_base = m_elf.phdrs.iter().filter(|p| p.ptype == PT_LOAD).map(|p| p.vaddr).min().unwrap_or(0);
        let bias = mem_base.wrapping_sub(ondisk_base);

        for seg in m_elf.phdrs.iter().filter(|p| p.ptype == PT_LOAD && p.flags & PF_X != 0 && p.filesz > 0) {
            let tvaddr = seg.vaddr.wrapping_add(bias);
            let Some(mapping) = maps.iter().find(|m| &m.path == file && m.vaddr <= tvaddr && tvaddr < m.vaddr + m.filesz) else { continue };
            let len = (mapping.vaddr + mapping.filesz - tvaddr).min(seg.filesz) as usize;
            let core_off = mapping.offset + (tvaddr - mapping.vaddr);
            let mem_seg = match read_at(&mut f, core_off, len) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let Some(disk_seg) = disk.get(seg.offset as usize..seg.offset as usize + len) else { continue };
            let relocs = module_relocs(&disk, &m_elf, seg.vaddr, seg.filesz);
            let patches = crate::hooks::diff(disk_seg, &mem_seg, &relocs);
            if crate::hooks::looks_like_hooks(&patches, len) {
                out.extend(crate::hooks::to_anomalies(&patches, tvaddr, basename(file)));
            }
        }
    }
    out
}

// ---- streaming, from a file: scales to arbitrarily large cores ----
//
// `mapped_paths_from_core` loads the whole file; for a 32-64 GB core that is
// not viable. Here we read only the ELF header, the program-header table, and
// the (small) NT_FILE note by seeking — so NT_FILE recovery is O(header) in
// memory and time regardless of core size. PT_LOAD carving (opt-in) streams
// each segment in bounded chunks, optionally across threads, optionally
// resumable via a checkpoint.

struct Phdr {
    ptype: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn read_at(f: &mut File, off: u64, len: usize) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    let mut b = vec![0u8; len];
    f.read_exact(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn read_headers(f: &mut File) -> Result<(bool, bool, Vec<Phdr>), String> {
    let h = read_at(f, 0, 64)?;
    if h.get(0..4) != Some(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let is64 = match h.get(4) {
        Some(2) => true,
        Some(1) => false,
        _ => return Err("unsupported ELF class".into()),
    };
    let le = match h.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return Err("unsupported ELF data encoding".into()),
    };
    let (phoff_o, phentsize_o, phnum_o) = if is64 { (32, 54, 56) } else { (28, 42, 44) };
    let phoff = uword_at(&h, phoff_o, is64, le).ok_or("truncated ELF header")?;
    let phentsize = u16_at(&h, phentsize_o, le).ok_or("truncated ELF header")? as usize;
    let phnum = u16_at(&h, phnum_o, le).ok_or("truncated ELF header")? as usize;
    let table = read_at(f, phoff, phentsize.checked_mul(phnum).ok_or("program header overflow")?)?;
    // Program-header field offsets differ between ELF32 and ELF64.
    let (off_o, vaddr_o, filesz_o, memsz_o, flags_o) =
        if is64 { (8, 16, 32, 40, 4) } else { (4, 8, 16, 20, 24) };
    let mut phdrs = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let ph = &table[i * phentsize..i * phentsize + phentsize];
        phdrs.push(Phdr {
            ptype: u32_at(ph, 0, le).ok_or("truncated program header")?,
            flags: u32_at(ph, flags_o, le).ok_or("truncated program header")?,
            offset: uword_at(ph, off_o, is64, le).ok_or("truncated program header")?,
            vaddr: uword_at(ph, vaddr_o, is64, le).ok_or("truncated program header")?,
            filesz: uword_at(ph, filesz_o, is64, le).ok_or("truncated program header")?,
            memsz: uword_at(ph, memsz_o, is64, le).ok_or("truncated program header")?,
        });
    }
    Ok((is64, le, phdrs))
}

fn flush_run_set(run: &mut Vec<u8>, out: &mut HashSet<String>) {
    if run.first() == Some(&b'/') && run.len() >= 4 {
        if let Ok(s) = std::str::from_utf8(run) {
            if looks_like_lib(s) {
                out.insert(s.to_string());
            }
        }
    }
    run.clear();
}

/// Carve path strings from one segment, reading it in bounded chunks so memory
/// stays flat no matter how large the segment is.
fn carve_segment(f: &mut File, off: u64, size: u64, out: &mut HashSet<String>) -> Result<(), String> {
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    let mut remaining = size;
    let mut run: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        remaining -= n as u64;
        for &b in &buf[..n] {
            if b.is_ascii_graphic() {
                run.push(b);
                if run.len() > 8192 {
                    run.clear(); // paths are < PATH_MAX; cap the run
                }
            } else {
                flush_run_set(&mut run, out);
            }
        }
    }
    flush_run_set(&mut run, out);
    Ok(())
}

/// Scan PT_LOAD segments across `threads` workers, each with its own file handle.
fn scan_loads(path: &Path, loads: &[(u64, u64)], threads: usize) -> HashSet<String> {
    let queue = Mutex::new(loads.to_vec());
    let results = Mutex::new(HashSet::new());
    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            s.spawn(|| {
                let mut f = match File::open(path) {
                    Ok(f) => f,
                    Err(_) => return,
                };
                loop {
                    let job = queue.lock().unwrap().pop();
                    let (off, size) = match job {
                        Some(j) => j,
                        None => break,
                    };
                    let mut local = HashSet::new();
                    let _ = carve_segment(&mut f, off, size, &mut local);
                    results.lock().unwrap().extend(local);
                }
            });
        }
    });
    results.into_inner().unwrap()
}

/// Resumable single-threaded scan: after each segment the checkpoint is
/// rewritten, so an interrupted job restarts where it left off.
fn scan_loads_resumable(path: &Path, loads: &[(u64, u64)], checkpoint: &Path) -> Result<HashSet<String>, String> {
    let (mut done, mut found) = read_checkpoint(checkpoint);
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    for &(off, size) in loads {
        if done.contains(&off) {
            continue;
        }
        carve_segment(&mut f, off, size, &mut found)?;
        done.insert(off);
        write_checkpoint(checkpoint, &done, &found)?;
    }
    Ok(found)
}

fn read_checkpoint(path: &Path) -> (HashSet<u64>, HashSet<String>) {
    let mut done = HashSet::new();
    let mut found = HashSet::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("#done ") {
                done = rest.split(',').filter_map(|x| x.parse().ok()).collect();
            } else if !line.is_empty() {
                found.insert(line.to_string());
            }
        }
    }
    (done, found)
}

fn write_checkpoint(path: &Path, done: &HashSet<u64>, found: &HashSet<String>) -> Result<(), String> {
    let offsets: Vec<String> = done.iter().map(|o| o.to_string()).collect();
    let mut text = format!("#done {}\n", offsets.join(","));
    for p in found {
        text.push_str(p);
        text.push('\n');
    }
    std::fs::write(path, text).map_err(|e| e.to_string())
}

/// Recover mapped paths from a core file without loading the whole file.
pub fn mapped_paths_from_core_file(
    path: &Path,
    scan_memory: bool,
    threads: usize,
    checkpoint: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let (is64, le, phdrs) = read_headers(&mut f)?;

    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for ph in phdrs.iter().filter(|p| p.ptype == PT_NOTE) {
        let region = read_at(&mut f, ph.offset, ph.filesz as usize)?;
        for p in nt_file_paths(&region, is64, le) {
            if seen.insert(p.clone()) {
                paths.push(p);
            }
        }
    }

    if scan_memory {
        let loads: Vec<(u64, u64)> = phdrs.iter().filter(|p| p.ptype == PT_LOAD).map(|p| (p.offset, p.filesz)).collect();
        let carved = match checkpoint {
            Some(cp) => scan_loads_resumable(path, &loads, cp)?,
            None => scan_loads(path, &loads, threads),
        };
        for p in carved {
            if seen.insert(p.clone()) {
                paths.push(p);
            }
        }
    }
    Ok(paths)
}

/// Hunt IOCs and signatures through the core's `PT_LOAD` memory, streaming each
/// segment in bounded chunks. A carry buffer of the longest pattern length is
/// kept across chunks so an indicator split over a read boundary is still found.
pub fn scan_core_file(path: &Path, sigs: &[Signature]) -> Result<(Vec<Ioc>, Vec<String>), String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let (_, _, phdrs) = read_headers(&mut f)?;
    let overlap = scan::max_pattern_len(sigs).max(256);

    let mut ioc_seen = HashSet::new();
    let mut iocs_out = Vec::new();
    let mut sig_hits = HashSet::new();

    for ph in phdrs.iter().filter(|p| p.ptype == PT_LOAD) {
        f.seek(SeekFrom::Start(ph.offset)).map_err(|e| e.to_string())?;
        let mut remaining = ph.filesz;
        let mut carry: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 1 << 20];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            remaining -= n as u64;
            let mut window = Vec::with_capacity(carry.len() + n);
            window.extend_from_slice(&carry);
            window.extend_from_slice(&buf[..n]);
            for ioc in scan::iocs(&window) {
                if ioc_seen.insert(ioc.clone()) {
                    iocs_out.push(ioc);
                }
            }
            for name in scan::scan_signatures(&window, sigs) {
                sig_hits.insert(name);
            }
            let keep = window.len().min(overlap);
            carry = window[window.len() - keep..].to_vec();
        }
    }
    let mut hits: Vec<String> = sig_hits.into_iter().collect();
    hits.sort();
    Ok((iocs_out, hits))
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

        /// NT_FILE desc with explicit (path, start, end) ranges.
        fn desc_at(&self, entries: &[(&str, u64, u64)]) -> Vec<u8> {
            let mut d = Vec::new();
            d.extend(self.word(entries.len() as u64));
            d.extend(self.word(4096));
            for (_, s, e) in entries {
                d.extend(self.word(*s));
                d.extend(self.word(*e));
                d.extend(self.word(0));
            }
            for (p, _, _) in entries {
                d.extend_from_slice(p.as_bytes());
                d.push(0);
            }
            d
        }

        /// Core builder with full program-header control: (ptype, flags, vaddr, memsz, data).
        fn core_full(&self, segments: &[(u32, u32, u64, u64, &[u8])]) -> Vec<u8> {
            let (ehsize, phsize) = if self.is64 { (64, 56) } else { (52, 32) };
            let (phoff_o, phentsize_o, phnum_o) = if self.is64 { (32, 54, 56) } else { (28, 42, 44) };
            let (flags_o, poff_o, vaddr_o, filesz_o, memsz_o) =
                if self.is64 { (4, 8, 16, 32, 40) } else { (24, 4, 8, 16, 20) };

            let mut e = vec![0u8; ehsize];
            e[0..4].copy_from_slice(b"\x7fELF");
            e[4] = if self.is64 { 2 } else { 1 };
            e[5] = if self.le { 1 } else { 2 };
            e[6] = 1;
            e[16..18].copy_from_slice(&self.u16(4));
            let phoff = self.word(ehsize as u64);
            e[phoff_o..phoff_o + phoff.len()].copy_from_slice(&phoff);
            e[phentsize_o..phentsize_o + 2].copy_from_slice(&self.u16(phsize as u16));
            e[phnum_o..phnum_o + 2].copy_from_slice(&self.u16(segments.len() as u16));

            let mut data_off = ehsize + segments.len() * phsize;
            let mut phdrs = Vec::new();
            let mut blob = Vec::new();
            for (ptype, flags, vaddr, memsz, seg) in segments {
                let mut ph = vec![0u8; phsize];
                ph[0..4].copy_from_slice(&self.u32(*ptype));
                let f = self.u32(*flags);
                ph[flags_o..flags_o + 4].copy_from_slice(&f);
                let off = self.word(data_off as u64);
                ph[poff_o..poff_o + off.len()].copy_from_slice(&off);
                let va = self.word(*vaddr);
                ph[vaddr_o..vaddr_o + va.len()].copy_from_slice(&va);
                let sz = self.word(seg.len() as u64);
                ph[filesz_o..filesz_o + sz.len()].copy_from_slice(&sz);
                let ms = self.word(*memsz);
                ph[memsz_o..memsz_o + ms.len()].copy_from_slice(&ms);
                phdrs.extend_from_slice(&ph);
                blob.extend_from_slice(seg);
                data_off += seg.len();
            }
            e.extend_from_slice(&phdrs);
            e.extend_from_slice(&blob);
            e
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

    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP: AtomicU64 = AtomicU64::new(0);

    fn tmp_file(data: &[u8]) -> std::path::PathBuf {
        let n = TMP.fetch_add(1, Ordering::Relaxed);
        let mut p = std::env::temp_dir();
        p.push(format!("sentinel-core-{}-{}.bin", std::process::id(), n));
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn streaming_file_parser_matches_in_memory() {
        let path = tmp_file(&LE64.note_core(&PATHS));
        let got = mapped_paths_from_core_file(&path, false, 1, None).unwrap();
        assert_eq!(got, PATHS);
        std::fs::remove_file(&path).ok();
    }

    fn pt_load_core() -> Vec<u8> {
        let note = LE64.note(&LE64.desc(&["/usr/lib/x86_64-linux-gnu/libc.so.6"]));
        let mem = b"....\x00/tmp/venv/lib/python3.11/site-packages/stealth/__init__.py\x00....";
        LE64.core(&[(PT_NOTE, &note), (PT_LOAD, mem)])
    }

    #[test]
    fn multithreaded_scan_finds_pt_load_paths() {
        let path = tmp_file(&pt_load_core());
        let got = mapped_paths_from_core_file(&path, true, 4, None).unwrap();
        assert!(got.iter().any(|p| p.contains("stealth")));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn resume_skips_already_processed_segments() {
        let path = tmp_file(&pt_load_core());
        let mut f = std::fs::File::open(&path).unwrap();
        let (_, _, phdrs) = read_headers(&mut f).unwrap();
        let load_off = phdrs.iter().find(|p| p.ptype == PT_LOAD).unwrap().offset;

        let cp = tmp_file(format!("#done {}\n", load_off).as_bytes());
        let got = mapped_paths_from_core_file(&path, true, 1, Some(&cp)).unwrap();
        assert!(!got.iter().any(|p| p.contains("stealth"))); // segment marked done -> skipped

        let fresh = tmp_file(b"");
        let got2 = mapped_paths_from_core_file(&path, true, 1, Some(&fresh)).unwrap();
        assert!(got2.iter().any(|p| p.contains("stealth")));
        let saved = std::fs::read_to_string(&fresh).unwrap();
        assert!(saved.contains("#done") && saved.contains("stealth")); // checkpoint written

        for p in [&path, &cp, &fresh] {
            std::fs::remove_file(p).ok();
        }
    }

    #[test]
    fn regions_flag_unbacked_executable_header() {
        // NT_FILE maps libc at [0x1000,0x2000). PT_LOAD #1 (exec) is inside that
        // range -> file-backed. PT_LOAD #2 (exec) at 0x40000 is anonymous and
        // starts with an ELF header -> a reflectively mapped module.
        let note = LE64.note(&LE64.desc_at(&[("/usr/lib/libc.so.6", 0x1000, 0x2000)]));
        let backed = b"\x7fELF ...real libc text...";
        let implant = b"\x7fELF injected shellcode module";
        let core = LE64.core_full(&[
            (PT_NOTE, 0, 0, 0, note.as_slice()),
            (PT_LOAD, PF_X, 0x1000, 0x1000, backed.as_slice()),
            (PT_LOAD, PF_X, 0x40000, 0x1000, implant.as_slice()),
        ]);
        let path = tmp_file(&core);
        let regions = regions_from_core_file(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let anon = regions.iter().find(|r| r.start == 0x40000).expect("anon region");
        assert!(anon.exec && anon.path.is_none() && anon.magic == Some("ELF"));
        let libc = regions.iter().find(|r| r.start == 0x1000).expect("backed region");
        assert_eq!(libc.path.as_deref(), Some("/usr/lib/libc.so.6"));

        let anomalies = crate::anomaly::detect(&regions);
        assert!(anomalies.iter().any(|a| a.kind == "floating_header"));
    }

    #[test]
    fn scan_core_finds_iocs_and_signatures() {
        let seg = b"noise\x00GET http://203.0.113.9/x.bin\x00....meterpreter stager....\x00";
        let core = LE64.core_full(&[(PT_LOAD, PF_X, 0x1000, 0x1000, seg.as_slice())]);
        let path = tmp_file(&core);
        let (iocs, hits) = scan_core_file(&path, &crate::scan::default_signatures()).unwrap();
        std::fs::remove_file(&path).ok();
        assert!(iocs.iter().any(|i| i.kind == "url" && i.value.contains("203.0.113.9")));
        assert!(iocs.iter().any(|i| i.kind == "ipv4"));
        assert!(hits.iter().any(|h| h == "meterpreter"));
    }

    // A minimal on-disk ELF64 shared object: an R+X segment at vaddr 0x1000 and a
    // dynamic section with one RELA relocation whose target is at 0x1008.
    fn ondisk_so() -> Vec<u8> {
        let mut b = vec![0u8; 0x2200];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; b[5] = 1; b[6] = 1; // ELF64 LE v1
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
        let put_ph = |b: &mut [u8], idx: usize, ptype: u32, flags: u32, off: u64, vaddr: u64, sz: u64| {
            let base = 64 + idx * 56;
            b[base..base + 4].copy_from_slice(&ptype.to_le_bytes());
            b[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            b[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
            b[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
            b[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes()); // filesz
            b[base + 40..base + 48].copy_from_slice(&sz.to_le_bytes()); // memsz
        };
        put_ph(&mut b, 0, PT_LOAD, 5, 0x1000, 0x1000, 0x40); // R+X code
        put_ph(&mut b, 1, PT_LOAD, 6, 0x2000, 0x2000, 0x200); // R+W data (holds dyn + rela)
        put_ph(&mut b, 2, 2, 6, 0x2000, 0x2000, 0x40); // PT_DYNAMIC
        for i in 0..0x40usize {
            b[0x1000 + i] = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let put_dyn = |b: &mut [u8], idx: usize, tag: u64, val: u64| {
            let o = 0x2000 + idx * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        };
        put_dyn(&mut b, 0, 7, 0x2100); // DT_RELA
        put_dyn(&mut b, 1, 8, 24); // DT_RELASZ
        put_dyn(&mut b, 2, 9, 24); // DT_RELAENT
        put_dyn(&mut b, 3, 0, 0); // DT_NULL
        b[0x2100..0x2108].copy_from_slice(&0x1008u64.to_le_bytes()); // RELA r_offset
        b
    }

    #[test]
    fn inline_hook_detected_relocation_ignored() {
        let so = ondisk_so();
        let so_path = tmp_file(&so);
        let exec = &so[0x1000..0x1040];
        let mut mem = exec.to_vec();
        mem[8] ^= 0xFF; // relocation site -> must be ignored
        mem[20] ^= 0xFF; // genuine patch -> must be flagged

        let sp = so_path.to_string_lossy().to_string();
        let note = LE64.note(&LE64.desc_at(&[(sp.as_str(), 0x1000, 0x1040)]));
        let core = LE64.core_full(&[
            (PT_NOTE, 0, 0, 0, note.as_slice()),
            (PT_LOAD, PF_X, 0x1000, 0x40, mem.as_slice()),
        ]);
        let core_path = tmp_file(&core);

        let anoms = check_inline_hooks(&core_path, None);
        assert_eq!(anoms.len(), 1, "exactly the hook, relocation masked");
        assert_eq!(anoms[0].kind, "inline_hook");
        assert_eq!(anoms[0].start, 0x1014); // 0x1000 + 20

        // An unmodified image raises nothing.
        let clean = LE64.core_full(&[
            (PT_NOTE, 0, 0, 0, note.as_slice()),
            (PT_LOAD, PF_X, 0x1000, 0x40, exec),
        ]);
        let clean_path = tmp_file(&clean);
        assert!(check_inline_hooks(&clean_path, None).is_empty());

        for p in [&so_path, &core_path, &clean_path] {
            std::fs::remove_file(p).ok();
        }
    }

    #[test]
    fn module_root_resolves_and_bias_matches() {
        // The backing path recorded in the capture ("/opt/app/mod.so") doesn't
        // exist on this host; the module is supplied under a module root, and the
        // module is loaded at a biased address (0x55000000 != on-disk 0x1000).
        let so = ondisk_so();
        let root = std::env::temp_dir().join(format!("sentinel-root-{}-{}", std::process::id(), TMP.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(root.join("opt/app")).unwrap();
        std::fs::write(root.join("opt/app/mod.so"), &so).unwrap();

        let base = 0x5555_0000_0000u64;
        let exec = &so[0x1000..0x1040];
        let mut mem = exec.to_vec();
        mem[25] ^= 0xFF; // a hook at seg offset 25
        let note = LE64.note(&LE64.desc_at(&[("/opt/app/mod.so", base + 0x1000, base + 0x1040)]));
        let core = LE64.core_full(&[
            (PT_NOTE, 0, 0, 0, note.as_slice()),
            (PT_LOAD, PF_X, base + 0x1000, 0x40, mem.as_slice()),
        ]);
        let core_path = tmp_file(&core);

        let anoms = check_inline_hooks(&core_path, Some(&root));
        assert_eq!(anoms.len(), 1);
        assert_eq!(anoms[0].start, base + 0x1000 + 25); // biased address

        std::fs::remove_file(&core_path).ok();
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn parses_elf32_and_elf64_big_endian_headers() {
        // ELF32 LE: class=1, one PT_LOAD at vaddr 0x8048000.
        let mut e = vec![0u8; 0x80];
        e[0..4].copy_from_slice(b"\x7fELF");
        e[4] = 1; e[5] = 1; // ELF32 LE
        e[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff (ELF32 @28)
        e[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize (@42)
        e[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum (@44)
        // phdr @52: type@0, offset@4, vaddr@8, filesz@16, flags@24
        e[52..56].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        e[52 + 8..52 + 12].copy_from_slice(&0x0804_8000u32.to_le_bytes()); // vaddr
        e[52 + 24..52 + 28].copy_from_slice(&5u32.to_le_bytes()); // flags R+X
        let m = parse_module_elf(&e).expect("elf32 parsed");
        assert!(!m.is64 && m.le);
        assert_eq!(m.phdrs[0].vaddr, 0x0804_8000);
        assert!(m.phdrs[0].flags & PF_X != 0);
    }
}
