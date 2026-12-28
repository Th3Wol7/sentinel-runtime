//! Minimal Windows minidump (.dmp) reader: pulls loaded-module paths out of the
//! ModuleListStream. This is the Windows analogue of `/proc/<pid>/maps` — "what
//! was loaded" — so a dump captured on Windows (see `win.rs`) can be analyzed on
//! any OS. Pure byte parsing, no dependencies.
//!
//! Layout (see MINIDUMP_HEADER / _DIRECTORY / _MODULE / _STRING):
//!   header:    "MDMP" sig, u32 version, u32 NumberOfStreams, u32 StreamDirectoryRva
//!   directory: NumberOfStreams × { u32 StreamType, u32 DataSize, u32 Rva }
//!   modulelist @ Rva of StreamType==4: u32 NumberOfModules, then N × MINIDUMP_MODULE (108 B)
//!   MINIDUMP_MODULE.ModuleNameRva @ offset 20 -> MINIDUMP_STRING { u32 byte-len, UTF-16LE }

use crate::anomaly::{Anomaly, Region};

const SIGNATURE: &[u8; 4] = b"MDMP";
const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const MEMORY64_LIST_STREAM: u32 = 9;
const MEMORY_INFO_LIST_STREAM: u32 = 16;
const MODULE_RECORD_SIZE: usize = 108; // sizeof(MINIDUMP_MODULE)
const NAME_RVA_OFFSET: usize = 20; // MINIDUMP_MODULE.ModuleNameRva

// Windows page protections (MINIDUMP_MEMORY_INFO.Protect) and region types.
const PAGE_EXECUTE_ANY: u32 = 0xF0; // EXECUTE | EXECUTE_READ | EXECUTE_READWRITE | EXECUTE_WRITECOPY
const PAGE_WRITE_ANY: u32 = 0x04 | 0x08 | 0x40 | 0x80; // READWRITE | WRITECOPY | EXEC_READWRITE | EXEC_WRITECOPY
const MEM_COMMIT: u32 = 0x1000;
const MEM_IMAGE: u32 = 0x100_0000;
const MEM_MAPPED: u32 = 0x4_0000;

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off.checked_add(4)?)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off.checked_add(8)?)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// RVA of the first stream of `stype` in the directory, or None.
fn find_stream(data: &[u8], stype: u32) -> Option<usize> {
    let n_streams = u32_at(data, 8)? as usize;
    let dir_rva = u32_at(data, 12)? as usize;
    for k in 0..n_streams {
        let e = dir_rva.checked_add(k.checked_mul(12)?)?;
        if u32_at(data, e)? == stype {
            return Some(u32_at(data, e + 8)? as usize);
        }
    }
    None
}

/// First four bytes mapped at `addr`, via the Memory64List, as "PE"/"ELF" magic.
fn magic_at(data: &[u8], addr: u64) -> Option<&'static str> {
    let rva = find_stream(data, MEMORY64_LIST_STREAM)?;
    let n = u64_at(data, rva)? as usize;
    let base_rva = u64_at(data, rva + 8)? as usize;
    let mut off = base_rva;
    for k in 0..n {
        let e = rva.checked_add(16)?.checked_add(k.checked_mul(16)?)?;
        let start = u64_at(data, e)?;
        let size = u64_at(data, e + 8)?;
        if addr >= start && addr < start.checked_add(size)? {
            let pos = off.checked_add((addr - start) as usize)?;
            let head = data.get(pos..pos.checked_add(4)?)?;
            return if head.starts_with(b"MZ") {
                Some("PE")
            } else if head.starts_with(b"\x7fELF") {
                Some("ELF")
            } else {
                None
            };
        }
        off = off.checked_add(size as usize)?;
    }
    None
}

/// Memory regions from the MemoryInfoList (page protections + region type) so
/// RWX and private-executable (injected) memory in a minidump is detectable —
/// the Windows analogue of a core dump's PT_LOAD flags.
pub fn memory_regions(data: &[u8]) -> Vec<Region> {
    let Some(rva) = find_stream(data, MEMORY_INFO_LIST_STREAM) else { return Vec::new() };
    let (Some(hdr), Some(entry_sz), Some(count)) =
        (u32_at(data, rva), u32_at(data, rva + 4), u64_at(data, rva + 8))
    else {
        return Vec::new();
    };
    let base = rva + hdr as usize;
    let mut out = Vec::new();
    for i in 0..count as usize {
        let Some(e) = base.checked_add(i.checked_mul(entry_sz as usize).unwrap_or(usize::MAX)) else { break };
        let (Some(start), Some(region_sz), Some(state), Some(protect), Some(rtype)) = (
            u64_at(data, e),
            u64_at(data, e + 24),
            u32_at(data, e + 32),
            u32_at(data, e + 36),
            u32_at(data, e + 40),
        ) else {
            break;
        };
        if state & MEM_COMMIT == 0 {
            continue; // reserved/free memory carries no code
        }
        let exec = protect & PAGE_EXECUTE_ANY != 0;
        let write = protect & PAGE_WRITE_ANY != 0;
        if !exec && !write {
            continue;
        }
        let backed = rtype == MEM_IMAGE || rtype == MEM_MAPPED;
        let path = backed.then(|| "mapped image".to_string());
        let magic = if exec && !backed { magic_at(data, start) } else { None };
        out.push(Region { start, end: start.saturating_add(region_sz), write, exec, path, magic });
    }
    out
}

/// All anomaly-relevant regions in a minidump: module backing paths (for
/// suspicious-location checks) plus memory-info regions (for RWX / injection).
pub fn regions(data: &[u8]) -> Vec<Region> {
    let mut r = module_regions(data);
    r.extend(memory_regions(data));
    r
}

/// Loaded modules as (base address, name).
fn module_list(data: &[u8]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let Some(list) = find_stream(data, MODULE_LIST_STREAM) else { return out };
    let Some(count) = u32_at(data, list) else { return out };
    for m in 0..count as usize {
        let Some(entry) = m.checked_mul(MODULE_RECORD_SIZE).and_then(|x| list.checked_add(4)?.checked_add(x)) else { break };
        let (Some(base), Some(name_rva)) = (u64_at(data, entry), u32_at(data, entry + NAME_RVA_OFFSET)) else { break };
        if let Some(name) = read_mdstring(data, name_rva as usize) {
            out.push((base, name));
        }
    }
    out
}

/// Read `len` bytes of process memory at virtual address `addr`, trying the
/// full-memory Memory64List first, then the basic MemoryList (older/smaller
/// dumps). Returns None if neither stream covers the address.
fn read_memory(data: &[u8], addr: u64, len: usize) -> Option<Vec<u8>> {
    read_memory64(data, addr, len).or_else(|| read_memory_list(data, addr, len))
}

/// Memory64List: the stream MiniDumpWithFullMemory writes; range bytes are
/// concatenated after a single BaseRva.
fn read_memory64(data: &[u8], addr: u64, len: usize) -> Option<Vec<u8>> {
    let rva = find_stream(data, MEMORY64_LIST_STREAM)?;
    let n = u64_at(data, rva)? as usize;
    let mut off = u64_at(data, rva + 8)? as usize; // BaseRva
    for k in 0..n {
        let e = rva.checked_add(16)?.checked_add(k.checked_mul(16)?)?;
        let start = u64_at(data, e)?;
        let size = u64_at(data, e + 8)?;
        if addr >= start && addr < start.checked_add(size)? {
            let take = len.min((start + size - addr) as usize);
            let pos = off.checked_add((addr - start) as usize)?;
            return data.get(pos..pos.checked_add(take)?).map(|s| s.to_vec());
        }
        off = off.checked_add(size as usize)?;
    }
    None
}

/// MemoryList: each descriptor carries its own Rva to the bytes.
fn read_memory_list(data: &[u8], addr: u64, len: usize) -> Option<Vec<u8>> {
    let rva = find_stream(data, MEMORY_LIST_STREAM)?;
    let n = u32_at(data, rva)? as usize;
    for k in 0..n {
        let e = rva.checked_add(4)?.checked_add(k.checked_mul(16)?)?;
        let start = u64_at(data, e)?;
        let size = u32_at(data, e + 8)? as u64;
        let bytes_rva = u32_at(data, e + 12)? as usize;
        if addr >= start && addr < start.checked_add(size)? {
            let take = len.min((start + size - addr) as usize);
            let pos = bytes_rva.checked_add((addr - start) as usize)?;
            return data.get(pos..pos.checked_add(take)?).map(|s| s.to_vec());
        }
    }
    None
}

/// Resolve a module's on-disk file, trying the module root (mounted image) first.
fn read_pe(name: &str, root: Option<&std::path::Path>) -> Option<Vec<u8>> {
    if let Some(r) = root {
        let after_drive = name.splitn(2, ':').last().unwrap_or(name).trim_start_matches(['\\', '/']);
        let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
        for cand in [after_drive, base] {
            if let Ok(b) = std::fs::read(r.join(cand)) {
                return Some(b);
            }
        }
    }
    std::fs::read(name).ok()
}

/// Detect inline hooks in a minidump: diff each module's loaded executable
/// sections against the on-disk PE, masking base relocations.
pub fn check_inline_hooks(data: &[u8], module_root: Option<&std::path::Path>) -> Vec<Anomaly> {
    let mut out = Vec::new();
    for (base, name) in module_list(data) {
        let Some(disk) = read_pe(&name, module_root) else { continue };
        let Some(pe) = crate::pe::parse_pe(&disk) else { continue };
        let modname = name.rsplit(['\\', '/']).next().unwrap_or(&name);
        for sec in pe.sections.iter().filter(|s| s.exec && s.raw_size > 0) {
            let len = sec.vsize.min(sec.raw_size) as usize;
            let Some(disk_seg) = disk.get(sec.raw_ptr as usize..sec.raw_ptr as usize + len) else { continue };
            let Some(mem_seg) = read_memory(data, base + sec.va as u64, len) else { continue };
            let relocs: Vec<usize> = pe
                .reloc_rvas
                .iter()
                .filter(|&&r| r >= sec.va as u64 && r < sec.va as u64 + sec.vsize as u64)
                .map(|&r| (r - sec.va as u64) as usize)
                .collect();
            let patches = crate::hooks::diff(disk_seg, &mem_seg, &relocs);
            if crate::hooks::looks_like_hooks(&patches, len) {
                out.extend(crate::hooks::to_anomalies(&patches, base + sec.va as u64, modname));
            }
        }
    }
    out
}

pub fn is_minidump(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == SIGNATURE
}

/// Loaded module paths from a minidump, or None if it isn't a minidump / is malformed.
pub fn module_paths(data: &[u8]) -> Option<Vec<String>> {
    if !is_minidump(data) {
        return None;
    }
    let n_streams = u32_at(data, 8)? as usize;
    let dir_rva = u32_at(data, 12)? as usize;

    // Find the module-list stream in the directory.
    let mut list_rva = None;
    for k in 0..n_streams {
        let e = dir_rva.checked_add(k.checked_mul(12)?)?;
        if u32_at(data, e)? == MODULE_LIST_STREAM {
            list_rva = Some(u32_at(data, e + 8)? as usize);
            break;
        }
    }
    let list = list_rva?;
    let count = u32_at(data, list)? as usize;

    let mut out = Vec::with_capacity(count.min(4096));
    for m in 0..count {
        let entry = list.checked_add(4)?.checked_add(m.checked_mul(MODULE_RECORD_SIZE)?)?;
        let name_rva = u32_at(data, entry.checked_add(NAME_RVA_OFFSET)?)? as usize;
        if let Some(name) = read_mdstring(data, name_rva) {
            out.push(name);
        }
    }
    Some(out)
}

/// Loaded modules as [`Region`]s for anomaly analysis. The module list carries
/// no page protections, so permissions are left false here — enough to flag a
/// module loaded from a Windows temp directory (suspicious backing); RWX/unbacked
/// detection needs the memory-info stream, a later addition.
pub fn module_regions(data: &[u8]) -> Vec<Region> {
    module_paths(data)
        .unwrap_or_default()
        .into_iter()
        .map(|path| Region { start: 0, end: 0, write: false, exec: false, path: Some(path), magic: None })
        .collect()
}

/// MINIDUMP_STRING: u32 length in *bytes*, then that many bytes of UTF-16LE.
fn read_mdstring(data: &[u8], rva: usize) -> Option<String> {
    let len = u32_at(data, rva)? as usize;
    let start = rva.checked_add(4)?;
    let bytes = data.get(start..start.checked_add(len)?)?;
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build a minimal valid minidump carrying one module named "C:\\x\\ntdll.dll".
    fn synthetic() -> Vec<u8> {
        let name = "C:\\x\\ntdll.dll";
        let utf16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();

        // Lay out: [header 32][directory 12][modulelist 4 + 108][name string].
        let header_len = 32usize;
        let dir_rva = header_len;
        let list_rva = dir_rva + 12;
        let name_rva = list_rva + 4 + MODULE_RECORD_SIZE;

        let mut b = vec![0u8; name_rva + 4 + utf16.len()];
        b[..4].copy_from_slice(SIGNATURE);
        b[8..12].copy_from_slice(&1u32.to_le_bytes()); // NumberOfStreams
        b[12..16].copy_from_slice(&(dir_rva as u32).to_le_bytes()); // StreamDirectoryRva

        // directory entry: type=4, size, rva=list_rva
        b[dir_rva..dir_rva + 4].copy_from_slice(&MODULE_LIST_STREAM.to_le_bytes());
        b[dir_rva + 8..dir_rva + 12].copy_from_slice(&(list_rva as u32).to_le_bytes());

        b[list_rva..list_rva + 4].copy_from_slice(&1u32.to_le_bytes()); // NumberOfModules
        let name_rva_field = list_rva + 4 + NAME_RVA_OFFSET;
        b[name_rva_field..name_rva_field + 4].copy_from_slice(&(name_rva as u32).to_le_bytes());

        b[name_rva..name_rva + 4].copy_from_slice(&(utf16.len() as u32).to_le_bytes());
        b[name_rva + 4..name_rva + 4 + utf16.len()].copy_from_slice(&utf16);
        b
    }

    #[test]
    fn parses_module_name_from_minidump() {
        let paths = module_paths(&synthetic()).expect("should parse");
        assert_eq!(paths, vec!["C:\\x\\ntdll.dll".to_string()]);
    }

    #[test]
    fn rejects_non_minidump() {
        assert!(module_paths(b"\x7fELF not a dump").is_none());
        assert!(!is_minidump(b"ELF"));
    }

    #[test]
    fn malformed_does_not_panic() {
        // truncated right after the signature — every bounds check must hold
        assert!(module_paths(b"MDMP\x00\x00\x00\x00\xff\xff\xff\xff").is_none());
    }

    // A minidump with a MemoryInfoList (one RWX-private region, one MEM_IMAGE
    // region) and a Memory64List carrying a PE header for the private region.
    fn synthetic_mem() -> Vec<u8> {
        let dir_rva = 32usize;
        let info_rva = dir_rva + 24; // 2 directory entries
        let info_hdr = 16usize;
        let entry_sz = 48usize;
        let n_entries = 2usize;
        let mem64_rva = info_rva + info_hdr + n_entries * entry_sz;
        let bytes_rva = mem64_rva + 16 + 16; // header(16) + 1 range(16)
        let region_bytes = b"MZ\x90\x00AAAAAAAAAAAA"; // 16 bytes, PE magic
        let mut b = vec![0u8; bytes_rva + region_bytes.len()];

        b[..4].copy_from_slice(SIGNATURE);
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        b[12..16].copy_from_slice(&(dir_rva as u32).to_le_bytes());

        b[dir_rva..dir_rva + 4].copy_from_slice(&MEMORY_INFO_LIST_STREAM.to_le_bytes());
        b[dir_rva + 8..dir_rva + 12].copy_from_slice(&(info_rva as u32).to_le_bytes());
        let d1 = dir_rva + 12;
        b[d1..d1 + 4].copy_from_slice(&MEMORY64_LIST_STREAM.to_le_bytes());
        b[d1 + 8..d1 + 12].copy_from_slice(&(mem64_rva as u32).to_le_bytes());

        b[info_rva..info_rva + 4].copy_from_slice(&(info_hdr as u32).to_le_bytes());
        b[info_rva + 4..info_rva + 8].copy_from_slice(&(entry_sz as u32).to_le_bytes());
        b[info_rva + 8..info_rva + 16].copy_from_slice(&(n_entries as u64).to_le_bytes());

        let put_entry = |b: &mut [u8], at: usize, base: u64, prot: u32, rtype: u32| {
            b[at..at + 8].copy_from_slice(&base.to_le_bytes());
            b[at + 24..at + 32].copy_from_slice(&0x1000u64.to_le_bytes());
            b[at + 32..at + 36].copy_from_slice(&MEM_COMMIT.to_le_bytes());
            b[at + 36..at + 40].copy_from_slice(&prot.to_le_bytes());
            b[at + 40..at + 44].copy_from_slice(&rtype.to_le_bytes());
        };
        let e0 = info_rva + info_hdr;
        put_entry(&mut b, e0, 0x10000, 0x40, 0x2_0000); // PAGE_EXECUTE_READWRITE, MEM_PRIVATE
        put_entry(&mut b, e0 + entry_sz, 0x400000, 0x20, MEM_IMAGE); // EXECUTE_READ, image

        b[mem64_rva..mem64_rva + 8].copy_from_slice(&1u64.to_le_bytes());
        b[mem64_rva + 8..mem64_rva + 16].copy_from_slice(&(bytes_rva as u64).to_le_bytes());
        let r0 = mem64_rva + 16;
        b[r0..r0 + 8].copy_from_slice(&0x10000u64.to_le_bytes());
        b[r0 + 8..r0 + 16].copy_from_slice(&(region_bytes.len() as u64).to_le_bytes());
        b[bytes_rva..bytes_rva + region_bytes.len()].copy_from_slice(region_bytes);
        b
    }

    #[test]
    fn memory_info_flags_rwx_and_private_exec_with_magic() {
        let dump = synthetic_mem();
        let regions = memory_regions(&dump);
        let priv_rwx = regions.iter().find(|r| r.start == 0x10000).expect("private region");
        assert!(priv_rwx.exec && priv_rwx.write && priv_rwx.path.is_none());
        assert_eq!(priv_rwx.magic, Some("PE"));
        let image = regions.iter().find(|r| r.start == 0x400000).expect("image region");
        assert!(image.exec && image.path.is_some()); // backed -> not injection

        let a = crate::anomaly::detect(&regions);
        assert!(a.iter().any(|x| x.kind == "rwx"));
        assert!(a.iter().any(|x| x.kind == "floating_header")); // PE header in private memory
        assert!(!a.iter().any(|x| x.start == 0x400000)); // the image region is clean
    }

    #[test]
    fn pe_inline_hook_detected_relocation_ignored() {
        let pe = crate::pe::synthetic_pe();
        let text = &pe[0x400..0x600]; // .text raw data
        let mut mem = text.to_vec();
        mem[8] ^= 0xFF; // relocation site (RVA 0x1008) -> must be ignored
        mem[20] ^= 0xFF; // genuine patch -> must be flagged
        let load_base = 0x0000_7FF6_0000_0000u64;
        let text_va = 0x1000u64;

        // module file provided under a module root (name resolves to mod.dll)
        let root = std::env::temp_dir().join(format!("sentinel-pe-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("mod.dll"), &pe).unwrap();

        let name: Vec<u8> = "mod.dll".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let (mods_rva, name_rva, mem64_rva, bytes_rva) = (56usize, 168usize, 186usize, 218usize);
        let mut b = vec![0u8; bytes_rva + mem.len()];
        b[..4].copy_from_slice(SIGNATURE);
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        b[12..16].copy_from_slice(&32u32.to_le_bytes());
        b[32..36].copy_from_slice(&MODULE_LIST_STREAM.to_le_bytes());
        b[40..44].copy_from_slice(&(mods_rva as u32).to_le_bytes());
        b[44..48].copy_from_slice(&MEMORY64_LIST_STREAM.to_le_bytes());
        b[52..56].copy_from_slice(&(mem64_rva as u32).to_le_bytes());
        b[mods_rva..mods_rva + 4].copy_from_slice(&1u32.to_le_bytes());
        let rec = mods_rva + 4;
        b[rec..rec + 8].copy_from_slice(&load_base.to_le_bytes());
        b[rec + NAME_RVA_OFFSET..rec + NAME_RVA_OFFSET + 4].copy_from_slice(&(name_rva as u32).to_le_bytes());
        b[name_rva..name_rva + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
        b[name_rva + 4..name_rva + 4 + name.len()].copy_from_slice(&name);
        b[mem64_rva..mem64_rva + 8].copy_from_slice(&1u64.to_le_bytes());
        b[mem64_rva + 8..mem64_rva + 16].copy_from_slice(&(bytes_rva as u64).to_le_bytes());
        let r0 = mem64_rva + 16;
        b[r0..r0 + 8].copy_from_slice(&(load_base + text_va).to_le_bytes());
        b[r0 + 8..r0 + 16].copy_from_slice(&(mem.len() as u64).to_le_bytes());
        b[bytes_rva..bytes_rva + mem.len()].copy_from_slice(&mem);

        let anoms = check_inline_hooks(&b, Some(root.as_path()));
        assert_eq!(anoms.len(), 1, "exactly the hook, relocation masked");
        assert_eq!(anoms[0].kind, "inline_hook");
        assert_eq!(anoms[0].start, load_base + text_va + 20);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn read_memory_falls_back_to_memory_list_stream() {
        // A dump with only the basic MemoryList (no Memory64List) is still usable.
        let pe = crate::pe::synthetic_pe();
        let mut mem = pe[0x400..0x600].to_vec();
        mem[20] ^= 0xFF; // hook
        let load_base = 0x0000_7FF6_0000_0000u64;
        let text_va = 0x1000u64;
        let root = std::env::temp_dir().join(format!("sentinel-ml-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("mod.dll"), &pe).unwrap();

        let name: Vec<u8> = "mod.dll".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let (mods_rva, name_rva, memlist_rva, bytes_rva) = (56usize, 168usize, 186usize, 206usize);
        let mut b = vec![0u8; bytes_rva + mem.len()];
        b[..4].copy_from_slice(SIGNATURE);
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        b[12..16].copy_from_slice(&32u32.to_le_bytes());
        b[32..36].copy_from_slice(&MODULE_LIST_STREAM.to_le_bytes());
        b[40..44].copy_from_slice(&(mods_rva as u32).to_le_bytes());
        b[44..48].copy_from_slice(&MEMORY_LIST_STREAM.to_le_bytes());
        b[52..56].copy_from_slice(&(memlist_rva as u32).to_le_bytes());
        b[mods_rva..mods_rva + 4].copy_from_slice(&1u32.to_le_bytes());
        let rec = mods_rva + 4;
        b[rec..rec + 8].copy_from_slice(&load_base.to_le_bytes());
        b[rec + NAME_RVA_OFFSET..rec + NAME_RVA_OFFSET + 4].copy_from_slice(&(name_rva as u32).to_le_bytes());
        b[name_rva..name_rva + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
        b[name_rva + 4..name_rva + 4 + name.len()].copy_from_slice(&name);
        b[memlist_rva..memlist_rva + 4].copy_from_slice(&1u32.to_le_bytes()); // count
        let d = memlist_rva + 4; // MINIDUMP_MEMORY_DESCRIPTOR: start, DataSize, Rva
        b[d..d + 8].copy_from_slice(&(load_base + text_va).to_le_bytes());
        b[d + 8..d + 12].copy_from_slice(&(mem.len() as u32).to_le_bytes());
        b[d + 12..d + 16].copy_from_slice(&(bytes_rva as u32).to_le_bytes());
        b[bytes_rva..bytes_rva + mem.len()].copy_from_slice(&mem);

        let anoms = check_inline_hooks(&b, Some(root.as_path()));
        assert_eq!(anoms.len(), 1);
        assert_eq!(anoms[0].start, load_base + text_va + 20);
        std::fs::remove_dir_all(&root).ok();
    }
}
