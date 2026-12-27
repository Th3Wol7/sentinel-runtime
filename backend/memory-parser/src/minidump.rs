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

const SIGNATURE: &[u8; 4] = b"MDMP";
const MODULE_LIST_STREAM: u32 = 4;
const MODULE_RECORD_SIZE: usize = 108; // sizeof(MINIDUMP_MODULE)
const NAME_RVA_OFFSET: usize = 20; // MINIDUMP_MODULE.ModuleNameRva

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off.checked_add(4)?)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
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
}
