//! Minimal PE (Portable Executable) parser for inline-hook detection: the image
//! base, the executable sections, and the base-relocation RVAs. The loader
//! rewrites the relocation targets by (actual base - image base); masking them
//! lets us diff a loaded code section against the file and see only real patches.
//! PE32 and PE32+ (64-bit) are both handled. Pure byte parsing, bounds-checked.

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone)]
pub struct Section {
    pub va: u32,       // RVA
    pub vsize: u32,    // virtual size
    pub raw_ptr: u32,  // file offset of raw data
    pub raw_size: u32, // size of raw data on disk
    pub exec: bool,
}

#[derive(Debug)]
pub struct PeInfo {
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub reloc_rvas: Vec<u64>,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

fn rva_to_off(secs: &[Section], rva: u32) -> Option<usize> {
    secs.iter()
        .find(|s| rva >= s.va && (rva as u64) < s.va as u64 + s.vsize.max(s.raw_size) as u64)
        .map(|s| (s.raw_ptr + (rva - s.va)) as usize)
}

/// Base-relocation target RVAs (types HIGHLOW and DIR64; ABSOLUTE padding skipped).
fn parse_relocs(b: &[u8], secs: &[Section], reloc_va: u32, reloc_sz: u32) -> Vec<u64> {
    if reloc_va == 0 || reloc_sz == 0 {
        return Vec::new();
    }
    let Some(mut off) = rva_to_off(secs, reloc_va) else { return Vec::new() };
    let end = off + reloc_sz as usize;
    let mut out = Vec::new();
    while off + 8 <= end {
        let (Some(page), Some(block)) = (u32le(b, off), u32le(b, off + 4)) else { break };
        let block = block as usize;
        if block < 8 {
            break;
        }
        for k in 0..(block - 8) / 2 {
            if let Some(e) = u16le(b, off + 8 + k * 2) {
                let typ = e >> 12;
                if typ == 3 || typ == 10 {
                    out.push(page as u64 + (e & 0x0FFF) as u64);
                }
            }
        }
        off += block;
    }
    out
}

pub fn parse_pe(b: &[u8]) -> Option<PeInfo> {
    if b.get(0..2) != Some(b"MZ") {
        return None;
    }
    let e_lfanew = u32le(b, 0x3C)? as usize;
    if b.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }
    let coff = e_lfanew + 4;
    let n_sec = u16le(b, coff + 2)? as usize;
    let opt_sz = u16le(b, coff + 16)? as usize;
    let opt = coff + 20;
    let is_plus = u16le(b, opt)? == 0x20b;
    let image_base = if is_plus { u64le(b, opt + 24)? } else { u32le(b, opt + 28)? as u64 };
    let datadir = opt + if is_plus { 112 } else { 96 };
    let reloc_va = u32le(b, datadir + 5 * 8)?;
    let reloc_sz = u32le(b, datadir + 5 * 8 + 4)?;

    let sec_start = opt + opt_sz;
    let mut sections = Vec::with_capacity(n_sec);
    for i in 0..n_sec {
        let s = sec_start.checked_add(i.checked_mul(40)?)?;
        sections.push(Section {
            vsize: u32le(b, s + 8)?,
            va: u32le(b, s + 12)?,
            raw_size: u32le(b, s + 16)?,
            raw_ptr: u32le(b, s + 20)?,
            exec: u32le(b, s + 36)? & IMAGE_SCN_MEM_EXECUTE != 0,
        });
    }
    let reloc_rvas = parse_relocs(b, &sections, reloc_va, reloc_sz);
    Some(PeInfo { image_base, sections, reloc_rvas })
}

// Build a tiny PE32+ with a .text (exec) section and a .reloc with one DIR64
// relocation targeting .text+8. Shared by the pe and minidump tests.
#[cfg(test)]
pub(crate) fn synthetic_pe() -> Vec<u8> {
    {
        let mut b = vec![0u8; 0x800];
        b[0..2].copy_from_slice(b"MZ");
        let pe = 0x40usize;
        b[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        b[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        b[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // NumberOfSections
        let opt_sz = 240u16;
        b[coff + 16..coff + 18].copy_from_slice(&opt_sz.to_le_bytes()); // SizeOfOptionalHeader
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
        let datadir = opt + 112;
        b[datadir + 40..datadir + 44].copy_from_slice(&0x2000u32.to_le_bytes()); // reloc dir VA (index 5)
        b[datadir + 44..datadir + 48].copy_from_slice(&10u32.to_le_bytes()); // reloc dir size

        let sec = opt + opt_sz as usize;
        let put_sec = |b: &mut [u8], i: usize, name: &[u8], vsize: u32, va: u32, raw_sz: u32, raw_ptr: u32, chars: u32| {
            let s = sec + i * 40;
            b[s..s + name.len()].copy_from_slice(name);
            b[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
            b[s + 12..s + 16].copy_from_slice(&va.to_le_bytes());
            b[s + 16..s + 20].copy_from_slice(&raw_sz.to_le_bytes());
            b[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            b[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
        };
        put_sec(&mut b, 0, b".text", 0x200, 0x1000, 0x200, 0x400, IMAGE_SCN_MEM_EXECUTE);
        put_sec(&mut b, 1, b".reloc", 0x10, 0x2000, 0x10, 0x600, 0x4000_0000);

        for i in 0..0x200usize {
            b[0x400 + i] = (i as u8).wrapping_mul(5).wrapping_add(1); // .text content
        }
        // .reloc block at file 0x600: PageRVA=0x1000, BlockSize=10, one DIR64 entry -> 0x1008
        b[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
        b[0x604..0x608].copy_from_slice(&10u32.to_le_bytes());
        b[0x608..0x60A].copy_from_slice(&((10u16 << 12) | 0x008).to_le_bytes());
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_and_relocations() {
        let pe = parse_pe(&synthetic_pe()).expect("pe parsed");
        assert_eq!(pe.image_base, 0x1_4000_0000);
        let text = pe.sections.iter().find(|s| s.exec).expect("exec section");
        assert_eq!(text.va, 0x1000);
        assert_eq!(text.raw_ptr, 0x400);
        assert_eq!(pe.reloc_rvas, vec![0x1008]);
    }
}
