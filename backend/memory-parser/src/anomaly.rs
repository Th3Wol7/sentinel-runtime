//! Memory anomaly detection: flag regions that should not exist in a healthy
//! process — executable memory with no file behind it (code injection /
//! hollowing), writable-and-executable pages, reflectively-mapped PE/ELF
//! headers, and code mapped from deleted/temp/shm files. Driven by [`Region`]
//! records, so every source (/proc maps, ELF core, minidump) shares one engine.
//!
//! These are *evidence, not verdicts*. JIT runtimes (V8, .NET, the JVM, PyPy)
//! legitimately create executable anonymous and RWX memory, so when such a
//! runtime is mapped we lower the confidence of those signals rather than
//! suppress them — an analyst still sees the region, with the caveat attached.

/// One mapped memory region. `path` is the file behind it (None = anonymous);
/// `magic` is an executable header found at its start, when the bytes are known.
#[derive(Debug, Clone)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub write: bool,
    pub exec: bool,
    pub path: Option<String>,
    pub magic: Option<&'static str>, // "PE" | "ELF"
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}
impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Anomaly {
    pub kind: &'static str,
    pub start: u64,
    pub end: u64,
    pub detail: String,
    pub confidence: Confidence,
}

// Substring (lowercased path) -> runtime name. Presence of any of these means
// executable-anonymous / RWX memory may be a legitimate JIT, not an implant.
const JIT_RUNTIMES: &[(&str, &str)] = &[
    ("libv8", "V8"), ("libnode", "Node.js"), ("/node", "Node.js"), ("nodejs", "Node.js"),
    ("libcoreclr", ".NET"), ("clrjit", ".NET"), ("/dotnet", ".NET"),
    ("libjvm", "the JVM"), ("/java", "the JVM"),
    ("libmono", "Mono"), ("pypy", "PyPy"),
    ("chrome", "Chromium"), ("chromium", "Chromium"),
];

/// Name of a JIT runtime mapped into the process, if any.
pub fn jit_runtime(regions: &[Region]) -> Option<&'static str> {
    for r in regions {
        if let Some(p) = &r.path {
            let low = p.to_ascii_lowercase();
            for (needle, name) in JIT_RUNTIMES {
                if low.contains(needle) {
                    return Some(name);
                }
            }
        }
    }
    None
}

/// Why a backing path is suspicious, or None if it looks normal.
fn suspicious_backing(path: &str) -> Option<&'static str> {
    let low = path.to_ascii_lowercase();
    if path.contains("(deleted)") {
        Some("code mapped from a deleted file")
    } else if low.contains("memfd:") {
        Some("code mapped from an anonymous memfd")
    } else if low.starts_with("/tmp/") || low.starts_with("/var/tmp/")
        || low.starts_with("/dev/shm/") || low.contains("/run/shm/")
    {
        Some("code mapped from a world-writable temp location")
    } else if low.contains("\\temp\\") || low.contains("\\windows\\temp")
        || low.contains("\\appdata\\local\\temp")
    {
        Some("module loaded from a Windows temp directory")
    } else {
        None
    }
}

/// Detect anomalies across a process's regions. The JIT caveat is applied once,
/// from the whole region set, so every anomaly in a JIT process is tempered.
pub fn detect(regions: &[Region]) -> Vec<Anomaly> {
    let jit = jit_runtime(regions);
    let mut out = Vec::new();
    for r in regions {
        // Writable + executable: self-modifying code surface.
        if r.exec && r.write {
            let (conf, extra) = match jit {
                Some(rt) => (Confidence::Low, format!(" (process embeds {rt}, which can legitimately use RWX memory — verify)")),
                None => (Confidence::High, String::new()),
            };
            out.push(Anomaly {
                kind: "rwx", start: r.start, end: r.end,
                detail: format!("writable and executable memory at {:#x}{}", r.start, extra),
                confidence: conf,
            });
        }
        // Executable memory with nothing on disk behind it.
        if r.exec && r.path.is_none() {
            if let Some(magic) = r.magic {
                out.push(Anomaly {
                    kind: "floating_header", start: r.start, end: r.end,
                    detail: format!("a {magic} executable header is mapped at {:#x} with no file behind it — a reflectively or manually loaded module", r.start),
                    confidence: Confidence::High,
                });
            } else {
                let (conf, extra) = match jit {
                    Some(rt) => (Confidence::Medium, format!(" ({rt} also produces anonymous executable memory — verify)")),
                    None => (Confidence::High, String::new()),
                };
                out.push(Anomaly {
                    kind: "unbacked_exec", start: r.start, end: r.end,
                    detail: format!("executable memory at {:#x} with no file behind it — classic code injection / hollowing{}", r.start, extra),
                    confidence: conf,
                });
            }
        }
        // Code running from an untrustworthy location on disk.
        if let Some(p) = &r.path {
            if let Some(why) = suspicious_backing(p) {
                out.push(Anomaly {
                    kind: "suspicious_backing", start: r.start, end: r.end,
                    detail: format!("{}: {}", why, p),
                    confidence: if r.exec { Confidence::High } else { Confidence::Medium },
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(exec: bool, write: bool, path: Option<&str>, magic: Option<&'static str>) -> Region {
        Region { start: 0x1000, end: 0x2000, write, exec, path: path.map(String::from), magic }
    }

    #[test]
    fn rwx_is_high_without_a_jit() {
        let a = detect(&[reg(true, true, None, None)]);
        assert!(a.iter().any(|x| x.kind == "rwx" && x.confidence == Confidence::High));
    }

    #[test]
    fn jit_downgrades_rwx_and_unbacked_exec() {
        // A node process with an RWX region: still reported, but low/medium.
        let regions = vec![
            reg(false, false, Some("/usr/lib/libnode.so"), None),
            reg(true, true, None, None),
        ];
        let a = detect(&regions);
        let rwx = a.iter().find(|x| x.kind == "rwx").expect("rwx reported");
        assert_eq!(rwx.confidence, Confidence::Low);
        let unb = a.iter().find(|x| x.kind == "unbacked_exec").expect("unbacked reported");
        assert_eq!(unb.confidence, Confidence::Medium);
    }

    #[test]
    fn floating_header_beats_plain_unbacked() {
        let a = detect(&[reg(true, false, None, Some("ELF"))]);
        assert!(a.iter().any(|x| x.kind == "floating_header" && x.confidence == Confidence::High));
        assert!(!a.iter().any(|x| x.kind == "unbacked_exec"));
    }

    #[test]
    fn suspicious_backing_flags_temp_and_deleted() {
        let a = detect(&[reg(true, false, Some("/tmp/evil.so"), None)]);
        assert!(a.iter().any(|x| x.kind == "suspicious_backing" && x.confidence == Confidence::High));
        let d = detect(&[reg(false, false, Some("/lib/libc.so.6 (deleted)"), None)]);
        assert!(d.iter().any(|x| x.kind == "suspicious_backing"));
    }

    #[test]
    fn clean_file_backed_code_is_silent() {
        let a = detect(&[reg(true, false, Some("/usr/lib/libc.so.6"), None)]);
        assert!(a.is_empty());
    }
}
