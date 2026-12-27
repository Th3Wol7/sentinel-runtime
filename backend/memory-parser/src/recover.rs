//! Reconstruct loaded dependencies from mapped file paths.
//!
//! Two independent signals:
//! - `shared_objects`: native libraries (`*.so`) mapped into the process.
//! - `python_top_level`: top-level import names whose package files are mapped
//!   — i.e. modules *actually loaded*, the equivalent of `sys.modules` keys but
//!   recovered from memory. These feed `sentinel-agent scan --snapshot`.
//! - `distributions`: package names seen via `*.dist-info` / `*.egg-info`
//!   metadata (installed, not necessarily loaded).

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, PartialEq)]
pub struct Recovered {
    pub shared_objects: Vec<String>,
    pub distributions: Vec<String>,
    pub python_top_level: Vec<String>,
    /// distribution -> version, recovered from the `name-version.dist-info` dir.
    pub versions: Vec<(String, String)>,
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p) // handle Windows paths too
}

fn is_shared_object(p: &str) -> bool {
    let b = basename(p);
    b.ends_with(".so") || b.contains(".so.") || b.to_ascii_lowercase().ends_with(".dll")
}

fn after_site_packages(p: &str) -> Option<&str> {
    for marker in ["/site-packages/", "/dist-packages/"] {
        if let Some(idx) = p.find(marker) {
            return Some(&p[idx + marker.len()..]);
        }
    }
    None
}

/// `foo-1.2.3` -> ("foo", Some("1.2.3")). The version segment starts with a
/// digit; package names may themselves contain `-`, so only split a trailing
/// numeric-leading part.
fn split_name_version(name: &str) -> (&str, Option<&str>) {
    if let Some((left, right)) = name.rsplit_once('-') {
        if right.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return (left, Some(right));
        }
    }
    (name, None)
}

fn strip_version(name: &str) -> &str {
    split_name_version(name).0
}

pub fn recover(paths: &[String]) -> Recovered {
    let mut sos = BTreeSet::new();
    let mut dists = BTreeSet::new();
    let mut tops = BTreeSet::new();
    let mut versions: BTreeMap<String, String> = BTreeMap::new();

    for p in paths {
        if is_shared_object(p) {
            sos.insert(basename(p).to_string());
        }
        if let Some(rest) = after_site_packages(p) {
            let seg = rest.split('/').next().unwrap_or("");
            if seg.is_empty() {
                continue;
            }
            if let Some(name) = seg
                .strip_suffix(".dist-info")
                .or_else(|| seg.strip_suffix(".egg-info"))
            {
                let (base, ver) = split_name_version(name);
                dists.insert(base.to_string());
                if let Some(v) = ver {
                    versions.insert(base.to_string(), v.to_string());
                }
            } else if seg != "__pycache__" {
                // package dir ("numpy") or single-file module ("six.py",
                // "_cffi_backend.cpython-311-...so") -> top-level import name.
                let top = seg.split('.').next().unwrap_or(seg);
                if !top.is_empty() {
                    tops.insert(top.to_string());
                }
            }
        }
    }

    Recovered {
        shared_objects: sos.into_iter().collect(),
        distributions: dists.into_iter().collect(),
        python_top_level: tops.into_iter().collect(),
        versions: versions.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> Vec<String> {
        [
            "/usr/bin/python3.11",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/opt/venv/lib/python3.11/site-packages/requests/__init__.py",
            "/opt/venv/lib/python3.11/site-packages/requests/sessions.py",
            "/opt/venv/lib/python3.11/site-packages/urllib3/connection.py",
            "/opt/venv/lib/python3.11/site-packages/yaml/__init__.py",
            "/opt/venv/lib/python3.11/site-packages/PyYAML-6.0.dist-info/RECORD",
            "/opt/venv/lib/python3.11/site-packages/_cffi_backend.cpython-311-x86_64-linux-gnu.so",
            "/opt/venv/lib/python3.11/site-packages/__pycache__/foo.cpython-311.pyc",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn recovers_shared_objects() {
        let r = recover(&paths());
        assert!(r.shared_objects.contains(&"libc.so.6".to_string()));
        assert!(r
            .shared_objects
            .iter()
            .any(|s| s.starts_with("_cffi_backend")));
    }

    #[test]
    fn recovers_loaded_top_level_imports_not_metadata() {
        let r = recover(&paths());
        for want in ["requests", "urllib3", "yaml", "_cffi_backend"] {
            assert!(r.python_top_level.contains(&want.to_string()), "missing {want}");
        }
        // dist-info metadata is a distribution name, never a loaded import name.
        assert!(!r.python_top_level.contains(&"PyYAML".to_string()));
        assert!(!r.python_top_level.contains(&"__pycache__".to_string()));
    }

    #[test]
    fn distinfo_yields_distribution_with_version_stripped() {
        let r = recover(&paths());
        assert_eq!(r.distributions, vec!["PyYAML".to_string()]);
    }

    #[test]
    fn distinfo_recovers_the_version() {
        let r = recover(&paths());
        assert_eq!(r.versions, vec![("PyYAML".to_string(), "6.0".to_string())]);
    }

    #[test]
    fn strip_version_keeps_hyphenated_names() {
        assert_eq!(strip_version("ruamel-yaml-0.17.21"), "ruamel-yaml");
        assert_eq!(strip_version("requests"), "requests");
    }

    #[test]
    fn recovers_windows_dlls_as_shared_objects() {
        let r = recover(&[r"C:\Windows\System32\ntdll.dll".to_string()]);
        assert!(r.shared_objects.contains(&"ntdll.dll".to_string()));
    }
}
