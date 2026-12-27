//! Live Windows process capture via dbghelp!MiniDumpWriteDump — writes a full
//! minidump of a target PID without injecting into it. Windows-only; raw FFI to
//! kernel32 + dbghelp (no external crates, matching the rest of the parser).
//!
//! The produced .dmp is read back by `minidump.rs`, so capture + analysis share
//! one format and work the same whether the dump was taken here or elsewhere.
#![cfg(windows)]

use std::fs::File;
use std::os::windows::io::AsRawHandle;

type Handle = *mut core::ffi::c_void;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn GetCurrentProcessId() -> u32;
}

#[link(name = "dbghelp")]
extern "system" {
    fn MiniDumpWriteDump(
        process: Handle,
        pid: u32,
        file: Handle,
        dump_type: u32,
        exception_param: *const core::ffi::c_void,
        user_param: *const core::ffi::c_void,
        callback_param: *const core::ffi::c_void,
    ) -> i32;
}

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_VM_READ: u32 = 0x0010;
const MINIDUMP_WITH_FULL_MEMORY: u32 = 0x0000_0002;

/// Capture a live process to `out_path` as a full-memory minidump.
/// `pid_arg` is "self" or a decimal PID. Needs rights to open the target
/// (same user, or Administrator for other users' / elevated processes).
pub fn capture(pid_arg: &str, out_path: &str) -> Result<(), String> {
    let pid = if pid_arg == "self" {
        unsafe { GetCurrentProcessId() }
    } else {
        pid_arg.parse::<u32>().map_err(|_| format!("bad pid: {pid_arg}"))?
    };

    let file = File::create(out_path).map_err(|e| format!("create {out_path}: {e}"))?;
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if proc.is_null() {
            return Err(format!("OpenProcess({pid}) failed — need rights to the target (try Administrator)"));
        }
        let ok = MiniDumpWriteDump(
            proc,
            pid,
            file.as_raw_handle() as Handle,
            MINIDUMP_WITH_FULL_MEMORY,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        CloseHandle(proc);
        if ok == 0 {
            return Err(format!("MiniDumpWriteDump failed for pid {pid}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minidump;

    #[test]
    fn captures_self_and_lists_own_modules() {
        // End-to-end on a real live process (this test binary): capture -> parse.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("sentinel-selftest-{}.dmp", std::process::id()));
        let path_s = path.to_string_lossy().to_string();

        capture("self", &path_s).expect("capture self");
        let data = std::fs::read(&path).expect("read dump");
        let mods = minidump::module_paths(&data).expect("parse dump");
        let _ = std::fs::remove_file(&path);

        // Every Windows process has ntdll.dll mapped.
        assert!(
            mods.iter().any(|m| m.to_ascii_lowercase().ends_with("ntdll.dll")),
            "ntdll.dll not found in captured modules: {mods:?}"
        );
    }
}
