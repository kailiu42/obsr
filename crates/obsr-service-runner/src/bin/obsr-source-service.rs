//! Minimal launcher in the untrusted program image. Never ship controller tools here.

use std::{
    os::unix::process::CommandExt,
    process::{Command, ExitCode, Stdio},
};

use rustix::process::{Resource, Rlimit, geteuid, getrlimit, setrlimit};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let program = args.next();
    let executable = match program.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("download_files") => "/usr/lib/obs/service/download_files",
        Some("verify_file") => "/usr/lib/obs/service/verify_file",
        Some("recompress") => "/usr/lib/obs/service/recompress",
        Some("set_version") => "/usr/lib/obs/service/set_version",
        Some("extract_file") => "/usr/lib/obs/service/extract_file",
        _ => return ExitCode::from(41),
    };
    // Leave Kubernetes' pod-level PID limit in force; also cap this process
    // and its non-root descendants without raising any stricter inherited limit.
    let inherited = getrlimit(Resource::Nproc);
    let pids = inherited.maximum.unwrap_or(128).min(128);
    let hard_limit = Rlimit {
        current: Some(inherited.current.unwrap_or(pids).min(pids)),
        maximum: Some(pids),
    };
    if geteuid().as_raw() == 0 || setrlimit(Resource::Nproc, hard_limit).is_err() {
        return ExitCode::from(41);
    }
    // The upstream tools may print user arguments, URLs, and remote errors
    // verbatim. Keep them out of kubelet logs, not just out of the controller.
    let _ = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .exec();
    ExitCode::from(41)
}
