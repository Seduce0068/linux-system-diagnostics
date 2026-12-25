#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    if !is_root() {
        eprintln!(
            "run as root: sudo {}",
            env::args()
                .next()
                .unwrap_or_else(|| "install.rs".to_string())
        );
        std::process::exit(1);
    }

    let rustc = env::var("RUSTC")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "rustc".to_string());

    for cmd in ["iptables", "ss", "systemctl", "flock"] {
        if !command_exists(cmd) {
            eprintln!("missing command: {}", cmd);
            std::process::exit(1);
        }
    }
    if !command_exists(&rustc) {
        eprintln!("missing command: {} (set RUSTC or preserve PATH)", rustc);
        std::process::exit(1);
    }

    let src = src_dir();

    for dir in ["/usr/local/sbin", "/etc/systemd/system", "/etc/default"] {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("failed to create {}: {}", dir, e);
            std::process::exit(1);
        }
    }
    if let Err(e) = set_mode(Path::new("/usr/local/sbin"), 0o755) {
        eprintln!("failed to chmod /usr/local/sbin: {}", e);
        std::process::exit(1);
    }

    let watchdog_src = src.join("adguard-watchdog.rs");
    let watchdog_dst = Path::new("/usr/local/sbin/adguard-watchdog");
    if let Err(e) = install_binary(&watchdog_src, watchdog_dst, &rustc) {
        eprintln!("failed to build/install {}: {}", watchdog_dst.display(), e);
        std::process::exit(1);
    }

    let legacy_sh = Path::new("/usr/local/sbin/adguard-watchdog.sh");
    if let Ok(meta) = fs::symlink_metadata(legacy_sh) {
        if !meta.file_type().is_symlink() {
            if let Err(e) = fs::remove_file(legacy_sh) {
                eprintln!("failed to remove legacy {}: {}", legacy_sh.display(), e);
                std::process::exit(1);
            }
        }
    }

    let pairs: [(&str, &str, u32); 2] = [
        (
            "adguard-watchdog.service",
            "/etc/systemd/system/adguard-watchdog.service",
            0o644,
        ),
        (
            "adguard-watchdog.timer",
            "/etc/systemd/system/adguard-watchdog.timer",
            0o644,
        ),
    ];
    for (name, dst, mode) in pairs {
        let src_path = src.join(name);
        if let Err(e) = install_file(&src_path, Path::new(dst), mode) {
            eprintln!("failed to install {}: {}", dst, e);
            std::process::exit(1);
        }
    }

    let default_dst = Path::new("/etc/default/adguard-watchdog");
    match fs::symlink_metadata(default_dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                eprintln!("refusing to keep symlink at {}", default_dst.display());
                std::process::exit(1);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let src_path = src.join("adguard-watchdog.default");
            if let Err(e) = install_file(&src_path, default_dst, 0o644) {
                eprintln!("failed to install {}: {}", default_dst.display(), e);
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("failed to inspect {}: {}", default_dst.display(), e);
            std::process::exit(1);
        }
    }

    if !run_systemctl(&["daemon-reload"]) {
        eprintln!("systemctl daemon-reload failed");
        std::process::exit(1);
    }
    if !run_systemctl(&["enable", "adguard-watchdog.timer"]) {
        eprintln!("systemctl enable adguard-watchdog.timer failed");
        std::process::exit(1);
    }
    if !run_systemctl(&["restart", "adguard-watchdog.timer"]) {
        eprintln!("systemctl restart adguard-watchdog.timer failed");
        std::process::exit(1);
    }

    if !run_systemctl(&["list-timers", "adguard-watchdog.timer", "--no-pager"]) {
        eprintln!("systemctl list-timers failed");
        std::process::exit(1);
    }

    println!("\ninstalled. logs: journalctl -u adguard-watchdog.service -f");
}

fn install_binary(src: &Path, dst: &Path, rustc: &str) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to overwrite symlink: {}", dst.display()),
            ));
        }
    }

    let parent = dst.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent dir")
    })?;
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;

    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));
    match fs::symlink_metadata(&tmp_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("temp path already exists: {}", tmp_path.display()),
            ));
        }
        Err(e) => return Err(e),
    }

    let status = Command::new(rustc)
        .args(["-O", "--edition", "2021", "--crate-type", "bin", "-o"])
        .arg(&tmp_path)
        .arg(src)
        .status()?;
    if !status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("rustc failed with status: {}", status),
        ));
    }

    if let Err(e) = set_mode(&tmp_path, 0o755) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn install_file(src: &Path, dst: &Path, mode: u32) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to overwrite symlink: {}", dst.display()),
            ));
        }
    }

    let parent = dst.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent dir")
    })?;
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;

    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));
    let mut reader = fs::File::open(src)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)?;

    let copy_res = io::copy(&mut reader, &mut writer)
        .and_then(|_| writer.sync_all())
        .and_then(|_| set_mode(&tmp_path, mode));

    drop(writer);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn is_root() -> bool {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid) = rest.split_whitespace().nth(1) {
                    return euid == "0";
                }
            }
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn command_exists(name: &str) -> bool {
    if name.contains('/') {
        return Path::new(name).is_file();
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in path_var.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = Path::new(dir).join(name);
            if p.is_file() {
                if let Ok(meta) = fs::metadata(&p) {
                    if meta.permissions().mode() & 0o111 != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn src_dir() -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(arg0) = env::args().next() {
        if let Some(parent) = Path::new(&arg0).parent() {
            candidates.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.to_path_buf());
        }
    }
    for c in &candidates {
        if c.join("adguard-watchdog.rs").is_file() {
            return c.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("."))
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms)
}

fn run_systemctl(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
