#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    if !is_root() {
        eprintln!("run as root: sudo {}", env::args().next().unwrap_or_else(|| "install.rs".to_string()));
        std::process::exit(1);
    }

    for cmd in ["iptables", "ss", "systemctl", "flock"] {
        if !command_exists(cmd) {
            eprintln!("missing command: {}", cmd);
            std::process::exit(1);
        }
    }

    let src = src_dir();

    if let Err(e) = fs::create_dir_all("/usr/local/sbin") {
        eprintln!("failed to create /usr/local/sbin: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = set_mode(Path::new("/usr/local/sbin"), 0o755) {
        eprintln!("failed to chmod /usr/local/sbin: {}", e);
        std::process::exit(1);
    }

    let pairs: [(&str, &str, u32); 3] = [
        ("adguard-watchdog.sh", "/usr/local/sbin/adguard-watchdog.sh", 0o755),
        ("adguard-watchdog.service", "/etc/systemd/system/adguard-watchdog.service", 0o644),
        ("adguard-watchdog.timer", "/etc/systemd/system/adguard-watchdog.timer", 0o644),
    ];
    for (name, dst, mode) in pairs {
        let src_path = src.join(name);
        if let Err(e) = fs::copy(&src_path, dst) {
            eprintln!("failed to install {}: {}", dst, e);
            std::process::exit(1);
        }
        if let Err(e) = set_mode(Path::new(dst), mode) {
            eprintln!("failed to chmod {}: {}", dst, e);
            std::process::exit(1);
        }
    }

    let default_dst = Path::new("/etc/default/adguard-watchdog");
    if !default_dst.exists() {
        let src_path = src.join("adguard-watchdog.default");
        if let Err(e) = fs::copy(&src_path, default_dst) {
            eprintln!("failed to install {}: {}", default_dst.display(), e);
            std::process::exit(1);
        }
        if let Err(e) = set_mode(default_dst, 0o644) {
            eprintln!("failed to chmod {}: {}", default_dst.display(), e);
            std::process::exit(1);
        }
    }

    // Ensure parent dirs exist for unit files / default (best effort).
    let _ = fs::create_dir_all("/etc/systemd/system");
    let _ = fs::create_dir_all("/etc/default");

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

    let status = Command::new("systemctl")
        .args(["list-timers", "adguard-watchdog.timer", "--no-pager"])
        .status();
    if let Err(e) = status {
        eprintln!("systemctl list-timers failed: {}", e);
        std::process::exit(1);
    }

    println!("\ninstalled. logs: journalctl -u adguard-watchdog.service -f");
}

fn is_root() -> bool {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    return first == "0";
                }
            }
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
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
        if c.join("adguard-watchdog.sh").is_file() {
            return c.clone();
        }
    }
    candidates.into_iter().next().unwrap_or_else(|| PathBuf::from("."))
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
