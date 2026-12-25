#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::fs;
use std::process::{Command, ExitCode};

const FILES: [&str; 4] = [
    "/etc/systemd/system/adguard-watchdog.service",
    "/etc/systemd/system/adguard-watchdog.timer",
    "/usr/local/sbin/adguard-watchdog",
    "/usr/local/sbin/adguard-watchdog.sh",
];

fn is_root() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid) = rest.split_whitespace().nth(1) {
                    return euid == "0";
                }
            }
        }
    }
    if let Ok(output) = Command::new("id").arg("-u").output() {
        if output.status.success() {
            return String::from_utf8_lossy(&output.stdout).trim() == "0";
        }
    }
    false
}

fn main() -> ExitCode {
    if !is_root() {
        eprintln!(
            "run as root: sudo {}",
            std::env::args()
                .next()
                .unwrap_or_else(|| "uninstall.rs".to_string())
        );
        return ExitCode::from(1);
    }

    // systemctl disable --now adguard-watchdog.timer (ignore errors)
    let _ = Command::new("systemctl")
        .args(["disable", "--now", "adguard-watchdog.timer"])
        .status();

    for path in FILES {
        if let Err(e) = fs::remove_file(path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("failed to remove {}: {}", path, e);
                return ExitCode::from(1);
            }
        }
    }

    // systemctl daemon-reload
    match Command::new("systemctl").arg("daemon-reload").status() {
        Ok(status) if status.success() => {}
        _ => return ExitCode::from(1),
    }

    println!("removed. kept /etc/default/adguard-watchdog");
    ExitCode::SUCCESS
}
