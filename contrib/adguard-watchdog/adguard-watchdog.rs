#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Config {
    service: String,
    chain: String,
    queue_threshold_pct: u64,
    close_wait_threshold: u64,
    cooldown_seconds: u64,
    confirm_delay: u64,
    post_restart_delay: u64,
    state_dir: String,
    dry_run: bool,
    verbose: bool,
    allow_nonroot: bool,
}

fn env_or(key: &str, default: &str) -> String {
    match env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

fn parse_u64_or(s: &str, default: u64) -> u64 {
    s.trim().parse::<u64>().unwrap_or(default)
}

fn log(msg: &str) {
    let ts = match Command::new("date").arg("-Is").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => now_epoch().to_string(),
    };
    println!("{} {}", ts, msg);
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_args(args: &[String], cfg: &mut Config) {
    for a in args {
        match a.as_str() {
            "--dry-run" => cfg.dry_run = true,
            "--verbose" => cfg.verbose = true,
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            _ => {
                eprintln!("unknown option: {}", a);
                usage();
                std::process::exit(2);
            }
        }
    }
}

fn usage() {
    eprintln!("Usage: adguard-watchdog.sh [--dry-run] [--verbose]");
    eprintln!();
    eprintln!("  --dry-run  Log decisions but do not restart adguard-cli.");
    eprintln!("  --verbose  Log every queue sample, not only violations.");
    eprintln!();
    eprintln!("Environment overrides:");
    eprintln!("  SERVICE, CHAIN, QUEUE_THRESHOLD_PCT, CLOSE_WAIT_THRESHOLD,");
    eprintln!("  COOLDOWN_SECONDS, CONFIRM_DELAY, POST_RESTART_DELAY, STATE_DIR,");
    eprintln!("  DRY_RUN, VERBOSE");
}

fn validate_config(cfg: &mut Config) {
    if cfg.service.is_empty() {
        cfg.service = "adguard-cli".to_string();
    }
    if cfg.chain.is_empty() {
        cfg.chain = "AGCLI".to_string();
    }
    if cfg.state_dir.is_empty() {
        cfg.state_dir = "/run".to_string();
    }

    if cfg.queue_threshold_pct == 0 || cfg.queue_threshold_pct > 100 {
        // re-parse from env default handling: keep 75 if invalid range
        cfg.queue_threshold_pct = 75;
    }
    if cfg.close_wait_threshold == 0 {
        cfg.close_wait_threshold = 100;
    }
}

fn load_config() -> Config {
    let service = env_or("SERVICE", "adguard-cli");
    let chain = env_or("CHAIN", "AGCLI");
    let queue_threshold_pct = {
        let raw = env_or("QUEUE_THRESHOLD_PCT", "75");
        let n = parse_u64_or(&raw, 75);
        if (1..=100).contains(&n) {
            n
        } else {
            75
        }
    };
    let close_wait_threshold = {
        let raw = env_or("CLOSE_WAIT_THRESHOLD", "100");
        let n = parse_u64_or(&raw, 100);
        if n >= 1 {
            n
        } else {
            100
        }
    };
    let cooldown_seconds = parse_u64_or(&env_or("COOLDOWN_SECONDS", "600"), 600);
    let confirm_delay = parse_u64_or(&env_or("CONFIRM_DELAY", "2"), 2);
    let post_restart_delay = parse_u64_or(&env_or("POST_RESTART_DELAY", "2"), 2);
    let state_dir = env_or("STATE_DIR", "/run");
    let dry_run = env_or("DRY_RUN", "0") == "1";
    let verbose = env_or("VERBOSE", "0") == "1";
    let allow_nonroot = env_or("ALLOW_NONROOT", "0") == "1";

    let mut cfg = Config {
        service,
        chain,
        queue_threshold_pct,
        close_wait_threshold,
        cooldown_seconds,
        confirm_delay,
        post_restart_delay,
        state_dir,
        dry_run,
        verbose,
        allow_nonroot,
    };
    validate_config(&mut cfg);

    // CLI env DRY_RUN/VERBOSE may be overridden by args later; args handled in main.
    if env_or("DRY_RUN", "0") != "0" && env_or("DRY_RUN", "0") != "1" {
        cfg.dry_run = false;
    }
    if env_or("VERBOSE", "0") != "0" && env_or("VERBOSE", "0") != "1" {
        cfg.verbose = false;
    }
    cfg
}

fn euid() -> u32 {
    if let Ok(o) = Command::new("id").arg("-u").output() {
        if o.status.success() {
            if let Ok(s) = String::from_utf8(o.stdout) {
                if let Ok(n) = s.trim().parse::<u32>() {
                    return n;
                }
            }
        }
    }
    0
}

fn detect_ports(chain: &str) -> Result<Vec<u32>, ()> {
    let out = Command::new("iptables")
        .args(["-w", "5", "-t", "nat", "-S", chain])
        .output()
        .map_err(|_| ())?;
    if !out.status.success() {
        return Err(());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut ports: Vec<u32> = Vec::new();
    for line in stdout.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0usize;
        while i < toks.len() {
            if toks[i] == "--to-ports" && i + 1 < toks.len() {
                for p in toks[i + 1].split(',') {
                    if let Ok(n) = p.trim().parse::<u32>() {
                        ports.push(n);
                    }
                }
                i += 1;
            }
            i += 1;
        }
    }
    ports.sort();
    ports.dedup();
    Ok(ports)
}

fn queue_sample(port: u32) -> Result<(u64, u64, u64), ()> {
    let filter = format!("sport = :{}", port);
    let out = Command::new("ss")
        .args(["-H", "-lnt", &filter])
        .output()
        .map_err(|_| ())?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(());
    }
    let mut chosen = lines[0];
    let needle = format!("127.0.0.1:{}", port);
    for l in &lines {
        if l.contains(&needle) {
            chosen = l;
            break;
        }
    }
    let parts: Vec<&str> = chosen.split_whitespace().collect();
    let recv: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let send: u64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    let cw_out = Command::new("ss")
        .args(["-H", "-tan", "state", "close-wait", &filter])
        .output();
    let close_wait: u64 = match cw_out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count() as u64,
        Err(_) => 0,
    };

    Ok((recv, send, close_wait))
}

fn violates(recv: u64, send: u64, close_wait: u64, cfg: &Config) -> bool {
    let mut send = send;
    if send == 0 {
        send = 128;
    }
    let mut threshold = send * cfg.queue_threshold_pct / 100;
    if threshold == 0 {
        threshold = 1;
    }
    if recv >= threshold {
        return true;
    }
    if close_wait >= cfg.close_wait_threshold {
        return true;
    }
    false
}

fn cooldown_active(stamp_file: &str, cooldown: u64) -> bool {
    let now = now_epoch();
    if let Ok(content) = fs::read_to_string(stamp_file) {
        let last: u64 = content.trim().parse().unwrap_or(0);
        if now.saturating_sub(last) < cooldown {
            return true;
        }
    }
    false
}

fn sample_and_report(ports: &[u32], cfg: &Config) -> i32 {
    let mut found = false;
    let mut listeners = false;
    let mut violation = 1i32;

    for port in ports {
        found = true;
        match queue_sample(*port) {
            Ok((recv, send, close_wait)) => {
                listeners = true;
                if violates(recv, send, close_wait, cfg) {
                    log(&format!(
                        "port {}: threshold exceeded (recv_q={} send_q={} close_wait={})",
                        port, recv, send, close_wait
                    ));
                    violation = 0;
                } else if cfg.verbose {
                    log(&format!(
                        "port {}: recv_q={} send_q={} close_wait={}",
                        port, recv, send, close_wait
                    ));
                }
            }
            Err(_) => {
                log(&format!("port {}: listener not found", port));
            }
        }
    }

    if !found {
        return 2;
    }
    if !listeners {
        return 2;
    }
    violation
}

fn restart_service(ports: &[u32], cfg: &Config) {
    if cfg.dry_run {
        log(&format!("dry-run: would restart {}", cfg.service));
        return;
    }

    log(&format!("restarting {}", cfg.service));
    let stamp_file = format!("{}/adguard-watchdog.last-restart", cfg.state_dir);
    let _ = fs::write(&stamp_file, now_epoch().to_string());

    let status = Command::new("systemctl")
        .args(["restart", &cfg.service])
        .status();
    match status {
        Ok(s) if s.success() => {
            log("restart issued");
        }
        _ => {
            log("restart failed");
            return;
        }
    }

    thread::sleep(Duration::from_secs(cfg.post_restart_delay));

    match detect_ports(&cfg.chain) {
        Ok(new_ports) if !new_ports.is_empty() => {
            for port in new_ports {
                match queue_sample(port) {
                    Ok((recv, send, close_wait)) => {
                        log(&format!(
                            "port {} after restart: recv_q={} send_q={} close_wait={}",
                            port, recv, send, close_wait
                        ));
                    }
                    Err(_) => {
                        log(&format!("port {} after restart: listener not found", port));
                    }
                }
            }
        }
        _ => {
            log("AGCLI chain not found after restart");
        }
    }
    let _ = ports;
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = load_config();
    parse_args(&args, &mut cfg);

    if cfg.dry_run {
        // DRY_RUN env could have been 1; args may also set. Already merged in load_config? Ensure args override:
    }
    // Apply DRY_RUN/VERBOSE from env already; --dry-run/--verbose set true only, never false.

    if euid() != 0 && !cfg.allow_nonroot {
        log("must be run as root (or set ALLOW_NONROOT=1 for tests)");
        std::process::exit(1);
    }

    let _ = fs::create_dir_all(&cfg.state_dir);
    let lock_file = format!("{}/adguard-watchdog.lock", cfg.state_dir);
    let stamp_file = format!("{}/adguard-watchdog.last-restart", cfg.state_dir);

    // best-effort lock via external flock
    if let Ok(status) = Command::new("flock")
        .arg("-n")
        .arg(&lock_file)
        .arg("true")
        .status()
    {
        if !status.success() {
            log("another instance is running");
            std::process::exit(0);
        }
    }
    let _ = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&lock_file);

    // systemctl is-active check
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", &cfg.service])
        .status();
    match active {
        Ok(s) if s.success() => {}
        _ => {
            log(&format!("{} is not active; skip", cfg.service));
            std::process::exit(0);
        }
    }

    let ports = match detect_ports(&cfg.chain) {
        Ok(p) => p,
        Err(_) => {
            log(&format!("iptables chain {} not found; skip", cfg.chain));
            std::process::exit(0);
        }
    };
    if ports.is_empty() {
        log(&format!("no redirect port in {}; skip", cfg.chain));
        std::process::exit(0);
    }

    let status = sample_and_report(&ports, &cfg);
    if status == 1 {
        std::process::exit(0);
    }
    if status == 2 {
        log("no listener for any redirect port; skip");
        std::process::exit(0);
    }

    log(&format!(
        "threshold exceeded; confirming after {}s",
        cfg.confirm_delay
    ));
    thread::sleep(Duration::from_secs(cfg.confirm_delay));

    let ports = match detect_ports(&cfg.chain) {
        Ok(p) => p,
        Err(_) => {
            log("AGCLI chain disappeared during confirmation; skip");
            std::process::exit(0);
        }
    };

    let status = sample_and_report(&ports, &cfg);
    if status != 0 {
        log("condition cleared; no restart");
        std::process::exit(0);
    }

    if cooldown_active(&stamp_file, cfg.cooldown_seconds) {
        log("cooldown active; skip restart");
        std::process::exit(0);
    }

    restart_service(&ports, &cfg);
    std::process::exit(0);
}
