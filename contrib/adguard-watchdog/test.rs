#!/usr/bin/env rust-script
#![forbid(unsafe_code)]
//! Unit tests for adguard-watchdog, reimplemented in Rust.

use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    port: u16,
    recv: u64,
    send: u64,
    close_wait: usize,
}

fn detect_ports(rules: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for line in rules.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0usize;
        while i + 1 < fields.len() {
            if fields[i] == "--to-ports" {
                for part in fields[i + 1].split(',') {
                    if let Ok(n) = part.parse::<u16>() {
                        if !ports.contains(&n) {
                            ports.push(n);
                        }
                    }
                }
            }
            i += 1;
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

fn violates(
    recv: u64,
    send: u64,
    close_wait: usize,
    queue_threshold_pct: u64,
    close_wait_threshold: usize,
) -> bool {
    let send = if send > 0 { send } else { 128 };
    let mut threshold = send * queue_threshold_pct / 100;
    if threshold == 0 {
        threshold = 1;
    }
    if recv >= threshold {
        return true;
    }
    if close_wait >= close_wait_threshold {
        return true;
    }
    false
}

fn queue_sample(listen_output: &str, close_wait_output: &str, port: u16) -> Option<(u64, u64, usize)> {
    let lines: Vec<&str> = listen_output.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let mut line = lines[0];
    for candidate in &lines {
        if candidate.contains(&format!("127.0.0.1:{}", port)) {
            line = candidate;
            break;
        }
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let recv = parts[1].parse::<u64>().unwrap_or(0);
    let send = parts[2].parse::<u64>().unwrap_or(0);
    let close_wait = close_wait_output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    Some((recv, send, close_wait))
}

fn cooldown_active(now: u64, last: Option<u64>, cooldown_seconds: u64) -> bool {
    match last {
        Some(last) => now.saturating_sub(last) < cooldown_seconds,
        None => false,
    }
}

fn sample_violation(
    ports: &[u16],
    samples: &[Sample],
    queue_threshold_pct: u64,
    close_wait_threshold: usize,
) -> i32 {
    if ports.is_empty() {
        return 2;
    }
    let mut found = false;
    let mut listeners = false;
    let mut violation = 1i32;
    for port in ports {
        found = true;
        if let Some(sample) = samples.iter().find(|s| s.port == *port) {
            listeners = true;
            if violates(
                sample.recv,
                sample.send,
                sample.close_wait,
                queue_threshold_pct,
                close_wait_threshold,
            ) {
                violation = 0;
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

fn main_flow(
    service_active: bool,
    initial_ports: &[u16],
    initial_samples: &[Sample],
    confirm_ports: &[u16],
    confirm_samples: &[Sample],
    cooldown_last: Option<u64>,
    now: u64,
    cooldown_seconds: u64,
    queue_threshold_pct: u64,
    close_wait_threshold: usize,
) -> bool {
    if !service_active {
        return false;
    }
    if initial_ports.is_empty() {
        return false;
    }
    let status = sample_violation(
        initial_ports,
        initial_samples,
        queue_threshold_pct,
        close_wait_threshold,
    );
    if status == 1 || status == 2 {
        return false;
    }
    if confirm_ports.is_empty() {
        return false;
    }
    let status2 = sample_violation(
        confirm_ports,
        confirm_samples,
        queue_threshold_pct,
        close_wait_threshold,
    );
    if status2 != 0 {
        return false;
    }
    if cooldown_active(now, cooldown_last, cooldown_seconds) {
        return false;
    }
    true
}

fn check(condition: bool, message: &str) -> bool {
    if condition {
        println!("ok: {}", message);
        true
    } else {
        eprintln!("FAIL: {}", message);
        false
    }
}

fn main() -> ExitCode {
    let mut ok = true;

    let rules = "-A AGCLI -p tcp -m multiport --dports 80:5221 -j REDIRECT --to-ports 34349\n\
                 -A AGCLI -p tcp -m multiport --dports 5300:49151 -j REDIRECT --to-ports 34349\n\
                 -A AGCLI -p tcp -m multiport --dports 9999 -j REDIRECT --to-ports 11111";
    let ports = detect_ports(rules);
    ok &= check(ports == vec![11111u16, 34349u16], "detect_ports");

    ok &= check(violates(96, 128, 0, 75, 100), "recv 96/128 should violate");
    ok &= check(!violates(95, 128, 0, 75, 100), "recv 95/128 should not violate");
    ok &= check(violates(0, 128, 100, 75, 100), "close-wait 100 should violate");
    ok &= check(!violates(0, 128, 99, 75, 100), "close-wait 99 should not violate");

    let listen = "LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*";
    let close_wait = "CLOSE-WAIT 0 0 127.0.0.1:34349 127.0.0.1:50000";
    let sample = queue_sample(listen, close_wait, 34349);
    ok &= check(sample == Some((129, 128, 1)), "queue_sample");

    let listen2 = "LISTEN 0 128 [::1]:34349 [::]:*\nLISTEN 129 128 127.0.0.1:34349 0.0.0.0:*";
    let sample2 = queue_sample(listen2, "", 34349);
    ok &= check(sample2 == Some((129, 128, 0)), "queue_sample should prefer IPv4");

    let restart = main_flow(
        true,
        &[34349],
        &[Sample { port: 34349, recv: 129, send: 128, close_wait: 1 }],
        &[34349],
        &[Sample { port: 34349, recv: 129, send: 128, close_wait: 1 }],
        None,
        1000,
        600,
        75,
        100,
    );
    ok &= check(restart, "main should restart");

    let healthy = main_flow(
        true,
        &[34349],
        &[Sample { port: 34349, recv: 0, send: 128, close_wait: 0 }],
        &[34349],
        &[Sample { port: 34349, recv: 0, send: 128, close_wait: 0 }],
        None,
        1000,
        600,
        75,
        100,
    );
    ok &= check(!healthy, "main healthy should not restart");

    let cooldown = main_flow(
        true,
        &[34349],
        &[Sample { port: 34349, recv: 129, send: 128, close_wait: 1 }],
        &[34349],
        &[Sample { port: 34349, recv: 129, send: 128, close_wait: 1 }],
        Some(1000),
        1000,
        600,
        75,
        100,
    );
    ok &= check(!cooldown, "main cooldown should not restart");

    let transient = main_flow(
        true,
        &[34349],
        &[Sample { port: 34349, recv: 129, send: 128, close_wait: 0 }],
        &[34349],
        &[Sample { port: 34349, recv: 0, send: 128, close_wait: 0 }],
        None,
        1000,
        600,
        75,
        100,
    );
    ok &= check(!transient, "main transient should not restart");

    if ok {
        println!("all watchdog tests passed");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}