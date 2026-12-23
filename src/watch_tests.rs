use super::*;

fn snapshot(
    carrier: bool,
    ipv4: Option<&str>,
    default_route: bool,
    gateway_reachable: bool,
    internet_reachable: bool,
    dns_ok: bool,
    tcp_ok: bool,
) -> Snapshot {
    Snapshot {
        interface: "enp4s0".to_string(),
        interface_present: true,
        carrier,
        operstate: "up".to_string(),
        speed_mbps: Some("1000".to_string()),
        mtu: Some("1280".to_string()),
        ipv4: ipv4.map(|v| v.to_string()),
        gateway: Some("192.0.2.1".to_string()),
        default_route,
        gateway_reachable,
        internet_reachable,
        dns_ok,
        tcp_ok,
        direct_tcp_ok: tcp_ok,
        probe_errors: Vec::new(),
        measurement_failed: false,
    }
}

#[test]
fn test_health_all_ok() {
    let snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    assert_eq!(snap.health(), Health::Ok);
    assert_eq!(snap.reason(), "ok");
}

#[test]
fn test_health_carrier_down() {
    let snap = snapshot(false, Some("192.0.2.111"), true, false, false, false, false);
    assert_eq!(snap.health(), Health::Down);
    assert!(snap.reason().contains("carrier-down"));
}

#[test]
fn test_health_no_ipv4_is_down() {
    let snap = snapshot(true, None, true, false, false, false, false);
    assert_eq!(snap.health(), Health::Down);
    assert!(snap.reason().contains("no-ipv4"));
}

#[test]
fn test_health_degraded_gateway_unreachable() {
    let snap = snapshot(true, Some("192.0.2.111"), true, false, false, false, false);
    assert_eq!(snap.health(), Health::Degraded);
    assert!(snap.reason().contains("gateway-unreachable"));
}

#[test]
fn test_health_degraded_upstream_only() {
    let snap = snapshot(true, Some("192.0.2.111"), true, true, false, true, true);
    assert_eq!(snap.health(), Health::Degraded);
    assert_eq!(snap.reason(), "internet-unreachable");
}

#[test]
fn test_health_degraded_dns_only() {
    let snap = snapshot(true, Some("192.0.2.111"), true, true, true, false, true);
    assert_eq!(snap.health(), Health::Degraded);
    assert_eq!(snap.reason(), "dns-failed");
}

#[test]
fn test_health_degraded_proxy_tcp_only() {
    // 直接 TCP は成功し、プロキシ経由の TCP だけ失敗する場合。
    let mut snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    snap.tcp_ok = false;
    assert_eq!(snap.health(), Health::Degraded);
    assert_eq!(snap.reason(), "tcp-failed");
}

#[test]
fn test_health_degraded_direct_tcp_only() {
    // プロキシ経由の TCP は成功し、直接 TCP だけ失敗する場合。
    let mut snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    snap.direct_tcp_ok = false;
    assert_eq!(snap.health(), Health::Degraded);
    assert_eq!(snap.reason(), "direct-tcp-failed");
}

#[test]
fn test_parse_default_gateway() {
    let output = "default via 192.0.2.1 dev enp4s0 proto dhcp src 192.0.2.111 metric 100 \n";
    assert_eq!(parse_default_gateway(output), Some("192.0.2.1".to_string()));
    assert_eq!(parse_default_gateway(""), None);
}

#[test]
fn test_parse_ipv4_addr() {
    let output = "2: enp4s0    inet 192.0.2.111/24 brd 192.0.2.255 scope global dynamic enp4s0\n";
    assert_eq!(parse_ipv4_addr(output), Some("192.0.2.111".to_string()));
    assert_eq!(
        parse_ipv4_addr("2: enp4s0    inet6 fe80::1/64 scope link\n"),
        None
    );
}

#[test]
fn test_parse_offset_seconds() {
    assert_eq!(parse_offset_seconds("+09:00"), 32_400);
    assert_eq!(parse_offset_seconds("-05:30"), -19_800);
    assert_eq!(parse_offset_seconds("bad"), 0);
    assert_eq!(parse_offset_seconds("+09000"), 0);
    assert_eq!(parse_offset_seconds("+あ12"), 0);
}

#[test]
fn test_format_rfc3339() {
    assert_eq!(format_rfc3339(0, 32_400), "1970-01-01T09:00:00+09:00");
    assert_eq!(
        format_rfc3339(1_000_000_000, 32_400),
        "2001-09-09T10:46:40+09:00"
    );
    assert_eq!(
        format_rfc3339(1_000_000_000, 0),
        "2001-09-09T01:46:40+00:00"
    );
}

#[test]
fn test_format_rfc3339_negative_offset() {
    assert_eq!(format_rfc3339(0, -19_800), "1969-12-31T18:30:00-05:30");
}

#[test]
fn test_truncate_utf8_keeps_boundary() {
    let text = "日本語のログ出力";
    let truncated = truncate_utf8(text, 4);
    assert!(truncated.starts_with('日'));
    assert!(truncated.ends_with("[truncated]"));
    assert_eq!(truncate_utf8("short", 100), "short");
}

#[test]
fn test_default_log_path_is_absolute_or_relative_file() {
    let path = default_log_path();
    assert!(path.to_string_lossy().ends_with("net-watch.jsonl"));
}

#[test]
fn test_health_unknown_on_measurement_failure() {
    let mut snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    snap.measurement_failed = true;
    snap.probe_errors.push("dns-timeout".to_string());
    assert_eq!(snap.health(), Health::Unknown);
    assert_eq!(snap.reason(), "dns-timeout");
}

#[test]
fn test_health_interface_missing() {
    let mut snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    snap.interface_present = false;
    assert_eq!(snap.health(), Health::Down);
    assert_eq!(snap.reason(), "interface-missing");
}

#[test]
fn test_interface_exists() {
    assert!(interface_exists("lo"));
    assert!(!interface_exists("definitely-not-an-interface"));
    assert!(!interface_exists(""));
    assert!(!interface_exists("../lo"));
    assert!(!interface_exists("."));
    assert!(!interface_exists(".."));
}

#[test]
fn test_run_rejects_missing_interface() {
    let cfg = WatchConfig {
        interface: "definitely-not-an-interface".to_string(),
        interval: Duration::from_secs(1),
        out: std::env::temp_dir().join("system-diag-unused.jsonl"),
        once: true,
        quiet: true,
    };
    let err = run(&cfg).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn test_heartbeat_path() {
    assert_eq!(
        heartbeat_path(Path::new("/tmp/net-watch.jsonl")),
        PathBuf::from("/tmp/net-watch.heartbeat")
    );
}

#[test]
fn test_run_command_timeout() {
    let outcome = run_command("/bin/sleep", &["2".to_string()], Duration::from_millis(100));
    match outcome {
        CommandOutcome::TimedOut { elapsed } => {
            assert!(elapsed >= Duration::from_millis(100));
            assert!(elapsed < Duration::from_secs(2));
        }
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[test]
fn test_run_command_completed() {
    let outcome = run_command(
        "/bin/sh",
        &[
            "-c".to_string(),
            "echo out; echo err >&2; exit 3".to_string(),
        ],
        Duration::from_secs(2),
    );
    match outcome {
        CommandOutcome::Completed {
            status,
            stdout,
            stderr,
            ..
        } => {
            assert_eq!(stdout, "out\n");
            assert_eq!(stderr, "err\n");
            assert_eq!(status.code(), Some(3));
        }
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[test]
fn test_run_command_spawn_failed() {
    let outcome = run_command("/nonexistent/command", &[], Duration::from_secs(1));
    match outcome {
        CommandOutcome::SpawnFailed { .. } => {}
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[test]
fn test_run_command_bounds_inherited_pipe() {
    // 子 (sh) は即終了するが、孫 (sleep) が stdout を保持し続ける。
    // EOF 待ちで監視ループが止まらないことを確認する。
    let outcome = run_command(
        "/bin/sh",
        &["-c".to_string(), "sleep 2 & echo hi".to_string()],
        Duration::from_secs(5),
    );
    match outcome {
        CommandOutcome::Completed {
            stdout, elapsed, ..
        } => {
            assert_eq!(stdout, "hi\n");
            assert!(
                elapsed < Duration::from_millis(1500),
                "elapsed too long: {:?}",
                elapsed
            );
        }
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[test]
fn test_run_command_large_output_does_not_deadlock() {
    let outcome = run_command(
        "/bin/sh",
        &["-c".to_string(), "yes x | head -c 200000".to_string()],
        Duration::from_secs(5),
    );
    match outcome {
        CommandOutcome::Completed { status, stdout, .. } => {
            assert!(status.success());
            assert_eq!(stdout.len(), 200_000);
        }
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[test]
fn test_write_heartbeat_is_valid_json() {
    let dir = std::env::temp_dir().join(format!("system-diag-test-{}", std::process::id()));
    let out = dir.join("net-watch.jsonl");
    let cfg = WatchConfig {
        interface: "lo".to_string(),
        interval: Duration::from_secs(5),
        out: out.clone(),
        once: false,
        quiet: true,
    };

    write_heartbeat(&cfg, 1_700_000_000, 32_400, 7, 42, 1_699_999_999).unwrap();

    let text = std::fs::read_to_string(heartbeat_path(&out)).unwrap();
    let value: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(value["schema_version"], json!(2));
    assert_eq!(value["cycle"], json!(7));
    assert_eq!(value["duration_ms"], json!(42));
    assert_eq!(value["last_event_epoch"], json!(1_699_999_999_u64));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_write_event_rejects_symlink() {
    let dir =
        std::env::temp_dir().join(format!("system-diag-symlink-event-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real.txt");
    fs::write(&target, "original\n").unwrap();
    let link = dir.join("net-watch.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let cfg = WatchConfig {
        interface: "lo".to_string(),
        interval: Duration::from_secs(5),
        out: link,
        once: true,
        quiet: true,
    };
    let snap = snapshot(true, Some("192.0.2.111"), true, true, true, true, true);
    let err = write_event(
        &cfg,
        &EventRecord {
            event: "once",
            epoch: 1_700_000_000,
            offset_seconds: 0,
            health: Health::Ok,
            reason: "ok",
            snapshot: &snap,
            evidence: &[],
            duration_ms: 1,
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_open_private_checked_rejects_symlink() {
    let dir =
        std::env::temp_dir().join(format!("system-diag-open-nofollow-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real.txt");
    fs::write(&target, "original\n").unwrap();
    let link = dir.join("net-watch.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let err =
        open_private_checked(private_open_options().create(true).append(true), &link).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_open_private_checked_rejects_non_regular_file() {
    let err = open_private_checked(private_open_options().write(true), Path::new("/dev/null"))
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(unix)]
#[test]
fn test_write_heartbeat_rejects_symlink_target() {
    let dir = std::env::temp_dir().join(format!("system-diag-symlink-hb-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real-hb.txt");
    fs::write(&target, "keep\n").unwrap();
    let out = dir.join("net-watch.jsonl");
    let hb = heartbeat_path(&out);
    std::os::unix::fs::symlink(&target, &hb).unwrap();

    let cfg = WatchConfig {
        interface: "lo".to_string(),
        interval: Duration::from_secs(5),
        out,
        once: false,
        quiet: true,
    };
    let err = write_heartbeat(&cfg, 1_700_000_000, 0, 1, 5, 0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep\n");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_ensure_private_parent_keeps_existing_dir_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "system-diag-existing-parent-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

    ensure_private_parent(&dir.join("net-watch.jsonl")).unwrap();

    let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_ensure_private_parent_creates_nested_dir_with_0700() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("system-diag-new-parent-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let nested = base.join("a").join("b");
    ensure_private_parent(&nested.join("net-watch.jsonl")).unwrap();

    let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);

    let _ = fs::remove_dir_all(&base);
}
