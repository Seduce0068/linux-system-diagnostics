use anyhow::Result;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use system_diag_tool::{diag, watch};

/// `--interval` を 1 秒以上に制限する。
fn parse_interval(value: &str) -> Result<u64, String> {
    let seconds: u64 = value
        .parse()
        .map_err(|_| "interval は 1 以上の整数秒で指定してください".to_string())?;
    if seconds == 0 {
        return Err("interval は 1 以上で指定してください".to_string());
    }
    Ok(seconds)
}

#[derive(Parser)]
#[command(author, version, about = "System Diagnostic Tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Run {
        /// 一部の診断が失敗しても終了コード 0 を返す
        #[arg(long)]
        allow_partial: bool,
    },
    Save {
        path: PathBuf,
    },
    Compare {
        baseline: PathBuf,
    },
    /// リンク状態と疎通の変化を監視し、変化時に証跡を記録する
    Watch {
        #[arg(long, default_value = "enp4s0")]
        interface: String,
        /// 測定間隔（秒、1 以上）
        #[arg(long, default_value_t = 5, value_parser = parse_interval)]
        interval: u64,
        /// 証跡の追記先（既定: $XDG_STATE_HOME/system-diag/net-watch.jsonl）
        #[arg(long)]
        out: Option<PathBuf>,
        /// 1 回だけ測定して終了する
        #[arg(long)]
        once: bool,
        /// 標準出力への通知を抑制する
        #[arg(long)]
        quiet: bool,
    },
}

const MAX_BASELINE_BYTES: u64 = 10 * 1024 * 1024;

fn read_bounded_regular_file(path: &std::path::Path, max_bytes: u64) -> Result<String> {
    use anyhow::bail;
    use std::io::Read;

    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("baseline path is not a regular file: {}", path.display());
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "baseline file exceeds {} byte limit: {}",
            max_bytes,
            path.display()
        );
    }
    Ok(String::from_utf8(buf)?)
}

// INVARIANT: the temp file is created with create_new under an unpredictable
// name so a pre-planted symlink at the temp path is never followed.
fn create_unique_tmp(target: &std::path::Path) -> Result<(PathBuf, fs::File)> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let stem = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "snapshot".to_string());
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!(".{stem}.tmp.{}.{nanos}.{attempt}", std::process::id());
        let candidate = match parent {
            Some(p) => p.join(&name),
            None => PathBuf::from(&name),
        };
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a unique temporary file",
    )
    .into())
}

/// compare で無視する揮発キー。
///
/// 同一環境・同一設定でも実行のたびに値が変わる測定値・実況値だけを列挙する。
/// ここに無いキーは従来どおり drift 判定と diff 表示の対象になる。
const VOLATILE_KEYS: &[&str] = &[
    // src/diag/system.rs: /proc/uptime と /proc/loadavg の瞬間値。
    "uptime_seconds",
    "load_avg",
    // src/diag/cpu.rs: scaling_cur_freq は DVFS で常に変動する。
    "frequency_ghz",
    // src/diag/dns.rs: 名前解決にかかった実測時間。
    "latency_ms",
    // src/diag/conn.rs: ESTABLISHED ソケットの実況から算出される。
    "established_count",
    "top_destinations",
    // src/diag/net.rs: ping の実測結果（ロス率・RTT）。
    "packet_loss",
    "rtt_ms",
    // src/diag/user.rs: 現在のログインセッション数と直近の SSH 認証失敗数。
    "active_users",
    "ssh_auth_failures",
];

fn normalize_for_compare(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut normalized = serde_json::Map::new();
            for (key, child) in map {
                if VOLATILE_KEYS.contains(&key.as_str()) {
                    continue;
                }
                normalized.insert(key.clone(), normalize_for_compare(child));
            }
            serde_json::Value::Object(normalized)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(normalize_for_compare).collect())
        }
        other => other.clone(),
    }
}

fn collect_diff_lines(
    val1: &serde_json::Value,
    val2: &serde_json::Value,
    path: String,
    out: &mut Vec<String>,
) {
    if val1 == val2 {
        return;
    }
    match (val1, val2) {
        (serde_json::Value::Object(map1), serde_json::Value::Object(map2)) => {
            for key in map1
                .keys()
                .chain(map2.keys())
                .collect::<std::collections::BTreeSet<_>>()
            {
                let p = if path.is_empty() {
                    key.to_string()
                } else {
                    format!("{}.{}", path, key)
                };
                match (map1.get(key), map2.get(key)) {
                    (Some(v1), Some(v2)) => collect_diff_lines(v1, v2, p, out),
                    (Some(_), None) => out.push(format!("Removed: {}", p)),
                    (None, Some(_)) => out.push(format!("Added: {}", p)),
                    (None, None) => {}
                }
            }
        }
        (v1, v2) => {
            out.push(format!("Changed: {} ({} -> {})", path, v1, v2));
        }
    }
}

fn print_diff(val1: &serde_json::Value, val2: &serde_json::Value, path: String) {
    let mut lines = Vec::new();
    collect_diff_lines(val1, val2, path, &mut lines);
    for line in lines {
        println!("{}", line);
    }
}

/// `run` サブコマンドの終了コードを返す。診断が 1 つでも失敗した場合は 1
/// （`allow_partial` が true なら 0）。失敗しても残りの診断は実行する。
fn run_diagnostics(diagnostics: &[Box<dyn diag::Diagnostic>], allow_partial: bool) -> i32 {
    let mut any_failed = false;
    for d in diagnostics {
        match d.run() {
            Ok(data) => println!("{}", data.readable),
            Err(e) => {
                any_failed = true;
                eprintln!("⚠️ 警告: 診断 '{}' が失敗しました: {}", d.id(), e);
            }
        }
    }
    if any_failed && !allow_partial {
        eprintln!("error: 一部の診断に失敗しました（--allow-partial で成功扱いにできます）");
        1
    } else {
        0
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run { allow_partial } => {
            let code = run_diagnostics(&diag::get_all_diagnostics(), allow_partial);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Save { path } => {
            let mut snapshot = serde_json::Map::new();
            let mut any_failed = false;
            for d in diag::get_all_diagnostics() {
                match d.run() {
                    Ok(data) => {
                        snapshot.insert(d.id().to_string(), data.raw);
                    }
                    Err(e) => {
                        any_failed = true;
                        eprintln!("⚠️ 警告: 診断 '{}' が失敗したため、スナップショットに保存されませんでした: {}", d.id(), e);
                    }
                }
            }
            let text = serde_json::to_string_pretty(&snapshot)?;
            let (tmp_path, mut file) = create_unique_tmp(&path)?;
            use std::io::Write;
            let write_result = file.write_all(text.as_bytes()).and_then(|()| file.flush());
            drop(file);
            if let Err(e) = write_result {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
            if let Err(e) = fs::rename(&tmp_path, &path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
            println!("Snapshot saved.");
            if any_failed {
                eprintln!("error: 一部の診断に失敗したため、保存したスナップショットは不完全です");
                std::process::exit(1);
            }
        }
        Commands::Compare { baseline } => {
            let baseline_content = read_bounded_regular_file(&baseline, MAX_BASELINE_BYTES)?;
            let baseline_json: serde_json::Value = serde_json::from_str(&baseline_content)?;
            let mut current = serde_json::Map::new();
            let mut any_failed = false;
            for d in diag::get_all_diagnostics() {
                match d.run() {
                    Ok(data) => {
                        current.insert(d.id().to_string(), data.raw);
                    }
                    Err(e) => {
                        any_failed = true;
                        eprintln!(
                            "⚠️ 警告: 診断 '{}' が失敗したため、比較から除外されました: {}",
                            d.id(),
                            e
                        );
                    }
                }
            }

            let current_json = serde_json::Value::Object(current);
            let baseline_normalized = normalize_for_compare(&baseline_json);
            let current_normalized = normalize_for_compare(&current_json);
            if !VOLATILE_KEYS.is_empty() {
                eprintln!("除外した揮発キー: {}", VOLATILE_KEYS.join(", "));
            }
            if baseline_normalized != current_normalized {
                println!("Drift detected!");
                print_diff(&baseline_normalized, &current_normalized, "".to_string());
                std::process::exit(1);
            }
            if any_failed {
                eprintln!("error: 一部の診断に失敗したため、比較が不完全です");
                std::process::exit(1);
            }
            println!("No drift detected.");
        }
        Commands::Watch {
            interface,
            interval,
            out,
            once,
            quiet,
        } => {
            let cfg = watch::WatchConfig {
                interface,
                interval: Duration::from_secs(interval),
                out: out.unwrap_or_else(watch::default_log_path),
                once,
                quiet,
            };
            watch::run(&cfg)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{normalize_for_compare, parse_interval, run_diagnostics};
    use system_diag_tool::diag::error::DiagnosticError;
    use system_diag_tool::diag::{Diagnostic, DiagnosticData};

    struct FakeDiagnostic {
        id: &'static str,
        fail: bool,
        runs: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl FakeDiagnostic {
        fn new(id: &'static str, fail: bool) -> Self {
            Self {
                id,
                fail,
                runs: std::rc::Rc::new(std::cell::Cell::new(0)),
            }
        }
    }

    impl Diagnostic for FakeDiagnostic {
        fn id(&self) -> &str {
            self.id
        }

        fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
            self.runs.set(self.runs.get() + 1);
            if self.fail {
                Err(DiagnosticError::DiagnosticFailed(
                    "injected failure".to_string(),
                ))
            } else {
                Ok(DiagnosticData {
                    raw: serde_json::json!({"ok": true}),
                    readable: "ok".to_string(),
                })
            }
        }
    }

    fn fake_diagnostics(failures: &[bool]) -> Vec<Box<dyn Diagnostic>> {
        let mut diagnostics: Vec<Box<dyn Diagnostic>> = Vec::new();
        for &fail in failures {
            let id = if fail { "failing" } else { "passing" };
            diagnostics.push(Box::new(FakeDiagnostic::new(id, fail)));
        }
        diagnostics
    }

    #[test]
    fn parse_interval_rejects_zero_and_non_numeric() {
        assert!(parse_interval("0").is_err());
        assert!(parse_interval("x").is_err());
        assert_eq!(parse_interval("1").unwrap(), 1);
        assert_eq!(parse_interval("5").unwrap(), 5);
    }

    #[test]
    fn run_diagnostics_returns_one_when_any_diagnostic_fails() {
        assert_eq!(run_diagnostics(&fake_diagnostics(&[false, true]), false), 1);
    }

    #[test]
    fn run_diagnostics_returns_zero_with_allow_partial_when_a_diagnostic_fails() {
        assert_eq!(run_diagnostics(&fake_diagnostics(&[false, true]), true), 0);
    }

    #[test]
    fn run_diagnostics_returns_zero_when_all_diagnostics_succeed() {
        assert_eq!(
            run_diagnostics(&fake_diagnostics(&[false, false]), false),
            0
        );
    }

    #[test]
    fn run_diagnostics_keeps_running_after_a_failure() {
        let failing = FakeDiagnostic::new("failing", true);
        let failing_runs = failing.runs.clone();
        let passing = FakeDiagnostic::new("passing", false);
        let passing_runs = passing.runs.clone();
        let diagnostics: Vec<Box<dyn Diagnostic>> = vec![Box::new(failing), Box::new(passing)];

        assert_eq!(run_diagnostics(&diagnostics, false), 1);
        assert_eq!(failing_runs.get(), 1);
        assert_eq!(passing_runs.get(), 1);
    }

    #[test]
    fn collect_diff_lines_is_deterministic_and_sorted() {
        let base = serde_json::json!({"z": 1, "a": 2, "m": 3});
        let curr = serde_json::json!({"z": 9, "b": 4, "m": 3});
        let mut lines = Vec::new();
        super::collect_diff_lines(&base, &curr, String::new(), &mut lines);
        assert_eq!(
            lines,
            vec![
                "Removed: a".to_string(),
                "Added: b".to_string(),
                "Changed: z (1 -> 9)".to_string(),
            ]
        );
    }

    #[test]
    fn normalize_for_compare_ignores_nested_volatile_values() {
        let baseline = serde_json::json!({
            "system_uptime_load": {
                "uptime_seconds": 100.0,
                "load_avg": {"1min": 0.1, "5min": 0.2, "15min": 0.3},
                "cpu_cores": 12
            },
            "cpu_frequency": {
                "cores": 12,
                "frequency_ghz": {"avg": 3.9, "min": 3.8, "max": 4.0}
            },
            "local_gateway_ping": {
                "gateway": "192.0.2.1",
                "packet_loss": "0%",
                "rtt_ms": {"avg": 1.0, "min": 0.5, "max": 1.5, "mdev": 0.2}
            }
        });
        let current = serde_json::json!({
            "system_uptime_load": {
                "uptime_seconds": 200.0,
                "load_avg": {"1min": 9.9, "5min": 8.8, "15min": 7.7},
                "cpu_cores": 12
            },
            "cpu_frequency": {
                "cores": 12,
                "frequency_ghz": {"avg": 1.0, "min": 0.9, "max": 1.1}
            },
            "local_gateway_ping": {
                "gateway": "192.0.2.1",
                "packet_loss": "33%",
                "rtt_ms": {"avg": 9.0, "min": 8.0, "max": 10.0, "mdev": 1.0}
            }
        });

        let normalized_baseline = normalize_for_compare(&baseline);
        assert_eq!(normalized_baseline, normalize_for_compare(&current));
        assert!(normalized_baseline["system_uptime_load"]
            .get("uptime_seconds")
            .is_none());
    }

    #[test]
    fn normalize_for_compare_keeps_stable_differences() {
        let baseline = serde_json::json!({
            "system_uptime_load": {"uptime_seconds": 100.0, "cpu_cores": 12},
            "lan_driver": {"blacklist_r8169_active": false}
        });
        let current = serde_json::json!({
            "system_uptime_load": {"uptime_seconds": 200.0, "cpu_cores": 8},
            "lan_driver": {"blacklist_r8169_active": true}
        });

        assert_ne!(
            normalize_for_compare(&baseline),
            normalize_for_compare(&current)
        );
    }

    #[test]
    fn normalize_for_compare_removes_volatile_keys_inside_arrays() {
        let baseline = serde_json::json!({
            "dns_latency": {
                "dns_servers": ["127.0.0.53"],
                "latencies": [
                    {"domain": "cloudflare.com", "latency_ms": 46.3},
                    {"domain": "google.com", "latency_ms": 110.6}
                ]
            },
            "active_connections": {
                "established_count": 172,
                "top_destinations": [{"ip": "127.0.0.1", "count": 94}]
            }
        });
        let current = serde_json::json!({
            "dns_latency": {
                "dns_servers": ["127.0.0.53"],
                "latencies": [
                    {"domain": "cloudflare.com", "latency_ms": 5.1},
                    {"domain": "google.com", "latency_ms": 9.9}
                ]
            },
            "active_connections": {
                "established_count": 3,
                "top_destinations": [{"ip": "192.0.2.10", "count": 1}]
            }
        });

        let normalized = normalize_for_compare(&baseline);
        assert_eq!(normalized, normalize_for_compare(&current));
        assert_eq!(
            normalized["dns_latency"]["latencies"][0]["domain"],
            "cloudflare.com"
        );
        assert!(normalized["dns_latency"]["latencies"][0]
            .get("latency_ms")
            .is_none());
    }

    #[test]
    fn normalize_for_compare_then_diff_reports_only_stable_changes() {
        let baseline = serde_json::json!({
            "system_uptime_load": {
                "uptime_seconds": 100.0,
                "load_avg": {"1min": 0.1},
                "cpu_cores": 12
            },
            "local_gateway_ping": {"packet_loss": "0%", "rtt_ms": {"avg": 1.0}}
        });
        let current = serde_json::json!({
            "system_uptime_load": {
                "uptime_seconds": 200.0,
                "load_avg": {"1min": 9.9},
                "cpu_cores": 8
            },
            "local_gateway_ping": {"packet_loss": "33%", "rtt_ms": {"avg": 9.0}}
        });
        let normalized_baseline = normalize_for_compare(&baseline);
        let normalized_current = normalize_for_compare(&current);
        assert_ne!(normalized_baseline, normalized_current);

        let mut lines = Vec::new();
        super::collect_diff_lines(
            &normalized_baseline,
            &normalized_current,
            String::new(),
            &mut lines,
        );
        assert_eq!(
            lines,
            vec!["Changed: system_uptime_load.cpu_cores (12 -> 8)".to_string()]
        );
    }

    #[test]
    fn read_bounded_regular_file_enforces_limit_and_regular_file() {
        let dir = std::env::temp_dir().join(format!("sysdiag-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let ok_file = dir.join("ok.json");
        std::fs::write(&ok_file, r#"{"a":1}"#).unwrap();
        assert_eq!(
            super::read_bounded_regular_file(&ok_file, 64).unwrap(),
            r#"{"a":1}"#
        );

        let big_file = dir.join("big.json");
        std::fs::write(&big_file, "x".repeat(128)).unwrap();
        assert!(super::read_bounded_regular_file(&big_file, 64).is_err());

        // Directory is not a regular file.
        assert!(super::read_bounded_regular_file(&dir, 64).is_err());

        let _ = std::fs::remove_file(&ok_file);
        let _ = std::fs::remove_file(&big_file);
        let _ = std::fs::remove_dir(&dir);
    }
}
