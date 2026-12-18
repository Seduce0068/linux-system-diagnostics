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
    Run,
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

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run => {
            for d in diag::get_all_diagnostics() {
                match d.run() {
                    Ok(data) => println!("{}", data.readable),
                    Err(e) => eprintln!("診断失敗: {}", e),
                }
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
            if current_json != baseline_json {
                println!("Drift detected!");
                print_diff(&baseline_json, &current_json, "".to_string());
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
    use super::parse_interval;

    #[test]
    fn parse_interval_rejects_zero_and_non_numeric() {
        assert!(parse_interval("0").is_err());
        assert!(parse_interval("x").is_err());
        assert_eq!(parse_interval("1").unwrap(), 1);
        assert_eq!(parse_interval("5").unwrap(), 5);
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
