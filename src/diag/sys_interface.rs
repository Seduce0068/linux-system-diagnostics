use crate::diag::error::DiagnosticError;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_READ_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

pub trait SystemInterface: Send + Sync {
    fn read_to_string<P: AsRef<Path>>(&self, path: P) -> Result<String, DiagnosticError>;
    fn read_dir<P: AsRef<Path>>(&self, path: P)
        -> Result<Vec<std::path::PathBuf>, DiagnosticError>;
    fn run_command(&self, program: &str, args: &[&str]) -> Result<String, DiagnosticError>;
}

pub struct RealSystem;

fn read_limited<R: Read>(reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("input exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

fn read_pipe_bounded<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_bytes: usize,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let Some(mut reader) = pipe else {
            return Vec::new();
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() < max_bytes {
                        let keep = n.min(max_bytes - buf.len());
                        buf.extend_from_slice(&chunk[..keep]);
                    }
                }
            }
        }
        buf
    })
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, DiagnosticError> {
    let mut child = Command::new(program)
        .env("LC_ALL", "C")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            DiagnosticError::DiagnosticFailed(format!("Command '{}' failed: {}", program, e))
        })?;

    let stdout_handle = read_pipe_bounded(child.stdout.take(), MAX_COMMAND_OUTPUT_BYTES);
    let stderr_handle = read_pipe_bounded(child.stderr.take(), MAX_COMMAND_OUTPUT_BYTES);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DiagnosticError::DiagnosticFailed(format!(
                        "Command '{}' timed out after {}ms",
                        program,
                        timeout.as_millis()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(DiagnosticError::DiagnosticFailed(format!(
                    "Command '{}' wait failed: {}",
                    program, e
                )));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(DiagnosticError::DiagnosticFailed(format!(
            "Command '{}' exited with {}: {}",
            program,
            status,
            stderr.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).to_string())
}

impl SystemInterface for RealSystem {
    fn read_to_string<P: AsRef<Path>>(&self, path: P) -> Result<String, DiagnosticError> {
        let path = path.as_ref();
        // Open first and inspect fd metadata to avoid metadata-before-open TOCTOU.
        let file = std::fs::File::open(path).map_err(DiagnosticError::Io)?;
        let meta = file.metadata().map_err(DiagnosticError::Io)?;
        if !meta.is_file() {
            return Err(DiagnosticError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("not a regular file: {}", path.display()),
            )));
        }
        let bytes = read_limited(file, MAX_READ_BYTES).map_err(DiagnosticError::Io)?;
        String::from_utf8(bytes)
            .map_err(|e| DiagnosticError::Io(std::io::Error::new(ErrorKind::InvalidData, e)))
    }
    fn read_dir<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> Result<Vec<std::path::PathBuf>, DiagnosticError> {
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(path).map_err(DiagnosticError::Io)? {
            paths.push(entry.map_err(DiagnosticError::Io)?.path());
        }
        Ok(paths)
    }
    fn run_command(&self, program: &str, args: &[&str]) -> Result<String, DiagnosticError> {
        run_command_with_timeout(program, args, DEFAULT_COMMAND_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_command_success() {
        let sys = RealSystem;
        let result = sys.run_command("sh", &["-c", "printf ok"]);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "ok");
    }

    #[test]
    fn test_run_command_nonzero_exit_returns_err() {
        let sys = RealSystem;
        let result = sys.run_command("sh", &["-c", "echo failed >&2; exit 1"]);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("failed"), "unexpected error: {}", err);
    }

    #[test]
    fn test_run_command_timeout_kills_child() {
        let result = run_command_with_timeout("sleep", &["2"], Duration::from_millis(50));
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("timed out"), "unexpected error: {}", err);
    }

    #[test]
    fn test_run_command_caps_large_output() {
        let result = run_command_with_timeout(
            "sh",
            &["-c", "head -c 1500000 /dev/zero | tr '\\0' 'a'"],
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(result.len(), MAX_COMMAND_OUTPUT_BYTES);
    }

    #[test]
    fn test_read_to_string_rejects_oversized_file() {
        let dir = std::env::temp_dir().join(format!("lsd_sys_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big.txt");
        std::fs::write(&big, vec![b'x'; MAX_READ_BYTES + 1]).unwrap();
        let sys = RealSystem;
        let err = sys.read_to_string(&big).unwrap_err().to_string();
        assert!(err.contains("maximum size"), "unexpected error: {}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
