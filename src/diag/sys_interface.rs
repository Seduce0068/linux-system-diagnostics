use crate::diag::error::DiagnosticError;
use std::path::Path;
use std::process::Command;

pub trait SystemInterface: Send + Sync {
    fn read_to_string<P: AsRef<Path>>(&self, path: P) -> Result<String, DiagnosticError>;
    fn read_dir<P: AsRef<Path>>(&self, path: P)
        -> Result<Vec<std::path::PathBuf>, DiagnosticError>;
    fn run_command(&self, program: &str, args: &[&str]) -> Result<String, DiagnosticError>;
}

pub struct RealSystem;

impl SystemInterface for RealSystem {
    fn read_to_string<P: AsRef<Path>>(&self, path: P) -> Result<String, DiagnosticError> {
        std::fs::read_to_string(path).map_err(DiagnosticError::Io)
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
        let output = Command::new(program)
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .map_err(|e| {
                DiagnosticError::DiagnosticFailed(format!("Command '{}' failed: {}", program, e))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DiagnosticError::DiagnosticFailed(format!(
                "Command '{}' exited with {}: {}",
                program,
                output.status,
                stderr.trim()
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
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
}
