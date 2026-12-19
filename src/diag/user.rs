use crate::diag::{
    error::DiagnosticError, sys_interface::SystemInterface, Diagnostic, DiagnosticData,
};
use serde_json::json;

pub struct ActiveUsersSshDiagnostic<S: SystemInterface> {
    pub sys: S,
}

impl<S: SystemInterface> Diagnostic for ActiveUsersSshDiagnostic<S> {
    fn id(&self) -> &str {
        "active_ssh_users"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        let who_output = self.sys.run_command("who", &[]);
        let user_count = match who_output {
            Ok(stdout) => count_active_users(&stdout),
            _ => 0,
        };

        let mut fail_count = 0u64;
        let mut auth_check_status = "ok".to_string();

        let is_systemd = std::path::Path::new("/run/systemd/system").exists();
        if !is_systemd {
            auth_check_status = "not_available".to_string();
        } else if !self.has_journal_permission() {
            auth_check_status = "permission_denied".to_string();
        } else {
            let ssh_log = self.sys.run_command(
                "journalctl",
                &["-u", "ssh", "-u", "sshd", "-n", "30", "--no-pager"],
            );

            if let Ok(stdout) = ssh_log {
                fail_count = count_ssh_auth_failures(&stdout);
            }
        }

        calculate_user_diag(user_count, fail_count, auth_check_status)
    }
}

impl<S: SystemInterface> ActiveUsersSshDiagnostic<S> {
    fn has_journal_permission(&self) -> bool {
        self.sys
            .run_command("journalctl", &["-n", "1", "--no-pager"])
            .is_ok()
    }
}

fn count_active_users(who_stdout: &str) -> usize {
    who_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count()
}

fn count_ssh_auth_failures(journal_stdout: &str) -> u64 {
    let mut fail_count = 0u64;
    for line in journal_stdout.lines() {
        if line.contains("Failed password") || line.contains("Invalid user") {
            fail_count = fail_count.saturating_add(1);
        }
    }
    fail_count
}

fn calculate_user_diag(
    user_count: usize,
    fail_count: u64,
    status: String,
) -> Result<DiagnosticData, DiagnosticError> {
    let raw = json!({
        "active_users": user_count,
        "ssh_auth_failures": fail_count,
        "ssh_auth_status": status
    });

    let readable = format!(
        "ログイン中のアクティブユーザー: {}名 | SSH認証失敗数: {}件 {}",
        user_count,
        fail_count,
        match status.as_str() {
            "not_available" => "| SSH監視: スキップ (systemd非稼働)".to_string(),
            "permission_denied" => "| SSH監視: ⚠️ 権限不足のためスキップ".to_string(),
            _ => "".to_string(),
        }
    );

    Ok(DiagnosticData { raw, readable })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_user_diag_normal() {
        let result = calculate_user_diag(1, 0, "ok".to_string());
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("1名"));
    }

    #[test]
    fn test_count_active_users_ignores_blank_lines() {
        assert_eq!(count_active_users(""), 0);
        assert_eq!(count_active_users("   \n\n  "), 0);
        assert_eq!(
            count_active_users("alice pts/0 2026-12-19 07:00\n\n  \nbob pts/1 2026-12-19 07:05\n"),
            2
        );
    }

    #[test]
    fn test_count_ssh_auth_failures() {
        let log = "Dec 19 07:00:01 host sshd[1]: Failed password for root\n\
                   Dec 19 07:00:02 host sshd[1]: Accepted publickey for alice\n\
                   Dec 19 07:00:03 host sshd[1]: Invalid user admin from 1.2.3.4\n";
        assert_eq!(count_ssh_auth_failures(log), 2);
    }
}
