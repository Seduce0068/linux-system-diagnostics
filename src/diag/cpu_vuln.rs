use crate::diag::{
    error::DiagnosticError, sys_interface::SystemInterface, Diagnostic, DiagnosticData,
};
use serde_json::json;

pub struct CpuVulnerabilityDiagnostic<S: SystemInterface> {
    pub sys: S,
}

impl<S: SystemInterface> Diagnostic for CpuVulnerabilityDiagnostic<S> {
    fn id(&self) -> &str {
        "cpu_vulnerability"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        let mut vuln_map = std::collections::HashMap::new();
        let vulns = ["meltdown", "spectre_v1", "spectre_v2", "mds", "l1tf"];

        for vuln in vulns {
            let path = format!("/sys/devices/system/cpu/vulnerabilities/{}", vuln);
            if let Ok(content) = self.sys.read_to_string(path) {
                vuln_map.insert(vuln.to_string(), content.trim().to_string());
            }
        }

        calculate_cpu_vuln_diag(vuln_map)
    }
}

fn calculate_cpu_vuln_diag(
    vuln_map: std::collections::HashMap<String, String>,
) -> Result<DiagnosticData, DiagnosticError> {
    if vuln_map.is_empty() {
        return Err(DiagnosticError::DiagnosticFailed(
            "CPU脆弱性緩和ステータスを取得できませんでした".into(),
        ));
    }

    let mut status_lines = Vec::new();
    let mut statuses = Vec::new();

    let mut entries: Vec<(String, String)> = vuln_map.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (vuln, text) in entries {
        let short_text = if text.chars().count() > 25 {
            let prefix: String = text.chars().take(22).collect();
            format!("{}...", prefix)
        } else {
            text.clone()
        };

        let lower = text.to_lowercase();
        let is_vuln = lower.contains("vulnerable") || lower.contains("susceptible");
        let mark = if is_vuln { "⚠️" } else { "🛡️" };

        status_lines.push(format!("{}{} ({})", mark, vuln, short_text));
        statuses.push(json!({
            "vulnerability": vuln,
            "status": text,
            "is_vulnerable": is_vuln
        }));
    }

    let raw = json!({
        "vulnerabilities": statuses
    });

    Ok(DiagnosticData {
        raw,
        readable: status_lines.join(" | "),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_calculate_cpu_vuln_diag_normal() {
        let mut map = HashMap::new();
        map.insert("meltdown".to_string(), "Mitigation: PTI".to_string());

        let result = calculate_cpu_vuln_diag(map);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("🛡️meltdown"));
    }

    #[test]
    fn test_calculate_cpu_vuln_diag_empty() {
        let map = HashMap::new();
        let result = calculate_cpu_vuln_diag(map);
        assert!(result.is_err());
    }

    #[test]
    fn test_calculate_cpu_vuln_diag_multibyte_truncation() {
        let mut map = HashMap::new();
        // 30 Japanese characters (> 25 chars and > 25 bytes, byte index 22 is not a char boundary)
        let long_jp = "緩和済みステータス文字列ああああああああああああああああああ";
        assert!(long_jp.chars().count() > 25);
        map.insert("spectre_v2".to_string(), long_jp.to_string());

        let result = calculate_cpu_vuln_diag(map);
        assert!(result.is_ok());
        let data = result.unwrap();
        let expected_prefix: String = long_jp.chars().take(22).collect();
        assert!(data.readable.contains(&format!("{}...", expected_prefix)));
    }
}
