use crate::diag::{
    error::DiagnosticError,
    sys_interface::{RealSystem, SystemInterface},
    Diagnostic, DiagnosticData,
};
use serde_json::json;

pub struct DnsLatencyDiagnostic;
impl Diagnostic for DnsLatencyDiagnostic {
    fn id(&self) -> &str {
        "dns_latency"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        use std::net::ToSocketAddrs;
        use std::time::Instant;

        let domains = vec!["google.com", "cloudflare.com", "yahoo.co.jp"];
        let mut latencies = std::collections::HashMap::new();

        for domain in domains {
            let start = Instant::now();
            let host_port = format!("{}:80", domain);
            match host_port.to_socket_addrs() {
                Ok(_) => {
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    latencies.insert(domain.to_string(), Some(ms));
                }
                Err(_) => {
                    latencies.insert(domain.to_string(), None);
                }
            };
        }

        let dns_servers = RealSystem
            .read_to_string("/etc/resolv.conf")
            .map(|resolv| parse_resolv_conf(&resolv))
            .unwrap_or_default();

        calculate_dns_diag(dns_servers, latencies)
    }
}

fn parse_resolv_conf(content: &str) -> Vec<String> {
    let mut dns_servers = Vec::new();
    for line in content.lines() {
        let uncommented = line.split(['#', ';']).next().unwrap_or("");
        let mut parts = uncommented.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ns) = parts.next() {
                dns_servers.push(ns.to_string());
            }
        }
    }
    dns_servers
}

fn calculate_dns_diag(
    dns_servers: Vec<String>,
    latencies: std::collections::HashMap<String, Option<f64>>,
) -> Result<DiagnosticData, DiagnosticError> {
    if latencies.is_empty() {
        return Err(DiagnosticError::DiagnosticFailed(
            "DNS解決結果がありません".into(),
        ));
    }

    let mut results = Vec::new();
    let mut domain_latencies = Vec::new();

    let mut domains: Vec<_> = latencies.keys().collect();
    domains.sort();

    for domain in domains {
        let latency = latencies.get(domain).unwrap();
        match latency {
            Some(ms) => {
                results.push(format!("{} ({:.1}ms)", domain, ms));
            }
            None => {
                results.push(format!("{} (失敗)", domain));
            }
        }
        domain_latencies.push(json!({
            "domain": domain,
            "latency_ms": latency
        }));
    }

    let raw = json!({
        "dns_servers": dns_servers,
        "latencies": domain_latencies
    });

    let readable = format!(
        "DNSサーバー: {} / 解決時間: {}",
        if dns_servers.is_empty() {
            "不明".to_string()
        } else {
            dns_servers.join(", ")
        },
        results.join(", ")
    );

    Ok(DiagnosticData { raw, readable })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_calculate_dns_diag_normal() {
        let mut latencies = HashMap::new();
        latencies.insert("google.com".to_string(), Some(10.0));

        let result = calculate_dns_diag(vec!["8.8.8.8".to_string()], latencies);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("10.0ms"));
    }

    #[test]
    fn test_calculate_dns_diag_empty() {
        let latencies = HashMap::new();
        let result = calculate_dns_diag(vec![], latencies);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_resolv_conf_handles_comments_indent_and_prefix() {
        let sample = "# nameserver 9.9.9.9
  nameserver 1.1.1.1 # cloudflare
nameserver_bad 2.2.2.2
nameserver 8.8.8.8;google
";
        assert_eq!(parse_resolv_conf(sample), vec!["1.1.1.1", "8.8.8.8"]);
    }
}
