use crate::diag::{
    error::DiagnosticError, sys_interface::SystemInterface, Diagnostic, DiagnosticData,
};
use serde_json::json;
use std::net::Ipv4Addr;

pub struct LocalGatewayPingDiagnostic<S: SystemInterface> {
    pub sys: S,
}

impl<S: SystemInterface> Diagnostic for LocalGatewayPingDiagnostic<S> {
    fn id(&self) -> &str {
        "local_gateway_ping"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        let content = self.sys.read_to_string("/proc/net/route")?;

        let mut iface_gw = None;
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() > 2 && fields[1] == "00000000" {
                let iface = fields[0].to_string();
                if let Some(gw_ip) = parse_gateway_ip(fields[2]) {
                    iface_gw = Some((iface, gw_ip));
                    break;
                }
            }
        }

        let (interface, gateway_ip) = iface_gw.ok_or_else(|| {
            DiagnosticError::DiagnosticFailed("デフォルトゲートウェイが見つかりません".into())
        })?;

        let stdout = self.sys.run_command(
            "ping",
            &["-c", "3", "-W", "1", "-I", &interface, &gateway_ip],
        )?;

        calculate_net_diag(interface, gateway_ip, &stdout)
    }
}

fn parse_gateway_ip(hex_ip: &str) -> Option<String> {
    if hex_ip.len() != 8 || !hex_ip.is_ascii() {
        return None;
    }
    let val = u32::from_str_radix(hex_ip, 16).ok()?;
    if val == 0 {
        return None;
    }
    Some(Ipv4Addr::from(val.to_ne_bytes()).to_string())
}

fn parse_packet_loss(line: &str) -> Option<String> {
    if !line.contains("packet loss") {
        return None;
    }
    for token in line.split_whitespace() {
        if let Some(num_str) = token.strip_suffix('%') {
            if let Ok(val) = num_str.parse::<f64>() {
                if val.is_finite() && (0.0..=100.0).contains(&val) {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn parse_finite_non_neg_f64(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
}

fn calculate_net_diag(
    interface: String,
    gateway_ip: String,
    ping_stdout: &str,
) -> Result<DiagnosticData, DiagnosticError> {
    let mut loss = "100%".to_string();
    for line in ping_stdout.lines() {
        if let Some(parsed_loss) = parse_packet_loss(line) {
            loss = parsed_loss;
        }
    }

    let mut rtt_min = None;
    let mut rtt_avg = None;
    let mut rtt_max = None;
    let mut rtt_mdev = None;
    let mut rtt_str = "計測不可".to_string();

    for line in ping_stdout.lines() {
        if line.starts_with("rtt min/avg/max") {
            if let Some((_, rhs)) = line.split_once('=') {
                rtt_str = rhs.trim().to_string();
                let rtt_vals: Vec<&str> = rtt_str.split('/').collect();
                if rtt_vals.len() == 4 {
                    rtt_min = parse_finite_non_neg_f64(rtt_vals[0]);
                    rtt_avg = parse_finite_non_neg_f64(rtt_vals[1]);
                    rtt_max = parse_finite_non_neg_f64(rtt_vals[2]);
                    rtt_mdev = rtt_vals[3]
                        .split_whitespace()
                        .next()
                        .and_then(parse_finite_non_neg_f64);
                }
            }
        }
    }

    let raw = json!({
        "gateway": gateway_ip,
        "interface": interface,
        "packet_loss": loss,
        "rtt_ms": {
            "min": rtt_min,
            "avg": rtt_avg,
            "max": rtt_max,
            "mdev": rtt_mdev
        }
    });

    let readable = format!(
        "ゲートウェイ: {} (via {}) | ロス: {} | RTT min/avg/max/mdev: {}",
        gateway_ip, interface, loss, rtt_str
    );

    Ok(DiagnosticData { raw, readable })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_gateway_ip_valid_and_invalid() {
        let gw_hex = format!("{:08X}", u32::from_ne_bytes([192, 168, 1, 1]));
        assert_eq!(parse_gateway_ip(&gw_hex), Some("192.168.1.1".to_string()));
        assert_eq!(parse_gateway_ip("00000000"), None);
        assert_eq!(parse_gateway_ip("ZZZZZZZZ"), None);
        // 8-byte UTF-8 string must not panic on byte slicing.
        assert_eq!(parse_gateway_ip("ああ12"), None);
        assert_eq!(parse_gateway_ip("ああaa"), None);
    }

    #[test]
    fn test_calculate_net_diag_normal() {
        let stdout = "--- 192.168.1.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 1.0/1.5/2.0/0.5 ms";
        let result = calculate_net_diag("eth0".to_string(), "192.168.1.1".to_string(), stdout);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("0%"));
        assert_eq!(data.raw["rtt_ms"]["min"], 1.0);
        assert_eq!(data.raw["rtt_ms"]["mdev"], 0.5);
    }

    #[test]
    fn test_calculate_net_diag_loss() {
        let stdout = "--- 192.168.1.1 ping statistics ---\n3 packets transmitted, 0 received, 100% packet loss";
        let result = calculate_net_diag("eth0".to_string(), "192.168.1.1".to_string(), stdout);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("100%"));
    }

    #[test]
    fn test_calculate_net_diag_rejects_malformed_loss_and_non_finite_rtt() {
        let stdout = "malformed % packet loss\nrtt min/avg/max/mdev = NaN/inf/-1.0/0.5 ms";
        let data =
            calculate_net_diag("eth0".to_string(), "192.168.1.1".to_string(), stdout).unwrap();
        assert_eq!(data.raw["packet_loss"], "100%");
        assert!(data.raw["rtt_ms"]["min"].is_null());
        assert!(data.raw["rtt_ms"]["avg"].is_null());
        assert!(data.raw["rtt_ms"]["max"].is_null());
        assert_eq!(data.raw["rtt_ms"]["mdev"], 0.5);
    }
}
