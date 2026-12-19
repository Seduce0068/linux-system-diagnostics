use crate::diag::{
    error::DiagnosticError, sys_interface::SystemInterface, Diagnostic, DiagnosticData,
};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub struct ActiveConnectionDiagnostic<S: SystemInterface> {
    pub sys: S,
}

impl<S: SystemInterface> Diagnostic for ActiveConnectionDiagnostic<S> {
    fn id(&self) -> &str {
        "active_connections"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        let mut connections = Vec::new();
        for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(content) = self.sys.read_to_string(path) {
                for line in content.lines().skip(1) {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    if fields.len() > 3 {
                        connections.push((fields[2].to_string(), fields[3].to_string()));
                    }
                }
            }
        }

        calculate_conn_diag(connections)
    }
}

fn calculate_conn_diag(
    connections: Vec<(String, String)>,
) -> Result<DiagnosticData, DiagnosticError> {
    let mut est_count = 0;
    let mut remote_ips = HashMap::new();

    for (remote_addr, state) in connections {
        if state == "01" {
            // ESTABLISHED
            est_count += 1;
            if let Some(ip_hex) = remote_addr.split(':').next() {
                let ip = hex_to_ip(ip_hex);
                *remote_ips.entry(ip).or_insert(0) += 1;
            }
        }
    }

    let mut ip_counts: Vec<(String, usize)> = remote_ips.into_iter().collect();
    ip_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_dest: Vec<Value> = ip_counts
        .iter()
        .take(3)
        .map(|(ip, count)| serde_json::json!({"ip": ip, "count": count}))
        .collect();

    let raw = serde_json::json!({
        "established_count": est_count,
        "top_destinations": top_dest
    });

    let top_dest_str = ip_counts
        .iter()
        .take(3)
        .map(|(ip, count)| format!("{} ({}本)", ip, count))
        .collect::<Vec<String>>()
        .join(", ");

    let readable = if est_count == 0 {
        "確立された外部接続はありません (正常)".to_string()
    } else {
        format!(
            "確立済み接続(ESTABLISHED): {}本 | 主要接続先: {}",
            est_count,
            if top_dest_str.is_empty() {
                "なし".to_string()
            } else {
                top_dest_str
            }
        )
    };

    Ok(DiagnosticData { raw, readable })
}

fn hex_to_ip(hex_ip: &str) -> String {
    if !hex_ip.is_ascii() {
        return "不明".to_string();
    }
    if hex_ip.len() == 8 {
        if let Some(ipv4) = parse_ipv4_hex(hex_ip) {
            ipv4.to_string()
        } else {
            "IPv4(不正形式)".to_string()
        }
    } else if hex_ip.len() == 32 {
        if let Some(ipv6) = parse_ipv6_hex(hex_ip) {
            ipv6.to_string()
        } else {
            "IPv6(不正形式)".to_string()
        }
    } else {
        "不明".to_string()
    }
}

fn parse_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.is_ascii() {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

fn parse_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut segments = [0u16; 8];
    for i in 0..4 {
        let part_hex = &hex[i * 8..(i + 1) * 8];
        let val = u32::from_str_radix(part_hex, 16).ok()?;
        let bytes = val.to_ne_bytes();
        segments[i * 2] = u16::from_be_bytes([bytes[0], bytes[1]]);
        segments[i * 2 + 1] = u16::from_be_bytes([bytes[2], bytes[3]]);
    }
    Some(Ipv6Addr::from(segments))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_conn_diag_normal() {
        let conns = vec![("0100007F:0050".to_string(), "01".to_string())];
        let result = calculate_conn_diag(conns);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("1本"));
    }

    #[test]
    fn test_hex_to_ip_ipv4_and_invalid() {
        let loopback = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        assert_eq!(hex_to_ip(&loopback), "127.0.0.1");
        assert_eq!(hex_to_ip("ZZZZZZZZ"), "IPv4(不正形式)");
        assert_eq!(hex_to_ip("ああ12"), "不明");
    }

    #[test]
    fn test_parse_ipv6_hex_byte_order_and_non_ascii() {
        // 2001:db8::1 encoded in /proc/net/tcp6 host-order 32-bit words
        let w0 = u32::from_ne_bytes([0x20, 0x01, 0x0d, 0xb8]);
        let w1 = 0u32;
        let w2 = 0u32;
        let w3 = u32::from_ne_bytes([0x00, 0x00, 0x00, 0x01]);
        let encoded = format!("{:08X}{:08X}{:08X}{:08X}", w0, w1, w2, w3);
        assert_eq!(
            parse_ipv6_hex(&encoded),
            Some("2001:db8::1".parse::<Ipv6Addr>().unwrap())
        );

        let loopback_v6 = format!(
            "{:08X}{:08X}{:08X}{:08X}",
            0u32,
            0u32,
            0u32,
            u32::from_ne_bytes([0, 0, 0, 1])
        );
        assert_eq!(hex_to_ip(&loopback_v6), "::1");

        // 32 bytes containing multibyte UTF-8 must not panic
        let non_ascii_32 = "ああああああああああ12";
        assert_eq!(non_ascii_32.len(), 32);
        assert_eq!(parse_ipv6_hex(non_ascii_32), None);
        assert_eq!(hex_to_ip(non_ascii_32), "不明");
    }

    #[test]
    fn test_top_destinations_tie_breaking_is_deterministic() {
        let ip_2 = format!("{:08X}:0050", u32::from_ne_bytes([10, 0, 0, 2]));
        let ip_1 = format!("{:08X}:0050", u32::from_ne_bytes([10, 0, 0, 1]));
        let conns = vec![(ip_2, "01".to_string()), (ip_1, "01".to_string())];
        let data = calculate_conn_diag(conns).unwrap();
        let top = data.raw["top_destinations"].as_array().unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["ip"], "10.0.0.1");
        assert_eq!(top[1]["ip"], "10.0.0.2");
    }
}
