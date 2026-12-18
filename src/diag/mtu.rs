use crate::diag::{
    error::DiagnosticError, sys_interface::SystemInterface, Diagnostic, DiagnosticData,
};
use serde_json::json;

const MIN_MTU: u64 = 576;
const MAX_MTU: u64 = 1500;
const ICMP_IP_HEADER_BYTES: u64 = 28;

pub struct NetworkMTUDiagnostic<S: SystemInterface> {
    pub sys: S,
}

impl<S: SystemInterface> Diagnostic for NetworkMTUDiagnostic<S> {
    fn id(&self) -> &str {
        "network_mtu"
    }
    fn run(&self) -> Result<DiagnosticData, DiagnosticError> {
        let interface = crate::net::get_default_interface()?;
        let optimal = probe_optimal_mtu(&self.sys, &interface, "8.8.8.8")?;
        calculate_mtu_diag(interface, optimal)
    }
}

fn probe_optimal_mtu<S: SystemInterface>(
    sys: &S,
    interface: &str,
    target: &str,
) -> Result<u64, DiagnosticError> {
    let mut low = MIN_MTU;
    let mut high = MAX_MTU;
    let mut optimal: Option<u64> = None;

    while low <= high {
        let mid = low + (high - low) / 2;
        let payload = mid.saturating_sub(ICMP_IP_HEADER_BYTES);
        let payload_str = payload.to_string();
        let result = sys.run_command(
            "ping",
            &[
                "-c",
                "1",
                "-W",
                "1",
                "-I",
                interface,
                "-s",
                &payload_str,
                "-M",
                "do",
                target,
            ],
        );
        if result.is_ok() {
            optimal = Some(mid);
            low = mid.saturating_add(1);
        } else {
            if mid == 0 {
                break;
            }
            high = mid - 1;
        }
    }

    optimal.ok_or_else(|| {
        DiagnosticError::DiagnosticFailed(format!(
            "MTUプローブに失敗しました (via {}): すべてのpingが失敗しました",
            interface
        ))
    })
}

fn calculate_mtu_diag(interface: String, mtu: u64) -> Result<DiagnosticData, DiagnosticError> {
    if mtu < MIN_MTU {
        return Err(DiagnosticError::DiagnosticFailed(format!(
            "MTUの値が異常です: {}",
            mtu
        )));
    }

    let raw = json!({
        "interface": interface,
        "optimal_mtu": mtu
    });

    let readable = format!("推奨MTU (via {}): {}", interface, mtu);

    Ok(DiagnosticData { raw, readable })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    struct MockMtuSystem {
        max_passing_mtu: Option<u64>,
    }

    impl SystemInterface for MockMtuSystem {
        fn read_to_string<P: AsRef<Path>>(&self, _path: P) -> Result<String, DiagnosticError> {
            Err(DiagnosticError::Unknown("unused".into()))
        }

        fn read_dir<P: AsRef<Path>>(&self, _path: P) -> Result<Vec<PathBuf>, DiagnosticError> {
            Err(DiagnosticError::Unknown("unused".into()))
        }

        fn run_command(&self, _cmd: &str, args: &[&str]) -> Result<String, DiagnosticError> {
            let max = self
                .max_passing_mtu
                .ok_or_else(|| DiagnosticError::DiagnosticFailed("offline".into()))?;
            let payload_idx = args
                .iter()
                .position(|&a| a == "-s")
                .and_then(|i| args.get(i + 1))
                .ok_or_else(|| DiagnosticError::Parse("missing -s".into()))?;
            let payload: u64 = payload_idx
                .parse()
                .map_err(|_| DiagnosticError::Parse("bad payload".into()))?;
            if payload + ICMP_IP_HEADER_BYTES <= max {
                Ok("ok".into())
            } else {
                Err(DiagnosticError::DiagnosticFailed("too large".into()))
            }
        }
    }

    #[test]
    fn test_calculate_mtu_diag_normal() {
        let result = calculate_mtu_diag("eth0".to_string(), 1500);
        assert!(result.is_ok());
        let data = result.unwrap();
        assert!(data.readable.contains("1500"));
    }

    #[test]
    fn test_calculate_mtu_diag_low() {
        let result = calculate_mtu_diag("eth0".to_string(), 500);
        assert!(result.is_err());
    }

    #[test]
    fn test_probe_optimal_mtu_all_fail_returns_err() {
        let sys = MockMtuSystem {
            max_passing_mtu: None,
        };
        let result = probe_optimal_mtu(&sys, "eth0", "8.8.8.8");
        assert!(result.is_err());
    }

    #[test]
    fn test_probe_optimal_mtu_thresholds() {
        for expected in [576, 1400, 1492, 1500] {
            let sys = MockMtuSystem {
                max_passing_mtu: Some(expected),
            };
            let result = probe_optimal_mtu(&sys, "eth0", "8.8.8.8").unwrap();
            assert_eq!(result, expected);
        }
    }
}
