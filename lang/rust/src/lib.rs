//! Cyber-Watchdog network raiser (cw-netup) — core logic.
//!
//! Brings up network interfaces and verifies connectivity, mirroring the
//! C++ `NetUp` module of the main watchdog binary:
//!
//! 1. enumerate non-loopback interfaces from `/sys/class/net`
//! 2. `ip link set <iface> up` for each of them
//! 3. request a DHCP lease via the first available client
//!    (`dhclient`, then `dhcpcd`)
//! 4. fall back to `networkctl up` / `nmcli networking on`
//! 5. verify reachability with a single ICMP ping

pub mod args;

use std::fs;
use std::io;
use std::process::Command;

/// Default ping target used for the connectivity check.
pub const DEFAULT_HOST: &str = "8.8.8.8";

/// DHCP clients tried in order when requesting a lease.
pub const DHCP_CLIENTS: &[&str] = &["dhclient", "dhcpcd"];

/// Outcome of raising a single interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceResult {
    /// Interface name, e.g. `eth0`.
    pub name: String,
    /// `ip link set <name> up` exited successfully.
    pub raised: bool,
    /// DHCP client that granted a lease, if any.
    pub dhcp: Option<String>,
}

/// Aggregated result of one raise run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Whether the final connectivity check passed.
    pub online: bool,
    /// Host used for the connectivity check.
    pub host: String,
    /// Per-interface outcomes, in processing order.
    pub interfaces: Vec<IfaceResult>,
    /// Whether the last-resort network managers were invoked.
    pub fallback_used: bool,
}

/// Run an external command quietly.
///
/// `Ok(true)` = ran and exited 0, `Ok(false)` = ran but failed,
/// `Err` = the program could not be spawned at all (not installed).
pub fn run_quiet(program: &str, args: &[&str]) -> Result<bool, io::Error> {
    match Command::new(program).args(args).output() {
        Ok(out) => Ok(out.status.success()),
        Err(e) => Err(e),
    }
}

/// Keep names that are not loopback and sort them for determinism.
pub fn filter_lo(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = names.into_iter().filter(|n| n != "lo").collect();
    out.sort();
    out
}

/// Enumerate candidate interfaces from `/sys/class/net`.
///
/// Falls back to `["eth0"]` when the directory is unreadable or empty,
/// matching the C++ `NetUp` behaviour.
pub fn list_interfaces() -> Vec<String> {
    let names = match fs::read_dir("/sys/class/net") {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect::<Vec<String>>(),
        Err(_) => Vec::new(),
    };
    let found = filter_lo(names);
    if found.is_empty() {
        vec!["eth0".to_string()]
    } else {
        found
    }
}

/// Pick the first DHCP client from `DHCP_CLIENTS` that `has` reports
/// as available.
pub fn select_dhcp_client(has: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    DHCP_CLIENTS.iter().copied().find(|c| has(c))
}

/// Raise one interface: `ip link set <name> up`.
pub fn raise_interface(name: &str) -> bool {
    run_quiet("ip", &["link", "set", name, "up"]).unwrap_or(false)
}

/// Request a DHCP lease for `name`.
///
/// Returns the client name on success. A client that exists but fails
/// its one-shot attempt is not retried; a client that is missing is
/// skipped in favour of the next one.
pub fn request_dhcp(name: &str) -> Option<String> {
    for client in DHCP_CLIENTS.iter().copied() {
        match run_quiet(client, &["-1", "-q", name]) {
            Ok(true) => return Some(client.to_string()),
            Ok(false) => return None,
            Err(_) => continue,
        }
    }
    None
}

/// Last-resort network managers, mirroring the C++ fallbacks.
pub fn try_fallbacks() -> bool {
    if run_quiet("networkctl", &["up", "eth0"]).unwrap_or(false) {
        return true;
    }
    run_quiet("nmcli", &["networking", "on"]).unwrap_or(false)
}

/// One-shot ICMP reachability check.
pub fn check_online(host: &str, timeout_secs: u32) -> bool {
    let timeout = timeout_secs.to_string();
    let args: &[&str] = &["-c", "1", "-W", timeout.as_str(), host];
    run_quiet("ping", args).unwrap_or(false)
}

/// Raise the given interfaces and verify connectivity.
pub fn run(ifaces: &[String], host: &str, timeout_secs: u32, use_dhcp: bool) -> Report {
    let mut results: Vec<IfaceResult> = Vec::new();
    for name in ifaces {
        let raised = raise_interface(name);
        let dhcp = if use_dhcp { request_dhcp(name) } else { None };
        results.push(IfaceResult {
            name: name.clone(),
            raised,
            dhcp,
        });
        if check_online(host, timeout_secs) {
            return Report {
                online: true,
                host: host.to_string(),
                interfaces: results,
                fallback_used: false,
            };
        }
    }
    let fallback_used = try_fallbacks();
    let online = check_online(host, timeout_secs);
    Report {
        online,
        host: host.to_string(),
        interfaces: results,
        fallback_used,
    }
}

/// Escape a string for inclusion in a JSON string literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// JSON array of interface names.
pub fn to_json_list(names: &[String]) -> String {
    let items: Vec<String> = names
        .iter()
        .map(|n| format!("\"{}\"", json_escape(n)))
        .collect();
    format!("[{}]", items.join(","))
}

impl Report {
    /// Human-readable summary.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for i in &self.interfaces {
            let dhcp = i.dhcp.as_deref().unwrap_or("-");
            let raised = if i.raised { "y" } else { "n" };
            s.push_str(&format!(
                "  {name}: raised={raised} dhcp={dhcp}\n",
                name = i.name
            ));
        }
        if self.fallback_used {
            s.push_str("  fallback: networkctl/nmcli\n");
        }
        s.push_str(&format!("  host: {host}\n", host = self.host));
        let state = if self.online { "ONLINE" } else { "OFFLINE" };
        s.push_str(&format!("  {state}\n"));
        s
    }

    /// Minimal machine-readable form (no external JSON dependency).
    pub fn to_json(&self) -> String {
        let list: Vec<String> = self.interfaces.iter().map(iface_json).collect();
        let mut s = String::new();
        s.push_str("{\"online\":");
        s.push_str(&self.online.to_string());
        s.push_str(",\"host\":\"");
        s.push_str(&json_escape(&self.host));
        s.push_str("\",\"interfaces\":[");
        s.push_str(&list.join(","));
        s.push_str("],\"fallback\":");
        s.push_str(&self.fallback_used.to_string());
        s.push('}');
        s
    }
}

/// Single interface entry for `Report::to_json`.
fn iface_json(i: &IfaceResult) -> String {
    let dhcp = match &i.dhcp {
        Some(d) => format!("\"{}\"", json_escape(d)),
        None => "null".to_string(),
    };
    format!(
        "{{\"name\":\"{}\",\"raised\":{},\"dhcp\":{}}}",
        json_escape(&i.name),
        i.raised,
        dhcp
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, raised: bool, dhcp: &str) -> IfaceResult {
        IfaceResult {
            name: name.to_string(),
            raised,
            dhcp: if dhcp.is_empty() {
                None
            } else {
                Some(dhcp.to_string())
            },
        }
    }

    #[test]
    fn filter_removes_loopback_and_sorts() {
        let names = vec!["wlan0".to_string(), "lo".to_string(), "eth0".to_string()];
        assert_eq!(filter_lo(names), vec!["eth0", "wlan0"]);
    }

    #[test]
    fn filter_on_empty_is_empty() {
        assert_eq!(filter_lo(Vec::<String>::new()), Vec::<String>::new());
    }

    #[test]
    fn dhcp_prefers_first_available_client() {
        let has = |c: &str| c == "dhclient";
        assert_eq!(select_dhcp_client(&has), Some("dhclient"));
    }

    #[test]
    fn dhcp_falls_back_to_second_client() {
        let has = |c: &str| c == "dhcpcd";
        assert_eq!(select_dhcp_client(&has), Some("dhcpcd"));
    }

    #[test]
    fn dhcp_none_available() {
        let has = |_: &str| false;
        assert_eq!(select_dhcp_client(&has), None);
    }

    #[test]
    fn report_text_shows_state() {
        let r = Report {
            online: true,
            host: "8.8.8.8".to_string(),
            fallback_used: false,
            interfaces: vec![iface("eth0", true, "dhclient")],
        };
        let t = r.to_text();
        assert!(t.contains("eth0: raised=y dhcp=dhclient"));
        assert!(t.contains("host: 8.8.8.8"));
        assert!(t.contains("ONLINE"));
    }

    #[test]
    fn report_text_shows_offline_and_fallback() {
        let r = Report {
            online: false,
            host: "1.1.1.1".to_string(),
            fallback_used: true,
            interfaces: vec![iface("eth0", false, "")],
        };
        let t = r.to_text();
        assert!(t.contains("eth0: raised=n dhcp=-"));
        assert!(t.contains("fallback: networkctl/nmcli"));
        assert!(t.contains("OFFLINE"));
    }

    #[test]
    fn report_json_escapes_names() {
        let r = Report {
            online: false,
            host: "1.1.1.1".to_string(),
            fallback_used: true,
            interfaces: vec![iface("a\"b", false, "")],
        };
        let j = r.to_json();
        assert!(j.contains("\"name\":\"a\\\"b\""));
        assert!(j.contains("\"dhcp\":null"));
        assert!(j.contains("\"fallback\":true"));
        assert!(j.contains("\"online\":false"));
    }

    #[test]
    fn json_escape_handles_controls() {
        assert_eq!(json_escape("a\nb\tc"), "a\\nb\\tc");
        assert_eq!(json_escape("q\\u"), "q\\\\u");
    }

    #[test]
    fn json_list_is_compact() {
        let names = vec!["eth0".to_string(), "wlan0".to_string()];
        assert_eq!(to_json_list(&names), "[\"eth0\",\"wlan0\"]");
    }
}
