//! Dependency-free command-line parsing for cw-netup.

use crate::DEFAULT_HOST;

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Print the interface list and exit.
    pub list: bool,
    /// Explicit interfaces to raise (empty = autodetect).
    pub ifaces: Vec<String>,
    /// Connectivity check target.
    pub host: String,
    /// Ping timeout in seconds.
    pub timeout_secs: u32,
    /// Skip DHCP requests (raise links only).
    pub no_dhcp: bool,
    /// Emit machine-readable report.
    pub json: bool,
    /// Show help.
    pub help: bool,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            list: false,
            ifaces: Vec::new(),
            host: DEFAULT_HOST.to_string(),
            timeout_secs: 3,
            no_dhcp: false,
            json: false,
            help: false,
        }
    }
}

impl Args {
    /// Parse raw arguments (program name must not be included).
    pub fn parse(raw: &[String]) -> Result<Args, String> {
        let mut a = Args::default();
        let mut i = 0;
        while i < raw.len() {
            let arg = raw[i].as_str();
            i += 1;
            match arg {
                "-h" | "--help" => a.help = true,
                "-l" | "--list" => a.list = true,
                "-n" | "--no-dhcp" => a.no_dhcp = true,
                "--json" => a.json = true,
                "--host" => {
                    if i >= raw.len() {
                        return Err("--host requires a value".to_string());
                    }
                    a.host = raw[i].clone();
                    i += 1;
                }
                "--timeout" => {
                    if i >= raw.len() {
                        return Err("--timeout requires a value".to_string());
                    }
                    let v = raw[i].clone();
                    a.timeout_secs = v.parse().map_err(|_| format!("invalid --timeout: {v}"))?;
                    i += 1;
                }
                s if s.len() > 1 && s.starts_with('-') => {
                    return Err(format!("unknown option: {s}"));
                }
                s => a.ifaces.push(s.to_string()),
            }
        }
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::Args;

    fn parse(items: &[&str]) -> Result<Args, String> {
        let raw: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        Args::parse(&raw)
    }

    #[test]
    fn defaults_apply() {
        let a = parse(&[]).unwrap();
        assert!(!a.list && !a.json && !a.no_dhcp && !a.help);
        assert_eq!(a.host, "8.8.8.8");
        assert_eq!(a.timeout_secs, 3);
        assert!(a.ifaces.is_empty());
    }

    #[test]
    fn parses_full_combo() {
        let a = parse(&[
            "-l",
            "--json",
            "-n",
            "--host",
            "1.1.1.1",
            "--timeout",
            "5",
            "eth0",
        ])
        .unwrap();
        assert!(a.list && a.json && a.no_dhcp);
        assert_eq!(a.host, "1.1.1.1");
        assert_eq!(a.timeout_secs, 5);
        assert_eq!(a.ifaces, vec!["eth0".to_string()]);
    }

    #[test]
    fn accepts_multiple_ifaces() {
        let a = parse(&["eth0", "wlan0"]).unwrap();
        assert_eq!(a.ifaces, vec!["eth0".to_string(), "wlan0".to_string()]);
    }

    #[test]
    fn missing_value_fails() {
        assert!(parse(&["--host"]).is_err());
        assert!(parse(&["--timeout"]).is_err());
    }

    #[test]
    fn invalid_timeout_fails() {
        assert!(parse(&["--timeout", "abc"]).is_err());
    }

    #[test]
    fn unknown_option_fails() {
        assert!(parse(&["--wat"]).is_err());
    }
}
