//! cw-netup — Cyber-Watchdog network raiser (CLI front-end).
//!
//! Brings up network interfaces, requests DHCP leases and verifies
//! connectivity. All logic lives in the `cw_netup` library so it can be
//! unit tested without a real network.

use std::process::ExitCode;

use cw_netup::args::Args;
use cw_netup::{list_interfaces, run, to_json_list};

const HELP: &str = "cw-netup — Cyber-Watchdog network raiser

Usage: cw-netup [OPTIONS] [IFACE...]

Options:
  -l, --list        list interfaces and exit
  -n, --no-dhcp     raise links only, skip DHCP requests
      --host HOST   connectivity check target (default 8.8.8.8)
      --timeout N   ping timeout in seconds (default 3)
      --json        machine-readable report
  -h, --help        show this help

Exit codes: 0 = online, 1 = offline, 2 = usage error
";

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("cw-netup: {e}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }

    let ifaces = if args.ifaces.is_empty() {
        list_interfaces()
    } else {
        args.ifaces.clone()
    };

    if args.list {
        if args.json {
            println!("{}", to_json_list(&ifaces));
        } else {
            for name in &ifaces {
                println!("{name}");
            }
        }
        return ExitCode::SUCCESS;
    }

    let report = run(&ifaces, &args.host, args.timeout_secs, !args.no_dhcp);
    if args.json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.to_text());
    }
    if report.online {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
