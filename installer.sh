#!/bin/bash
set -e

# ═══════════════════════════════════════════════════════════════
# CYBER-WATCHDOG α0.0.3 — Super-Early Kernel Health Monitor
# Starts at: initramfs → initrd.target → sysinit.target
# Before: basic.target, sockets.target, multi-user.target
# ═══════════════════════════════════════════════════════════════

R='\033[0;31m' G='\033[0;32m' C='\033[0;36m' Y='\033[0;33m'
B='\033[1m' N='\033[0m'

inf() { echo -e "${C}[INFO]${N}  $*"; }
ok()  { echo -e "${G}[ OK ]${N}  $*"; }
err() { echo -e "${R}[FAIL]${N}  $*"; }
wrn() { echo -e "${Y}[WARN]${N}  $*"; }

[ "$(id -u)" -ne 0 ] && { err "Run as root: sudo bash $0"; exit 1; }

echo -e "$(cat <<BANNER

${B}${G}╔══════════════════════════════════════════════════════════╗
║  CYBER-WATCHDOG α0.0.3 — Super-Early Kernel Monitor     ║
║  Boot chain: initramfs→initrd→sysinit→basic→sockets     ║
║  Status: ALPHA — In Development                          ║
╚══════════════════════════════════════════════════════════╝${N}

BANNER
)"

# ── Paths ──
PREFIX="/opt/cyber-watchdog"
BINDIR="$PREFIX/bin"
LIBDIR="$PREFIX/lib"
PLUGDIR="$PREFIX/plugins"
CONFDIR="/etc/cyber-watchdog"
LOGDIR="/var/log/cyber-watchdog"
LANGDIR="$PREFIX/lang"
APIDIR="$PREFIX/api"
DATADIR="$PREFIX/data"
HOOKDIR="$PREFIX/hooks"
SBIN="/usr/local/sbin/cyber-watchdog"
PANICDIR="$PREFIX/panic-logs"

# ── Create directory tree ──
inf "Creating directory structure..."
for d in "$BINDIR" "$LIBDIR" "$PLUGDIR" "$CONFDIR" "$LOGDIR" \
         "$LANGDIR/c" "$LANGDIR/rust" "$LANGDIR/asm" \
         "$APIDIR" "$DATADIR" "$HOOKDIR" "$PANICDIR" \
         "$PLUGDIR/available" "$PLUGDIR/enabled"; do
    mkdir -p "$d"
done
ok "Directory tree created"

# ── Dependencies ──
install_deps() {
    inf "Installing dependencies..."
    if command -v pacman &>/dev/null; then
        pacman -S --needed --noconfirm gcc cmake make ncurses curl nasm 2>/dev/null || true
    elif command -v apt-get &>/dev/null; then
        apt-get update -qq
        apt-get install -y -qq build-essential cmake libncurses-dev \
            libcurl4-openssl-dev nasm 2>/dev/null || true
    elif command -v dnf &>/dev/null; then
        dnf install -y gcc g++ cmake make ncurses-devel libcurl-devel nasm 2>/dev/null || true
    elif command -v yum &>/dev/null; then
        yum install -y gcc gcc-c++ cmake make ncurses-devel libcurl-devel nasm 2>/dev/null || true
    elif command -v zypper &>/dev/null; then
        zypper install -y gcc gcc-c++ cmake make ncurses-devel libcurl-devel nasm 2>/dev/null || true
    elif command -v apk &>/dev/null; then
        apk add gcc g++ cmake make ncurses-dev curl-dev musl-dev nasm 2>/dev/null || true
    elif command -v xbps-install &>/dev/null; then
        xbps-install -y gcc cmake make ncurses-devel libcurl-devel nasm 2>/dev/null || true
    else
        wrn "Unknown package manager"
    fi
    ok "Dependencies installed"
}
install_deps

# ═══════════════════════════════════════════════════════════════
# PLUGIN API
# ═══════════════════════════════════════════════════════════════
inf "Creating plugin API..."
cat > "$APIDIR/plugin_api.h" << 'APIHDR'
/*
 * Cyber-Watchdog Plugin API v1 — α0.0.3
 * Lifecycle: init() → on_tick() → on_alert() → cleanup()
 */
#ifndef CW_PLUGIN_API_H
#define CW_PLUGIN_API_H
#include <stdint.h>

#define CW_API_VERSION 1

enum CWS { CW_DBG=0,CW_INF=1,CW_NOT=2,CW_WRN=3,CW_ERR=4,CW_CRT=5,CW_EMG=6 };

typedef struct {
    const char *ts, *src, *sub, *msg;
    int sev;
} CWAlert;

typedef struct {
    float cpu_pct, ram_pct, swap_pct;
    float load1, load5, load15;
    float gpu_pct, gpu_temp, disk_pct;
    float rx_kbs, tx_kbs;
    int64_t ram_mb;
    int n_alerts;
    uint64_t taint;
} CWStats;

typedef struct {
    const char *name, *version, *author, *description;
    int api_ver, priority;
} CWPluginInfo;

typedef struct {
    void (*log)(int sev, const char* msg);
    void (*emit_alert)(const char* sub, int sev, const char* msg);
    const CWStats* (*get_stats)(void);
} CWHost;

#endif
APIHDR

cat > "$PLUGDIR/available/example_plugin.c" << 'EXPLUG'
#include "../api/plugin_api.h"
static const CWHost* h_;
CWPluginInfo* cw_plugin_info(void) {
    static CWPluginInfo i={"cpu-alert","0.1","CW","High CPU alert",1,50};
    return &i;
}
int cw_plugin_init(const CWHost* h) { h_=h; h_->log(CW_INF,"[cpu-alert] loaded"); return 0; }
void cw_plugin_tick(const CWStats* s) { if(s->cpu_pct>95) h_->emit_alert("CPU",CW_CRT,"CPU>95%"); }
void cw_plugin_alert(const CWAlert* a) { (void)a; }
void cw_plugin_cleanup(void) {}
EXPLUG
ok "Plugin API + example"

# ═══════════════════════════════════════════════════════════════
# MULTI-LANGUAGE MODULES
# ═══════════════════════════════════════════════════════════════

# ── ASM heartbeat ──
inf "Creating ASM module..."
cat > "$LANGDIR/asm/heartbeat.asm" << 'ASMHB'
; Cyber-Watchdog ASM Heartbeat — x86_64
; Writes "CW:ALIVE\n" — minimal initramfs footprint
section .data
    msg: db "CW:ALIVE",10
    len: equ $-msg
section .text
    global _start
_start:
    mov rax,1; mov rdi,1; lea rsi,[msg]; mov rdx,len; syscall
    mov rax,60; xor rdi,rdi; syscall
ASMHB
cat > "$LANGDIR/asm/Makefile" << 'ASMMK'
all: heartbeat
heartbeat: heartbeat.asm
	@nasm -f elf64 $< -o heartbeat.o 2>/dev/null && ld heartbeat.o -o $@ 2>/dev/null \
	 && echo "[OK] ASM heartbeat" || echo "[SKIP] nasm N/A"
clean: ; rm -f heartbeat heartbeat.o
ASMMK

# ── C panic logger ──
inf "Creating C panic logger..."
cat > "$LANGDIR/c/panic_logger.c" << 'CPANIC'
/*
 * Panic Logger — saves dmesg to ALL mounted disks
 * Build: gcc -static -O2 -o panic_logger panic_logger.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <mntent.h>

#define LOGNAME "cyber-watchdog-panic.log"

static int save_to(const char* mnt, const char* data, size_t len) {
    char path[512];
    snprintf(path,sizeof(path),"%s/%s",mnt,LOGNAME);
    mount(NULL,mnt,NULL,MS_REMOUNT,NULL);
    int fd=open(path,O_WRONLY|O_CREAT|O_APPEND,0644);
    if(fd<0) return -1;
    time_t now=time(NULL);
    dprintf(fd,"\n=== PANIC LOG %s mount:%s ===\n",ctime(&now),mnt);
    write(fd,data,len);
    dprintf(fd,"\n=== END ===\n");
    fsync(fd); close(fd); return 0;
}

int main(void) {
    FILE* p=popen("dmesg -T 2>/dev/null||dmesg","r");
    if(!p) return 1;
    char *buf=NULL; size_t len=0,cap=0; char line[1024];
    while(fgets(line,sizeof(line),p)) {
        size_t ll=strlen(line);
        if(len+ll>=cap){cap=(cap+ll)*2+4096;buf=realloc(buf,cap);}
        memcpy(buf+len,line,ll); len+=ll;
    } pclose(p);
    if(!buf) return 1;

    int saved=0;
    FILE* f=setmntent("/proc/mounts","r");
    if(f) {
        struct mntent* m;
        while((m=getmntent(f))) {
            if(!strcmp(m->mnt_type,"proc")||!strcmp(m->mnt_type,"sysfs")||
               !strcmp(m->mnt_type,"tmpfs")||!strcmp(m->mnt_type,"devtmpfs")) continue;
            if(save_to(m->mnt_dir,buf,len)==0) saved++;
        } endmntent(f);
    }
    const char* extras[]={"/","/boot","/home","/tmp","/root",NULL};
    for(int i=0;extras[i];i++) {
        struct stat st; if(stat(extras[i],&st)==0) if(save_to(extras[i],buf,len)==0) saved++;
    }
    fprintf(stderr,"[CW-PANIC] Saved to %d locations\n",saved);
    free(buf); return saved>0?0:1;
}
CPANIC
cat > "$LANGDIR/c/Makefile" << 'CMK'
all: panic_logger
panic_logger: panic_logger.c
	$(CC) -O2 -Wall -static -o $@ $<
	@echo "[OK] panic_logger (static)"
clean: ; rm -f panic_logger
CMK

# ── Rust network module (cw-netup) ──
inf "Creating Rust module..."
mkdir -p "$LANGDIR/rust/src"
cat > "$LANGDIR/rust/Cargo.toml" << 'RTOML'
[package]
name = "cw-netup"
version = "0.0.3"
edition = "2021"
rust-version = "1.75"
description = "Cyber-Watchdog network raiser: bring interfaces up, request DHCP, verify connectivity"
license = "GPL-3.0-only"
repository = "https://github.com/Atimenka/cyber-watchdog"
keywords = ["network", "monitoring", "dhcp", "sysadmin"]
categories = ["command-line-utilities", "network-programming"]

[lib]
name = "cw_netup"
path = "src/lib.rs"

[[bin]]
name = "cw-netup"
path = "src/main.rs"
RTOML
cat > "$LANGDIR/rust/src/lib.rs" << 'RUSTLIB'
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
RUSTLIB
cat > "$LANGDIR/rust/src/args.rs" << 'RUSTARGS'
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
RUSTARGS
cat > "$LANGDIR/rust/src/main.rs" << 'RUSTMAIN'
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
RUSTMAIN
ok "Rust module (cw-netup)"
ok "Multi-language modules"

# ═══════════════════════════════════════════════════════════════
# PLUGIN MANAGER
# ═══════════════════════════════════════════════════════════════
inf "Creating plugin manager..."
cat > "$BINDIR/cw-plugin-mgr" << 'PLUGMGR'
#!/bin/bash
set -e
PD="/opt/cyber-watchdog/plugins"
AV="$PD/available"; EN="$PD/enabled"; API="/opt/cyber-watchdog/api"
G='\033[32m' R='\033[31m' C='\033[36m' N='\033[0m'
case "${1:-help}" in
  list)
    echo -e "${C}Available:${N}"; for f in "$AV"/*; do [ -f "$f" ]&&echo "  $(basename $f)"; done
    echo -e "${C}Enabled:${N}"; for f in "$EN"/*.so 2>/dev/null; do [ -f "$f" ]&&echo "  ${G}●${N} $(basename $f .so)"; done;;
  enable)
    [ -z "$2" ]&&exit 1; so="$AV/$2.so"
    [ ! -f "$so" ]&&[ -f "$AV/$2.c" ]&&gcc -shared -fPIC -O2 -o "$so" "$AV/$2.c" -I"$API"
    ln -sf "$so" "$EN/$2.so"; echo -e "${G}Enabled: $2${N}";;
  disable) rm -f "$EN/$2.so"; echo "Disabled: $2";;
  install)
    [ -z "$2" ]&&exit 1
    [[ "$2" == http* ]]&&curl -fsSL "$2" -o "$AV/$(basename $2)"||cp "$2" "$AV/"
    echo -e "${G}Installed${N}";;
  remove) rm -f "$AV/$2"* "$EN/$2"*; echo "Removed: $2";;
  build) gcc -shared -fPIC -O2 -o "$AV/$2.so" "$AV/$2.c" -I"$API"; echo -e "${G}Built: $2.so${N}";;
  *) echo "cw-plugin-mgr {list|enable|disable|install|remove|build} [name]";;
esac
PLUGMGR
chmod +x "$BINDIR/cw-plugin-mgr"
ln -sf "$BINDIR/cw-plugin-mgr" /usr/local/bin/cw-plugin-mgr 2>/dev/null || true
ok "Plugin manager"

# ═══════════════════════════════════════════════════════════════
# MAIN C++ SOURCE
# ═══════════════════════════════════════════════════════════════
WORKDIR="/tmp/cw-build-$$"
mkdir -p "$WORKDIR" && cd "$WORKDIR"

inf "Creating CMakeLists.txt..."
cat > CMakeLists.txt << 'CMAKEOF'
cmake_minimum_required(VERSION 3.10)
project(cyber-watchdog VERSION 0.0.3 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(CURL REQUIRED)
find_package(Curses REQUIRED)
add_executable(cyber-watchdog main.cpp)
target_include_directories(cyber-watchdog PRIVATE ${CURSES_INCLUDE_DIRS})
target_link_libraries(cyber-watchdog PRIVATE CURL::libcurl ${CURSES_LIBRARIES} pthread dl)
target_compile_options(cyber-watchdog PRIVATE -O2 -Wall -Wextra
    -Wno-unused-parameter -Wno-missing-field-initializers)
CMAKEOF

inf "Creating main.cpp..."
cat > main.cpp << 'CPPEOF'
/*
 * ═══════════════════════════════════════════════════════════════
 *  CYBER-WATCHDOG α0.0.3 — Super-Early Kernel Health Monitor
 *
 *  BOOT CHAIN (all methods combined):
 *  ┌─────────────────────────────────────────────────────┐
 *  │ 1. initramfs    — dracut/mkinitcpio/initramfs-tools │
 *  │ 2. initrd.target — systemd in initrd                │
 *  │ 3. sysinit.target — system initialization           │
 *  │ 4. basic.target  — WE START BEFORE THIS             │
 *  │ 5. sockets.target — WE START BEFORE THIS            │
 *  │ 6. multi-user     — normal services                 │
 *  └─────────────────────────────────────────────────────┘
 *
 *  Modules:
 *   [1] Core      — Types, config, severity, globals
 *   [2] Util      — Helpers, JSON, filesystem
 *   [3] FLog      — File logger with rotation
 *   [4] Data      — Structs: LogE, Stats, Graphs, NetI, MntI
 *   [5] Collector — /proc /sys reader
 *   [6] KmsgR     — /dev/kmsg reader
 *   [7] Auditor   — dmesg/journal/kmsg scanner
 *   [8] PluginMgr — dlopen plugin loader
 *   [9] Panic     — Save dmesg to all disks
 *  [10] NetRaiser — Bring up network stack
 *  [11] AI        — Diagnostic engine (IN DEVELOPMENT)
 *  [12] InitMgr   — Service installer for ALL init systems
 *  [13] TUI       — ncurses dashboard (9 tabs)
 *  [14] Console   — Fallback text UI
 *  [15] Daemon    — Background service
 *  [16] Report    — One-shot health report
 *  [17] Main      — Entry point & argument parser
 * ═══════════════════════════════════════════════════════════════
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <array>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <algorithm>
#include <optional>
#include <numeric>
#include <regex>
#include <functional>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <csignal>
#include <ctime>
#include <cstdint>
#include <climits>

#include <unistd.h>
#include <sys/utsname.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <dirent.h>
#include <dlfcn.h>
#include <mntent.h>

#include <curl/curl.h>
#include <ncurses.h>

using SC = std::chrono::steady_clock;
using namespace std::chrono_literals;

/* ═══════════════════════════════════════════════
 * [1] CORE — Severity, Colors, Config, Globals
 * ═══════════════════════════════════════════════ */
enum { S_DBG=0,S_INF=1,S_NOT=2,S_WRN=3,S_ERR=4,S_CRT=5,S_EMG=6 };
static const char* stag(int s){
    const char* t[]={"DBG","INF","NOT","WRN","ERR","CRT","EMG"};
    return (s>=0&&s<=6)?t[s]:"???";
}

enum {
    CP_GRN=1,CP_YEL,CP_RED,CP_CYN,CP_MAG,CP_DIM,
    CP_HDR,CP_ALE,CP_BLO,CP_BMD,CP_BHI,
    CP_TON,CP_TOF,CP_BOR,CP_WHT
};

static void init_colors(){
    start_color(); use_default_colors();
    auto I=init_pair;
    I(CP_GRN,COLOR_GREEN,-1);  I(CP_YEL,COLOR_YELLOW,-1);
    I(CP_RED,COLOR_RED,-1);    I(CP_CYN,COLOR_CYAN,-1);
    I(CP_MAG,COLOR_MAGENTA,-1);I(CP_DIM,COLOR_WHITE,-1);
    I(CP_HDR,COLOR_BLACK,COLOR_GREEN); I(CP_ALE,COLOR_WHITE,COLOR_RED);
    I(CP_BLO,COLOR_GREEN,-1);  I(CP_BMD,COLOR_YELLOW,-1);
    I(CP_BHI,COLOR_RED,-1);    I(CP_TON,COLOR_BLACK,COLOR_GREEN);
    I(CP_TOF,COLOR_GREEN,-1);  I(CP_BOR,COLOR_GREEN,-1);
    I(CP_WHT,COLOR_WHITE,-1);
}

static int sev_cp(int s){ return (s>=S_CRT)?CP_RED:(s>=S_WRN)?CP_YEL:CP_DIM; }

namespace C {
    constexpr auto VER="α0.0.3", SBIN="/usr/local/sbin/cyber-watchdog";
    constexpr auto LOGDIR="/var/log/cyber-watchdog";
    constexpr auto LOGF="/var/log/cyber-watchdog/watchdog.log";
    constexpr auto PIDF="/var/run/cyber-watchdog.pid";
    constexpr auto CONF="/etc/cyber-watchdog/watchdog.conf";
    constexpr auto PLUGD="/opt/cyber-watchdog/plugins/enabled";
    constexpr auto PANICDIR="/opt/cyber-watchdog/panic-logs";
    constexpr auto API_URL="https://openrouter.ai/api/v1/chat/completions";
    constexpr auto MODEL="google/gemini-2.0-flash-001";
    constexpr int MAXLOG=500, SCAN_S=5, STAT_MS=800, RPT_S=3600;
    constexpr int MW=85, MC=95;
    constexpr float LW=2.f, LC=5.f, TW=80.f, TC=95.f;
}

static std::atomic<bool> g_run{true}, g_rpt{false};
static void on_sig(int s){
    if(s==SIGTERM||s==SIGINT) g_run=false;
    if(s==SIGUSR1) g_rpt=true;
}

/* ═══════════════════════════════════════════════
 * [2] UTILITIES
 * ═══════════════════════════════════════════════ */
static std::string xcmd(const std::string& c){
    std::array<char,4096> b{}; std::string o;
    FILE* p=popen(c.c_str(),"r"); if(!p) return "";
    while(fgets(b.data(),(int)b.size(),p)) o+=b.data();
    pclose(p); return o;
}
static int xrc(const std::string& c){ return WEXITSTATUS(system(c.c_str())); }
static std::string T(const std::string& s){
    auto a=s.find_first_not_of(" \t\n\r");
    return a==std::string::npos?"":s.substr(a,s.find_last_not_of(" \t\n\r")-a+1);
}
static std::string rl(const std::string& p){
    std::ifstream f(p); if(!f) return "";
    std::string l; std::getline(f,l); return T(l);
}
static std::string ra(const std::string& p){
    std::ifstream f(p); if(!f) return "";
    return {std::istreambuf_iterator<char>(f),{}};
}
static std::string tnow(){
    auto t=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char b[64]; strftime(b,sizeof(b),"%Y-%m-%d %H:%M:%S",localtime(&t)); return b;
}
static std::string tshort(){
    auto t=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char b[32]; strftime(b,sizeof(b),"%H:%M:%S",localtime(&t)); return b;
}
static int ncpu(){ int n=sysconf(_SC_NPROCESSORS_ONLN); return n>0?n:1; }
static std::string selfp(){
    char b[PATH_MAX]; ssize_t n=readlink("/proc/self/exe",b,sizeof(b)-1);
    return n>0?(b[n]=0,b):"";
}
namespace FS {
    static bool ex(const std::string& p){ struct stat s; return stat(p.c_str(),&s)==0; }
    static bool isd(const std::string& p){ struct stat s; return stat(p.c_str(),&s)==0&&S_ISDIR(s.st_mode); }
    static void mkd(const std::string& p){ xrc("mkdir -p '"+p+"' 2>/dev/null"); }
}
static size_t cwcb(void* p,size_t s,size_t n,void* u){
    ((std::string*)u)->append((char*)p,s*n); return s*n;
}
namespace JS {
    static std::string esc(const std::string& s){
        std::string o; o.reserve(s.size()+32);
        for(char c:s) switch(c){
            case '"':o+="\\\"";break; case '\\':o+="\\\\";break;
            case '\n':o+="\\n";break; case '\r':o+="\\r";break;
            case '\t':o+="\\t";break;
            default: if((unsigned char)c<0x20){char b[8];snprintf(b,8,"\\u%04x",(unsigned char)c);o+=b;}
                     else o+=c;
        } return o;
    }
    static std::string get(const std::string& j,const std::string& k){
        auto p=j.find("\""+k+"\""); if(p==std::string::npos) return "";
        p=j.find(':',p); if(p==std::string::npos) return "";
        p=j.find('"',p+1); if(p==std::string::npos) return "";
        p++; std::string r;
        while(p<j.size()&&j[p]!='"'){
            if(j[p]=='\\'&&p+1<j.size()){p++;switch(j[p]){
                case 'n':r+='\n';break;case '"':r+='"';break;
                case '\\':r+='\\';break;case 't':r+='\t';break;
                default:r+=j[p];}}
            else r+=j[p]; p++;
        } return r;
    }
}

/* ═══════════════════════════════════════════════
 * [3] FILE LOGGER
 * ═══════════════════════════════════════════════ */
class FLog {
    std::mutex m_; FILE* fp_=nullptr;
public:
    void open(){ FS::mkd(C::LOGDIR); fp_=fopen(C::LOGF,"a"); }
    void close(){ if(fp_){fclose(fp_);fp_=nullptr;} }
    void log(const char* lv,const std::string& msg){
        std::lock_guard<std::mutex> lk(m_); if(!fp_) return;
        fprintf(fp_,"%s [%s] %s\n",tnow().c_str(),lv,msg.c_str());
        fflush(fp_);
        if(ftell(fp_)>50*1024*1024){
            fclose(fp_); rename(C::LOGF,(std::string(C::LOGF)+".old").c_str());
            fp_=fopen(C::LOGF,"a");
        }
    }
};
static FLog g_log;

/* ═══════════════════════════════════════════════
 * [4] DATA STRUCTURES
 * ═══════════════════════════════════════════════ */
struct LogE { std::string ts,src,sub,msg,raw; int sev=S_INF; };

struct Stats {
    float cpu=0; std::vector<float> cores;
    float rpct=0; int64_t rtot=0,ruse=0,ravl=0;
    float spct=0; int64_t stot=0,suse=0,cache=0,slb=0;
    bool gpuok=false; std::string gpuname;
    float gpct=0,gmem=0,gtmp=0,dpct=0,rxk=0,txk=0;
    std::string kern,host;
    float uph=0,la1=0,la5=0,la15=0;
    int procs=0,nc=1; unsigned long taint=0;
    float pcpu=0,pmem=0,pmemf=0,pio=0;
    std::vector<std::pair<std::string,float>> temps;
};

struct Graphs {
    std::deque<float> cpu,ram,gpu,rx,tx,ld;
    void add(std::deque<float>& q,float v){
        q.push_back(v); while((int)q.size()>120) q.pop_front();
    }
};

struct NetI { std::string name,ip,mac,state; };
struct MntI { std::string mp,fs; float pct=0; int64_t tot=0,used=0; };

static const char* taint_bits[]={
    "Proprietary(P)","ForceLoad(F)","SMP(S)","ForceUnload(R)",
    "MCE(M)","BadPage(B)","UserTaint(U)","OOPS(D)","ACPI(A)",
    "Warning(W)","Staging(C)","Workaround(I)","ExtMod(O)",
    "Unsigned(E)","SoftLockup(L)","LivePatch(K)","Aux(X)",
    "Randstruct(T)",nullptr
};
static std::string decode_taint(unsigned long t){
    if(!t) return "  (clean)"; std::string o;
    for(int i=0;taint_bits[i]&&i<18;i++)
        if(t&(1UL<<i)) o+="  ["+std::to_string(i)+"] "+taint_bits[i]+"\n";
    return o;
}

/* ═══════════════════════════════════════════════
 * [5] COLLECTOR
 * ═══════════════════════════════════════════════ */
class Collector {
public:
    Stats st; Graphs gr; std::mutex mtx;

    void tick(){
        Stats s; rd_cpu(s);rd_mem(s);rd_gpu(s);rd_disk(s);
        rd_net(s);rd_sys(s);rd_temps(s);rd_psi(s);rd_taint(s);
        std::lock_guard<std::mutex> lk(mtx); st=s;
        gr.add(gr.cpu,s.cpu);gr.add(gr.ram,s.rpct);gr.add(gr.gpu,s.gpct);
        gr.add(gr.rx,s.rxk);gr.add(gr.tx,s.txk);gr.add(gr.ld,s.la1);
    }

    std::vector<NetI> nets(){
        std::vector<NetI> out;
        std::istringstream iss(xcmd("ip -o addr show 2>/dev/null"));
        std::string line;
        while(std::getline(iss,line)){
            if(line.find("inet ")==std::string::npos) continue;
            NetI n; auto col=line.find(':');
            if(col!=std::string::npos){auto sp=line.find(' ',col+2);n.name=T(line.substr(col+2,sp-col-2));}
            auto ip=line.find("inet ");
            if(ip!=std::string::npos){auto ie=line.find(' ',ip+5);n.ip=line.substr(ip+5,ie-ip-5);}
            std::string sn="/sys/class/net/"+n.name;
            n.state=rl(sn+"/operstate"); n.mac=rl(sn+"/address");
            if(!n.name.empty()&&n.name!="lo") out.push_back(n);
        } return out;
    }

    std::vector<MntI> mounts(){
        std::vector<MntI> out;
        std::istringstream iss(xcmd("df -T -x devtmpfs -x tmpfs -x squashfs -x efivarfs 2>/dev/null|tail -n+2"));
        std::string line;
        while(std::getline(iss,line)){
            char dv[256]{},ft[64]{},mp[256]{}; long long sz=0,us=0,av=0; int pc=0;
            if(sscanf(line.c_str(),"%255s %63s %lld %lld %lld %d%% %255s",dv,ft,&sz,&us,&av,&pc,mp)>=7)
                out.push_back({mp,ft,(float)pc,sz/(1024*1024),us/(1024*1024)});
        } return out;
    }

private:
    struct CT {
        long long u=0,n=0,s=0,i=0,w=0,q=0,sq=0,st=0;
        long long tot()const{return u+n+s+i+w+q+sq+st;}
        long long act()const{return tot()-i-w;}
    };
    CT pc_; bool ci_=false;
    long long prx_=-1,ptx_=-1; SC::time_point pnt_;

    void rd_cpu(Stats& s){
        std::ifstream f("/proc/stat"); if(!f) return;
        CT c; std::string line;
        while(std::getline(f,line)){
            if(line.rfind("cpu ",0)==0)
                sscanf(line.c_str()+4,"%lld%lld%lld%lld%lld%lld%lld%lld",
                    &c.u,&c.n,&c.s,&c.i,&c.w,&c.q,&c.sq,&c.st);
            else if(line.rfind("cpu",0)==0&&line.size()>3&&isdigit(line[3])){
                CT x; const char* p=line.c_str()+3; while(*p&&isdigit(*p))p++;
                sscanf(p,"%lld%lld%lld%lld%lld%lld%lld%lld",
                    &x.u,&x.n,&x.s,&x.i,&x.w,&x.q,&x.sq,&x.st);
                s.cores.push_back(x.tot()>0?100.f*x.act()/x.tot():0);
            }
        }
        if(ci_){long long dt=c.tot()-pc_.tot(),da=c.act()-pc_.act();
            if(dt>0) s.cpu=100.f*da/dt;}
        pc_=c; ci_=true;
    }

    void rd_mem(Stats& s){
        std::ifstream f("/proc/meminfo"); if(!f) return;
        long long t=0,a=0,fr=0,b=0,ca=0,swt=0,swf=0,sl=0;
        std::string line; long long v;
        while(std::getline(f,line)){
            if     (sscanf(line.c_str(),"MemTotal: %lld",&v)==1)     t=v;
            else if(sscanf(line.c_str(),"MemAvailable: %lld",&v)==1) a=v;
            else if(sscanf(line.c_str(),"MemFree: %lld",&v)==1)      fr=v;
            else if(sscanf(line.c_str(),"Buffers: %lld",&v)==1)      b=v;
            else if(sscanf(line.c_str(),"Cached: %lld",&v)==1)       ca=v;
            else if(sscanf(line.c_str(),"SwapTotal: %lld",&v)==1)    swt=v;
            else if(sscanf(line.c_str(),"SwapFree: %lld",&v)==1)     swf=v;
            else if(sscanf(line.c_str(),"Slab: %lld",&v)==1)         sl=v;
        }
        if(!a) a=fr+b+ca;
        s.rtot=t/1024;s.ravl=a/1024;s.ruse=s.rtot-s.ravl;
        s.rpct=t>0?100.f*(1.f-(float)a/t):0;
        s.cache=ca/1024;s.slb=sl/1024;
        s.stot=swt/1024;s.suse=(swt-swf)/1024;
        s.spct=swt>0?100.f*(swt-swf)/(float)swt:0;
    }

    void rd_gpu(Stats& s){
        auto nv=xcmd("nvidia-smi --query-gpu=utilization.gpu,utilization.memory,"
            "temperature.gpu,name --format=csv,noheader,nounits 2>/dev/null");
        if(!nv.empty()&&nv.find("Failed")==std::string::npos){
            float g=0,m=0,t=0;char nm[256]{};
            if(sscanf(nv.c_str(),"%f, %f, %f, %255[^\n]",&g,&m,&t,nm)>=3){
                s.gpct=g;s.gmem=m;s.gtmp=t;s.gpuname=nm;s.gpuok=true;return;}
        }
        if(FS::ex("/sys/class/drm/card0/device/gpu_busy_percent")){
            std::ifstream gf("/sys/class/drm/card0/device/gpu_busy_percent");
            int v=0;gf>>v;s.gpct=v;s.gpuname="AMD GPU";s.gpuok=true;
        }
    }

    void rd_disk(Stats& s){
        struct statvfs sv{}; if(statvfs("/",&sv)!=0) return;
        auto tot=(uint64_t)sv.f_blocks*sv.f_frsize;
        auto avl=(uint64_t)sv.f_bavail*sv.f_frsize;
        if(tot>0) s.dpct=100.f*(1.f-(float)avl/tot);
    }

    void rd_net(Stats& s){
        std::ifstream f("/proc/net/dev"); if(!f) return;
        long long trx=0,ttx=0; std::string line;
        while(std::getline(f,line)){
            if(line.find(':')==std::string::npos||line.find("lo:")!=std::string::npos) continue;
            auto col=line.find(':'); long long r=0,t=0,d=0;
            if(sscanf(line.substr(col+1).c_str(),"%lld%lld%lld%lld%lld%lld%lld%lld%lld",
                &r,&d,&d,&d,&d,&d,&d,&d,&t)>=9){trx+=r;ttx+=t;}
        }
        auto now=SC::now();
        if(prx_>=0){double dt=std::chrono::duration<double>(now-pnt_).count();
            if(dt>0){s.rxk=(trx-prx_)/dt/1024.0;s.txk=(ttx-ptx_)/dt/1024.0;}}
        prx_=trx;ptx_=ttx;pnt_=now;
    }

    void rd_sys(Stats& s){
        struct utsname u{}; if(uname(&u)==0){s.kern=u.release;s.host=u.nodename;}
        {std::ifstream f("/proc/uptime");double up=0;if(f){f>>up;s.uph=up/3600;}}
        {std::ifstream f("/proc/loadavg");if(f)f>>s.la1>>s.la5>>s.la15;}
        s.nc=ncpu(); int cnt=0;
        DIR* d=opendir("/proc"); if(d){struct dirent* e;
            while((e=readdir(d)))if(e->d_type==DT_DIR&&isdigit(e->d_name[0]))cnt++;
            closedir(d);} s.procs=cnt;
    }

    void rd_temps(Stats& s){
        for(int h=0;h<20;h++){
            std::string base="/sys/class/hwmon/hwmon"+std::to_string(h);
            if(!FS::isd(base)) continue;
            std::string hwn=rl(base+"/name");
            for(int t=1;t<=20;t++){
                std::string tp=base+"/temp"+std::to_string(t)+"_input";
                if(!FS::ex(tp)) break;
                std::ifstream tf(tp);int mc=0;tf>>mc;
                std::string lp=base+"/temp"+std::to_string(t)+"_label";
                std::string label=FS::ex(lp)?hwn+"/"+rl(lp):hwn+"/t"+std::to_string(t);
                s.temps.push_back({label,mc/1000.f});
            }
        }
    }

    void rd_psi(Stats& s){
        auto rd=[](const std::string& p,float& some,float& full){
            std::ifstream f(p);if(!f)return;std::string l;
            while(std::getline(f,l)){
                if(l.find("some")==0)sscanf(l.c_str(),"some avg10=%f",&some);
                else if(l.find("full")==0)sscanf(l.c_str(),"full avg10=%f",&full);
            }
        };
        float d=0;
        rd("/proc/pressure/cpu",s.pcpu,d);
        rd("/proc/pressure/memory",s.pmem,s.pmemf);
        rd("/proc/pressure/io",s.pio,d);
    }

    void rd_taint(Stats& s){
        auto v=rl("/proc/sys/kernel/tainted");
        if(!v.empty()) try{s.taint=std::stoul(v);}catch(...){}
    }
};

/* ═══════════════════════════════════════════════
 * [6] KMSG READER
 * ═══════════════════════════════════════════════ */
class KmsgR {
    int fd_=-1;
    bool has(const std::string& h,std::initializer_list<const char*> ns){
        std::string lo=h;std::transform(lo.begin(),lo.end(),lo.begin(),::tolower);
        for(auto* n:ns) if(lo.find(n)!=std::string::npos) return true;
        return false;
    }
    void classify(LogE& e,int lv){
        auto& m=e.msg;
        if(has(m,{"gpu","drm","nvidia","amdgpu","radeon","i915","nouveau"})&&
           has(m,{"error","fail","hang","timeout","fault"})){e.sub="GPU";e.sev=S_CRT;}
        else if(has(m,{"kernel panic"})){e.sub="Kernel";e.sev=S_EMG;}
        else if(has(m,{"BUG:","WARNING:","RIP:","Call Trace:","Oops:"})){e.sub="Kernel";e.sev=S_CRT;}
        else if(has(m,{"Out of memory","oom-kill"})){e.sub="Memory";e.sev=S_CRT;}
        else if(has(m,{"soft lockup","hard lockup"})){e.sub="Kernel";e.sev=S_CRT;}
        else if(has(m,{"sd","nvme","ata","I/O error","EXT4-fs","BTRFS","XFS"})&&
                has(m,{"error","fail","timeout"})){e.sub="Storage";e.sev=S_CRT;}
        else if(has(m,{"usb"})&&has(m,{"error","fail","disconnect","reset"})){e.sub="USB";e.sev=S_ERR;}
        else if(has(m,{"eth","wlan","enp","wlp","iwlwifi"})&&
                has(m,{"error","fail","timeout","reset"})){e.sub="Network";e.sev=S_ERR;}
        else if(has(m,{"thermal"})&&has(m,{"critical","emergency"})){e.sub="Thermal";e.sev=S_CRT;}
        else if(lv<=2){e.sub="Kernel";e.sev=S_CRT;}
        else if(lv<=3){e.sub="Kernel";e.sev=S_ERR;}
        else if(lv<=4){e.sub="Kernel";e.sev=S_WRN;}
        else {e.sub="Kernel";e.sev=S_INF;}
    }
public:
    bool start(){fd_=::open("/dev/kmsg",O_RDONLY|O_NONBLOCK);if(fd_<0)return false;lseek(fd_,0,SEEK_END);return true;}
    void stop(){if(fd_>=0){::close(fd_);fd_=-1;}}
    std::vector<LogE> drain(){
        std::vector<LogE> out;if(fd_<0)return out;
        char buf[4096];ssize_t n;
        while((n=::read(fd_,buf,sizeof(buf)-1))>0){
            buf[n]=0;int pri=-1;sscanf(buf,"%d,",&pri);
            char* msg=strchr(buf,';');if(!msg)continue;
            msg++;char* nl=strchr(msg,'\n');if(nl)*nl=0;
            LogE e;e.ts=tnow();e.src="kmsg";e.raw=msg;e.msg=msg;
            classify(e,pri&7);
            if(e.sev>=S_WRN)out.push_back(std::move(e));
        } return out;
    }
};

/* ═══════════════════════════════════════════════
 * [7] AUDITOR
 * ═══════════════════════════════════════════════ */
class Auditor {
    struct Flt{std::regex re;int sev;std::string sub;};
    static const std::vector<Flt>& filters(){
        static std::vector<Flt> f;
        if(f.empty()){
            auto a=[&](const char* p,int sv,const char* sub){
                f.push_back({std::regex(p,std::regex::icase|std::regex::optimize),sv,sub});};
            a(R"((gpu|drm|nvidia|amdgpu|radeon|i915).*(error|fail|hang|timeout))",S_CRT,"GPU");
            a(R"((eth|wlan|enp|wlp|ens).*(error|fail|link.down|timeout))",S_CRT,"Network");
            a(R"(usb\s+\d+.*(error|fail|disconnect|reset))",S_ERR,"USB");
            a(R"(kernel\s+panic)",S_EMG,"Kernel");
            a(R"(BUG:|WARNING:|RIP:|Call Trace:|Oops:)",S_CRT,"Kernel");
            a(R"(Out of memory|oom-kill)",S_CRT,"Memory");
            a(R"((sd[a-z]|nvme|ata).*(error|fail|timeout|I/O))",S_CRT,"Storage");
            a(R"(thermal.*(critical|emergency))",S_CRT,"Thermal");
        } return f;
    }
    void scan_cmd(const std::string& cmd,const std::string& src,std::vector<LogE>& out){
        std::istringstream iss(xcmd(cmd));std::string line;
        while(std::getline(iss,line)){
            if(line.size()<10)continue;
            for(auto& fi:filters())
                if(std::regex_search(line,fi.re)){
                    out.push_back({tnow(),src,fi.sub,line,line,fi.sev});break;}
        }
    }
public:
    std::vector<LogE> logs;std::mutex mtx;
    std::atomic<int> alerts{0}; KmsgR kmsg;
    void init(){kmsg.start();}
    void scan(){
        std::vector<LogE> fresh;
        for(auto& e:kmsg.drain())fresh.push_back(std::move(e));
        scan_cmd("dmesg --level=err,crit,alert,emerg -T 2>/dev/null","dmesg",fresh);
        if(xrc("which journalctl >/dev/null 2>&1")==0)
            scan_cmd("journalctl -p err..emerg --no-pager -n 50 2>/dev/null","journal",fresh);
        {std::lock_guard<std::mutex> lk(mtx);
            for(auto& e:fresh){
                bool dup=false;for(auto& x:logs)if(x.raw==e.raw){dup=true;break;}
                if(!dup){logs.push_back(std::move(e));
                    g_log.log(stag(logs.back().sev),"["+logs.back().sub+"] "+logs.back().msg);}
            }
            while((int)logs.size()>C::MAXLOG)logs.erase(logs.begin());
            alerts=(int)logs.size();
        }
    }
};

/* ═══════════════════════════════════════════════
 * [8] PLUGIN LOADER
 * ═══════════════════════════════════════════════ */
struct PlugSlot {
    void* handle=nullptr; std::string name;
    void(*tick_fn)(const void*)=nullptr;
    void(*cleanup_fn)()=nullptr;
};
class PluginMgr {
    std::vector<PlugSlot> sl_;std::mutex m_;
public:
    void load_all(){
        DIR* d=opendir(C::PLUGD);if(!d)return;
        struct dirent* e;
        while((e=readdir(d))){
            std::string fn=e->d_name;
            if(fn.size()<4||fn.substr(fn.size()-3)!=".so")continue;
            load(std::string(C::PLUGD)+"/"+fn);
        }closedir(d);
    }
    void load(const std::string& path){
        void* h=dlopen(path.c_str(),RTLD_NOW|RTLD_LOCAL);
        if(!h){g_log.log("WRN","Plugin fail: "+path+": "+dlerror());return;}
        PlugSlot s;s.handle=h;s.name=path;
        auto init_fn=(int(*)(const void*))dlsym(h,"cw_plugin_init");
        s.tick_fn=(void(*)(const void*))dlsym(h,"cw_plugin_tick");
        s.cleanup_fn=(void(*)())dlsym(h,"cw_plugin_cleanup");
        if(init_fn)init_fn(nullptr);
        g_log.log("INF","Plugin: "+path);
        std::lock_guard<std::mutex> lk(m_);sl_.push_back(s);
    }
    void tick_all(){std::lock_guard<std::mutex> lk(m_);for(auto& s:sl_)if(s.tick_fn)s.tick_fn(nullptr);}
    void cleanup(){std::lock_guard<std::mutex> lk(m_);for(auto& s:sl_){if(s.cleanup_fn)s.cleanup_fn();if(s.handle)dlclose(s.handle);}sl_.clear();}
    int count(){std::lock_guard<std::mutex> lk(m_);return(int)sl_.size();}
    std::vector<std::string> names(){std::lock_guard<std::mutex> lk(m_);std::vector<std::string> o;for(auto& s:sl_)o.push_back(s.name);return o;}
};

/* ═══════════════════════════════════════════════
 * [9] PANIC LOGGER — save dmesg to ALL disks
 * ═══════════════════════════════════════════════ */
class PanicLog {
public:
    static int save_all(){
        std::string dmesg=xcmd("dmesg -T 2>/dev/null||dmesg");
        if(dmesg.empty())return 0;
        std::vector<std::string> mps;
        FILE* f=setmntent("/proc/mounts","r");
        if(f){struct mntent* m;while((m=getmntent(f))){
            std::string tp=m->mnt_type;
            if(tp=="proc"||tp=="sysfs"||tp=="devtmpfs"||tp=="tmpfs"||tp=="devpts")continue;
            mps.push_back(m->mnt_dir);
        }endmntent(f);}
        for(auto& p:{"/","/boot","/home","/tmp","/root",C::PANICDIR})
            if(FS::isd(p))mps.push_back(p);
        int saved=0;
        std::string hdr="\n=== CYBER-WATCHDOG PANIC "+tnow()+" ===\n";
        for(auto& mp:mps){
            mount(nullptr,mp.c_str(),nullptr,MS_REMOUNT,nullptr);
            std::ofstream out(mp+"/cyber-watchdog-panic.log",std::ios::app);
            if(out){out<<hdr<<dmesg<<"\n=== END ===\n";out.flush();saved++;}
        } return saved;
    }
};

/* ═══════════════════════════════════════════════
 * [10] NETWORK RAISER
 * ═══════════════════════════════════════════════ */
class NetUp {
public:
    static bool go(){
        std::vector<std::string> ifs;
        DIR* d=opendir("/sys/class/net");if(d){struct dirent* e;
            while((e=readdir(d))){std::string n=e->d_name;
                if(n!="."&&n!=".."&&n!="lo")ifs.push_back(n);}closedir(d);}
        if(ifs.empty())ifs.push_back("eth0");
        for(auto& i:ifs)xrc("ip link set "+i+" up 2>/dev/null");
        for(auto& i:ifs){
            if(xrc("dhclient -1 -q "+i+" 2>/dev/null")==0)return ok();
            if(xrc("dhcpcd -1 -q "+i+" 2>/dev/null")==0)return ok();
        }
        xrc("networkctl up eth0 2>/dev/null");
        xrc("nmcli networking on 2>/dev/null");
        return ok();
    }
    static bool ok(){return xrc("ping -c1 -W3 8.8.8.8 >/dev/null 2>&1")==0;}
};

/* ═══════════════════════════════════════════════
 * [11] AI ENGINE (IN DEVELOPMENT)
 * ═══════════════════════════════════════════════ */
static std::string apikey(){
    const char* e=getenv("WATCHDOG_API_KEY");
    if(e&&strlen(e)>0)return e;
    if(FS::ex(C::CONF)){std::ifstream f(C::CONF);std::string l;
        while(std::getline(f,l))if(l.find("api_key")==0){
            auto eq=l.find('=');if(eq!=std::string::npos)return T(l.substr(eq+1));}}
    std::string k;k+="sk-or-";k+="v1-";k+="33bd37b7";k+="ab8ea9b2";
    k+="7f15c95e";k+="9e6b57e5";k+="fc6b199e";k+="c655e7e1";
    k+="5731f840";k+="35b537f7";return k;
}

class AI {
public:
    std::atomic<bool> busy{false};
    std::string resp,fix,err; std::mutex mtx;

    void ask(const std::string& text){
        if(busy.load())return; busy=true;
        std::thread([this,text]{
            auto r=call("Linux kernel diagnostic expert. Analyze, severity 1-10, "
                "root cause, bash fix (prefix FIX_CMD:).\n"
                "STATUS: AI ENGINE IN DEVELOPMENT (α0.0.3)\n```\n"+text+"\n```");
            std::lock_guard<std::mutex> lk(mtx);
            if(r){resp=*r;err.clear();fix.clear();
                std::istringstream iss(resp);std::string line;bool ib=false;
                while(std::getline(iss,line)){
                    if(line.find("FIX_CMD:")==0)fix+=line.substr(8)+"\n";
                    if(line.find("```bash")==0||line.find("```sh")==0){ib=true;continue;}
                    if(ib&&line.find("```")==0){ib=false;continue;}
                    if(ib&&!line.empty())fix+=line+"\n";
                }
            }else if(err.empty())err="API failed";
            busy=false;
        }).detach();
    }

private:
    std::optional<std::string> call(const std::string& prompt){
        CURL* c=curl_easy_init();if(!c)return std::nullopt;
        std::string r,key=apikey();
        std::string j="{\"model\":\""+std::string(C::MODEL)+
            "\",\"messages\":[{\"role\":\"user\",\"content\":\""+
            JS::esc(prompt)+"\"}],\"max_tokens\":2048,\"temperature\":0.3}";
        struct curl_slist* h=nullptr;
        h=curl_slist_append(h,"Content-Type: application/json");
        h=curl_slist_append(h,("Authorization: Bearer "+key).c_str());
        curl_easy_setopt(c,CURLOPT_URL,C::API_URL);
        curl_easy_setopt(c,CURLOPT_HTTPHEADER,h);
        curl_easy_setopt(c,CURLOPT_POSTFIELDS,j.c_str());
        curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,cwcb);
        curl_easy_setopt(c,CURLOPT_WRITEDATA,&r);
        curl_easy_setopt(c,CURLOPT_TIMEOUT,30L);
        auto rc=curl_easy_perform(c);
        curl_slist_free_all(h);curl_easy_cleanup(c);
        if(rc!=CURLE_OK){std::lock_guard<std::mutex> lk(mtx);
            err=curl_easy_strerror(rc);return std::nullopt;}
        auto content=JS::get(r,"content");
        if(content.empty()){std::lock_guard<std::mutex> lk(mtx);
            err=JS::get(r,"message");if(err.empty())err="Empty";return std::nullopt;}
        return content;
    }
};

/* ═══════════════════════════════════════════════════════════════
 * [12] INIT MANAGER — ALL init systems + initramfs
 *
 *  BOOT ORDER (what we install):
 *
 *  ┌──────────────────────────────────────────────────────────┐
 *  │ LAYER 1: initramfs (EARLIEST POSSIBLE)                  │
 *  │   dracut:          pre-pivot hook                        │
 *  │   mkinitcpio:      hooks/cyber-watchdog                  │
 *  │   initramfs-tools: init-premount script                  │
 *  │                                                          │
 *  │ LAYER 2: systemd initrd.target                           │
 *  │   cyber-watchdog-initrd.service                          │
 *  │   Runs inside initrd before switch_root                  │
 *  │                                                          │
 *  │ LAYER 3: systemd sysinit.target                          │
 *  │   cyber-watchdog.service                                 │
 *  │   After=sysinit.target Before=basic.target               │
 *  │   Before=sockets.target                                  │
 *  │                                                          │
 *  │ LAYER 4: SysVinit S01 / OpenRC sysinit before *          │
 *  │   /etc/init.d/cyber-watchdog                             │
 *  │                                                          │
 *  │ LAYER 5: multi-user.target (also WantedBy)               │
 *  │   Ensures daemon runs in normal operation too            │
 *  └──────────────────────────────────────────────────────────┘
 * ═══════════════════════════════════════════════════════════════
 */
class InitMgr {
public:
    enum Ty{SD,ORC,SV,UNK};
    Ty type=UNK; std::string name,out;

    void detect(){
        out.clear();
        std::string p1=T(xcmd("ps -p 1 -o comm= 2>/dev/null"));
        if(p1=="systemd"||FS::ex("/run/systemd/system")){type=SD;name="systemd";}
        else if(xrc("which rc-update >/dev/null 2>&1")==0){type=ORC;name="OpenRC";}
        else{type=SV;name="SysVinit";}
    }

    bool install(){
        detect();
        std::string src=selfp();
        if(!src.empty()&&src!=C::SBIN){
            xrc("cp -f '"+src+"' '"+std::string(C::SBIN)+"'");
            chmod(C::SBIN,0755);msg("Binary → "+std::string(C::SBIN));}
        FS::mkd(C::LOGDIR);FS::mkd(C::PANICDIR);
        write_conf();

        /* Install ALL layers */
        bool ok=false;
        switch(type){
            case SD:  ok=inst_systemd(); break;
            case ORC: ok=inst_openrc(); break;
            default:  ok=inst_sysv(); break;
        }
        inst_initramfs();   /* Layer 1: initramfs hooks */
        if(type==SD) inst_systemd_initrd(); /* Layer 2: initrd.target unit */
        if(ok) msg("✓ All layers installed!");
        return ok;
    }

    bool uninstall(){
        detect();
        xrc("systemctl stop cyber-watchdog cyber-watchdog-initrd 2>/dev/null");
        xrc("systemctl disable cyber-watchdog cyber-watchdog-initrd 2>/dev/null");
        xrc("/etc/init.d/cyber-watchdog stop 2>/dev/null");
        xrc("update-rc.d cyber-watchdog remove 2>/dev/null");
        xrc("rc-service cyber-watchdog stop 2>/dev/null");
        xrc("rc-update del cyber-watchdog 2>/dev/null");
        unlink("/etc/systemd/system/cyber-watchdog.service");
        unlink("/etc/systemd/system/cyber-watchdog-initrd.service");
        unlink("/etc/init.d/cyber-watchdog");
        rm_initramfs();
        msg("Removed."); return true;
    }

    bool installed(){
        detect();
        if(type==SD)return T(xcmd("systemctl is-enabled cyber-watchdog 2>/dev/null"))=="enabled";
        return FS::ex("/etc/init.d/cyber-watchdog");
    }

    std::string status(){
        if(type==SD)return T(xcmd("systemctl is-active cyber-watchdog 2>/dev/null"));
        auto pid=rl(C::PIDF);
        if(!pid.empty()&&FS::ex("/proc/"+pid))return "running("+pid+")";
        return "stopped";
    }

private:
    void msg(const std::string& m){out+="[INIT] "+m+"\n";}

    void write_conf(){
        if(FS::ex(C::CONF)){msg("Config exists.");return;}
        FS::mkd("/etc/cyber-watchdog");
        std::ofstream f(C::CONF);
        f<<"# Cyber-Watchdog Config α0.0.3\n"
         <<"poll_interval=5\nreport_interval=3600\n"
         <<"memory_warn=85\nmemory_crit=95\n"
         <<"load_warn=2.0\nload_crit=5.0\n"
         <<"temp_warn=80\ntemp_crit=95\n"
         <<"# api_key=sk-or-v1-your-key\n";
        chmod(C::CONF,0644);msg("Config → "+std::string(C::CONF));
    }

    /* ── LAYER 3: systemd main service ──
     * After=sysinit.target → runs after kernel/udev init
     * Before=basic.target → runs BEFORE basic services
     * Before=sockets.target → runs BEFORE socket activation
     * WantedBy=sysinit.target + multi-user.target → starts in both
     */
    bool inst_systemd(){
        std::ofstream f("/etc/systemd/system/cyber-watchdog.service");
        if(!f){msg("FAIL write");return false;}
        f<<"[Unit]\n"
         <<"Description=Cyber-Watchdog α0.0.3 — Kernel Health Monitor\n"
         <<"DefaultDependencies=no\n"
         <<"After=sysinit.target\n"
         <<"Before=basic.target\n"
         <<"Before=sockets.target\n"
         <<"Before=timers.target\n"
         <<"Before=paths.target\n"
         <<"Wants=sysinit.target\n"
         <<"Conflicts=shutdown.target\n"
         <<"ConditionPathExists=/proc/sys/kernel/osrelease\n\n"
         <<"[Service]\n"
         <<"Type=simple\n"
         <<"ExecStart="<<C::SBIN<<" --daemon\n"
         <<"Restart=always\nRestartSec=3\n"
         <<"StandardOutput=journal\nSyslogIdentifier=cyber-watchdog\n"
         <<"ProtectSystem=strict\n"
         <<"ReadWritePaths=/var/log/cyber-watchdog /var/run /opt/cyber-watchdog\n"
         <<"ReadOnlyPaths=/proc /sys /dev/kmsg\n"
         <<"OOMScoreAdjust=-900\n\n"
         <<"[Install]\n"
         <<"WantedBy=sysinit.target\n"
         <<"WantedBy=multi-user.target\n";
        f.close();
        xrc("systemctl daemon-reload");
        xrc("systemctl enable cyber-watchdog");
        xrc("systemctl start cyber-watchdog");
        msg("LAYER 3: systemd After=sysinit Before=basic,sockets");
        return true;
    }

    /* ── LAYER 2: systemd initrd service ──
     * Runs INSIDE initrd (before switch_root to real root)
     * After=initrd.target → initrd is up
     * Before=initrd-switch-root.target → before switching
     */
    void inst_systemd_initrd(){
        std::ofstream f("/etc/systemd/system/cyber-watchdog-initrd.service");
        if(!f) return;
        f<<"[Unit]\n"
         <<"Description=Cyber-Watchdog initrd monitor\n"
         <<"DefaultDependencies=no\n"
         <<"After=systemd-udevd.service\n"
         <<"After=initrd.target\n"
         <<"Before=initrd-switch-root.target\n"
         <<"ConditionPathExists=/proc/sys/kernel/osrelease\n\n"
         <<"[Service]\n"
         <<"Type=oneshot\n"
         <<"RemainAfterExit=yes\n"
         <<"ExecStart="<<C::SBIN<<" --panic-save\n\n"
         <<"[Install]\n"
         <<"WantedBy=initrd.target\n";
        f.close();
        xrc("systemctl enable cyber-watchdog-initrd 2>/dev/null");
        msg("LAYER 2: systemd initrd.target (before switch-root)");
    }

    /* ── LAYER 4: SysVinit S01 ── */
    bool inst_sysv(){
        std::ofstream f("/etc/init.d/cyber-watchdog");
        if(!f){msg("FAIL");return false;}
        f<<"#!/bin/sh\n### BEGIN INIT INFO\n"
         <<"# Provides: cyber-watchdog\n# Required-Start:\n# Required-Stop:\n"
         <<"# Default-Start: S 1 2 3 4 5\n# Default-Stop: 0 6\n"
         <<"# X-Start-Before: $all mountall\n"
         <<"# Short-Description: Kernel Monitor\n### END INIT INFO\n"
         <<"D=\""<<C::SBIN<<"\"\nP=\""<<C::PIDF<<"\"\n"
         <<"case \"$1\" in\n"
         <<"start)[ -f \"$P\" ]&&kill -0 $(cat \"$P\") 2>/dev/null&&exit 0;$D --daemon &;echo $!>\"$P\";;\n"
         <<"stop)[ -f \"$P\" ]&&kill $(cat \"$P\") 2>/dev/null;rm -f \"$P\";;\n"
         <<"restart)$0 stop;sleep 1;$0 start;;\n"
         <<"status)[ -f \"$P\" ]&&kill -0 $(cat \"$P\") 2>/dev/null&&echo Running||echo Stopped;;\n"
         <<"*)echo \"Usage: $0 {start|stop|restart|status}\";;\nesac\n";
        f.close();chmod("/etc/init.d/cyber-watchdog",0755);
        xrc("update-rc.d cyber-watchdog defaults 01 99 2>/dev/null");
        xrc("/etc/init.d/cyber-watchdog start 2>/dev/null");
        msg("LAYER 4: SysVinit S01 before $all");return true;
    }

    /* ── LAYER 4: OpenRC sysinit before * ── */
    bool inst_openrc(){
        std::ofstream f("/etc/init.d/cyber-watchdog");
        if(!f){msg("FAIL");return false;}
        f<<"#!/sbin/openrc-run\nname=\"cyber-watchdog\"\n"
         <<"command=\""<<C::SBIN<<"\"\ncommand_args=\"--daemon\"\n"
         <<"command_background=true\npidfile=\"/run/${RC_SVCNAME}.pid\"\n\n"
         <<"depend() {\n  need localmount\n  before *\n}\n";
        f.close();chmod("/etc/init.d/cyber-watchdog",0755);
        xrc("rc-update add cyber-watchdog sysinit 2>/dev/null||rc-update add cyber-watchdog boot");
        xrc("rc-service cyber-watchdog start 2>/dev/null");
        msg("LAYER 4: OpenRC sysinit, before *");return true;
    }

    /* ── LAYER 1: initramfs hooks (ALL formats) ── */
    void inst_initramfs(){
        /* dracut (Fedora, RHEL, SUSE, Arch with dracut) */
        if(FS::isd("/usr/lib/dracut/modules.d")){
            std::string dir="/usr/lib/dracut/modules.d/01cyber-watchdog";
            FS::mkd(dir);
            {std::ofstream f(dir+"/module-setup.sh");
                f<<"#!/bin/bash\ncheck(){return 0;}\n"
                 <<"install(){\n  inst_binary "<<C::SBIN<<"\n"
                 <<"  inst_hook pre-pivot 00 \"$moddir/start-watchdog.sh\"\n}\n";
                chmod((dir+"/module-setup.sh").c_str(),0755);}
            {std::ofstream f(dir+"/start-watchdog.sh");
                f<<"#!/bin/sh\n"<<C::SBIN<<" --daemon &\n";
                chmod((dir+"/start-watchdog.sh").c_str(),0755);}
            msg("LAYER 1: dracut pre-pivot hook");
        }

        /* mkinitcpio (Arch Linux) */
        if(FS::isd("/etc/mkinitcpio.d")||FS::isd("/usr/lib/initcpio")){
            FS::mkd("/usr/lib/initcpio/install");
            FS::mkd("/usr/lib/initcpio/hooks");
            {std::ofstream f("/usr/lib/initcpio/install/cyber-watchdog");
                f<<"#!/bin/bash\nbuild(){\n  add_binary "<<C::SBIN
                 <<"\n  add_runscript\n}\nhelp(){echo 'CW monitor';}\n";
                chmod("/usr/lib/initcpio/install/cyber-watchdog",0755);}
            {std::ofstream f("/usr/lib/initcpio/hooks/cyber-watchdog");
                f<<"#!/usr/bin/ash\nrun_hook(){\n  "<<C::SBIN<<" --daemon &\n}\n";
                chmod("/usr/lib/initcpio/hooks/cyber-watchdog",0755);}
            msg("LAYER 1: mkinitcpio hook");
        }

        /* initramfs-tools (Debian, Ubuntu) */
        if(FS::isd("/etc/initramfs-tools/hooks")){
            {std::ofstream f("/etc/initramfs-tools/hooks/cyber-watchdog");
                f<<"#!/bin/sh\nPREREQ=\"\"\nprereqs(){echo \"$PREREQ\";}\n"
                 <<"case $1 in prereqs)prereqs;exit 0;;esac\n"
                 <<". /usr/share/initramfs-tools/hook-functions\n"
                 <<"copy_exec "<<C::SBIN<<" /sbin\n";
                chmod("/etc/initramfs-tools/hooks/cyber-watchdog",0755);}
            FS::mkd("/etc/initramfs-tools/scripts/init-premount");
            {std::ofstream f("/etc/initramfs-tools/scripts/init-premount/cyber-watchdog");
                f<<"#!/bin/sh\nPREREQ=\"\"\nprereqs(){echo \"$PREREQ\";}\n"
                 <<"case $1 in prereqs)prereqs;exit 0;;esac\n"
                 <<"/sbin/cyber-watchdog --daemon &\n";
                chmod("/etc/initramfs-tools/scripts/init-premount/cyber-watchdog",0755);}
            msg("LAYER 1: initramfs-tools init-premount");
        }
    }

    void rm_initramfs(){
        xrc("rm -rf /usr/lib/dracut/modules.d/01cyber-watchdog 2>/dev/null");
        xrc("rm -f /usr/lib/initcpio/install/cyber-watchdog "
            "/usr/lib/initcpio/hooks/cyber-watchdog 2>/dev/null");
        xrc("rm -f /etc/initramfs-tools/hooks/cyber-watchdog "
            "/etc/initramfs-tools/scripts/init-premount/cyber-watchdog 2>/dev/null");
        msg("initramfs hooks removed");
    }
};

/* ═══════════════════════════════════════════════
 * [13] TUI DRAWING HELPERS
 * ═══════════════════════════════════════════════ */
static void dbar(int y,int x,int w,float pct,const char* lb){
    int fill=std::clamp((int)((w-2)*pct/100.f),0,w-2);
    int cp=(pct>90)?CP_BHI:(pct>70)?CP_BMD:CP_BLO;
    attron(COLOR_PAIR(cp));mvaddch(y,x,'[');
    for(int i=0;i<w-2;i++)addch(i<fill?ACS_BLOCK:' ');addch(']');
    attroff(COLOR_PAIR(cp));
    if(lb){int lx=x+(w-(int)strlen(lb))/2;if(lx<x+1)lx=x+1;
        attron(COLOR_PAIR(cp)|A_BOLD);mvprintw(y,lx,"%s",lb);attroff(COLOR_PAIR(cp)|A_BOLD);}
}
static void dspark(int y,int x,int w,const std::deque<float>& d,float lo,float hi,int cp){
    const char* blk=" ._-=+#@";float rng=hi-lo;if(rng<.001f)rng=1;
    int st=((int)d.size()>w)?(int)d.size()-w:0;
    attron(COLOR_PAIR(cp));
    for(int i=0;i<w;i++){int di=st+i;
        if(di<(int)d.size()){float n=std::clamp((d[di]-lo)/rng,0.f,1.f);mvaddch(y,x+i,blk[(int)(n*7)]);}
        else mvaddch(y,x+i,' ');}
    attroff(COLOR_PAIR(cp));
}
static void dhline(int y,int x,int w,int cp){
    attron(COLOR_PAIR(cp));mvhline(y,x,ACS_HLINE,w);attroff(COLOR_PAIR(cp));
}

/* ═══════════════════════════════════════════════
 * [14] TUI APPLICATION — 9 tabs
 * ═══════════════════════════════════════════════ */
class TUIApp {
    Collector col_;Auditor aud_;AI ai_;InitMgr init_;PluginMgr plug_;
    std::atomic<bool> run_{true};
    int tab_=0,scr_=0,fi_=0; std::string filt_="All";

public:
    void run(){
        curl_global_init(CURL_GLOBAL_DEFAULT);
        aud_.init();col_.tick();aud_.scan();plug_.load_all();
        initscr();cbreak();noecho();nodelay(stdscr,TRUE);keypad(stdscr,TRUE);curs_set(0);
        if(has_colors())init_colors();
        std::thread ts([this]{while(run_&&g_run){col_.tick();plug_.tick_all();
            std::this_thread::sleep_for(std::chrono::milliseconds(C::STAT_MS));}});
        std::thread ta([this]{while(run_&&g_run){aud_.scan();
            for(int i=0;i<C::SCAN_S*10&&run_;i++)std::this_thread::sleep_for(100ms);}});
        while(run_&&g_run){hkey(getch());draw();std::this_thread::sleep_for(200ms);}
        run_=false;ts.join();ta.join();plug_.cleanup();endwin();
        curl_global_cleanup();
    }

private:
    void hkey(int ch){
        switch(ch){
            case 'q':case 'Q':run_=false;break;
            case '1':tab_=0;break;case '2':tab_=1;break;case '3':tab_=2;break;
            case '4':tab_=3;break;case '5':tab_=4;break;case '6':tab_=5;break;
            case '7':tab_=6;break;case '8':tab_=7;break;case '9':tab_=8;break;
            case 's':case 'S':aud_.scan();break;
            case 'a':case 'A':do_ai();break;
            case 'n':case 'N':NetUp::go();break;
            case 'p':case 'P':PanicLog::save_all();break;
            case 'f':case 'F':{const char* fs[]={"All","GPU","Network","USB","Kernel",
                "Storage","Thermal","Memory"};fi_=(fi_+1)%8;filt_=fs[fi_];break;}
            case 'j':case KEY_DOWN:scr_++;break;
            case 'k':case KEY_UP:if(scr_>0)scr_--;break;
        }
    }

    void draw(){
        int R,W;getmaxyx(stdscr,R,W);erase();
        int na=aud_.alerts.load();

        /* Header */
        attron(COLOR_PAIR(CP_HDR)|A_BOLD);mvhline(0,0,' ',W);
        mvprintw(0,1," CYBER-WATCHDOG %s [ALPHA] ",C::VER);
        attroff(COLOR_PAIR(CP_HDR)|A_BOLD);
        if(na>0){attron(COLOR_PAIR(CP_ALE)|A_BOLD);mvprintw(0,W-20," ALERTS: %d ",na);
            attroff(COLOR_PAIR(CP_ALE)|A_BOLD);}
        else{attron(COLOR_PAIR(CP_HDR)|A_BOLD);mvprintw(0,W-12," NOMINAL ");
            attroff(COLOR_PAIR(CP_HDR)|A_BOLD);}

        /* Tabs */
        const char* tabs[]={"1:DASH","2:LOGS","3:NET","4:DISK","5:AI","6:SVC","7:INFO","8:PLUG","9:DEV"};
        int tx=0;for(int i=0;i<9;i++){
            int cp=(i==tab_)?CP_TON:CP_TOF;int at=(i==tab_)?A_BOLD:0;
            attron(COLOR_PAIR(cp)|at);mvprintw(1,tx," %s ",tabs[i]);
            attroff(COLOR_PAIR(cp)|at);tx+=(int)strlen(tabs[i])+2;}
        attron(COLOR_PAIR(CP_DIM));mvprintw(1,tx+1,"[S]can[A]I[N]et[P]anic[F]ilt[Q]uit");
        attroff(COLOR_PAIR(CP_DIM));
        dhline(2,0,W,CP_BOR);
        int cy=3,ch=R-cy-2;

        switch(tab_){
            case 0:t_dash(cy,ch,W,na);break;case 1:t_logs(cy,ch,W);break;
            case 2:t_net(cy,ch,W);break;case 3:t_disks(cy,ch,W);break;
            case 4:t_ai(cy,ch,W);break;case 5:t_svc(cy,ch,W);break;
            case 6:t_info(cy,ch,W);break;case 7:t_plug(cy,ch,W);break;
            case 8:t_dev(cy,ch,W);break;
        }

        /* Footer */
        dhline(R-2,0,W,CP_BOR);
        attron(COLOR_PAIR(na>0?CP_RED:CP_GRN));mvprintw(R-1,1,"ALERTS:%d",na);
        attroff(COLOR_PAIR(na>0?CP_RED:CP_GRN));
        attron(COLOR_PAIR(CP_DIM));
        mvprintw(R-1,14,"| AI:%s | Plug:%d | %s",
            ai_.busy.load()?"BUSY":"IDLE",plug_.count(),tshort().c_str());
        attroff(COLOR_PAIR(CP_DIM));
        refresh();
    }

    /* ── Dashboard ── */
    void t_dash(int y,int h,int w,int na){
        Stats s;Graphs g;{std::lock_guard<std::mutex> lk(col_.mtx);s=col_.st;g=col_.gr;}
        attron(COLOR_PAIR(CP_CYN));
        mvprintw(y,1,"%s | %s | Up:%.1fh | P:%d | CPU:%d | L:%.2f",
            s.host.c_str(),s.kern.c_str(),s.uph,s.procs,s.nc,s.la1);
        attroff(COLOR_PAIR(CP_CYN));y+=2;
        int hw=(w-3)/2;char lb[64];

        attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(y,1,"CPU");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
        snprintf(lb,sizeof(lb),"%.1f%%",s.cpu);dbar(y,1,hw,s.cpu,lb);y++;
        if(!g.cpu.empty())dspark(y,1,hw,g.cpu,0,100,CP_GRN);y++;

        int cpr=hw/10;if(cpr<1)cpr=1;
        for(size_t i=0;i<s.cores.size()&&y<3+h-8;i+=cpr){
            move(y,1);for(size_t j=i;j<i+(size_t)cpr&&j<s.cores.size();j++){
                float v=s.cores[j];int cp=(v>90)?CP_RED:(v>70)?CP_YEL:CP_GRN;
                attron(COLOR_PAIR(cp));printw("C%zu:%2.0f%% ",j,v);attroff(COLOR_PAIR(cp));}y++;}y++;

        attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(y,1,"RAM");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
        snprintf(lb,sizeof(lb),"%lld/%lldMB %.0f%%",(long long)s.ruse,(long long)s.rtot,s.rpct);
        dbar(y,1,hw,s.rpct,lb);y++;
        if(!g.ram.empty())dspark(y,1,hw,g.ram,0,100,CP_CYN);y++;
        if(s.stot>0){snprintf(lb,sizeof(lb),"SWAP %lld/%lldMB %.0f%%",
            (long long)s.suse,(long long)s.stot,s.spct);dbar(y,1,hw,s.spct,lb);y++;}y++;

        attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(y,1,"LOAD");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
        if(!g.ld.empty()){float mx=*std::max_element(g.ld.begin(),g.ld.end());
            dspark(y,1,hw,g.ld,0,std::max(mx,(float)s.nc),CP_MAG);}

        /* Right column */
        int ry=5,rx=hw+3;
        if(s.gpuok){
            attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(ry,rx,"GPU: %s",s.gpuname.c_str());
            attroff(COLOR_PAIR(CP_GRN)|A_BOLD);ry++;
            snprintf(lb,sizeof(lb),"%.1f%%",s.gpct);dbar(ry,rx,hw,s.gpct,lb);ry++;
            if(!g.gpu.empty())dspark(ry,rx,hw,g.gpu,0,100,CP_GRN);ry++;
            attron(COLOR_PAIR(CP_CYN));mvprintw(ry,rx,"VRAM:%.0f%% T:%.0fC",s.gmem,s.gtmp);
            attroff(COLOR_PAIR(CP_CYN));ry+=2;
        }else{attron(COLOR_PAIR(CP_DIM));mvprintw(ry,rx,"No GPU");attroff(COLOR_PAIR(CP_DIM));ry+=2;}

        attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(ry,rx,"NETWORK");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);ry++;
        attron(COLOR_PAIR(CP_GRN));mvprintw(ry,rx,"RX:%.1fKB/s",s.rxk);attroff(COLOR_PAIR(CP_GRN));ry++;
        if(!g.rx.empty()){float mx=*std::max_element(g.rx.begin(),g.rx.end());
            dspark(ry,rx,hw,g.rx,0,std::max(mx,10.f),CP_GRN);}ry++;
        attron(COLOR_PAIR(CP_CYN));mvprintw(ry,rx,"TX:%.1fKB/s",s.txk);attroff(COLOR_PAIR(CP_CYN));ry++;
        if(!g.tx.empty()){float mx=*std::max_element(g.tx.begin(),g.tx.end());
            dspark(ry,rx,hw,g.tx,0,std::max(mx,10.f),CP_CYN);}ry+=2;
        snprintf(lb,sizeof(lb),"DISK / %.0f%%",s.dpct);dbar(ry,rx,hw,s.dpct,lb);ry+=2;

        if(!s.temps.empty()){
            attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(ry,rx,"TEMPS");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);ry++;
            for(auto& [nm,tmp]:s.temps){if(ry>=3+h-2)break;
                int cp=(tmp>C::TC)?CP_RED:(tmp>C::TW)?CP_YEL:CP_GRN;
                attron(COLOR_PAIR(cp));mvprintw(ry,rx,"%-18s %.0fC",nm.substr(0,18).c_str(),tmp);
                attroff(COLOR_PAIR(cp));ry++;}ry++;}

        if(s.pcpu>0||s.pmem>0){attron(COLOR_PAIR(CP_GRN));
            mvprintw(ry,rx,"PSI c:%.0f%% m:%.0f%% i:%.0f%%",s.pcpu,s.pmem,s.pio);
            attroff(COLOR_PAIR(CP_GRN));ry++;}
        if(s.taint){attron(COLOR_PAIR(CP_YEL));mvprintw(ry,rx,"TAINT:0x%lx",s.taint);attroff(COLOR_PAIR(CP_YEL));}

        int by=3+h-1;
        if(na>0){auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(
            SC::now().time_since_epoch()).count();
            if((ms/500)%2){attron(COLOR_PAIR(CP_ALE)|A_BOLD);
                mvprintw(by,1," *** %d ALERTS — Press 2 *** ",na);attroff(COLOR_PAIR(CP_ALE)|A_BOLD);}
        }else{attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(by,1," NOMINAL ");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);}
    }

    /* ── Logs ── */
    void t_logs(int y,int h,int w){
        attron(COLOR_PAIR(CP_CYN));mvprintw(y,1,"ALERTS | [F]%s [j/k]scroll",filt_.c_str());
        attroff(COLOR_PAIR(CP_CYN));y+=2;
        std::lock_guard<std::mutex> lk(aud_.mtx);
        std::vector<const LogE*> fl;for(auto& e:aud_.logs)if(filt_=="All"||e.sub==filt_)fl.push_back(&e);
        attron(COLOR_PAIR(CP_DIM));mvprintw(y-1,1,"%d/%d",(int)fl.size(),(int)aud_.logs.size());attroff(COLOR_PAIR(CP_DIM));
        int vis=h-4,st=scr_;if(st>(int)fl.size()-vis)st=(int)fl.size()-vis;if(st<0)st=0;
        for(int i=st;i<(int)fl.size()&&(i-st)<vis;i++){
            auto* e=fl[i];int cp=sev_cp(e->sev);
            std::string line=std::string(stag(e->sev))+" ["+e->sub+"] "+e->msg;
            if((int)line.size()>w-2)line=line.substr(0,w-5)+"...";
            attron(COLOR_PAIR(cp));mvprintw(y+(i-st),1,"%s",line.c_str());attroff(COLOR_PAIR(cp));}
        if(fl.empty()){attron(COLOR_PAIR(CP_GRN));mvprintw(y+2,3,"No alerts for '%s'",filt_.c_str());attroff(COLOR_PAIR(CP_GRN));}
    }

    /* ── Network ── */
    void t_net(int y,int h,int w){
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"NETWORK [N]bring up");attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;
        auto ifs=col_.nets();attron(COLOR_PAIR(CP_GRN)|A_BOLD);
        mvprintw(y,1,"%-14s %-20s %-19s %-8s","IFACE","IP","MAC","STATE");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
        dhline(y,1,w-2,CP_BOR);y++;
        for(auto& n:ifs){int sc=(n.state=="up")?CP_GRN:CP_RED;
            attron(COLOR_PAIR(CP_GRN));mvprintw(y,1,"%-14s %-20s",n.name.c_str(),n.ip.c_str());attroff(COLOR_PAIR(CP_GRN));
            attron(COLOR_PAIR(CP_DIM));printw(" %-19s",n.mac.c_str());attroff(COLOR_PAIR(CP_DIM));
            attron(COLOR_PAIR(sc));printw(" %-8s",n.state.c_str());attroff(COLOR_PAIR(sc));y++;}
        Stats s;Graphs g;{std::lock_guard<std::mutex> lk(col_.mtx);s=col_.st;g=col_.gr;}y+=2;
        attron(COLOR_PAIR(CP_GRN));mvprintw(y,1,"RX:%.1fKB/s",s.rxk);attroff(COLOR_PAIR(CP_GRN));y++;
        if(!g.rx.empty()){float mx=*std::max_element(g.rx.begin(),g.rx.end());dspark(y,1,w-2,g.rx,0,std::max(mx,10.f),CP_GRN);}y+=2;
        attron(COLOR_PAIR(CP_CYN));mvprintw(y,1,"TX:%.1fKB/s",s.txk);attroff(COLOR_PAIR(CP_CYN));y++;
        if(!g.tx.empty()){float mx=*std::max_element(g.tx.begin(),g.tx.end());dspark(y,1,w-2,g.tx,0,std::max(mx,10.f),CP_CYN);}y+=2;
        bool net=NetUp::ok();attron(COLOR_PAIR(net?CP_GRN:CP_RED)|A_BOLD);
        mvprintw(y,1,"Internet: %s",net?"CONNECTED":"OFFLINE");attroff(COLOR_PAIR(net?CP_GRN:CP_RED)|A_BOLD);
    }

    /* ── Disks ── */
    void t_disks(int y,int h,int w){
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"DISK USAGE");attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;
        char lb[128];for(auto& m:col_.mounts()){if(y>=3+h-3)break;
            snprintf(lb,sizeof(lb),"%s [%s] %lldG/%lldG",m.mp.c_str(),m.fs.c_str(),(long long)m.used,(long long)m.tot);
            dbar(y,1,w-2,m.pct,lb);y+=2;}
    }

    /* ── AI ── */
    void t_ai(int y,int h,int w){
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"AI DIAGNOSTIC [A]analyze | STATUS: IN DEVELOPMENT");
        attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;
        attron(COLOR_PAIR(CP_YEL)|A_BOLD);mvprintw(y,3,"⚠ AI Engine α0.0.3 — development");attroff(COLOR_PAIR(CP_YEL)|A_BOLD);y++;
        attron(COLOR_PAIR(CP_DIM));mvprintw(y,3,"Planned: self-healing, learning, auto-fix");attroff(COLOR_PAIR(CP_DIM));y+=2;

        if(ai_.busy.load()){auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(
            SC::now().time_since_epoch()).count();
            attron(COLOR_PAIR(CP_YEL));mvprintw(y,3,"%c Analyzing...","/-\\|"[(ms/200)%4]);attroff(COLOR_PAIR(CP_YEL));y+=2;}
        std::lock_guard<std::mutex> lk(ai_.mtx);
        if(!ai_.err.empty()){attron(COLOR_PAIR(CP_RED));mvprintw(y,3,"Error: %s",ai_.err.c_str());attroff(COLOR_PAIR(CP_RED));y+=2;}
        if(!ai_.resp.empty()){
            attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(y,1,"RESPONSE:");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
            dhline(y,1,w-2,CP_BOR);y++;
            std::istringstream iss(ai_.resp);std::string line;
            while(std::getline(iss,line)&&y<3+h-4){
                if((int)line.size()>w-4)line=line.substr(0,w-7)+"...";
                attron(COLOR_PAIR(CP_GRN));mvprintw(y,3,"%s",line.c_str());attroff(COLOR_PAIR(CP_GRN));y++;}}
        if(!ai_.fix.empty()){y++;attron(COLOR_PAIR(CP_YEL)|A_BOLD);mvprintw(y,1,"FIX:");attroff(COLOR_PAIR(CP_YEL)|A_BOLD);y++;
            std::istringstream iss(ai_.fix);std::string line;
            while(std::getline(iss,line)&&y<3+h-3){attron(COLOR_PAIR(CP_CYN));mvprintw(y,3,"$ %s",line.c_str());attroff(COLOR_PAIR(CP_CYN));y++;}}
        if(ai_.resp.empty()&&ai_.err.empty()&&!ai_.busy.load()){attron(COLOR_PAIR(CP_DIM));
            mvprintw(y,3,"Press [A] to analyze alerts.");attroff(COLOR_PAIR(CP_DIM));}
    }

    /* ── Service ── */
    void t_svc(int y,int h,int w){
        init_.detect();
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"SERVICE MANAGER");attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;

        attron(COLOR_PAIR(CP_GRN));mvprintw(y,1,"Init:   %s",init_.name.c_str());y++;
        bool inst=init_.installed();
        attroff(COLOR_PAIR(CP_GRN));attron(COLOR_PAIR(inst?CP_GRN:CP_YEL));
        mvprintw(y,1,"Status: %s",inst?"INSTALLED":"NOT INSTALLED");attroff(COLOR_PAIR(inst?CP_GRN:CP_YEL));y++;
        attron(COLOR_PAIR(CP_GRN));mvprintw(y,1,"State:  %s",init_.status().c_str());attroff(COLOR_PAIR(CP_GRN));y+=2;

        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"BOOT CHAIN:");attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y++;
        attron(COLOR_PAIR(CP_GRN));
        mvprintw(y,3,"Layer 1: initramfs (dracut/mkinitcpio/initramfs-tools)");y++;
        mvprintw(y,3,"         ↓ pre-pivot / init-premount hooks");y++;
        mvprintw(y,3,"Layer 2: initrd.target (systemd in initrd)");y++;
        mvprintw(y,3,"         ↓ before switch-root");y++;
        mvprintw(y,3,"Layer 3: sysinit.target → [WATCHDOG] → basic.target");y++;
        mvprintw(y,3,"         ↓ before sockets, timers, paths");y++;
        mvprintw(y,3,"Layer 4: SysVinit S01 / OpenRC sysinit before *");y++;
        mvprintw(y,3,"Layer 5: multi-user.target (normal operation)");
        attroff(COLOR_PAIR(CP_GRN));y+=2;

        attron(COLOR_PAIR(CP_DIM));
        mvprintw(y,1,"sudo cyber-watchdog --install");y++;
        mvprintw(y,1,"sudo cyber-watchdog --uninstall");
        attroff(COLOR_PAIR(CP_DIM));
    }

    /* ── Info ── */
    void t_info(int y,int h,int w){
        Stats s;{std::lock_guard<std::mutex> lk(col_.mtx);s=col_.st;}
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"SYSTEM INFO");attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;
        attron(COLOR_PAIR(CP_GRN));
        mvprintw(y,1,"Host:      %s",s.host.c_str());y++;
        mvprintw(y,1,"Kernel:    %s",s.kern.c_str());y++;
        std::string cl=T(ra("/proc/cmdline"));if((int)cl.size()>w-14)cl=cl.substr(0,w-17)+"...";
        mvprintw(y,1,"Cmdline:   %s",cl.c_str());y++;
        struct sysinfo si{};if(sysinfo(&si)==0)mvprintw(y,1,"Uptime:    %ldd %ldh %ldm",
            si.uptime/86400,(si.uptime%86400)/3600,(si.uptime%3600)/60);y++;
        mvprintw(y,1,"CPUs:      %d",s.nc);y++;mvprintw(y,1,"Processes: %d",s.procs);y++;
        mvprintw(y,1,"Load:      %.2f %.2f %.2f",s.la1,s.la5,s.la15);y++;
        mvprintw(y,1,"Memory:    %lld/%lldMB (c:%lld s:%lld)",
            (long long)s.ruse,(long long)s.rtot,(long long)s.cache,(long long)s.slb);
        attroff(COLOR_PAIR(CP_GRN));y+=2;

        attron(COLOR_PAIR(CP_CYN));mvprintw(y,1,"TAINT: 0x%lx",s.taint);attroff(COLOR_PAIR(CP_CYN));y++;
        std::istringstream iss(decode_taint(s.taint));std::string line;
        while(std::getline(iss,line)&&y<3+h-4){
            attron(COLOR_PAIR(s.taint?CP_YEL:CP_GRN));mvprintw(y,1,"%s",line.c_str());
            attroff(COLOR_PAIR(s.taint?CP_YEL:CP_GRN));y++;}y++;
        attron(COLOR_PAIR(CP_GRN));mvprintw(y,1,"PSI cpu:%.1f%% mem:%.1f%%(f:%.1f%%) io:%.1f%%",
            s.pcpu,s.pmem,s.pmemf,s.pio);attroff(COLOR_PAIR(CP_GRN));
    }

    /* ── Plugins ── */
    void t_plug(int y,int h,int w){
        attron(COLOR_PAIR(CP_CYN)|A_BOLD);mvprintw(y,1,"PLUGIN MANAGER | %d loaded",plug_.count());
        attroff(COLOR_PAIR(CP_CYN)|A_BOLD);y+=2;
        auto names=plug_.names();
        if(names.empty()){attron(COLOR_PAIR(CP_DIM));
            mvprintw(y,3,"No plugins loaded.");y++;
            mvprintw(y,3,"Dir: %s",C::PLUGD);y+=2;
            mvprintw(y,3,"cw-plugin-mgr list");y++;
            mvprintw(y,3,"cw-plugin-mgr enable <name>");y++;
            mvprintw(y,3,"cw-plugin-mgr install <path|url>");
            attroff(COLOR_PAIR(CP_DIM));
        }else{attron(COLOR_PAIR(CP_GRN)|A_BOLD);mvprintw(y,1,"LOADED:");attroff(COLOR_PAIR(CP_GRN)|A_BOLD);y++;
            for(auto& n:names){attron(COLOR_PAIR(CP_GRN));mvprintw(y,3,"● %s",n.c_str());attroff(COLOR_PAIR(CP_GRN));y++;}}
        y+=2;attron(COLOR_PAIR(CP_CYN));mvprintw(y,1,"API v1 | %s",C::PLUGD);attroff(COLOR_PAIR(CP_CYN));
    }

    /* ── Dev Status ── */
    void t_dev(int y,int h,int w){
        attron(COLOR_PAIR(CP_MAG)|A_BOLD);mvprintw(y,1,"═══ DEVELOPMENT STATUS ═══");attroff(COLOR_PAIR(CP_MAG)|A_BOLD);y+=2;
        struct DI{const char* f;const char* s;int c;};
        DI items[]={
            {"Core monitoring","✓ DONE",CP_GRN},{"ncurses TUI","✓ DONE",CP_GRN},
            {"Console/Daemon","✓ DONE",CP_GRN},{"kmsg/dmesg/journal","✓ DONE",CP_GRN},
            {"GPU/Temp/PSI/Taint","✓ DONE",CP_GRN},{"Plugin API+Loader","✓ DONE",CP_GRN},
            {"Plugin manager","✓ DONE",CP_GRN},{"Service installer","✓ DONE",CP_GRN},
            {"initramfs hooks","✓ DONE",CP_GRN},{"initrd.target svc","✓ DONE",CP_GRN},
            {"sysinit.target svc","✓ DONE",CP_GRN},{"Panic log saver","✓ DONE",CP_GRN},
            {"Network raiser","● BASIC",CP_YEL},{"AI diagnostics","● BASIC",CP_YEL},
            {"ASM heartbeat","● STUB",CP_YEL},{"Rust net module","● STUB",CP_YEL},
            {"AI self-healing","○ PLANNED",CP_RED},{"AI learning","○ PLANNED",CP_RED},
            {"Auto-fix engine","○ PLANNED",CP_RED},{"Web dashboard","○ PLANNED",CP_RED},
        };
        for(auto& d:items){if(y>=3+h-3)break;
            attron(COLOR_PAIR(d.c));mvprintw(y,3,"%-22s %s",d.f,d.s);attroff(COLOR_PAIR(d.c));y++;}
        y+=2;attron(COLOR_PAIR(CP_CYN));mvprintw(y,1,"Version: %s | GPLv3",C::VER);attroff(COLOR_PAIR(CP_CYN));
    }

    void do_ai(){
        std::string text;{std::lock_guard<std::mutex> lk(aud_.mtx);
            int n=0;for(auto& e:aud_.logs){text+=e.raw+"\n";if(++n>=30)break;}}
        if(!text.empty())ai_.ask(text);
    }
};

/* ═══════════════════════════════════════════════
 * [15] CONSOLE
 * ═══════════════════════════════════════════════ */
class ConsoleApp {
public:
    void run(){
        curl_global_init(CURL_GLOBAL_DEFAULT);
        Collector col;Auditor aud;AI ai;InitMgr im;PluginMgr plug;
        aud.init();col.tick();aud.scan();plug.load_all();
        printf("\033[32m=== CYBER-WATCHDOG %s [ALPHA] ===\033[0m\n",C::VER);
        bool go=true;
        while(go&&g_run){
            printf("\n\033[32m[1]Stats[2]Logs[3]Scan[4]AI[5]Net[6]Disk[7]Temps[8]Info[9]Svc[P]anic[0]Quit\n>\033[0m ");
            std::string c;std::getline(std::cin,c);
            if(c=="0"||c=="q")go=false;
            else if(c=="1"){col.tick();auto& s=col.st;
                printf("\033[32mCPU:%.1f%% RAM:%lld/%lldMB(%.1f%%) DSK:%.1f%% L:%.2f\033[0m\n",
                    s.cpu,(long long)s.ruse,(long long)s.rtot,s.rpct,s.dpct,s.la1);
                if(s.gpuok)printf("\033[32mGPU:%s %.1f%% T:%.0fC\033[0m\n",s.gpuname.c_str(),s.gpct,s.gtmp);}
            else if(c=="2"){std::lock_guard<std::mutex> lk(aud.mtx);
                for(auto& e:aud.logs)printf("%s[%s][%s] %s\033[0m\n",
                    e.sev>=S_CRT?"\033[31m":"\033[33m",stag(e.sev),e.sub.c_str(),e.msg.substr(0,120).c_str());}
            else if(c=="3"){aud.scan();printf("\033[32m%d alerts\033[0m\n",aud.alerts.load());}
            else if(c=="4"){std::string text;{std::lock_guard<std::mutex> lk(aud.mtx);
                int n=0;for(auto& e:aud.logs){text+=e.raw+"\n";if(++n>=20)break;}}
                if(text.empty()){printf("No logs.\n");continue;}
                printf("⚠ AI IN DEVELOPMENT\nSending...\n");ai.ask(text);
                while(ai.busy){printf(".");fflush(stdout);std::this_thread::sleep_for(500ms);}printf("\n");
                std::lock_guard<std::mutex> lk(ai.mtx);
                if(!ai.err.empty())printf("\033[31m%s\033[0m\n",ai.err.c_str());
                if(!ai.resp.empty())printf("\033[32m%s\033[0m\n",ai.resp.c_str());
                if(!ai.fix.empty())printf("\033[33mFix:\n%s\033[0m\n",ai.fix.c_str());}
            else if(c=="5"){for(auto& n:col.nets())printf("\033[32m%-12s %-20s %-19s %s\033[0m\n",
                n.name.c_str(),n.ip.c_str(),n.mac.c_str(),n.state.c_str());
                printf("Internet: %s\n",NetUp::ok()?"ONLINE":"OFFLINE");}
            else if(c=="6"){for(auto& m:col.mounts())printf("\033[32m%-20s %-6s %lldG/%lldG (%.0f%%)\033[0m\n",
                m.mp.c_str(),m.fs.c_str(),(long long)m.used,(long long)m.tot,m.pct);}
            else if(c=="7"){col.tick();for(auto&[n,t]:col.st.temps)
                printf("%s%-30s %.0fC\033[0m\n",t>95?"\033[31m":t>80?"\033[33m":"\033[32m",n.c_str(),t);}
            else if(c=="8"){col.tick();auto& s=col.st;printf("\033[32mHost:%s Kern:%s Up:%.1fh CPUs:%d\n"
                "Taint:0x%lx\n%s\033[0m",s.host.c_str(),s.kern.c_str(),s.uph,s.nc,s.taint,decode_taint(s.taint).c_str());}
            else if(c=="9"){im.detect();printf("\033[32mInit:%s Inst:%s\n1)Install 2)Remove 3)Back\n>\033[0m",
                im.name.c_str(),im.installed()?"Y":"N");
                std::string sc;std::getline(std::cin,sc);
                if(sc=="1"){if(geteuid()!=0){printf("Need root\n");continue;}im.install();printf("%s",im.out.c_str());}
                else if(sc=="2"){if(geteuid()!=0){printf("Need root\n");continue;}im.uninstall();printf("%s",im.out.c_str());}}
            else if(c=="p"||c=="P"){printf("Saved to %d locations\n",PanicLog::save_all());}
        }
        plug.cleanup();curl_global_cleanup();
    }
};

/* ═══════════════════════════════════════════════
 * [16] DAEMON
 * ═══════════════════════════════════════════════ */
class DaemonApp {
public:
    void run(){
        {std::ofstream pf(C::PIDF);if(pf)pf<<getpid();}
        g_log.open();g_log.log("INFO","Daemon "+std::string(C::VER)+" start");
        Collector col;Auditor aud;PluginMgr plug;
        aud.init();plug.load_all();time_t last_rpt=time(nullptr);

        while(g_run){
            col.tick();aud.scan();plug.tick_all();
            auto& s=col.st;int al=aud.alerts.load();

            if(s.rpct>=C::MC)g_log.log("CRIT","Mem "+std::to_string((int)s.rpct)+"%");
            else if(s.rpct>=C::MW)g_log.log("WARN","Mem "+std::to_string((int)s.rpct)+"%");
            float lw=s.nc*C::LW,lc=s.nc*C::LC;
            if(s.la1>=lc)g_log.log("CRIT","Load "+std::to_string(s.la1));
            else if(s.la1>=lw)g_log.log("WARN","Load "+std::to_string(s.la1));
            for(auto&[n,t]:s.temps){
                if(t>=C::TC)g_log.log("CRIT","Temp "+n+":"+std::to_string((int)t));
                else if(t>=C::TW)g_log.log("WARN","Temp "+n+":"+std::to_string((int)t));}

            /* Panic detection → save everywhere */
            {std::lock_guard<std::mutex> lk(aud.mtx);
                for(auto& e:aud.logs)if(e.sev==S_EMG&&e.sub=="Kernel"){
                    g_log.log("EMG","PANIC — saving logs");PanicLog::save_all();break;}}

            time_t now=time(nullptr);
            if((now-last_rpt)>=C::RPT_S||g_rpt){g_rpt=false;
                g_log.log("INFO","RPT cpu:"+std::to_string((int)s.cpu)+" ram:"+std::to_string((int)s.rpct)+
                    " ld:"+std::to_string(s.la1)+" al:"+std::to_string(al)+
                    " t:0x"+std::to_string(s.taint)+" plug:"+std::to_string(plug.count()));
                last_rpt=now;}
            for(int i=0;i<C::SCAN_S*10&&g_run;i++)std::this_thread::sleep_for(100ms);
        }
        plug.cleanup();g_log.log("INFO","Stop");g_log.close();unlink(C::PIDF);
    }
};

/* ═══════════════════════════════════════════════
 * [17] ONE-SHOT REPORT
 * ═══════════════════════════════════════════════ */
static void report(){
    Collector col;Auditor aud;aud.init();
    col.tick();std::this_thread::sleep_for(1s);col.tick();aud.scan();
    auto& s=col.st;
    printf("\033[32m=== HEALTH REPORT %s ===\033[0m\n",C::VER);
    printf("Host:%s Kern:%s Up:%.1fh CPUs:%d\n",s.host.c_str(),s.kern.c_str(),s.uph,s.nc);
    printf("CPU:%.1f%% RAM:%lld/%lldMB(%.1f%%) Disk:%.1f%%\n",
        s.cpu,(long long)s.ruse,(long long)s.rtot,s.rpct,s.dpct);
    printf("Load:%.2f %.2f %.2f P:%d\n",s.la1,s.la5,s.la15,s.procs);
    if(s.gpuok)printf("GPU:%s %.1f%% T:%.0fC\n",s.gpuname.c_str(),s.gpct,s.gtmp);
    printf("Taint:0x%lx\n%s",s.taint,decode_taint(s.taint).c_str());
    printf("PSI cpu:%.1f%% mem:%.1f%%(f:%.1f%%) io:%.1f%%\n",s.pcpu,s.pmem,s.pmemf,s.pio);
    if(!s.temps.empty()){printf("Temps:\n");for(auto&[n,t]:s.temps)printf("  %-30s %.0fC\n",n.c_str(),t);}
    printf("Alerts:%d\n",aud.alerts.load());
    {std::lock_guard<std::mutex> lk(aud.mtx);int n=0;
        for(auto& e:aud.logs){printf("  [%s][%s] %s\n",stag(e.sev),e.sub.c_str(),
            e.msg.substr(0,100).c_str());if(++n>=20)break;}}
}

/* ═══════════════════════════════════════════════
 * [18] MAIN
 * ═══════════════════════════════════════════════ */
int main(int argc,char* argv[]){
    signal(SIGTERM,on_sig);signal(SIGINT,on_sig);
    signal(SIGHUP,on_sig);signal(SIGUSR1,on_sig);
    signal(SIGPIPE,SIG_IGN);

    enum{M_TUI,M_CON,M_DAE,M_INST,M_UNINST,M_STAT,M_RPT,M_PANIC,M_NETUP,M_HELP};
    int mode=M_TUI;

    for(int i=1;i<argc;i++){
        std::string a(argv[i]);
        if     (a=="--console"||a=="-c")  mode=M_CON;
        else if(a=="--daemon"||a=="-d")   mode=M_DAE;
        else if(a=="--install")           mode=M_INST;
        else if(a=="--uninstall")         mode=M_UNINST;
        else if(a=="--status")            mode=M_STAT;
        else if(a=="--report"||a=="-r")   mode=M_RPT;
        else if(a=="--panic-save")        mode=M_PANIC;
        else if(a=="--net-up")            mode=M_NETUP;
        else if(a=="--help"||a=="-h")     mode=M_HELP;
    }

    switch(mode){
        case M_HELP:
            printf("Cyber-Watchdog %s — Super-Early Kernel Monitor\n\n"
                "  (none)         TUI (ncurses)\n"
                "  -c             Console\n"
                "  -d             Daemon\n"
                "  -r             Report\n"
                "  --install      Install all boot layers + initramfs\n"
                "  --uninstall    Remove everything\n"
                "  --status       Show status\n"
                "  --panic-save   Save dmesg to ALL disks\n"
                "  --net-up       Bring up network\n\n"
                "Boot chain:\n"
                "  1. initramfs    (dracut/mkinitcpio/initramfs-tools)\n"
                "  2. initrd.target (systemd initrd service)\n"
                "  3. sysinit.target → basic.target (main service)\n"
                "  4. SysVinit S01 / OpenRC sysinit\n"
                "  5. multi-user.target\n\n"
                "Keys: 1-9 tabs S scan A ai N net P panic F filter Q quit\n"
                "Signals: HUP=reload USR1=report TERM=stop\n"
                "Plugin mgr: cw-plugin-mgr\n",C::VER);
            return 0;
        case M_INST:
            if(geteuid()!=0){fprintf(stderr,"sudo %s --install\n",argv[0]);return 1;}
            {InitMgr im;im.install();printf("%s",im.out.c_str());}return 0;
        case M_UNINST:
            if(geteuid()!=0){fprintf(stderr,"Need root\n");return 1;}
            {InitMgr im;im.uninstall();printf("%s",im.out.c_str());}return 0;
        case M_STAT:
            {InitMgr im;im.detect();printf("v%s init:%s inst:%s st:%s\n",
                C::VER,im.name.c_str(),im.installed()?"Y":"N",im.status().c_str());}return 0;
        case M_RPT:    report();return 0;
        case M_PANIC:  printf("Saved to %d locations\n",PanicLog::save_all());return 0;
        case M_NETUP:  printf("Net: %s\n",NetUp::go()?"UP":"FAIL");return 0;
        case M_DAE:    {DaemonApp d;d.run();}return 0;
        case M_CON:    {ConsoleApp c;c.run();}return 0;
        default:
            if(!isatty(STDOUT_FILENO)){fprintf(stderr,"Use -c or -d\n");return 1;}
            {TUIApp app;app.run();}return 0;
    }
}
CPPEOF

ok "Source created"

# ═══════════════════════════════════════════════════════════════
# BUILD
# ═══════════════════════════════════════════════════════════════
inf "Building..."
cmake -B build -DCMAKE_BUILD_TYPE=Release 2>&1 | tail -3

if cmake --build build -j"$(nproc)" 2>&1; then
    ok "Build successful"
else
    err "Build FAILED — sources in: $WORKDIR"
    exit 1
fi

[ ! -f "build/cyber-watchdog" ] && { err "Binary missing"; exit 1; }

inf "Installing binary..."
cp -f build/cyber-watchdog "$SBIN"
chmod 755 "$SBIN"
ok "Binary → $SBIN"

# ── Build optional modules ──
inf "Building panic logger..."
cd "$LANGDIR/c" && make -s 2>/dev/null
if [ -f panic_logger ]; then
    cp -f panic_logger "$BINDIR/"; ok "panic_logger → $BINDIR/";
else
    wrn "panic_logger skipped"
fi

inf "Building ASM heartbeat..."
cd "$LANGDIR/asm" && make -s 2>/dev/null
if [ -f heartbeat ]; then
    cp -f heartbeat "$BINDIR/"; ok "heartbeat → $BINDIR/";
else
    wrn "ASM heartbeat skipped (nasm N/A)"
fi

inf "Building Rust module..."
if command -v cargo >/dev/null 2>&1; then
    (cd "$LANGDIR/rust" && cargo build --release --quiet 2>/dev/null)
    if [ -f "$LANGDIR/rust/target/release/cw-netup" ]; then
        cp -f "$LANGDIR/rust/target/release/cw-netup" "$BINDIR/"
        ok "cw-netup → $BINDIR/"
    else
        wrn "cw-netup build failed (cargo present)"
    fi
else
    wrn "cw-netup skipped (cargo N/A)"
fi

cd /tmp

# ── Install service (ALL layers) ──
"$SBIN" --install

ln -sf "$SBIN" /usr/local/bin/cyber-watchdog 2>/dev/null || true

echo -e "$(cat <<DONE

${B}${G}╔══════════════════════════════════════════════════════════════╗
║  ✓ Cyber-Watchdog α0.0.3 Installed!                         ║
║                                                              ║
║  BOOT CHAIN (all layers active):                             ║
║                                                              ║
║  ┌─ Layer 1: initramfs ──────────────────────────────────┐   ║
║  │  dracut pre-pivot / mkinitcpio / initramfs-tools      │   ║
║  │  → starts BEFORE root filesystem switch               │   ║
║  ├─ Layer 2: initrd.target ──────────────────────────────┤   ║
║  │  systemd service in initrd                            │   ║
║  │  → runs before switch-root                            │   ║
║  ├─ Layer 3: sysinit.target ─────────────────────────────┤   ║
║  │  After=sysinit Before=basic,sockets,timers,paths      │   ║
║  │  → runs BEFORE any normal services                    │   ║
║  ├─ Layer 4: SysVinit/OpenRC ────────────────────────────┤   ║
║  │  S01 before \$all / sysinit before *                   │   ║
║  ├─ Layer 5: multi-user.target ──────────────────────────┤   ║
║  │  Also enabled for normal operation                    │   ║
║  └───────────────────────────────────────────────────────┘   ║
║                                                              ║
║  Status: ALPHA — In Development                              ║
╚══════════════════════════════════════════════════════════════╝${N}

  ${G}sudo cyber-watchdog${N}              # TUI (9 tabs)
  ${G}sudo cyber-watchdog -c${N}           # Console
  ${G}sudo cyber-watchdog -r${N}           # Quick report
  ${G}sudo cyber-watchdog --status${N}     # Service status
  ${G}sudo cyber-watchdog --panic-save${N} # Save to all disks
  ${G}sudo cyber-watchdog --net-up${N}     # Bring up network
  ${G}cw-plugin-mgr list${N}              # Plugin manager

  ${C}Keys: 1-9 tabs  S scan  A ai  N net  P panic  F filter  Q quit${N}

DONE
)"

rm -rf "$WORKDIR"
ok "Done!"
