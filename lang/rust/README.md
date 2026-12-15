# cw-netup — Rust network module

Cyber-Watchdog network raiser: brings interfaces up, requests a DHCP
lease and verifies connectivity with a ping. Mirrors the C++ `NetUp`
module of the main watchdog binary, with testable logic separated from
the CLI.

## Layout

```
src/lib.rs    core logic + unit tests (no CLI, no network side effects in tests)
src/args.rs   dependency-free argument parsing + tests
src/main.rs   thin CLI front-end
```

## Usage

```
cw-netup                     # autodetect ifaces, raise, DHCP, ping 8.8.8.8
cw-netup eth0 wlan0          # explicit interfaces
cw-netup --list              # list candidate interfaces
cw-netup --list --json       # machine-readable list
cw-netup --host 1.1.1.1 --timeout 5 --json
cw-netup --no-dhcp           # raise links only

exit codes: 0 = online, 1 = offline, 2 = usage error
```

## Build / test

```
cargo build --release
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

Zero external dependencies — plain `std` only, so the module builds
offline and on minimal systems (Rust >= 1.75).

## Behaviour (parity with C++ NetUp)

1. interfaces from `/sys/class/net`, `lo` excluded, sorted; `eth0` fallback
2. `ip link set <if> up`
3. DHCP: `dhclient -1 -q <if>` then `dhcpcd -1 -q <if>`
4. last resort: `networkctl up eth0`, `nmcli networking on`
5. one-shot ICMP check: `ping -c1 -W <timeout> <host>`

## Roadmap

- [ ] plugin form: `cdylib` with C-ABI exports (`cw_plugin_*` per
      `plugins/api/plugin_api.h`) so the C++ `PluginMgr` can load it
- [ ] per-interface IP/MAC report from `ip -j addr`
- [ ] wire `--net-up` in the C++ app to this binary when available
