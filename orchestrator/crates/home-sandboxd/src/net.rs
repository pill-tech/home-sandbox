//! TAP devices on `br-sbx`, fail closed:
//! * every TAP is L2-isolated (`bridge link set dev <tap> isolated on`, read back before the link comes up);
//! * the host's neighbour entry for the lease is pinned (`ip neigh replace <ip> lladdr <mac> nud permanent`),
//!   so no guest can ARP-poison the host's view of another guest (P2-2);
//! * `table bridge home_sandbox_l2` drops every frame from a TAP whose Ethernet source, IPv4 source or ARP
//!   sender is not that TAP's lease, and anything that is neither IPv4 nor ARP. A TAP without its chain hits
//!   the catch-all `iifname "sbx-*" drop`.
//!
//! Any failure deletes what was set up and aborts the VM start.

use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

pub const L2_TABLE: &str = "home_sandbox_l2";

/// Runs host networking commands (`ip`, `bridge`, `nft`). Tests substitute a recorder.
pub trait Runner: Send + Sync {
    /// Run argv; `Ok(stdout)` on exit 0, else `Err` with the command and its stderr.
    fn run(&self, argv: &[&str]) -> Result<String, String>;
    /// Same, with `input` on stdin (`nft -f -` batches: one atomic transaction).
    fn run_input(&self, argv: &[&str], input: &str) -> Result<String, String>;
}

pub struct RealRunner;

fn finish(argv: &[&str], out: std::process::Output) -> Result<String, String> {
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "`{}` failed ({}): {}",
            argv.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

impl Runner for RealRunner {
    fn run(&self, argv: &[&str]) -> Result<String, String> {
        let out = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{}: {e}", argv.join(" ")))?;
        finish(argv, out)
    }

    fn run_input(&self, argv: &[&str], input: &str) -> Result<String, String> {
        let mut child = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", argv.join(" ")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input.as_bytes())
                .map_err(|e| format!("{}: {e}", argv.join(" ")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("{}: {e}", argv.join(" ")))?;
        finish(argv, out)
    }
}

/// `sbx-<8 hex>`: 12 characters, well under IFNAMSIZ.
pub fn tap_name(id: &str) -> String {
    let body = id.strip_prefix("sbx_").unwrap_or(id);
    let hex: String = body.chars().filter(|c| c.is_ascii_hexdigit()).take(8).collect();
    format!("sbx-{hex:0<8}")
}

/// Locally administered unicast MAC derived from the guest IP.
pub fn guest_mac(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("06:00:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
}

/// The per-TAP chain name in `home_sandbox_l2` (`sbx-0123abcd` -> `tap_0123abcd`).
pub fn l2_chain(tap: &str) -> String {
    format!("tap_{}", tap.strip_prefix("sbx-").unwrap_or(tap))
}

/// The whole L2 table, recreated empty (no TAP chains) in one transaction. Startup only: the reconciler
/// has removed every TAP by then, so dropping all per-TAP chains is exactly the orphan cleanup.
pub fn l2_table_reset_batch() -> String {
    format!(
        "add table bridge {t}
delete table bridge {t}
table bridge {t} {{
  map taps {{
    type ifname : verdict
  }}
  chain prerouting {{
    type filter hook prerouting priority -200; policy accept;
    iifname vmap @taps
    iifname \"sbx-*\" counter drop
  }}
}}
",
        t = L2_TABLE
    )
}

/// The per-TAP anti-spoofing chain and its map entry, one transaction.
pub fn l2_tap_batch(tap: &str, ip: Ipv4Addr) -> String {
    let (t, c, mac) = (L2_TABLE, l2_chain(tap), guest_mac(ip));
    format!(
        "add chain bridge {t} {c}
add rule bridge {t} {c} ether saddr != {mac} counter drop
add rule bridge {t} {c} ether type ip ip saddr {ip} accept
add rule bridge {t} {c} ether type arp arp saddr ether {mac} arp saddr ip {ip} accept
add rule bridge {t} {c} counter drop
add element bridge {t} taps {{ \"{tap}\" : jump {c} }}
"
    )
}

pub fn reset_l2_table(r: &dyn Runner) -> Result<(), String> {
    r.run_input(&["nft", "-f", "-"], &l2_table_reset_batch())
        .map(|_| ())
}

/// Remove the TAP, its L2 chain and its pinned neighbour entry. Idempotent: anything already gone is fine.
pub fn teardown_tap(r: &dyn Runner, tap: &str, ip: Option<Ipv4Addr>, bridge: &str) {
    let _ = r.run(&["ip", "link", "del", "dev", tap]);
    let elem = format!("{{ \"{tap}\" }}");
    let _ = r.run(&["nft", "delete", "element", "bridge", L2_TABLE, "taps", &elem]);
    let chain = l2_chain(tap);
    let _ = r.run(&["nft", "flush", "chain", "bridge", L2_TABLE, &chain]);
    let _ = r.run(&["nft", "delete", "chain", "bridge", L2_TABLE, &chain]);
    if let Some(ip) = ip {
        let ip = ip.to_string();
        let _ = r.run(&["ip", "neigh", "del", &ip, "dev", bridge]);
    }
}

/// Create (owned by the VM's own uid), L2-filter, enslave, isolate, verify, pin the neighbour, then bring
/// up. Fails closed: any error removes everything set up so far.
pub fn setup_tap(
    r: &dyn Runner,
    tap: &str,
    bridge: &str,
    mtu: u32,
    owner_uid: u32,
    ip: Ipv4Addr,
) -> Result<(), String> {
    if let Err(e) = setup_inner(r, tap, bridge, mtu, owner_uid, ip) {
        teardown_tap(r, tap, Some(ip), bridge);
        return Err(format!("TAP setup aborted (VM not started): {e}"));
    }
    Ok(())
}

fn setup_inner(
    r: &dyn Runner,
    tap: &str,
    bridge: &str,
    mtu: u32,
    owner_uid: u32,
    ip: Ipv4Addr,
) -> Result<(), String> {
    let uid = owner_uid.to_string();
    let mtu = mtu.to_string();
    let (ips, mac) = (ip.to_string(), guest_mac(ip));
    r.run(&["ip", "tuntap", "add", "dev", tap, "mode", "tap", "user", &uid])?;
    r.run(&["ip", "link", "set", "dev", tap, "mtu", &mtu])?;
    // The filter exists before the TAP joins the bridge.
    r.run_input(&["nft", "-f", "-"], &l2_tap_batch(tap, ip))?;
    r.run(&["ip", "link", "set", "dev", tap, "master", bridge])?;
    r.run(&["bridge", "link", "set", "dev", tap, "isolated", "on"])?;
    let shown = r.run(&["bridge", "-d", "link", "show", "dev", tap])?;
    if !shown.contains("isolated on") {
        return Err(format!("{tap}: bridge port isolation is not on after setting it"));
    }
    r.run(&[
        "ip",
        "neigh",
        "replace",
        &ips,
        "lladdr",
        &mac,
        "dev",
        bridge,
        "nud",
        "permanent",
    ])?;
    r.run(&["ip", "link", "set", "dev", tap, "up"]).map(|_| ())
}

/// Names of all `sbx-*` links on the host (`ip -o link show`).
pub fn list_sbx_taps(r: &dyn Runner) -> Vec<String> {
    let out = r.run(&["ip", "-o", "link", "show"]).unwrap_or_default();
    out.lines()
        .filter_map(|l| l.split(": ").nth(1))
        .map(|n| n.split('@').next().unwrap_or(n).trim().to_string())
        .filter(|n| n.starts_with("sbx-") && n.len() <= 15)
        .collect()
}

/// Permanent neighbour entries on `bridge` whose address lies in `first..=last` (the lease pool).
pub fn list_pinned_neighbours(
    r: &dyn Runner,
    bridge: &str,
    first: Ipv4Addr,
    last: Ipv4Addr,
) -> Vec<Ipv4Addr> {
    let out = r
        .run(&["ip", "-4", "neigh", "show", "dev", bridge, "nud", "permanent"])
        .unwrap_or_default();
    let (lo, hi) = (u32::from(first), u32::from(last));
    out.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|a| a.parse::<Ipv4Addr>().ok())
        .filter(|ip| (lo..=hi).contains(&u32::from(*ip)))
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records every command (stdin batches appended after a newline); fails any command containing
    /// `fail_on`; answers `show` queries.
    #[derive(Default)]
    pub struct Recorder {
        pub calls: Mutex<Vec<String>>,
        pub fail_on: Mutex<Option<String>>,
        pub isolated_readback: Mutex<bool>,
        pub links: Mutex<Vec<String>>,
        pub neighbours: Mutex<Vec<String>>,
        /// `(argv[0], program)`: commands run for real (as `program`) once recorded and past `fail_on` (OSS Phase 2
        /// rebase tests format a real `upper.ext4.new` with `mkfs.ext4 -d`).
        pub real: Mutex<Vec<(String, String)>>,
    }

    impl Recorder {
        pub fn new() -> Recorder {
            Recorder {
                isolated_readback: Mutex::new(true),
                ..Default::default()
            }
        }
        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        pub fn has(&self, needle: &str) -> bool {
            self.calls().iter().any(|c| c.contains(needle))
        }
    }

    impl Runner for Recorder {
        fn run_input(&self, argv: &[&str], input: &str) -> Result<String, String> {
            let line = format!("{}\n{input}", argv.join(" "));
            self.calls.lock().unwrap().push(line.clone());
            if let Some(f) = self.fail_on.lock().unwrap().as_deref() {
                if line.contains(f) {
                    return Err(format!("`{}` failed", argv.join(" ")));
                }
            }
            Ok(String::new())
        }

        fn run(&self, argv: &[&str]) -> Result<String, String> {
            let line = argv.join(" ");
            self.calls.lock().unwrap().push(line.clone());
            if let Some(f) = self.fail_on.lock().unwrap().as_deref() {
                if line.contains(f) {
                    return Err(format!("`{line}` failed"));
                }
            }
            let real = self
                .real
                .lock()
                .unwrap()
                .iter()
                .find(|(n, _)| n == argv[0])
                .map(|(_, p)| p.clone());
            if let Some(prog) = real {
                let mut v = argv.to_vec();
                v[0] = &prog;
                return RealRunner.run(&v);
            }
            if line.starts_with("bridge -d link show") {
                let iso = *self.isolated_readback.lock().unwrap();
                return Ok(format!(
                    "7: {}: <BROADCAST> master br-sbx\n    hairpin off isolated {}\n",
                    argv[5],
                    if iso { "on" } else { "off" }
                ));
            }
            if line == "ip -o link show" {
                let links = self.links.lock().unwrap();
                return Ok(links
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        format!(
                            "{}: {n}: <BROADCAST,MULTICAST> mtu 1380\\    link/ether x\n",
                            i + 1
                        )
                    })
                    .collect());
            }
            if line.starts_with("ip -4 neigh show dev ") {
                return Ok(self.neighbours.lock().unwrap().join("\n"));
            }
            if let Some(rest) = line.strip_prefix("ip link del dev ") {
                self.links.lock().unwrap().retain(|l| l != rest);
            }
            if let Some(rest) = line.strip_prefix("ip neigh del ") {
                let ip = rest.split_whitespace().next().unwrap_or("");
                self.neighbours
                    .lock()
                    .unwrap()
                    .retain(|l| l.split_whitespace().next() != Some(ip));
            }
            Ok(String::new())
        }
    }

    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(10, 200, 0, 10)
    }

    fn pos(c: &[String], needle: &str) -> usize {
        c.iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not in {c:#?}"))
    }

    #[test]
    fn filter_isolation_and_pin_before_up() {
        let r = Recorder::new();
        setup_tap(&r, "sbx-deadbeef", "br-sbx", 1380, 2_000_003, ip()).unwrap();
        let c = r.calls();
        let nft = pos(&c, "add element bridge home_sandbox_l2 taps");
        let master = pos(&c, "ip link set dev sbx-deadbeef master br-sbx");
        let iso = pos(&c, "bridge link set dev sbx-deadbeef isolated on");
        let pin = pos(
            &c,
            "ip neigh replace 10.200.0.10 lladdr 06:00:0a:c8:00:0a dev br-sbx nud permanent",
        );
        let up = pos(&c, "ip link set dev sbx-deadbeef up");
        assert!(nft < master && master < iso && iso < pin && pin < up, "{c:#?}");
        assert!(c.contains(&"ip link set dev sbx-deadbeef mtu 1380".to_string()));
        assert!(c.contains(&"ip tuntap add dev sbx-deadbeef mode tap user 2000003".to_string()));
        let batch = &c[nft];
        assert!(batch.starts_with("nft -f -\n"));
        for rule in [
            "add chain bridge home_sandbox_l2 tap_deadbeef",
            "tap_deadbeef ether saddr != 06:00:0a:c8:00:0a counter drop",
            "tap_deadbeef ether type ip ip saddr 10.200.0.10 accept",
            "tap_deadbeef ether type arp arp saddr ether 06:00:0a:c8:00:0a arp saddr ip 10.200.0.10 accept",
            "tap_deadbeef counter drop",
            "taps { \"sbx-deadbeef\" : jump tap_deadbeef }",
        ] {
            assert!(batch.contains(rule), "{rule} missing in {batch}");
        }
        // The final drop comes after both accepts: nothing but the lease's IPv4 and ARP passes.
        let last_drop = batch.rfind("tap_deadbeef counter drop").unwrap();
        assert!(batch.find("arp saddr ip").unwrap() < last_drop);
    }

    #[test]
    fn every_step_failure_rolls_back_everything() {
        for step in [
            "tuntap add",
            "mtu 1380",
            "nft -f -",
            "master br-sbx",
            "isolated on",
            "nud permanent",
            " up",
        ] {
            let r = Recorder::new();
            *r.fail_on.lock().unwrap() = Some(step.into());
            let e = setup_tap(&r, "sbx-00000001", "br-sbx", 1380, 2_000_003, ip()).unwrap_err();
            assert!(e.contains("aborted"), "{step}: {e}");
            let c = r.calls();
            if step != " up" {
                assert!(
                    !c.iter().any(|l| l == "ip link set dev sbx-00000001 up"),
                    "{step}"
                );
            }
            for cleanup in [
                "ip link del dev sbx-00000001",
                "nft delete element bridge home_sandbox_l2 taps { \"sbx-00000001\" }",
                "nft delete chain bridge home_sandbox_l2 tap_00000001",
                "ip neigh del 10.200.0.10 dev br-sbx",
            ] {
                assert!(
                    c.contains(&cleanup.to_string()),
                    "{step}: no `{cleanup}` in {c:#?}"
                );
            }
        }
    }

    #[test]
    fn isolation_readback_off_aborts() {
        let r = Recorder::new();
        *r.isolated_readback.lock().unwrap() = false;
        assert!(setup_tap(&r, "sbx-00000002", "br-sbx", 1380, 2_000_003, ip()).is_err());
        let c = r.calls();
        assert!(!c.iter().any(|l| l.ends_with(" up")));
        assert!(c.contains(&"ip link del dev sbx-00000002".to_string()));
    }

    #[test]
    fn reset_batch_recreates_the_table_atomically() {
        let b = l2_table_reset_batch();
        let add = b.find("add table bridge home_sandbox_l2").unwrap();
        let del = b.find("delete table bridge home_sandbox_l2").unwrap();
        let def = b.find("table bridge home_sandbox_l2 {").unwrap();
        assert!(add < del && del < def);
        assert!(b.contains("type filter hook prerouting priority -200; policy accept;"));
        assert!(b.find("iifname vmap @taps").unwrap() < b.find("iifname \"sbx-*\" counter drop").unwrap());
        let r = Recorder::new();
        reset_l2_table(&r).unwrap();
        assert!(r.calls()[0].starts_with("nft -f -\nadd table bridge home_sandbox_l2"));
    }

    #[test]
    fn names() {
        assert_eq!(tap_name("sbx_0123456789abcdef"), "sbx-01234567");
        assert!(tap_name("sbx_0123456789abcdef").len() <= 15);
        assert_eq!(guest_mac(Ipv4Addr::new(10, 200, 1, 2)), "06:00:0a:c8:01:02");
        assert_eq!(l2_chain("sbx-01234567"), "tap_01234567");
        let r = Recorder::new();
        *r.links.lock().unwrap() = vec!["lo".into(), "br-sbx".into(), "sbx-01234567".into()];
        assert_eq!(list_sbx_taps(&r), vec!["sbx-01234567".to_string()]);
        *r.neighbours.lock().unwrap() = vec![
            "10.200.0.10 lladdr 06:00:0a:c8:00:0a PERMANENT".into(),
            "10.200.0.1 lladdr aa:bb:cc:dd:ee:ff PERMANENT".into(),
            "192.168.1.1 lladdr aa:bb:cc:dd:ee:00 PERMANENT".into(),
            "10.200.3.7 lladdr 06:00:0a:c8:03:07 PERMANENT".into(),
        ];
        assert_eq!(
            list_pinned_neighbours(
                &r,
                "br-sbx",
                Ipv4Addr::new(10, 200, 0, 10),
                Ipv4Addr::new(10, 200, 254, 254)
            ),
            vec![Ipv4Addr::new(10, 200, 0, 10), Ipv4Addr::new(10, 200, 3, 7)]
        );
    }

    /// Real `ip`/`bridge`/`nft` against the kernel, in a throwaway network namespace. Needs root:
    /// `sudo unshare -n <test binary> --ignored --exact net::tests::real_netns_tap_lifecycle`
    /// (run on a KVM build host).
    #[test]
    #[ignore]
    fn real_netns_tap_lifecycle() {
        let r = RealRunner;
        let br = "br-sbxt";
        let _ = r.run(&["ip", "link", "del", "dev", br]);
        r.run(&["ip", "link", "add", br, "type", "bridge"]).unwrap();
        r.run(&["ip", "addr", "add", "10.200.0.1/16", "dev", br]).unwrap();
        r.run(&["ip", "link", "set", br, "up"]).unwrap();
        reset_l2_table(&r).unwrap();
        reset_l2_table(&r).unwrap(); // idempotent
        let (tap, ip) = ("sbx-0000beef", Ipv4Addr::new(10, 200, 0, 10));
        setup_tap(&r, tap, br, 1380, 2_000_003, ip).unwrap();
        let chain = r
            .run(&["nft", "list", "chain", "bridge", L2_TABLE, "tap_0000beef"])
            .unwrap();
        for want in [
            "ether saddr != 06:00:0a:c8:00:0a",
            "ip saddr 10.200.0.10 accept",
            "arp saddr ether 06:00:0a:c8:00:0a arp saddr ip 10.200.0.10 accept",
        ] {
            assert!(chain.contains(want), "{want} not in {chain}");
        }
        let map = r
            .run(&["nft", "list", "map", "bridge", L2_TABLE, "taps"])
            .unwrap();
        assert!(map.contains("\"sbx-0000beef\" : jump tap_0000beef"), "{map}");
        let neigh = r
            .run(&["ip", "-4", "neigh", "show", "dev", br, "nud", "permanent"])
            .unwrap();
        assert!(neigh.contains("10.200.0.10 lladdr 06:00:0a:c8:00:0a"), "{neigh}");
        assert_eq!(
            list_pinned_neighbours(&r, br, ip, Ipv4Addr::new(10, 200, 254, 254)),
            vec![ip]
        );
        let link = r.run(&["bridge", "-d", "link", "show", "dev", tap]).unwrap();
        assert!(link.contains("isolated on"), "{link}");
        // The owner over netlink (IFLA_TUN_OWNER): /sys/class/net belongs to the host netns under
        // `unshare -n` unless sysfs is remounted, so sysfs is only the fallback.
        let details = r.run(&["ip", "-d", "link", "show", "dev", tap]).unwrap();
        let owner = std::fs::read_to_string(format!("/sys/class/net/{tap}/owner")).unwrap_or_default();
        assert!(
            details.contains("user 2000003") || owner.trim() == "2000003",
            "TAP owner is not 2000003: {details} / sysfs {owner:?}"
        );
        // A second TAP with a failing step leaves nothing behind.
        let (tap2, ip2) = ("sbx-0000cafe", Ipv4Addr::new(10, 200, 0, 11));
        assert!(setup_tap(&r, tap2, "br-missing", 1380, 2_000_004, ip2).is_err());
        assert!(!list_sbx_taps(&r).contains(&tap2.to_string()));
        assert!(r
            .run(&["nft", "list", "chain", "bridge", L2_TABLE, "tap_0000cafe"])
            .is_err());
        teardown_tap(&r, tap, Some(ip), br);
        teardown_tap(&r, tap, Some(ip), br); // idempotent
        assert!(list_sbx_taps(&r).is_empty());
        assert!(r
            .run(&["nft", "list", "chain", "bridge", L2_TABLE, "tap_0000beef"])
            .is_err());
        let map = r
            .run(&["nft", "list", "map", "bridge", L2_TABLE, "taps"])
            .unwrap();
        assert!(!map.contains("sbx-0000beef"), "{map}");
        assert!(list_pinned_neighbours(&r, br, ip, Ipv4Addr::new(10, 200, 254, 254)).is_empty());
        let _ = r.run(&["ip", "link", "del", "dev", br]);
        let _ = r.run(&["nft", "delete", "table", "bridge", L2_TABLE]);
    }
}
