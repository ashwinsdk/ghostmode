use std::fs;
use std::net::ToSocketAddrs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::init;
use crate::preflight::{
    apply_ip6_killswitch, detect_tor_uid, log_verbose, remove_tor_iptables, run_sudo,
    run_sudo_quiet, run_sudo_with_stdin,
};

const MULTIHOP_NETNS: &str = "ghost_exit";
const MULTIHOP_ENTRY_TABLE: &str = "51820";
const MULTIHOP_TABLE: &str = "51821";
const OPENVPN_PID_FILE: &str = "/run/ghostmode-openvpn.pid";
const OPENVPN_LOG_FILE: &str = "/run/ghostmode-openvpn.log";
const WG_RUN_DIR: &str = "/run/ghostmode";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum EgressMode {
    #[default]
    Tor,
    Vpn,
    Multihop,
    TorExit,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            EgressMode::Tor => "tor",
            EgressMode::Vpn => "vpn",
            EgressMode::Multihop => "multihop",
            EgressMode::TorExit => "tor-exit",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct WgConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: String,
}

impl WgConfig {
    pub fn ipv4_address(&self) -> Option<&str> {
        self.addresses
            .iter()
            .map(String::as_str)
            .find(|a| !a.contains(':'))
    }

    pub fn ipv4_dns(&self) -> Vec<&str> {
        self.dns
            .iter()
            .map(String::as_str)
            .filter(|d| !d.contains(':'))
            .collect()
    }

    pub fn to_wg_setconf_with_endpoint(&self, endpoint: &str) -> String {
        let mut out = format!(
            "[Interface]\nPrivateKey = {}\n\n[Peer]\nPublicKey = {}\n",
            self.private_key, self.public_key
        );
        if let Some(ref psk) = self.preshared_key {
            out.push_str(&format!("PresharedKey = {psk}\n"));
        }
        out.push_str(&format!(
            "Endpoint = {}\nAllowedIPs = {}\nPersistentKeepalive = 25\n",
            endpoint,
            if self.allowed_ips.is_empty() {
                "0.0.0.0/0"
            } else {
                &self.allowed_ips
            }
        ));
        out
    }
}

fn resolve_endpoint_ipv4(endpoint: &str) -> Result<String, String> {
    let addrs = endpoint
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve WireGuard endpoint '{endpoint}': {e}"))?;
    for addr in addrs {
        if addr.is_ipv4() {
            return Ok(addr.to_string());
        }
    }
    Err(format!("No IPv4 address found for endpoint '{endpoint}'"))
}

pub fn parse_wg_config(raw: &str) -> Result<WgConfig, String> {
    let mut cfg = WgConfig::default();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "privatekey" => cfg.private_key = val.to_string(),
            "address" => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cfg.addresses.push(item.to_string());
                }
            }
            "dns" => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cfg.dns.push(item.to_string());
                }
            }
            "publickey" => cfg.public_key = val.to_string(),
            "presharedkey" => cfg.preshared_key = Some(val.to_string()),
            "endpoint" => cfg.endpoint = val.to_string(),
            "allowedips" => cfg.allowed_ips = val.to_string(),
            _ => {}
        }
    }
    if cfg.private_key.is_empty() || cfg.public_key.is_empty() || cfg.endpoint.is_empty() {
        return Err("Invalid WireGuard config: missing PrivateKey, PublicKey, or Endpoint".into());
    }
    Ok(cfg)
}

fn sudo_file_exists(path: &str, pw: &mut Option<String>) -> bool {
    run_sudo_quiet(&["test", "-f", path], pw)
        .map(|c| c == 0)
        .unwrap_or(false)
}

fn sudo_read_file(path: &str, pw: &mut Option<String>) -> Result<String, String> {
    if let Ok(content) = fs::read_to_string(path) {
        return Ok(content);
    }
    let mut cmd = Command::new("sudo");
    if pw.is_none() {
        cmd.arg("-n");
    }
    let out = cmd
        .args(["cat", path])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to read {path} with sudo: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(format!("Failed to read {path} (sudo cat exited {:?})", out.status.code()))
    }
}

pub fn build_vpn_filter_rules(
    iface: &str,
    fwmark: Option<&str>,
    allow_tor_uid: Option<&str>,
    allow_udp_endpoint: Option<(&str, &str)>,
    allow_inner_wg: Option<(&str, &str, &str)>,
) -> Vec<Vec<String>> {
    let mut rules = vec![
        vec![
            "-A",
            "GHOSTMODE_VPN_OUT",
            "-p",
            "tcp",
            "--sport",
            "22",
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        vec!["-A", "GHOSTMODE_VPN_OUT", "-o", "lo", "-j", "ACCEPT"]
            .into_iter()
            .map(String::from)
            .collect(),
        vec!["-A", "GHOSTMODE_VPN_OUT", "-d", "127.0.0.0/8", "-j", "ACCEPT"]
            .into_iter()
            .map(String::from)
            .collect(),
        vec!["-A", "GHOSTMODE_VPN_OUT", "-o", iface, "-j", "ACCEPT"]
            .into_iter()
            .map(String::from)
            .collect(),
    ];
    if let Some(mark) = fwmark {
        rules.push(
            vec![
                "-A",
                "GHOSTMODE_VPN_OUT",
                "-m",
                "mark",
                "--mark",
                mark,
                "-j",
                "ACCEPT",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
    }
    if let Some(uid) = allow_tor_uid {
        rules.push(
            vec![
                "-A",
                "GHOSTMODE_VPN_OUT",
                "-m",
                "owner",
                "--uid-owner",
                uid,
                "-j",
                "ACCEPT",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
    }
    if let Some((ip, port)) = allow_udp_endpoint {
        rules.push(
            vec![
                "-A",
                "GHOSTMODE_VPN_OUT",
                "-d",
                ip,
                "-p",
                "udp",
                "--dport",
                port,
                "-j",
                "ACCEPT",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
    }
    if let Some((outer_iface, inner_ip, inner_port)) = allow_inner_wg {
        rules.push(
            vec![
                "-A",
                "GHOSTMODE_VPN_OUT",
                "-o",
                outer_iface,
                "-d",
                inner_ip,
                "-p",
                "udp",
                "--dport",
                inner_port,
                "-j",
                "ACCEPT",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
    }
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-o", "tailscale0", "-j", "ACCEPT"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-d", "100.64.0.0/10", "-j", "ACCEPT"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-d", "192.168.0.0/16", "-p", "udp", "--dport", "53", "-j", "REJECT"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-d", "192.168.0.0/16", "-p", "tcp", "--dport", "53", "-j", "REJECT"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-d", "192.168.0.0/16", "-j", "RETURN"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules.push(
        vec!["-A", "GHOSTMODE_VPN_OUT", "-j", "REJECT"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    rules
}

fn run_iptables_cmd(args: &[&str], pw: &mut Option<String>) -> Result<(), String> {
    let mut full = vec!["iptables"];
    full.extend_from_slice(args);
    let code = run_sudo(&full, pw)?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!("iptables {} exited with {code}", args.join(" ")))
    }
}

pub fn remove_vpn_iptables(pw: &mut Option<String>) {
    let _ = run_sudo_quiet(&["iptables", "-D", "OUTPUT", "-j", "GHOSTMODE_VPN_OUT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-F", "GHOSTMODE_VPN_OUT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-X", "GHOSTMODE_VPN_OUT"], pw);
}

fn apply_vpn_iptables(
    iface: &str,
    fwmark: Option<&str>,
    allow_tor_uid: Option<&str>,
    allow_udp_endpoint: Option<(&str, &str)>,
    allow_inner_wg: Option<(&str, &str, &str)>,
    pw: &mut Option<String>,
) -> Result<(), String> {
    let _ = remove_tor_iptables(pw, false);
    remove_vpn_iptables(pw);

    run_iptables_cmd(&["-N", "GHOSTMODE_VPN_OUT"], pw)?;
    for rule in build_vpn_filter_rules(
        iface,
        fwmark,
        allow_tor_uid,
        allow_udp_endpoint,
        allow_inner_wg,
    ) {
        let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
        run_iptables_cmd(&refs, pw)?;
    }
    run_iptables_cmd(&["-I", "OUTPUT", "1", "-j", "GHOSTMODE_VPN_OUT"], pw)?;
    apply_ip6_killswitch(pw)?;
    Ok(())
}

fn read_wg_fwmark(iface: &str, pw: &mut Option<String>) -> Option<String> {
    let mut cmd = Command::new("sudo");
    if pw.is_none() {
        cmd.arg("-n");
    }
    let out = cmd
        .args(["wg", "show", iface, "fwmark"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() || val == "off" {
        None
    } else {
        Some(val)
    }
}

fn pin_resolvectl_dns(iface: &str, dns_servers: &[&str], pw: &mut Option<String>) {
    if dns_servers.is_empty() || !init::command_exists("resolvectl") {
        return;
    }
    let mut args = vec!["resolvectl", "dns", iface];
    args.extend_from_slice(dns_servers);
    let _ = run_sudo(&args, pw);
    let _ = run_sudo(&["resolvectl", "domain", iface, "~."], pw);
}

fn revert_resolvectl_dns(iface: &str, pw: &mut Option<String>) {
    if init::command_exists("resolvectl") {
        let _ = run_sudo_quiet(&["resolvectl", "revert", iface], pw);
    }
}

pub fn strip_ipv6_from_wg_conf(raw: &str) -> String {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if matches!(key.as_str(), "address" | "dns" | "allowedips") {
                let v4_items: Vec<&str> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty() && !item.contains(':'))
                    .collect();
                if v4_items.is_empty() {
                    continue;
                }
                out.push(format!("{} = {}", k.trim(), v4_items.join(", ")));
                continue;
            }
        }
        out.push(line.to_string());
    }
    out.join("\n") + "\n"
}

pub fn inject_wg_table_off(raw: &str) -> String {
    let mut out = Vec::new();
    let mut inserted = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("table") || key.eq_ignore_ascii_case("dns") {
                continue;
            }
        }
        out.push(line.to_string());
        if trimmed.eq_ignore_ascii_case("[interface]") && !inserted {
            out.push("Table = off".to_string());
            inserted = true;
        }
    }
    out.join("\n") + "\n"
}

fn wg_quick_up_safe(
    wg_iface: &str,
    raw_conf: &str,
    force_run_conf: bool,
    pw: &mut Option<String>,
) -> Result<(), String> {
    let ipv6_disabled = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    let conf_arg = if ipv6_disabled || force_run_conf {
        let sanitized = if ipv6_disabled {
            strip_ipv6_from_wg_conf(raw_conf)
        } else {
            raw_conf.to_string()
        };
        let run_conf = format!("{WG_RUN_DIR}/{wg_iface}.conf");
        run_sudo(&["mkdir", "-p", WG_RUN_DIR], pw)?;
        run_sudo_with_stdin(&["tee", &run_conf], &sanitized, pw)?;
        run_sudo(&["chmod", "600", &run_conf], pw)?;
        run_conf
    } else {
        wg_iface.to_string()
    };

    let _ = run_sudo_quiet(&["wg-quick", "down", &conf_arg], pw);
    let code = run_sudo(&["wg-quick", "up", &conf_arg], pw)?;
    if code != 0 {
        return Err(format!("wg-quick up {wg_iface} exited with {code}"));
    }
    Ok(())
}

fn wg_quick_down_safe(wg_iface: &str, pw: &mut Option<String>) {
    let run_conf = format!("{WG_RUN_DIR}/{wg_iface}.conf");
    if sudo_file_exists(&run_conf, pw) {
        let _ = run_sudo_quiet(&["wg-quick", "down", &run_conf], pw);
        let _ = run_sudo_quiet(&["rm", "-f", &run_conf], pw);
    } else {
        let _ = run_sudo_quiet(&["wg-quick", "down", wg_iface], pw);
    }
}

pub fn query_public_ipv4() -> Result<String, String> {
    let out = Command::new("curl")
        .args([
            "-4",
            "-sS",
            "--max-time",
            "30",
            "--retry",
            "1",
            "https://api.ipify.org",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to run curl egress check: {e}"))?;
    if !out.status.success() {
        return Err(format!("Egress IP check exited with {:?}", out.status.code()));
    }
    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if ip.is_empty() {
        return Err("Empty egress IP response".into());
    }
    Ok(ip)
}

pub fn apply_vpn_mode(
    wg_iface: &str,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<String, String> {
    let conf_path = format!("/etc/wireguard/{wg_iface}.conf");
    if !sudo_file_exists(&conf_path, pw) {
        return Err(format!(
            "WireGuard config not found at {conf_path}; place your .conf there first"
        ));
    }
    let raw = sudo_read_file(&conf_path, pw)?;
    let wg_cfg = parse_wg_config(&raw)?;

    wg_quick_up_safe(wg_iface, &raw, false, pw)?;

    let fwmark = read_wg_fwmark(wg_iface, pw);
    let dns = wg_cfg.ipv4_dns();
    pin_resolvectl_dns(wg_iface, &dns, pw);

    if let Err(e) = apply_vpn_iptables(wg_iface, fwmark.as_deref(), None, None, None, pw) {
        let _ = remove_vpn_mode(wg_iface, pw, false);
        return Err(e);
    }

    log_verbose(verbose, &format!("WireGuard {wg_iface} up; verifying egress IP"));
    let res = query_public_ipv4();
    if res.is_err() {
        let _ = remove_vpn_mode(wg_iface, pw, false);
    }
    res
}

pub fn remove_vpn_mode(
    wg_iface: &str,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<(), String> {
    remove_vpn_iptables(pw);
    let _ = remove_tor_iptables(pw, false);
    revert_resolvectl_dns(wg_iface, pw);
    wg_quick_down_safe(wg_iface, pw);
    log_verbose(verbose, &format!("stopped WireGuard {wg_iface}"));
    Ok(())
}

pub fn apply_multihop_mode(
    wg_entry: &str,
    wg_exit: &str,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<String, String> {
    let entry_path = format!("/etc/wireguard/{wg_entry}.conf");
    let exit_path = format!("/etc/wireguard/{wg_exit}.conf");
    if !sudo_file_exists(&entry_path, pw) || !sudo_file_exists(&exit_path, pw) {
        return Err(format!(
            "Multihop requires both {entry_path} (entry) and {exit_path} (exit)"
        ));
    }

    let entry_raw = sudo_read_file(&entry_path, pw)?;
    let entry_cfg = parse_wg_config(&entry_raw)?;
    let exit_raw = sudo_read_file(&exit_path, pw)?;
    let exit_cfg = parse_wg_config(&exit_raw)?;
    let exit_addr = exit_cfg
        .ipv4_address()
        .ok_or_else(|| format!("{exit_path} missing IPv4 Address"))?;

    let _ = remove_multihop_mode(wg_entry, wg_exit, pw, false);

    let entry_endpoint_v4 = resolve_endpoint_ipv4(&entry_cfg.endpoint)?;
    let (entry_ip, entry_port) = entry_endpoint_v4
        .rsplit_once(':')
        .ok_or_else(|| format!("Invalid entry endpoint '{entry_endpoint_v4}'"))?;
    let entry_ip = entry_ip.to_string();
    let entry_port = entry_port.to_string();

    let exit_endpoint_v4 = resolve_endpoint_ipv4(&exit_cfg.endpoint)?;
    let (exit_ip, exit_port) = exit_endpoint_v4
        .rsplit_once(':')
        .ok_or_else(|| format!("Invalid exit endpoint '{exit_endpoint_v4}'"))?;
    let exit_ip = exit_ip.to_string();
    let exit_port = exit_port.to_string();

    let entry_no_table = inject_wg_table_off(&entry_raw);
    wg_quick_up_safe(wg_entry, &entry_no_table, true, pw)?;

    let setup_res = (|| -> Result<String, String> {
        run_sudo(
            &[
                "ip",
                "route",
                "replace",
                "default",
                "dev",
                wg_entry,
                "table",
                MULTIHOP_ENTRY_TABLE,
            ],
            pw,
        )?;
        run_sudo(
            &[
                "ip",
                "rule",
                "add",
                "to",
                &format!("{entry_ip}/32"),
                "lookup",
                "main",
                "priority",
                "88",
            ],
            pw,
        )?;
        run_sudo(
            &[
                "ip",
                "rule",
                "add",
                "to",
                &format!("{exit_ip}/32"),
                "lookup",
                MULTIHOP_ENTRY_TABLE,
                "priority",
                "89",
            ],
            pw,
        )?;
        run_sudo(&["ip", "netns", "add", MULTIHOP_NETNS], pw)?;
        run_sudo(
            &[
                "ip",
                "link",
                "add",
                "veth_host",
                "type",
                "veth",
                "peer",
                "name",
                "veth_exit",
            ],
            pw,
        )?;
        run_sudo(&["ip", "link", "set", "veth_exit", "netns", MULTIHOP_NETNS], pw)?;
        run_sudo(&["ip", "addr", "add", "10.200.0.1/30", "dev", "veth_host"], pw)?;
        run_sudo(&["ip", "link", "set", "veth_host", "up"], pw)?;

        run_sudo(
            &[
                "ip",
                "-n",
                MULTIHOP_NETNS,
                "addr",
                "add",
                "10.200.0.2/30",
                "dev",
                "veth_exit",
            ],
            pw,
        )?;
        run_sudo(&["ip", "-n", MULTIHOP_NETNS, "link", "set", "lo", "up"], pw)?;
        run_sudo(
            &["ip", "-n", MULTIHOP_NETNS, "link", "set", "veth_exit", "up"],
            pw,
        )?;

        run_sudo(&["ip", "link", "add", wg_exit, "type", "wireguard"], pw)?;
        run_sudo(&["ip", "link", "set", wg_exit, "netns", MULTIHOP_NETNS], pw)?;
        run_sudo_with_stdin(
            &["ip", "netns", "exec", MULTIHOP_NETNS, "wg", "setconf", wg_exit, "/dev/stdin"],
            &exit_cfg.to_wg_setconf_with_endpoint(&exit_endpoint_v4),
            pw,
        )?;
        run_sudo(
            &["ip", "-n", MULTIHOP_NETNS, "addr", "add", exit_addr, "dev", wg_exit],
            pw,
        )?;
        run_sudo(
            &["ip", "-n", MULTIHOP_NETNS, "link", "set", wg_exit, "mtu", "1280", "up"],
            pw,
        )?;
        run_sudo(
            &["ip", "-n", MULTIHOP_NETNS, "route", "replace", "default", "dev", wg_exit],
            pw,
        )?;
        run_sudo(
            &[
                "ip",
                "netns",
                "exec",
                MULTIHOP_NETNS,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ],
            pw,
        )?;
        run_sudo(
            &[
                "ip",
                "netns",
                "exec",
                MULTIHOP_NETNS,
                "iptables",
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                wg_exit,
                "-j",
                "MASQUERADE",
            ],
            pw,
        )?;
        run_sudo(
            &[
                "ip",
                "netns",
                "exec",
                MULTIHOP_NETNS,
                "iptables",
                "-t",
                "mangle",
                "-A",
                "FORWARD",
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
            pw,
        )?;

        run_sudo(
            &[
                "ip",
                "route",
                "replace",
                "default",
                "via",
                "10.200.0.2",
                "dev",
                "veth_host",
                "table",
                MULTIHOP_TABLE,
            ],
            pw,
        )?;
        run_sudo(
            &["ip", "rule", "add", "to", "192.168.0.0/16", "lookup", "main", "priority", "90"],
            pw,
        )?;
        run_sudo(
            &["ip", "rule", "add", "to", "100.64.0.0/10", "lookup", "main", "priority", "91"],
            pw,
        )?;
        run_sudo(
            &["ip", "rule", "add", "lookup", MULTIHOP_TABLE, "priority", "100"],
            pw,
        )?;

        let dns = exit_cfg.ipv4_dns();
        pin_resolvectl_dns("veth_host", &dns, pw);
        apply_vpn_iptables(
            "veth_host",
            None,
            None,
            Some((&entry_ip, &entry_port)),
            Some((wg_entry, &exit_ip, &exit_port)),
            pw,
        )?;

        log_verbose(verbose, "2-hop WireGuard multihop active; verifying egress IP");
        query_public_ipv4()
    })();

    if setup_res.is_err() {
        let _ = remove_multihop_mode(wg_entry, wg_exit, pw, false);
    }
    setup_res
}

pub fn remove_multihop_mode(
    wg_entry: &str,
    _wg_exit: &str,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<(), String> {
    remove_vpn_iptables(pw);
    let _ = remove_tor_iptables(pw, false);
    revert_resolvectl_dns("veth_host", pw);
    for prio in ["88", "89", "90", "91", "92", "100"] {
        let _ = run_sudo_quiet(&["ip", "rule", "del", "priority", prio], pw);
    }
    let _ = run_sudo_quiet(&["ip", "route", "flush", "table", MULTIHOP_ENTRY_TABLE], pw);
    let _ = run_sudo_quiet(&["ip", "route", "flush", "table", MULTIHOP_TABLE], pw);
    let _ = run_sudo_quiet(&["ip", "link", "del", "veth_host"], pw);
    let _ = run_sudo_quiet(&["ip", "netns", "del", MULTIHOP_NETNS], pw);
    wg_quick_down_safe(wg_entry, pw);
    log_verbose(verbose, "stopped 2-hop WireGuard multihop");
    Ok(())
}

pub fn apply_tor_exit_mode(
    ovpn_config: &str,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<String, String> {
    if !sudo_file_exists(ovpn_config, pw) {
        return Err(format!(
            "OpenVPN config not found at {ovpn_config}; place a TCP .ovpn profile there first"
        ));
    }

    let tor_uid = detect_tor_uid()?;
    let _ = remove_tor_exit_mode(pw, false);

    let code = run_sudo(
        &[
            "openvpn",
            "--config",
            ovpn_config,
            "--proto",
            "tcp-client",
            "--socks-proxy",
            "127.0.0.1",
            "9050",
            "--socks-proxy-retry",
            "--daemon",
            "--log",
            OPENVPN_LOG_FILE,
            "--writepid",
            OPENVPN_PID_FILE,
        ],
        pw,
    )?;
    if code != 0 {
        return Err(format!("openvpn exited with {code}"));
    }

    let mut tun_ready = false;
    for _ in 0..35 {
        let has_route = Command::new("ip")
            .args(["route", "show", "dev", "tun0"])
            .stdin(Stdio::null())
            .output()
            .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false);
        if has_route {
            tun_ready = true;
            break;
        }
        if let Ok(log_txt) = sudo_read_file(OPENVPN_LOG_FILE, pw) {
            if log_txt.contains("AUTH_FAILED") {
                let _ = remove_tor_exit_mode(pw, false);
                return Err(
                    "OpenVPN rejected session (AUTH_FAILED - provider blocks Tor exits or rejected credentials)"
                        .into(),
                );
            }
            if log_txt.contains("SIGTERM[") {
                let _ = remove_tor_exit_mode(pw, false);
                return Err("OpenVPN exited before tun0 came up (see /run/ghostmode-openvpn.log)".into());
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !tun_ready {
        let _ = remove_tor_exit_mode(pw, false);
        return Err("Timed out waiting for OpenVPN tun0 routes over Tor".into());
    }

    pin_resolvectl_dns("tun0", &["1.1.1.1", "9.9.9.9"], pw);

    if let Err(e) = apply_vpn_iptables("tun0", None, Some(&tor_uid), None, None, pw) {
        let _ = remove_tor_exit_mode(pw, false);
        return Err(e);
    }

    log_verbose(verbose, "OpenVPN over Tor (tun0) up; verifying egress IP");
    let res = query_public_ipv4();
    if res.is_err() {
        let _ = remove_tor_exit_mode(pw, false);
    }
    res
}

pub fn remove_tor_exit_mode(pw: &mut Option<String>, verbose: bool) -> Result<(), String> {
    remove_vpn_iptables(pw);
    let _ = remove_tor_iptables(pw, false);
    revert_resolvectl_dns("tun0", pw);
    if let Ok(pid) = fs::read_to_string(OPENVPN_PID_FILE) {
        let p = pid.trim();
        if !p.is_empty() {
            let _ = run_sudo_quiet(&["kill", p], pw);
        }
    }
    let _ = run_sudo_quiet(&["rm", "-f", OPENVPN_PID_FILE], pw);
    log_verbose(verbose, "stopped OpenVPN over Tor");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_config_and_strips_wg_quick_keys() {
        let raw = r#"
[Interface]
PrivateKey = PRIVKEY123
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1

[Peer]
PublicKey = PUBKEY456
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
"#;
        let cfg = parse_wg_config(raw).expect("parse wg");
        assert_eq!(cfg.ipv4_address(), Some("10.2.0.2/32"));
        assert_eq!(cfg.ipv4_dns(), vec!["10.2.0.1"]);
        let setconf = cfg.to_wg_setconf_with_endpoint(&cfg.endpoint);
        assert!(setconf.contains("PrivateKey = PRIVKEY123"));
        assert!(!setconf.contains("DNS ="));
        assert!(!setconf.contains("Address ="));
    }

    #[test]
    fn builds_vpn_filter_rules_with_fwmark_and_reject() {
        let rules = build_vpn_filter_rules("wg0", Some("0xca6c"), None, None, None);
        assert!(rules.iter().any(|r| r.contains(&"wg0".to_string()) && r.contains(&"ACCEPT".to_string())));
        assert!(rules.iter().any(|r| r.contains(&"0xca6c".to_string())));
        assert_eq!(rules.last().unwrap().last().unwrap(), "REJECT");
    }

    #[test]
    fn builds_multihop_filter_rules_allowing_inner_wg_via_entry() {
        let rules = build_vpn_filter_rules(
            "veth_host",
            None,
            None,
            Some(("149.102.254.91", "51820")),
            Some(("wg0", "162.159.192.1", "2408")),
        );
        assert!(rules.iter().any(|r| r.contains(&"wg0".to_string()) && r.contains(&"162.159.192.1".to_string())));
        assert_eq!(rules.last().unwrap().last().unwrap(), "REJECT");
    }

    #[test]
    fn injects_table_off_into_wg_interface() {
        let raw = "[Interface]\nPrivateKey = ABC\nTable = auto\n[Peer]\nPublicKey = DEF\n";
        let out = inject_wg_table_off(raw);
        assert!(out.contains("Table = off"));
        assert!(!out.contains("Table = auto"));
    }

    #[test]
    fn strips_ipv6_entries_for_ipv4_only_hosts() {
        let raw = "[Interface]\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1, fd00::1\n[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        let stripped = strip_ipv6_from_wg_conf(raw);
        assert!(stripped.contains("Address = 10.2.0.2/32"));
        assert!(stripped.contains("DNS = 10.2.0.1"));
        assert!(stripped.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(!stripped.contains("::/0"));
        assert!(!stripped.contains("fd00::"));
    }

    #[test]
    fn builds_tor_exit_filter_rules_with_tor_uid() {
        let rules = build_vpn_filter_rules("tun0", None, Some("123"), None, None);
        assert!(rules.iter().any(|r| r.contains(&"tun0".to_string())));
        assert!(rules.iter().any(|r| r.contains(&"123".to_string())));
        assert_eq!(rules.last().unwrap().last().unwrap(), "REJECT");
    }
}
