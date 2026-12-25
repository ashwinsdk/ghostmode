use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::egress::EgressMode;
use crate::preflight::{init_marker_path, log_verbose, run_sudo, run_sudo_with_stdin};

const REQUIRED_BINS: &[(&str, &str)] = &[
    ("tmux", "tmux"),
    ("curl", "curl"),
    ("tor", "tor"),
    ("proxychains4", "proxychains4"),
    ("obfs4proxy", "obfs4proxy"),
    ("ufw", "ufw"),
    ("iptables", "iptables"),
];

pub struct InitConfig {
    pub gateway: String,
    pub lan_cidr: String,
}

/// Returns true when the first-time initialization marker is absent or core tools are missing.
pub fn needs_init() -> bool {
    if !init_marker_path().exists() {
        return true;
    }
    !missing_packages().is_empty()
}

pub fn command_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn missing_packages() -> Vec<&'static str> {
    REQUIRED_BINS
        .iter()
        .filter(|(bin, _)| !command_exists(bin))
        .map(|(_, pkg)| *pkg)
        .collect()
}

pub fn torrc_has_ports(content: &str) -> bool {
    content.contains("TransPort 127.0.0.1:9040") && content.contains("SocksPort 127.0.0.1:9050")
}

pub fn proxychains_is_configured(content: &str) -> bool {
    let has_dynamic = content
        .lines()
        .any(|l| l.trim() == "dynamic_chain");
    let has_proxy_dns = content
        .lines()
        .any(|l| l.trim() == "proxy_dns");
    let has_socks5 = content.contains("socks5 127.0.0.1 9050");
    has_dynamic && has_proxy_dns && has_socks5
}

pub fn ufw_has_lan_deny(status_output: &str, lan_cidr: &str) -> bool {
    let lower = status_output.to_ascii_lowercase();
    lower.contains("status: active") && lower.contains(&lan_cidr.to_ascii_lowercase()) && lower.contains("deny")
}

/// Ensures mode-specific packages are installed when using vpn, multihop, or tor-exit.
pub fn ensure_mode_tools(
    mode: EgressMode,
    pw: &mut Option<String>,
    verbose: bool,
) -> Result<(), String> {
    let required: &[(&str, &str)] = match mode {
        EgressMode::Tor => &[],
        EgressMode::Vpn => &[("wg", "wireguard-tools"), ("wg-quick", "wireguard-tools")],
        EgressMode::Multihop => &[
            ("wg", "wireguard-tools"),
            ("wg-quick", "wireguard-tools"),
            ("ip", "iproute2"),
        ],
        EgressMode::TorExit => &[("openvpn", "openvpn")],
    };
    let mut missing: Vec<&str> = required
        .iter()
        .filter(|(bin, _)| !command_exists(bin))
        .map(|(_, pkg)| *pkg)
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        log_verbose(verbose, &format!("installing mode packages: {}", missing.join(", ")));
        run_sudo(&["apt-get", "update"], pw)?;
        let mut args = vec!["apt-get", "install", "-y"];
        args.extend_from_slice(&missing);
        run_sudo(&args, pw)?;
    }
    Ok(())
}

/// Runs idempotent first-time setup derived from setup-guide.md, isolation-guide.md, and commands.md.
pub fn run_init(cfg: &InitConfig, pw: &mut Option<String>, verbose: bool) -> Result<(), String> {
    log_verbose(verbose, "running first-time system initialization");

    // 1. Install only missing required packages
    let missing = missing_packages();
    if !missing.is_empty() {
        log_verbose(verbose, &format!("installing missing packages: {}", missing.join(", ")));
        run_sudo(&["apt-get", "update"], pw)?;
        let mut install_args = vec!["apt-get", "install", "-y"];
        install_args.extend_from_slice(&missing);
        run_sudo(&install_args, pw)?;
    }

    // 2. Timezone UTC + NTP
    if let Ok(out) = Command::new("timedatectl")
        .args(["show", "-p", "Timezone", "--value"])
        .output()
    {
        let tz = String::from_utf8_lossy(&out.stdout);
        if tz.trim() != "UTC" {
            log_verbose(verbose, "setting system timezone to UTC");
            run_sudo(&["timedatectl", "set-timezone", "UTC"], pw)?;
            run_sudo(&["timedatectl", "set-local-rtc", "0"], pw)?;
            run_sudo(&["timedatectl", "set-ntp", "true"], pw)?;
        }
    }

    // 3. Disable IPv6 via sysctl drop-in
    let ipv6_conf = Path::new("/etc/sysctl.d/99-disable-ipv6.conf");
    if !ipv6_conf.exists() {
        log_verbose(verbose, "disabling IPv6 via /etc/sysctl.d/99-disable-ipv6.conf");
        let content = "net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\nnet.ipv6.conf.lo.disable_ipv6 = 1\n";
        run_sudo_with_stdin(&["tee", "/etc/sysctl.d/99-disable-ipv6.conf"], content, pw)?;
        run_sudo(&["sysctl", "--system"], pw)?;
    }

    // 4. Configure Tor ports and enable service
    let torrc_path = Path::new("/etc/tor/torrc");
    let torrc_content = fs::read_to_string(torrc_path).unwrap_or_default();
    if !torrc_has_ports(&torrc_content) {
        log_verbose(verbose, "configuring Tor ports in /etc/tor/torrc");
        let block = "\nVirtualAddrNetworkIPv4 10.192.0.0/10\nAutomapHostsOnResolve 1\nTransPort 127.0.0.1:9040\nDNSPort 127.0.0.1:5353\nSocksPort 127.0.0.1:9050\n";
        run_sudo_with_stdin(&["tee", "-a", "/etc/tor/torrc"], block, pw)?;
    }
    if command_exists("systemctl") {
        let _ = run_sudo(&["systemctl", "enable", "--now", "tor"], pw);
    }

    // 5. Configure proxychains4
    let pc_path = Path::new("/etc/proxychains4.conf");
    let pc_content = fs::read_to_string(pc_path).unwrap_or_default();
    if pc_path.exists() && !proxychains_is_configured(&pc_content) {
        log_verbose(verbose, "configuring /etc/proxychains4.conf");
        run_sudo(&["sed", "-i", "s/^strict_chain/#strict_chain/", "/etc/proxychains4.conf"], pw)?;
        run_sudo(&["sed", "-i", "s/^#dynamic_chain/dynamic_chain/", "/etc/proxychains4.conf"], pw)?;
        run_sudo(&["sed", "-i", "s/^#proxy_dns$/proxy_dns/", "/etc/proxychains4.conf"], pw)?;
        run_sudo(&["sed", "-i", "s/^socks4/#socks4/", "/etc/proxychains4.conf"], pw)?;
        if !pc_content.contains("socks5 127.0.0.1 9050") {
            run_sudo_with_stdin(&["tee", "-a", "/etc/proxychains4.conf"], "\nsocks5 127.0.0.1 9050\n", pw)?;
        }
    }

    // 6. Configure UFW LAN isolation in exact rule order
    if command_exists("ufw") {
        let status_out = Command::new("sudo")
            .args(["-n", "ufw", "status", "numbered"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        if !ufw_has_lan_deny(&status_out, &cfg.lan_cidr) {
            log_verbose(verbose, "configuring ufw LAN isolation rules");
            run_sudo(&["ufw", "default", "deny", "incoming"], pw)?;
            run_sudo(&["ufw", "default", "allow", "outgoing"], pw)?;
            let _ = run_sudo(&["ufw", "allow", "in", "on", "tailscale0"], pw);
            run_sudo(&["ufw", "allow", "out", "to", &cfg.gateway], pw)?;
            let _ = run_sudo(&["ufw", "allow", "out", "on", "tailscale0"], pw);
            run_sudo(&["ufw", "deny", "out", "to", &cfg.lan_cidr], pw)?;
            run_sudo(&["ufw", "--force", "enable"], pw)?;
        }
    }

    let marker = init_marker_path();
    if let Some(parent) = marker.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create state dir: {e}"))?;
    }
    fs::write(&marker, "initialized\n")
        .map_err(|e| format!("Failed to write init marker: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_torrc_ports() {
        assert!(!torrc_has_ports("SocksPort 9050\n"));
        assert!(torrc_has_ports("TransPort 127.0.0.1:9040\nSocksPort 127.0.0.1:9050\n"));
    }

    #[test]
    fn detects_proxychains_configuration() {
        let unconfigured = "strict_chain\n#dynamic_chain\n#proxy_dns\nsocks4 127.0.0.1 9050\n";
        assert!(!proxychains_is_configured(unconfigured));

        let configured = "#strict_chain\ndynamic_chain\nproxy_dns\nsocks5 127.0.0.1 9050\n";
        assert!(proxychains_is_configured(configured));
    }

    #[test]
    fn detects_ufw_lan_deny_rule() {
        let inactive = "Status: inactive\n";
        assert!(!ufw_has_lan_deny(inactive, "192.168.1.0/24"));

        let active = "Status: active\n[ 1] 192.168.1.0/24 DENY OUT Anywhere\n";
        assert!(ufw_has_lan_deny(active, "192.168.1.0/24"));
    }
}
