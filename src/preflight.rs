use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::egress::{
    apply_multihop_mode, apply_multihop_mode_from_conf, apply_tor_exit_mode, apply_vpn_mode,
    apply_vpn_mode_from_conf, list_wg_pool_confs, remove_multihop_mode, remove_tor_exit_mode,
    remove_vpn_iptables, remove_vpn_mode, resolve_wg_conf_path, rotate_multihop_entry_from_conf,
    rotate_vpn_mode_from_conf, EgressMode,
};
use crate::init::{self, InitConfig};

#[derive(Debug, Deserialize)]
struct TorCheckResponse {
    #[serde(rename = "IsTor")]
    is_tor: bool,
    #[serde(rename = "IP")]
    ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GhostState {
    pub active: bool,
    pub session: String,
    pub tailscale_disabled_by_us: bool,
    #[serde(default)]
    pub mode: EgressMode,
    #[serde(default)]
    pub vpn_iface: Option<String>,
    #[serde(default)]
    pub wg_exit_iface: Option<String>,
    #[serde(default)]
    pub wg_pool: Vec<String>,
    #[serde(default)]
    pub wg_pool_index: usize,
    #[serde(default)]
    pub rotate_interval_secs: Option<u64>,
    #[serde(default)]
    pub rotate_pid: Option<u32>,
    #[serde(default)]
    pub transparent_tor: bool,
    pub tor_exit_ip: Option<String>,
    pub lan_isolated: Option<bool>,
}

pub struct StartConfig {
    pub mode: EgressMode,
    pub wg_iface: String,
    pub wg_exit_iface: String,
    pub wg_pool: Option<String>,
    pub rotate_secs: Option<u64>,
    pub ovpn_config: String,
    pub session: String,
    pub lan_host: String,
    pub init: InitConfig,
    pub keep_tailscale: bool,
    pub skip_init: bool,
    pub verbose: bool,
}

pub struct StopConfig {
    pub clean_logs: bool,
    pub verbose: bool,
}

pub fn state_dir() -> PathBuf {
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ghostmode")
}

pub fn state_file_path() -> PathBuf {
    state_dir().join("state.json")
}

pub fn init_marker_path() -> PathBuf {
    state_dir().join("initialized")
}

pub fn log_verbose(verbose: bool, msg: &str) {
    if verbose {
        eprintln!("[ghostmode] {msg}");
    }
}

pub fn parse_tor_check(raw: &str) -> Option<(bool, String)> {
    let parsed: TorCheckResponse = serde_json::from_str(raw.trim()).ok()?;
    Some((parsed.is_tor, parsed.ip))
}

pub fn is_tailscale_output_up(combined: &str) -> bool {
    let lower = combined.to_ascii_lowercase();
    !(lower.contains("stopped") || lower.contains("not logged in") || lower.contains("logged out"))
}

pub fn check_tailscale_is_up() -> bool {
    let Ok(out) = Command::new("tailscale")
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    is_tailscale_output_up(&combined)
}

fn ensure_sudo_cached(cached_pw: &mut Option<String>) -> Result<bool, String> {
    if let Ok(st) = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        if st.success() {
            return Ok(true);
        }
    }

    if cached_pw.is_none() {
        eprint!("[sudo] password: ");
        let _ = io::stderr().flush();
        let raw = if io::stdin().is_terminal() {
            rpassword::read_password()
                .map_err(|e| format!("Failed to read sudo password: {e}"))?
        } else {
            let mut line = String::new();
            io::stdin()
                .read_line(&mut line)
                .map_err(|e| format!("Failed to read sudo password: {e}"))?;
            line
        };
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            return Err("sudo password required".to_string());
        }
        *cached_pw = Some(trimmed);
    }

    Ok(false)
}

pub fn run_sudo_quiet(args: &[&str], cached_pw: &mut Option<String>) -> Result<i32, String> {
    if ensure_sudo_cached(cached_pw)? {
        let st = Command::new("sudo")
            .arg("-n")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("Failed to run sudo: {e}"))?;
        return Ok(st.code().unwrap_or(-1));
    }

    let pw = cached_pw
        .as_deref()
        .ok_or_else(|| "sudo password missing".to_string())?;
    let mut child = Command::new("sudo")
        .args(["-S", "-p", ""])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn sudo: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{pw}\n").as_bytes());
        let _ = stdin.flush();
    }

    let st = child
        .wait()
        .map_err(|e| format!("Failed waiting for sudo: {e}"))?;
    Ok(st.code().unwrap_or(-1))
}

pub fn run_sudo(args: &[&str], cached_pw: &mut Option<String>) -> Result<i32, String> {
    if ensure_sudo_cached(cached_pw)? {
        let st = Command::new("sudo")
            .arg("-n")
            .args(args)
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("Failed to run sudo: {e}"))?;
        return Ok(st.code().unwrap_or(-1));
    }

    let pw = cached_pw
        .as_deref()
        .ok_or_else(|| "sudo password missing".to_string())?;
    let mut child = Command::new("sudo")
        .args(["-S", "-p", ""])
        .args(args)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn sudo: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{pw}\n").as_bytes());
        let _ = stdin.flush();
    }

    let st = child
        .wait()
        .map_err(|e| format!("Failed waiting for sudo: {e}"))?;
    Ok(st.code().unwrap_or(-1))
}

pub fn run_sudo_with_stdin(
    args: &[&str],
    input: &str,
    cached_pw: &mut Option<String>,
) -> Result<(), String> {
    if !ensure_sudo_cached(cached_pw)? {
        let pw = cached_pw
            .as_deref()
            .ok_or_else(|| "sudo password missing".to_string())?;
        let mut auth = Command::new("sudo")
            .args(["-S", "-p", "", "-v"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to validate sudo: {e}"))?;
        if let Some(mut stdin) = auth.stdin.take() {
            let _ = stdin.write_all(format!("{pw}\n").as_bytes());
            let _ = stdin.flush();
        }
        let st = auth.wait().map_err(|e| format!("sudo -v failed: {e}"))?;
        if !st.success() {
            return Err("sudo authentication failed".to_string());
        }
    }

    let mut child = Command::new("sudo")
        .arg("-n")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn sudo: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("Failed writing stdin to sudo: {e}"))?;
        let _ = stdin.flush();
    }
    let st = child.wait().map_err(|e| format!("sudo wait failed: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("sudo {} exited with {:?}", args.join(" "), st.code()))
    }
}

fn ensure_tmux_session(session: &str, verbose: bool) -> Result<(), String> {
    let has = Command::new("tmux")
        .args(["has-session", "-t", session])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("Failed to run tmux: {e}"))?;

    if has.success() {
        log_verbose(verbose, &format!("tmux session '{session}' already exists"));
        return Ok(());
    }

    let created = Command::new("tmux")
        .args(["new-session", "-d", "-s", session])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("Failed to create tmux session: {e}"))?;
    if created.success() {
        log_verbose(verbose, &format!("created detached tmux session '{session}'"));
        Ok(())
    } else {
        Err(format!("tmux new-session exited with {:?}", created.code()))
    }
}

pub fn save_state(state: &GhostState) -> Result<(), String> {
    let path = state_file_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create state dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Failed to serialize state: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("Failed to write state: {e}"))
}

pub fn load_state() -> Option<GhostState> {
    let raw = fs::read_to_string(state_file_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn detect_tor_uid() -> Result<String, String> {
    for user in ["debian-tor", "tor", "_tor"] {
        if let Ok(out) = Command::new("id").args(["-u", user]).output() {
            if out.status.success() {
                let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()) {
                    return Ok(uid);
                }
            }
        }
    }
    Err("Could not find Tor daemon user (debian-tor/tor)".to_string())
}

pub fn build_tor_nat_rules(tor_uid: &str) -> Vec<Vec<String>> {
    vec![
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-m", "owner", "--uid-owner", tor_uid, "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-o", "lo", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "127.0.0.0/8", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "10.192.0.0/10", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "9040"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5353"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5353"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "10.0.0.0/8", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "172.16.0.0/12", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "192.168.0.0/16", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-d", "100.64.0.0/10", "-j", "RETURN"],
        vec!["-t", "nat", "-A", "GHOSTMODE_NAT", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "9040"],
    ]
    .into_iter()
    .map(|r| r.into_iter().map(String::from).collect())
    .collect()
}

pub fn build_tor_filter_rules(tor_uid: &str) -> Vec<Vec<String>> {
    vec![
        vec!["-A", "GHOSTMODE_OUT", "-p", "tcp", "--sport", "22", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-o", "lo", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-m", "owner", "--uid-owner", tor_uid, "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-d", "127.0.0.0/8", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-o", "tailscale0", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-d", "100.64.0.0/10", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT", "-d", "192.168.0.0/16", "-j", "RETURN"],
        vec!["-A", "GHOSTMODE_OUT", "-j", "REJECT"],
    ]
    .into_iter()
    .map(|r| r.into_iter().map(String::from).collect())
    .collect()
}

pub fn build_tor_ip6_filter_rules() -> Vec<Vec<String>> {
    vec![
        vec!["-A", "GHOSTMODE_OUT6", "-o", "lo", "-j", "ACCEPT"],
        vec!["-A", "GHOSTMODE_OUT6", "-j", "REJECT"],
    ]
    .into_iter()
    .map(|r| r.into_iter().map(String::from).collect())
    .collect()
}

fn run_iptables(args: &[&str], pw: &mut Option<String>) -> Result<(), String> {
    let mut cmd_args = vec!["iptables"];
    cmd_args.extend_from_slice(args);
    let code = run_sudo(&cmd_args, pw)?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!("iptables {} exited with {code}", args.join(" ")))
    }
}

fn run_ip6tables(args: &[&str], pw: &mut Option<String>) -> Result<(), String> {
    let mut cmd_args = vec!["ip6tables"];
    cmd_args.extend_from_slice(args);
    let code = run_sudo(&cmd_args, pw)?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!("ip6tables {} exited with {code}", args.join(" ")))
    }
}

pub fn remove_tor_iptables(pw: &mut Option<String>, verbose: bool) -> Result<(), String> {
    let _ = run_sudo_quiet(&["iptables", "-t", "nat", "-D", "OUTPUT", "-j", "GHOSTMODE_NAT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-t", "nat", "-F", "GHOSTMODE_NAT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-t", "nat", "-X", "GHOSTMODE_NAT"], pw);

    let _ = run_sudo_quiet(&["iptables", "-D", "OUTPUT", "-j", "GHOSTMODE_OUT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-F", "GHOSTMODE_OUT"], pw);
    let _ = run_sudo_quiet(&["iptables", "-X", "GHOSTMODE_OUT"], pw);

    let _ = run_sudo_quiet(&["ip6tables", "-D", "OUTPUT", "-j", "GHOSTMODE_OUT6"], pw);
    let _ = run_sudo_quiet(&["ip6tables", "-F", "GHOSTMODE_OUT6"], pw);
    let _ = run_sudo_quiet(&["ip6tables", "-X", "GHOSTMODE_OUT6"], pw);

    log_verbose(verbose, "removed transparent Tor iptables/ip6tables rules");
    Ok(())
}

pub fn apply_ip6_killswitch(pw: &mut Option<String>) -> Result<(), String> {
    if init::command_exists("ip6tables") {
        let _ = run_sudo_quiet(&["ip6tables", "-D", "OUTPUT", "-j", "GHOSTMODE_OUT6"], pw);
        let _ = run_sudo_quiet(&["ip6tables", "-F", "GHOSTMODE_OUT6"], pw);
        let _ = run_sudo_quiet(&["ip6tables", "-X", "GHOSTMODE_OUT6"], pw);
        run_ip6tables(&["-N", "GHOSTMODE_OUT6"], pw)?;
        for rule in build_tor_ip6_filter_rules() {
            let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
            run_ip6tables(&refs, pw)?;
        }
        run_ip6tables(&["-I", "OUTPUT", "1", "-j", "GHOSTMODE_OUT6"], pw)?;
    }
    Ok(())
}

pub fn apply_tor_iptables(pw: &mut Option<String>, verbose: bool) -> Result<(), String> {
    let tor_uid = detect_tor_uid()?;
    let _ = remove_tor_iptables(pw, false);
    remove_vpn_iptables(pw);

    run_iptables(&["-t", "nat", "-N", "GHOSTMODE_NAT"], pw)?;
    for rule in build_tor_nat_rules(&tor_uid) {
        let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
        run_iptables(&refs, pw)?;
    }
    run_iptables(&["-t", "nat", "-I", "OUTPUT", "1", "-j", "GHOSTMODE_NAT"], pw)?;

    run_iptables(&["-N", "GHOSTMODE_OUT"], pw)?;
    for rule in build_tor_filter_rules(&tor_uid) {
        let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
        run_iptables(&refs, pw)?;
    }
    run_iptables(&["-I", "OUTPUT", "1", "-j", "GHOSTMODE_OUT"], pw)?;

    apply_ip6_killswitch(pw)?;

    log_verbose(verbose, &format!("enabled transparent Tor iptables rules (tor uid {tor_uid})"));
    Ok(())
}

fn probe_lan_isolation(lan_host: &str) -> Option<bool> {
    Command::new("ping")
        .args(["-c", "1", "-W", "2", lan_host])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|st| !st.success())
        .ok()
}

pub fn run_start(cfg: &StartConfig) -> Result<(), String> {
    if let Some(secs) = cfg.rotate_secs {
        if !matches!(cfg.mode, EgressMode::Vpn | EgressMode::Multihop) {
            return Err("--rotate is only supported with --mode vpn or --mode multihop".to_string());
        }
        if secs < 10 {
            return Err("--rotate interval must be at least 10 seconds".to_string());
        }
        if cfg.wg_pool.is_none() {
            return Err("--rotate requires --wg-pool (directory or comma-separated configs)".to_string());
        }
    }

    let mut cached_pw: Option<String> = None;
    let wg_pool = if let Some(ref pool_spec) = cfg.wg_pool {
        if !matches!(cfg.mode, EgressMode::Vpn | EgressMode::Multihop) {
            return Err("--wg-pool is only supported with --mode vpn or --mode multihop".to_string());
        }
        let pool = list_wg_pool_confs(pool_spec, &mut cached_pw)?;
        if cfg.rotate_secs.is_some() && pool.len() < 2 {
            return Err("--rotate requires at least 2 configs in --wg-pool".to_string());
        }
        pool
    } else {
        Vec::new()
    };

    if !cfg.skip_init && init::needs_init() {
        init::run_init(&cfg.init, &mut cached_pw, cfg.verbose)?;
    }
    if !cfg.skip_init {
        init::ensure_mode_tools(cfg.mode, &mut cached_pw, cfg.verbose)?;
    }

    ensure_tmux_session(&cfg.session, cfg.verbose)?;

    let mut tailscale_disabled_by_us = false;
    if check_tailscale_is_up() && !cfg.keep_tailscale {
        match run_sudo(&["tailscale", "down"], &mut cached_pw) {
            Ok(0) => {
                tailscale_disabled_by_us = true;
                log_verbose(cfg.verbose, "tailscale disabled");
            }
            Ok(c) => eprintln!("warning: tailscale down exited with code {c}; continuing with Tailscale up"),
            Err(e) => eprintln!("warning: failed to disable tailscale ({e}); continuing with Tailscale up"),
        }
    }

    let mut active_pool_index: usize = 0;
    let (lan_isolated, egress_ip) = match cfg.mode {
        EgressMode::Tor => {
            apply_tor_iptables(&mut cached_pw, cfg.verbose)?;
            let (lan, tor_res) = thread::scope(|s| {
                let lan_h = s.spawn(|| probe_lan_isolation(&cfg.lan_host));
                let tor_h = s.spawn(|| {
                    let out = Command::new("curl")
                        .args(["-s", "--max-time", "15", "https://check.torproject.org/api/ip"])
                        .stdin(Stdio::null())
                        .output()
                        .map_err(|e| format!("Failed to run curl: {e}"))?;
                    if !out.status.success() {
                        return Err(format!("Tor check exited with {:?}", out.status.code()));
                    }
                    let body = String::from_utf8_lossy(&out.stdout);
                    match parse_tor_check(&body) {
                        Some((true, ip)) => Ok(ip),
                        _ => Err("Transparent Tor verification failed (traffic not routed through Tor)".to_string()),
                    }
                });
                (
                    lan_h.join().unwrap_or(None),
                    tor_h.join().unwrap_or_else(|_| Err("Tor check thread panicked".into())),
                )
            });
            match tor_res {
                Ok(ip) => (lan, ip),
                Err(e) => {
                    let _ = remove_tor_iptables(&mut cached_pw, cfg.verbose);
                    return Err(e);
                }
            }
        }
        EgressMode::Vpn => {
            let ip = if !wg_pool.is_empty() {
                let mut last_err = String::new();
                let mut found = None;
                for (idx, conf_path) in wg_pool.iter().enumerate() {
                    match apply_vpn_mode_from_conf(&cfg.wg_iface, conf_path, &mut cached_pw, cfg.verbose) {
                        Ok(ip) => {
                            active_pool_index = idx;
                            found = Some(ip);
                            break;
                        }
                        Err(e) => {
                            log_verbose(cfg.verbose, &format!("pool config {conf_path} failed ({e}); trying next"));
                            last_err = e;
                        }
                    }
                }
                found.ok_or_else(|| format!("All configs in --wg-pool failed (last error: {last_err})"))?
            } else {
                apply_vpn_mode(&cfg.wg_iface, &mut cached_pw, cfg.verbose)?
            };
            (probe_lan_isolation(&cfg.lan_host), ip)
        }
        EgressMode::Multihop => {
            let ip = if !wg_pool.is_empty() {
                let exit_conf = resolve_wg_conf_path(&cfg.wg_exit_iface);
                let mut last_err = String::new();
                let mut found = None;
                for (idx, conf_path) in wg_pool.iter().enumerate() {
                    match apply_multihop_mode_from_conf(
                        &cfg.wg_iface,
                        conf_path,
                        &cfg.wg_exit_iface,
                        &exit_conf,
                        &mut cached_pw,
                        cfg.verbose,
                    ) {
                        Ok(ip) => {
                            active_pool_index = idx;
                            found = Some(ip);
                            break;
                        }
                        Err(e) => {
                            log_verbose(cfg.verbose, &format!("pool config {conf_path} failed ({e}); trying next"));
                            last_err = e;
                        }
                    }
                }
                found.ok_or_else(|| format!("All configs in --wg-pool failed (last error: {last_err})"))?
            } else {
                apply_multihop_mode(
                    &cfg.wg_iface,
                    &cfg.wg_exit_iface,
                    &mut cached_pw,
                    cfg.verbose,
                )?
            };
            (probe_lan_isolation(&cfg.lan_host), ip)
        }
        EgressMode::TorExit => {
            let ip = apply_tor_exit_mode(&cfg.ovpn_config, &mut cached_pw, cfg.verbose)?;
            (probe_lan_isolation(&cfg.lan_host), ip)
        }
    };

    log_verbose(cfg.verbose, &format!("{} active (egress IP: {egress_ip})", cfg.mode.as_str()));
    if let Some(isolated) = lan_isolated {
        log_verbose(cfg.verbose, &format!("LAN isolated: {isolated}"));
    }

    let mut state = GhostState {
        active: true,
        session: cfg.session.clone(),
        tailscale_disabled_by_us,
        mode: cfg.mode,
        vpn_iface: matches!(cfg.mode, EgressMode::Vpn | EgressMode::Multihop)
            .then(|| cfg.wg_iface.clone()),
        wg_exit_iface: (cfg.mode == EgressMode::Multihop).then(|| cfg.wg_exit_iface.clone()),
        wg_pool,
        wg_pool_index: active_pool_index,
        rotate_interval_secs: cfg.rotate_secs,
        rotate_pid: None,
        transparent_tor: cfg.mode == EgressMode::Tor,
        tor_exit_ip: Some(egress_ip),
        lan_isolated,
    };
    save_state(&state)?;

    if let Some(interval) = cfg.rotate_secs {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate ghostmode binary for rotation daemon: {e}"))?;
        let log_path = state_dir().join("rotate.log");
        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok();
        let stderr_cfg = log_file
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);
        let child = Command::new(exe)
            .arg("_rotate-daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_cfg)
            .spawn()
            .map_err(|e| format!("Failed to spawn rotation daemon: {e}"))?;
        state.rotate_pid = Some(child.id());
        save_state(&state)?;
        log_verbose(
            cfg.verbose,
            &format!("started leak-safe rotation daemon (pid {}, interval {}s)", child.id(), interval),
        );
    }

    println!("active");
    Ok(())
}

pub fn run_stop(cfg: &StopConfig) -> Result<(), String> {
    let mut cached_pw: Option<String> = None;
    let state = load_state();

    if let Some(ref st) = state {
        if let Some(pid) = st.rotate_pid {
            let pid_str = pid.to_string();
            let _ = Command::new("kill")
                .args(["-TERM", &pid_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            log_verbose(cfg.verbose, &format!("stopped rotation daemon (pid {pid})"));
        }
        match st.mode {
            EgressMode::Tor => {
                remove_tor_iptables(&mut cached_pw, cfg.verbose)?;
            }
            EgressMode::Vpn => {
                let iface = st.vpn_iface.as_deref().unwrap_or("wg0");
                remove_vpn_mode(iface, &mut cached_pw, cfg.verbose)?;
            }
            EgressMode::Multihop => {
                let entry = st.vpn_iface.as_deref().unwrap_or("wg0");
                let exit = st.wg_exit_iface.as_deref().unwrap_or("wg1");
                remove_multihop_mode(entry, exit, &mut cached_pw, cfg.verbose)?;
            }
            EgressMode::TorExit => {
                remove_tor_exit_mode(&mut cached_pw, cfg.verbose)?;
            }
        }
    } else {
        remove_vpn_iptables(&mut cached_pw);
        remove_tor_iptables(&mut cached_pw, cfg.verbose)?;
    }

    if let Some(ref st) = state {
        if st.tailscale_disabled_by_us && !check_tailscale_is_up() {
            log_verbose(cfg.verbose, "restoring tailscale up");
            match run_sudo(&["tailscale", "up"], &mut cached_pw) {
                Ok(0) => log_verbose(cfg.verbose, "tailscale restored"),
                Ok(c) => log_verbose(cfg.verbose, &format!("tailscale up exited {c}")),
                Err(e) => return Err(format!("Failed to restore tailscale: {e}")),
            }
        }

        let _ = Command::new("tmux")
            .args(["kill-session", "-t", &st.session])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        log_verbose(cfg.verbose, &format!("closed tmux session '{}'", st.session));
    } else {
        let _ = Command::new("tmux")
            .args(["kill-session", "-t", "ghostmode"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    if cfg.clean_logs {
        if let Some(home) = dirs::home_dir() {
            let hist = home.join(".bash_history");
            if hist.exists() {
                let _ = fs::write(&hist, b"");
            }
        }
        let _ = run_sudo(&["journalctl", "--rotate"], &mut cached_pw);
        let _ = run_sudo(&["journalctl", "--vacuum-time=1s"], &mut cached_pw);
        log_verbose(cfg.verbose, "cleaned shell history and systemd journal");
    }

    let state_path = state_file_path();
    if state_path.exists() {
        fs::remove_file(&state_path).map_err(|e| format!("Failed to remove state file: {e}"))?;
    }

    println!("stopped");
    Ok(())
}

pub fn run_status() -> Result<(), String> {
    let ts_state = if check_tailscale_is_up() { "up" } else { "stopped" };
    match load_state() {
        Some(st) if st.active => {
            println!("status: active");
            println!("mode: {}", st.mode.as_str());
            println!("session: {}", st.session);
            println!("transparent_tor: {}", st.transparent_tor);
            println!(
                "egress_ip: {}",
                st.tor_exit_ip.as_deref().unwrap_or("unknown")
            );
            println!(
                "lan_isolated: {}",
                st.lan_isolated
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            println!("tailscale: {ts_state}");
            if !st.wg_pool.is_empty() {
                let current_conf = st
                    .wg_pool
                    .get(st.wg_pool_index)
                    .and_then(|p| Path::new(p).file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "unknown".to_string());
                println!("wg_pool_current: {current_conf} ({}/{})", st.wg_pool_index + 1, st.wg_pool.len());
                if let Some(secs) = st.rotate_interval_secs {
                    println!("rotate_interval: {secs}s");
                }
            }
        }
        _ => {
            println!("status: inactive");
            println!("tailscale: {ts_state}");
        }
    }
    Ok(())
}

pub fn run_rotate_once(verbose: bool) -> Result<(), String> {
    let mut st = load_state().ok_or_else(|| "ghostmode is not active".to_string())?;
    if !st.active {
        return Err("ghostmode is not active".to_string());
    }
    if st.wg_pool.len() < 2 {
        return Err("Rotation requires at least 2 configs in --wg-pool".to_string());
    }
    if !matches!(st.mode, EgressMode::Vpn | EgressMode::Multihop) {
        return Err("Rotation is only supported in vpn or multihop mode".to_string());
    }

    let old_conf = st.wg_pool.get(st.wg_pool_index).map(String::as_str);
    let wg_iface = st.vpn_iface.as_deref().unwrap_or("wg0");
    let mut cached_pw: Option<String> = None;

    let mut chosen: Option<(usize, String)> = None;
    let mut last_err = String::new();
    for offset in 1..st.wg_pool.len() {
        let cand_idx = (st.wg_pool_index + offset) % st.wg_pool.len();
        let new_conf = &st.wg_pool[cand_idx];
        let attempt = match st.mode {
            EgressMode::Vpn => rotate_vpn_mode_from_conf(wg_iface, new_conf, &mut cached_pw, verbose),
            EgressMode::Multihop => {
                rotate_multihop_entry_from_conf(wg_iface, old_conf, new_conf, &mut cached_pw, verbose)
            }
            _ => unreachable!(),
        };
        match attempt {
            Ok(ip) => {
                chosen = Some((cand_idx, ip));
                break;
            }
            Err(e) => {
                log_verbose(verbose, &format!("rotation candidate {new_conf} failed ({e}); trying next"));
                last_err = e;
            }
        }
    }

    let (next_idx, new_ip) = match chosen {
        Some(pair) => pair,
        None => {
            if let Some(prev) = old_conf {
                let _ = match st.mode {
                    EgressMode::Vpn => rotate_vpn_mode_from_conf(wg_iface, prev, &mut cached_pw, verbose),
                    EgressMode::Multihop => {
                        rotate_multihop_entry_from_conf(wg_iface, None, prev, &mut cached_pw, verbose)
                    }
                    _ => Ok(String::new()),
                };
            }
            return Err(format!("All rotation candidates failed (last error: {last_err})"));
        }
    };
    let new_conf = &st.wg_pool[next_idx];

    st.wg_pool_index = next_idx;
    st.tor_exit_ip = Some(new_ip.clone());
    save_state(&st)?;

    let name = Path::new(new_conf)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| new_conf.clone());
    println!("rotated: {name} ({new_ip})");
    Ok(())
}

pub fn run_rotate_daemon() -> Result<(), String> {
    // Allow parent run_start() to write rotate_pid into state.json
    thread::sleep(Duration::from_secs(1));
    let my_pid = std::process::id();

    loop {
        let Some(st) = load_state() else {
            break;
        };
        if !st.active || st.rotate_pid != Some(my_pid) {
            break;
        }
        let Some(interval) = st.rotate_interval_secs else {
            break;
        };

        for _ in 0..interval {
            thread::sleep(Duration::from_secs(1));
            match load_state() {
                Some(cur) if cur.active && cur.rotate_pid == Some(my_pid) => {}
                _ => return Ok(()),
            }
        }

        if let Err(e) = run_rotate_once(true) {
            eprintln!("[ghostmode-rotate] rotation failed (kill-switch remains active): {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tor_check_json() {
        let valid = r#"{"IsTor":true,"IP":"185.220.101.1"}"#;
        assert_eq!(parse_tor_check(valid), Some((true, "185.220.101.1".to_string())));

        let not_tor = r#"{"IsTor":false,"IP":"1.2.3.4"}"#;
        assert_eq!(parse_tor_check(not_tor), Some((false, "1.2.3.4".to_string())));

        assert_eq!(parse_tor_check("not json"), None);
    }

    #[test]
    fn detects_tailscale_status_output() {
        assert!(!is_tailscale_output_up("Tailscale is stopped."));
        assert!(!is_tailscale_output_up("Logged out."));
        assert!(is_tailscale_output_up("100.76.230.59  home-linux  user@  linux  -"));
    }

    #[test]
    fn round_trips_ghost_state_json() {
        let st = GhostState {
            active: true,
            session: "ghostmode".to_string(),
            tailscale_disabled_by_us: true,
            mode: EgressMode::Vpn,
            vpn_iface: Some("wg0".to_string()),
            wg_exit_iface: None,
            wg_pool: Vec::new(),
            wg_pool_index: 0,
            rotate_interval_secs: None,
            rotate_pid: None,
            transparent_tor: false,
            tor_exit_ip: Some("185.220.101.5".to_string()),
            lan_isolated: Some(true),
        };
        let raw = serde_json::to_string(&st).expect("serialize");
        let parsed: GhostState = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(st, parsed);
    }

    #[test]
    fn builds_transparent_tor_nat_and_filter_rules() {
        let nat = build_tor_nat_rules("123");
        assert!(nat.iter().any(|r| r.contains(&"123".to_string()) && r.contains(&"RETURN".to_string())));
        assert!(nat.iter().any(|r| r.contains(&"5353".to_string())));
        assert!(nat.iter().any(|r| r.contains(&"9040".to_string())));
        assert!(nat.iter().any(|r| r.contains(&"100.64.0.0/10".to_string())));

        let filter = build_tor_filter_rules("123");
        assert!(filter.iter().any(|r| r.contains(&"123".to_string()) && r.contains(&"ACCEPT".to_string())));
        assert!(filter
            .iter()
            .filter(|r| r.contains(&"ESTABLISHED,RELATED".to_string()))
            .all(|r| r.contains(&"22".to_string())));
        assert_eq!(filter.last().unwrap().last().unwrap(), "REJECT");

        let ip6 = build_tor_ip6_filter_rules();
        assert_eq!(ip6.len(), 2);
        assert_eq!(ip6.last().unwrap().last().unwrap(), "REJECT");
    }
}
