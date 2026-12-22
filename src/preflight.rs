use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;

use serde::{Deserialize, Serialize};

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
    pub tor_exit_ip: Option<String>,
    pub lan_isolated: Option<bool>,
}

pub struct StartConfig {
    pub session: String,
    pub lan_host: String,
    pub init: InitConfig,
    pub yes: bool,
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
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("Failed to read sudo password: {e}"))?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            return Err("sudo password required".to_string());
        }
        *cached_pw = Some(trimmed);
    }

    Ok(false)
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

fn prompt_yes_no(question: &str) -> bool {
    eprint!("{question} [y/N]: ");
    let _ = io::stderr().flush();
    let mut ans = String::new();
    if io::stdin().read_line(&mut ans).is_err() {
        return false;
    }
    matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes")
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

pub fn run_start(cfg: &StartConfig) -> Result<(), String> {
    let mut cached_pw: Option<String> = None;

    if !cfg.skip_init && init::needs_init() {
        init::run_init(&cfg.init, &mut cached_pw, cfg.verbose)?;
    }

    ensure_tmux_session(&cfg.session, cfg.verbose)?;

    let mut tailscale_disabled_by_us = false;
    if check_tailscale_is_up() {
        let should_disable = if cfg.keep_tailscale {
            false
        } else if cfg.yes {
            true
        } else {
            prompt_yes_no("Tailscale is UP. Turn Tailscale off for this session?")
        };

        if should_disable {
            match run_sudo(&["tailscale", "down"], &mut cached_pw) {
                Ok(0) => {
                    tailscale_disabled_by_us = true;
                    log_verbose(cfg.verbose, "tailscale disabled");
                }
                Ok(c) => eprintln!("warning: tailscale down exited with code {c}; continuing with Tailscale up"),
                Err(e) => eprintln!("warning: failed to disable tailscale ({e}); continuing with Tailscale up"),
            }
        }
    }

    let (lan_isolated, tor_ip) = thread::scope(|s| {
        let lan_handle = s.spawn(|| {
            Command::new("ping")
                .args(["-c", "1", "-W", "2", &cfg.lan_host])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|st| !st.success())
                .ok()
        });

        let tor_handle = s.spawn(|| {
            let out = Command::new("proxychains4")
                .args([
                    "-q",
                    "curl",
                    "-s",
                    "--max-time",
                    "15",
                    "https://check.torproject.org/api/ip",
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("Failed to run proxychains4 curl: {e}"))?;

            if !out.status.success() {
                return Err(format!("Tor check exited with {:?}", out.status.code()));
            }
            let body = String::from_utf8_lossy(&out.stdout);
            match parse_tor_check(&body) {
                Some((true, ip)) => Ok(ip),
                _ => Err("Tor routing verification failed (not routed through Tor)".to_string()),
            }
        });

        let lan_res = lan_handle.join().unwrap_or(None);
        let tor_res = tor_handle
            .join()
            .unwrap_or_else(|_| Err("Tor check thread panicked".to_string()));
        (lan_res, tor_res)
    });

    let tor_exit_ip = tor_ip?;
    log_verbose(cfg.verbose, &format!("Tor active (exit IP: {tor_exit_ip})"));
    if let Some(isolated) = lan_isolated {
        log_verbose(cfg.verbose, &format!("LAN isolated: {isolated}"));
    }

    let state = GhostState {
        active: true,
        session: cfg.session.clone(),
        tailscale_disabled_by_us,
        tor_exit_ip: Some(tor_exit_ip),
        lan_isolated,
    };
    save_state(&state)?;

    println!("active");
    Ok(())
}

pub fn run_stop(cfg: &StopConfig) -> Result<(), String> {
    let mut cached_pw: Option<String> = None;
    let state = load_state();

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
            tor_exit_ip: Some("185.220.101.5".to_string()),
            lan_isolated: Some(true),
        };
        let raw = serde_json::to_string(&st).expect("serialize");
        let parsed: GhostState = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(st, parsed);
    }
}
