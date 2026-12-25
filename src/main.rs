mod egress;
mod init;
mod preflight;

use std::process;

use clap::{Parser, Subcommand};

use egress::EgressMode;
use init::InitConfig;
use preflight::{run_rotate_daemon, run_rotate_once, run_start, run_status, run_stop, StartConfig, StopConfig};

#[derive(Parser)]
#[command(name = "ghostmode", version, about = "Lightweight Tor-routed session preflight and teardown CLI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Egress routing mode (tor, vpn, multihop, tor-exit)
    #[arg(long, value_enum, default_value_t = EgressMode::Tor)]
    mode: EgressMode,

    /// WireGuard interface/config name for vpn mode (or entry hop in multihop)
    #[arg(long, default_value = "wg0")]
    wg_iface: String,

    /// Exit WireGuard interface/config name for multihop mode
    #[arg(long, default_value = "wg1")]
    wg_exit_iface: String,

    /// Pool of WireGuard configs (directory of *.conf or comma-separated names/paths) for rotation
    #[arg(long)]
    wg_pool: Option<String>,

    /// Auto-rotate WireGuard entry config every N seconds (leak-safe, requires --wg-pool)
    #[arg(long)]
    rotate: Option<u64>,

    /// OpenVPN config path for tor-exit mode
    #[arg(long, default_value = "/etc/openvpn/client/tor-exit.ovpn")]
    ovpn_config: String,

    /// Detached tmux session name
    #[arg(long, default_value = "ghostmode")]
    session: String,

    /// LAN host to probe for isolation check
    #[arg(long, default_value = "192.168.1.113")]
    lan_host: String,

    /// Router gateway IP allowed by ufw
    #[arg(long, default_value = "192.168.1.1")]
    gateway: String,

    /// LAN CIDR blocked by ufw
    #[arg(long, default_value = "192.168.1.0/24")]
    lan_cidr: String,

    /// Disable Tailscale without prompting if active (default behavior)
    #[arg(long, hide = true)]
    yes: bool,

    /// Keep Tailscale active without disabling it
    #[arg(long, conflicts_with = "yes")]
    keep_tailscale: bool,

    /// Skip automatic first-time system initialization
    #[arg(long)]
    skip_init: bool,

    /// Print diagnostic progress to stderr
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Stop ghostmode session and restore Tailscale if disabled by ghostmode
    Stop {
        /// Also clear ~/.bash_history and vacuum systemd journal logs
        #[arg(long)]
        clean_logs: bool,

        /// Print diagnostic progress to stderr
        #[arg(short, long)]
        verbose: bool,
    },
    /// Show current ghostmode status
    Status,
    /// Rotate to the next WireGuard config in the active pool (leak-safe)
    Rotate {
        /// Print diagnostic progress to stderr
        #[arg(short, long)]
        verbose: bool,
    },
    /// Internal background rotation daemon
    #[command(name = "_rotate-daemon", hide = true)]
    RotateDaemon,
    /// Run idempotent first-time system initialization explicitly
    Init {
        /// Router gateway IP allowed by ufw
        #[arg(long, default_value = "192.168.1.1")]
        gateway: String,

        /// LAN CIDR blocked by ufw
        #[arg(long, default_value = "192.168.1.0/24")]
        lan_cidr: String,

        /// Print diagnostic progress to stderr
        #[arg(short, long)]
        verbose: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    let res = match cli.command {
        Some(Commands::Stop { clean_logs, verbose }) => {
            run_stop(&StopConfig {
                clean_logs,
                verbose: verbose || cli.verbose,
            })
        }
        Some(Commands::Status) => run_status(),
        Some(Commands::Rotate { verbose }) => run_rotate_once(verbose || cli.verbose),
        Some(Commands::RotateDaemon) => run_rotate_daemon(),
        Some(Commands::Init {
            gateway,
            lan_cidr,
            verbose,
        }) => {
            let mut pw = None;
            init::run_init(
                &InitConfig { gateway, lan_cidr },
                &mut pw,
                verbose || cli.verbose,
            )
            .map(|()| println!("initialized"))
        }
        None => run_start(&StartConfig {
            mode: cli.mode,
            wg_iface: cli.wg_iface,
            wg_exit_iface: cli.wg_exit_iface,
            wg_pool: cli.wg_pool,
            rotate_secs: cli.rotate,
            ovpn_config: cli.ovpn_config,
            session: cli.session,
            lan_host: cli.lan_host,
            init: InitConfig {
                gateway: cli.gateway,
                lan_cidr: cli.lan_cidr,
            },
            keep_tailscale: cli.keep_tailscale,
            skip_init: cli.skip_init,
            verbose: cli.verbose,
        }),
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
