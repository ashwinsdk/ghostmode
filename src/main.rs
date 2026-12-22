mod init;
mod preflight;

use std::process;

use clap::{Parser, Subcommand};

use init::InitConfig;
use preflight::{run_start, run_status, run_stop, StartConfig, StopConfig};

#[derive(Parser)]
#[command(name = "ghostmode", version, about = "Lightweight Tor-routed session preflight and teardown CLI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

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

    /// Automatically disable Tailscale without prompting if active
    #[arg(long)]
    yes: bool,

    /// Keep Tailscale active without prompting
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
            session: cli.session,
            lan_host: cli.lan_host,
            init: InitConfig {
                gateway: cli.gateway,
                lan_cidr: cli.lan_cidr,
            },
            yes: cli.yes,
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
