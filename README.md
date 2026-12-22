# ghostmode

Lightweight, command-line-only tool for initializing privacy/isolation prerequisites, verifying Tor and LAN isolation, and cleanly stopping the session.

## Build

```bash
cargo build --release
```

## Usage

Start `ghostmode` (automatically runs first-time system initialization if needed, then runs pre-flight checks and prints `active`):

```bash
ghostmode
```

Stop `ghostmode` (restores Tailscale if `ghostmode` disabled it, closes the managed `tmux` session, and prints `stopped`):

```bash
ghostmode stop
```

Check current `ghostmode` status:

```bash
ghostmode status
```

Run system initialization explicitly:

```bash
ghostmode init
```

## Options

- `--session <name>`: Detached `tmux` session name (default: `ghostmode`)
- `--lan-host <ip>`: LAN host to probe for isolation (default: `192.168.1.113`)
- `--gateway <ip>`: Router gateway IP allowed by `ufw` (default: `192.168.1.1`)
- `--lan-cidr <cidr>`: LAN subnet blocked by `ufw` (default: `192.168.1.0/24`)
- `--yes`: Disable Tailscale without prompting if active
- `--keep-tailscale`: Keep Tailscale active without prompting
- `--skip-init`: Skip automatic first-time system initialization
- `--verbose`: Print diagnostic steps to stderr
- `stop --clean-logs`: Also clear `~/.bash_history` and vacuum systemd journal logs
