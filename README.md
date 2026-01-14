# Stud_Scaner Rust

Rust rewrite of the original Stud_Scaner scanner with the same CLI flags, plus a cross-platform brute GUI.

## Features

- Host scan: ICMP + ARP
- Port scan: TCP connect, UDP, FIN/SYN/ACK/XMAS (raw)
- Brute GUI: mysql / ftp / ssh
- Language: default English, optional Chinese via `--lang zh` or `SCANER_LANG=zh`

## Build

```bash
cargo build --release
```

### Linux requirements

Raw TCP/ARP scanning requires elevated privileges. Run with `sudo` or grant CAP_NET_RAW/CAP_NET_ADMIN.

Brute GUI dependencies:
- `libssl-dev`
- `libssh2-1-dev`

## Usage

Host scan (same flags as the Python version):

```bash
cargo run -- -hostscan ICMP ARP -addr 172.20.59.0/24
```

Port scan:

```bash
cargo run -- -portscan SYN XMAS -addr 127.0.0.1 -portlist top50
```

Target list file:

```bash
cargo run -- -hostscan ICMP -file targetlist
```

Custom port list file:

```bash
cargo run -- -portscan TCP -addr 127.0.0.1 -portlist portlist
```

Language switch:

```bash
cargo run -- -hostscan ICMP -addr 8.8.8.8 --lang zh
```

## Brute GUI

The CLI will auto-launch the GUI when ports 21/22/3306 are detected open. You can also launch it directly:

```bash
cargo run --bin brute_gui -- --ip 127.0.0.1 --port 22 --service ssh --lang en
```

## Notes

- Raw scans (FIN/SYN/ACK/XMAS/ARP) are implemented for Linux. On other platforms, those modes report closed.
- ICMP uses the system `ping` command for portability.
- Dictionary format: `user:password` per line.
