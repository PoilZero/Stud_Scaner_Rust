use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use default_net::get_default_interface;
use pnet::datalink;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::{ipv4_checksum, MutableTcpPacket, TcpFlags};
use pnet::transport::{tcp_packet_iter, transport_channel, TransportChannelType, TransportProtocol};
use rand::Rng;
use rayon::prelude::*;

use crate::brute::BruteLauncher;
use crate::cli::Protocol;
use crate::i18n::I18n;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortStatus {
    Open,
    Closed,
}

pub struct PortScanner {
    protocols: Vec<Protocol>,
    targets: Vec<IpAddr>,
    portlist: Vec<u16>,
    thread_limit: usize,
    i18n: I18n,
    brute: Arc<BruteLauncher>,
    src_ipv4: Option<Ipv4Addr>,
}

impl PortScanner {
    pub fn new(protocols: Vec<Protocol>, targets: Vec<IpAddr>, portlist: Vec<u16>, i18n: I18n) -> Self {
        let src_ipv4 = default_ipv4();
        Self {
            protocols,
            targets,
            portlist,
            thread_limit: 256,
            i18n,
            brute: Arc::new(BruteLauncher::new(i18n.lang())),
            src_ipv4,
        }
    }

    pub fn run(&self) {
        println!("{}", self.i18n.label_start_scan());
        for ip in &self.targets {
            self.scan_ports(*ip);
        }
        println!("{}\n", self.i18n.label_scan_finished());
    }

    fn scan_ports(&self, ip: IpAddr) {
        println!("{}", self.i18n.scanning_host(ip));
        let start = Instant::now();

        let mut handles = Vec::new();
        for protocol in &self.protocols {
            let protocol = *protocol;
            let ports = self.portlist.clone();
            let i18n = self.i18n;
            let thread_limit = self.thread_limit;
            let brute = Arc::clone(&self.brute);
            let src_ipv4 = self.src_ipv4;
            handles.push(std::thread::spawn(move || {
                scan_protocol(protocol, ip, ports, thread_limit, i18n, brute, src_ipv4)
            }));
        }

        let mut outputs = Vec::new();
        for handle in handles {
            if let Ok(result) = handle.join() {
                outputs.push(result);
            }
        }

        let mut merged: HashMap<u16, PortStatus> = HashMap::new();
        for output in outputs {
            for (port, status) in output {
                let entry = merged.entry(port).or_insert(status);
                if status == PortStatus::Open {
                    *entry = PortStatus::Open;
                }
            }
        }

        println!();
        println!("{}", self.i18n.label_results());
        let mut any_open = false;
        for port in &self.portlist {
            if matches!(merged.get(port), Some(PortStatus::Open)) {
                println!("{}: {}", port, match self.i18n.lang() {
                    crate::i18n::Lang::En => "open",
                    crate::i18n::Lang::Zh => "开放",
                });
                any_open = true;
            }
        }
        if !any_open {
            println!("{}", self.i18n.label_no_open_ports());
        }

        println!("{}", self.i18n.scan_took(start.elapsed().as_secs_f64()));
        println!();
    }
}

fn scan_protocol(
    protocol: Protocol,
    ip: IpAddr,
    portlist: Vec<u16>,
    thread_limit: usize,
    i18n: I18n,
    brute: Arc<BruteLauncher>,
    src_ipv4: Option<Ipv4Addr>,
) -> HashMap<u16, PortStatus> {
    let output = Arc::new(Mutex::new(HashMap::new()));
    let print_lock = Arc::new(Mutex::new(()));
    let timeout = protocol_timeout(protocol);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(thread_limit)
        .build()
        .unwrap();

    pool.install(|| {
        portlist.par_iter().for_each(|port| {
            let status = match protocol {
                Protocol::Tcp => scan_tcp_connect(ip, *port, timeout),
                Protocol::Udp => scan_udp(ip, *port, timeout),
                Protocol::Fin => scan_fin(ip, *port, timeout, src_ipv4),
                Protocol::Syn => scan_syn(ip, *port, timeout, src_ipv4),
                Protocol::Ack => scan_ack(ip, *port, timeout, src_ipv4),
                Protocol::Xmas => scan_xmas(ip, *port, timeout, src_ipv4),
                _ => PortStatus::Closed,
            };

            if status == PortStatus::Open {
                let _guard = print_lock.lock().unwrap_or_else(|err| err.into_inner());
                match protocol {
                    Protocol::Xmas => println!("{}", i18n.xmas_open_no_response(ip, *port)),
                    Protocol::Fin => println!("{}", i18n.port_open("FIN", ip, *port)),
                    Protocol::Syn => println!("{}", i18n.port_open("SYN", ip, *port)),
                    Protocol::Ack => println!("{}", i18n.port_open("ACK", ip, *port)),
                    Protocol::Udp => println!("{}", i18n.port_open("UDP", ip, *port)),
                    Protocol::Tcp => println!("{}", i18n.port_open("TCP", ip, *port)),
                    _ => {}
                }
                brute.maybe_launch(ip, *port, &i18n);
            }

            output
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .insert(*port, status);
        });
    });

    let snapshot = output
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    snapshot
}

fn protocol_timeout(protocol: Protocol) -> Duration {
    match protocol {
        Protocol::Tcp => Duration::from_secs(10),
        Protocol::Udp => Duration::from_millis(100),
        Protocol::Fin | Protocol::Syn | Protocol::Ack => Duration::from_secs(1),
        Protocol::Xmas => Duration::from_secs(5),
        _ => Duration::from_secs(1),
    }
}

fn scan_tcp_connect(ip: IpAddr, port: u16, timeout: Duration) -> PortStatus {
    let addr = SocketAddr::new(ip, port);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            PortStatus::Open
        }
        Err(_) => PortStatus::Closed,
    }
}

fn scan_udp(ip: IpAddr, port: u16, timeout: Duration) -> PortStatus {
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let socket = match UdpSocket::bind(bind_addr) {
        Ok(sock) => sock,
        Err(_) => return PortStatus::Closed,
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let _ = socket.set_write_timeout(Some(timeout));
    let _ = socket.connect(SocketAddr::new(ip, port));
    let _ = socket.send(&[0u8]);

    let mut buf = [0u8; 1];
    match socket.recv(&mut buf) {
        Ok(_) => PortStatus::Open,
        Err(err) => match err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => PortStatus::Open,
            _ => PortStatus::Closed,
        },
    }
}

fn scan_fin(ip: IpAddr, port: u16, timeout: Duration, src_ipv4: Option<Ipv4Addr>) -> PortStatus {
    scan_tcp_flags(ip, port, TcpFlags::FIN, timeout, src_ipv4, TcpFlagMode::Fin)
}

fn scan_syn(ip: IpAddr, port: u16, timeout: Duration, src_ipv4: Option<Ipv4Addr>) -> PortStatus {
    scan_tcp_flags(ip, port, TcpFlags::SYN, timeout, src_ipv4, TcpFlagMode::Syn)
}

fn scan_ack(ip: IpAddr, port: u16, timeout: Duration, src_ipv4: Option<Ipv4Addr>) -> PortStatus {
    scan_tcp_flags(ip, port, TcpFlags::ACK, timeout, src_ipv4, TcpFlagMode::Ack)
}

fn scan_xmas(ip: IpAddr, port: u16, timeout: Duration, src_ipv4: Option<Ipv4Addr>) -> PortStatus {
    scan_tcp_flags(
        ip,
        port,
        TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG,
        timeout,
        src_ipv4,
        TcpFlagMode::Xmas,
    )
}

#[derive(Debug, Clone, Copy)]
enum TcpFlagMode {
    Fin,
    Syn,
    Ack,
    Xmas,
}

fn scan_tcp_flags(
    ip: IpAddr,
    port: u16,
    flags: u8,
    timeout: Duration,
    src_ipv4: Option<Ipv4Addr>,
    mode: TcpFlagMode,
) -> PortStatus {
    match ip {
        IpAddr::V4(target) => scan_tcp_flags_v4(target, port, flags, timeout, src_ipv4, mode),
        IpAddr::V6(_) => PortStatus::Closed,
    }
}

#[cfg(target_os = "linux")]
fn scan_tcp_flags_v4(
    target: Ipv4Addr,
    port: u16,
    flags: u8,
    timeout: Duration,
    src_ipv4: Option<Ipv4Addr>,
    mode: TcpFlagMode,
) -> PortStatus {
    let src_ip = match src_ipv4 {
        Some(ip) => ip,
        None => return PortStatus::Closed,
    };

    let response = tcp_flag_send_recv(target, port, flags, timeout, src_ip);

    match mode {
        TcpFlagMode::Syn => match response {
            Some(flags) if flags & (TcpFlags::SYN | TcpFlags::ACK)
                == (TcpFlags::SYN | TcpFlags::ACK) => PortStatus::Open,
            _ => PortStatus::Closed,
        },
        TcpFlagMode::Fin => match response {
            None => PortStatus::Open,
            Some(flags) if flags & TcpFlags::RST != 0 => PortStatus::Closed,
            Some(_) => PortStatus::Open,
        },
        TcpFlagMode::Ack => match response {
            Some(flags) if flags & TcpFlags::RST != 0 => PortStatus::Open,
            _ => PortStatus::Closed,
        },
        TcpFlagMode::Xmas => match response {
            None => PortStatus::Open,
            Some(flags) if flags & TcpFlags::RST != 0 => PortStatus::Closed,
            Some(_) => PortStatus::Open,
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn scan_tcp_flags_v4(
    _target: Ipv4Addr,
    _port: u16,
    _flags: u8,
    _timeout: Duration,
    _src_ipv4: Option<Ipv4Addr>,
    _mode: TcpFlagMode,
) -> PortStatus {
    PortStatus::Closed
}

#[cfg(target_os = "linux")]
fn tcp_flag_send_recv(
    target: Ipv4Addr,
    port: u16,
    flags: u8,
    timeout: Duration,
    src_ip: Ipv4Addr,
) -> Option<u8> {
    let protocol = TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp));
    let (mut tx, mut rx) = transport_channel(1024, protocol).ok()?;

    let src_port: u16 = rand::thread_rng().gen_range(1025..65534);
    let mut buffer = [0u8; 20];
    let mut tcp_packet = MutableTcpPacket::new(&mut buffer)?;
    tcp_packet.set_source(src_port);
    tcp_packet.set_destination(port);
    tcp_packet.set_sequence(rand::thread_rng().gen());
    tcp_packet.set_data_offset(5);
    tcp_packet.set_flags(flags);
    tcp_packet.set_window(64240);
    let checksum = ipv4_checksum(&tcp_packet.to_immutable(), &src_ip, &target);
    tcp_packet.set_checksum(checksum);

    let _ = tx.send_to(tcp_packet, IpAddr::V4(target));

    let mut iter = tcp_packet_iter(&mut rx);
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match iter.next_with_timeout(remaining) {
            Ok(Some((packet, addr))) => {
                if addr != IpAddr::V4(target) {
                    continue;
                }
                if packet.get_source() != port || packet.get_destination() != src_port {
                    continue;
                }
                return Some(packet.get_flags());
            }
            Ok(None) => return None,
            Err(_) => return None,
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn tcp_flag_send_recv(
    _target: Ipv4Addr,
    _port: u16,
    _flags: u8,
    _timeout: Duration,
    _src_ip: Ipv4Addr,
) -> Option<u8> {
    None
}

fn default_ipv4() -> Option<Ipv4Addr> {
    if let Ok(default_iface) = get_default_interface() {
        if let Some(iface) = datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == default_iface.name)
        {
            for ip in iface.ips {
                if let IpAddr::V4(v4) = ip.ip() {
                    return Some(v4);
                }
            }
        }
    }
    None
}
