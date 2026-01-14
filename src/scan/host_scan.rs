use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use default_net::get_default_interface;
use pnet::datalink::{self, Channel, Config, NetworkInterface};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::{MutablePacket, Packet};
use pnet::util::MacAddr;
use rayon::prelude::*;

use crate::cli::Protocol;
use crate::i18n::I18n;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostStatus {
    Alive,
    Offline,
}

pub struct HostScanner {
    protocols: Vec<Protocol>,
    targets: Vec<IpAddr>,
    delay: Duration,
    thread_limit: usize,
    i18n: I18n,
}

impl HostScanner {
    pub fn new(protocols: Vec<Protocol>, targets: Vec<IpAddr>, i18n: I18n) -> Self {
        Self {
            protocols,
            targets,
            delay: Duration::from_secs(2),
            thread_limit: 256,
            i18n,
        }
    }

    pub fn run(&self) {
        println!("{}", self.i18n.label_start_scan());
        let _ = self.scan_hosts();
        println!("{}\n", self.i18n.label_scan_finished());
    }

    fn scan_hosts(&self) -> HashMap<IpAddr, HostStatus> {
        let start = Instant::now();
        let mut handles = Vec::new();

        for protocol in &self.protocols {
            let protocol = *protocol;
            let targets = self.targets.clone();
            let i18n = self.i18n;
            let delay = self.delay;
            let thread_limit = self.thread_limit;
            handles.push(std::thread::spawn(move || match protocol {
                Protocol::Icmp => scan_icmp(targets, delay, thread_limit, i18n),
                Protocol::Arp => scan_arp(targets, delay, thread_limit, i18n),
                _ => HashMap::new(),
            }));
        }

        let mut outputs = Vec::new();
        for handle in handles {
            if let Ok(result) = handle.join() {
                outputs.push(result);
            }
        }

        let mut merged: HashMap<IpAddr, HostStatus> = HashMap::new();
        for output in outputs {
            for (target, status) in output {
                let entry = merged.entry(target).or_insert(status);
                if status == HostStatus::Alive {
                    *entry = HostStatus::Alive;
                }
            }
        }

        println!();
        println!("{}", self.i18n.label_results());
        let mut any_alive = false;
        for target in &self.targets {
            if matches!(merged.get(target), Some(HostStatus::Alive)) {
                println!("{}: {}", target, match self.i18n.lang() {
                    crate::i18n::Lang::En => "alive",
                    crate::i18n::Lang::Zh => "存活",
                });
                any_alive = true;
            }
        }
        if !any_alive {
            println!("{}", self.i18n.label_no_alive_hosts());
        }

        println!("{}", self.i18n.scan_took(start.elapsed().as_secs_f64()));
        println!();
        merged
    }
}

fn scan_icmp(
    targets: Vec<IpAddr>,
    delay: Duration,
    thread_limit: usize,
    i18n: I18n,
) -> HashMap<IpAddr, HostStatus> {
    let output = Arc::new(Mutex::new(HashMap::new()));
    let print_lock = Arc::new(Mutex::new(()));

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(thread_limit)
        .build()
        .unwrap();

    pool.install(|| {
        targets.par_iter().for_each(|ip| {
            let result = icmp_ping(*ip, delay);
            let status = if let Some(time) = result {
                let _guard = print_lock.lock().unwrap_or_else(|err| err.into_inner());
                println!("{}", i18n.icmp_alive(*ip, time));
                HostStatus::Alive
            } else {
                HostStatus::Offline
            };
            output
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .insert(*ip, status);
        });
    });

    let snapshot = output
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    snapshot
}

fn scan_arp(
    targets: Vec<IpAddr>,
    delay: Duration,
    thread_limit: usize,
    i18n: I18n,
) -> HashMap<IpAddr, HostStatus> {
    let output = Arc::new(Mutex::new(HashMap::new()));
    let print_lock = Arc::new(Mutex::new(()));
    let iface = Arc::new(select_arp_interface());

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(thread_limit)
        .build()
        .unwrap();

    pool.install(|| {
        targets.par_iter().for_each(|ip| {
            let status = match ip {
                IpAddr::V4(v4) => match iface.as_ref() {
                    Some(info) => match arp_scan_one(info, *v4, delay) {
                        Some(mac) => {
                            let _guard = print_lock.lock().unwrap_or_else(|err| err.into_inner());
                            println!("{}", i18n.arp_alive(*ip, &mac.to_string()));
                            HostStatus::Alive
                        }
                        None => HostStatus::Offline,
                    },
                    None => HostStatus::Offline,
                },
                IpAddr::V6(_) => HostStatus::Offline,
            };
            output
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .insert(*ip, status);
        });
    });

    let snapshot = output
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    snapshot
}

fn icmp_ping(ip: IpAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();

    #[cfg(target_os = "windows")]
    let status = {
        let timeout_ms = timeout.as_millis().max(1000) as u64;
        std::process::Command::new("ping")
            .arg("-n")
            .arg("1")
            .arg("-w")
            .arg(timeout_ms.to_string())
            .arg(ip.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()
    };

    #[cfg(not(target_os = "windows"))]
    let status = {
        let timeout_secs = timeout.as_secs().max(1).to_string();
        let mut cmd = std::process::Command::new("ping");
        if matches!(ip, IpAddr::V6(_)) {
            cmd.arg("-6");
        }
        cmd.arg("-c")
            .arg("1")
            .arg("-W")
            .arg(timeout_secs)
            .arg(ip.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()
    };

    match status {
        Some(result) if result.success() => Some(start.elapsed().as_secs_f64()),
        _ => None,
    }
}

#[derive(Clone)]
struct ArpInterface {
    iface: NetworkInterface,
    src_ip: Ipv4Addr,
    src_mac: MacAddr,
}

fn select_arp_interface() -> Option<ArpInterface> {
    if let Ok(default_iface) = get_default_interface() {
        if let Some(iface) = datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == default_iface.name)
        {
            if let Some(info) = build_arp_interface(&iface) {
                return Some(info);
            }
        }
    }

    for iface in datalink::interfaces() {
        if iface.is_loopback() {
            continue;
        }
        if let Some(info) = build_arp_interface(&iface) {
            return Some(info);
        }
    }

    None
}

fn build_arp_interface(iface: &NetworkInterface) -> Option<ArpInterface> {
    let src_mac = iface.mac?;
    let src_ip = iface
        .ips
        .iter()
        .find_map(|ip| match ip.ip() {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })?;
    Some(ArpInterface {
        iface: iface.clone(),
        src_ip,
        src_mac,
    })
}

fn arp_scan_one(info: &ArpInterface, target: Ipv4Addr, timeout: Duration) -> Option<MacAddr> {
    let mut config = Config::default();
    config.read_timeout = Some(timeout);
    let (mut tx, mut rx) = match datalink::channel(&info.iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        _ => return None,
    };

    let mut buffer = [0u8; 42];
    let mut eth_packet = MutableEthernetPacket::new(&mut buffer)?;
    eth_packet.set_destination(MacAddr::broadcast());
    eth_packet.set_source(info.src_mac);
    eth_packet.set_ethertype(EtherTypes::Arp);

    let mut arp_packet = MutableArpPacket::new(eth_packet.payload_mut())?;
    arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp_packet.set_protocol_type(EtherTypes::Ipv4);
    arp_packet.set_hw_addr_len(6);
    arp_packet.set_proto_addr_len(4);
    arp_packet.set_operation(ArpOperations::Request);
    arp_packet.set_sender_hw_addr(info.src_mac);
    arp_packet.set_sender_proto_addr(info.src_ip);
    arp_packet.set_target_hw_addr(MacAddr::zero());
    arp_packet.set_target_proto_addr(target);

    if tx.send_to(eth_packet.packet(), None).is_none() {
        return None;
    }

    let start = Instant::now();
    while start.elapsed() < timeout {
        match rx.next() {
            Ok(packet) => {
                if let Some(eth) = EthernetPacket::new(packet) {
                    if eth.get_ethertype() != EtherTypes::Arp {
                        continue;
                    }
                    if let Some(arp) = ArpPacket::new(eth.payload()) {
                        if arp.get_operation() == ArpOperations::Reply
                            && arp.get_sender_proto_addr() == target
                        {
                            return Some(arp.get_sender_hw_addr());
                        }
                    }
                }
            }
            Err(_) => continue,
        }
    }

    None
}
