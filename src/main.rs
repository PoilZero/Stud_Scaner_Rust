use std::collections::HashSet;
use std::io::{self, Read};

use stud_scaner_rs::address_resolver::{resolve_address, resolve_address_file};
use stud_scaner_rs::cli::{parse, ProcessType, Protocol};
use stud_scaner_rs::i18n::I18n;
use stud_scaner_rs::port_list::{port_list_top_100, port_list_top_1000, port_list_top_50};
use stud_scaner_rs::scan::host_scan::HostScanner;
use stud_scaner_rs::scan::port_scan::PortScanner;

fn main() {
    let args = match parse() {
        Ok(args) => args,
        Err(err) => {
            eprintln!("{}", err);
            return;
        }
    };

    let i18n = I18n::new(args.lang);

    let mut protocols = args.protocols;
    let process_type = args.process_type;

    match process_type {
        ProcessType::HostScan => {
            let original_len = protocols.len();
            protocols.retain(|p| matches!(p, Protocol::Icmp | Protocol::Arp));
            if protocols.is_empty() || protocols.len() != original_len {
                eprintln!("No valid hostscan protocols specified");
                return;
            }
        }
        ProcessType::PortScan => {
            let original_len = protocols.len();
            protocols.retain(|p| matches!(p, Protocol::Tcp | Protocol::Udp | Protocol::Fin | Protocol::Syn | Protocol::Ack | Protocol::Xmas));
            if protocols.is_empty() || protocols.len() != original_len {
                eprintln!("No valid portscan protocols specified");
                return;
            }
        }
    }

    println!("{} {}", i18n.label_scan_mode(), match process_type {
        ProcessType::HostScan => "hostscan",
        ProcessType::PortScan => "portscan",
    });
    println!("{} {}", i18n.label_protocols(), format_protocols(&protocols));

    let targets = if let Some(addr) = args.addr {
        println!("{} {}", i18n.label_targets(), addr);
        let targets = resolve_address(&addr, &i18n);
        println!("{} {:?}", i18n.label_resolved_targets(), targets);
        targets
    } else if let Some(file) = args.file {
        println!("{} {}", i18n.label_targets_file(), file);
        let targets = resolve_address_file(&file, &i18n);
        println!("{} {:?}", i18n.label_resolved_targets(), targets);
        targets
    } else {
        Vec::new()
    };

    if targets.is_empty() {
        eprintln!("No targets resolved");
        return;
    }

    let portlist = if matches!(process_type, ProcessType::PortScan) {
        let result = load_port_list(&args.portlist, &i18n);
        if !result.from_file {
            println!("{} {:?}", i18n.label_ports(), result.ports);
        }
        result.ports
    } else {
        Vec::new()
    };

    println!();

    match process_type {
        ProcessType::HostScan => {
            let scanner = HostScanner::new(protocols, targets, i18n);
            scanner.run();
        }
        ProcessType::PortScan => {
            let scanner = PortScanner::new(protocols, targets, portlist, i18n);
            scanner.run();
        }
    }

    println!("{}", i18n.press_enter());
    let _ = io::stdin().read(&mut [0u8]).ok();
}

fn format_protocols(protocols: &[Protocol]) -> String {
    let list: Vec<String> = protocols
        .iter()
        .map(|proto| format!("'{}'", proto.as_str()))
        .collect();
    format!("[{}]", list.join(", "))
}

struct PortListResult {
    ports: Vec<u16>,
    from_file: bool,
}

fn load_port_list(spec: &str, i18n: &I18n) -> PortListResult {
    match spec {
        "top50" => PortListResult { ports: port_list_top_50(), from_file: false },
        "top100" => PortListResult { ports: port_list_top_100(), from_file: false },
        "top1000" => PortListResult { ports: port_list_top_1000(), from_file: false },
        _ => {
            println!("{} {}", i18n.label_ports_file(), spec);
            PortListResult { ports: load_port_file(spec), from_file: true }
        }
    }
}

fn load_port_file(path: &str) -> Vec<u16> {
    let content = match std::fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };

    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(port) = line.parse::<u16>() {
            if seen.insert(port) {
                ports.push(port);
            }
        }
    }
    ports
}
