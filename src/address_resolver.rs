use std::collections::HashSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::str::FromStr;

use ipnet::IpNet;

use crate::i18n::I18n;

pub fn resolve_address(address: &str, i18n: &I18n) -> Vec<IpAddr> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if let Ok(net) = IpNet::from_str(trimmed) {
        println!("{} {}", i18n.label_parse_network(), trimmed);
        return net.hosts().collect();
    }

    if let Ok(ip) = IpAddr::from_str(trimmed) {
        println!("{} {}", i18n.label_parse_single_ip(), trimmed);
        return vec![ip];
    }

    println!("{} {}", i18n.label_resolve_domain(), trimmed);
    let mut ips = HashSet::new();
    let lookup = format!("{}:0", trimmed);
    match lookup.to_socket_addrs() {
        Ok(addrs) => {
            for addr in addrs {
                ips.insert(addr.ip());
            }
        }
        Err(_) => {
            println!("{}", i18n.label_unresolvable_domain());
            return Vec::new();
        }
    }

    ips.into_iter().collect()
}

pub fn resolve_address_file(path: &str, i18n: &I18n) -> Vec<IpAddr> {
    let content = match std::fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };

    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        out.extend(resolve_address(line, i18n));
    }
    out
}
