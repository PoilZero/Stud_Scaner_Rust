use clap::Parser;

use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessType {
    HostScan,
    PortScan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Icmp,
    Arp,
    Tcp,
    Udp,
    Fin,
    Syn,
    Ack,
    Xmas,
}

impl Protocol {
    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim().to_uppercase().as_str() {
            "ICMP" => Some(Protocol::Icmp),
            "ARP" => Some(Protocol::Arp),
            "TCP" => Some(Protocol::Tcp),
            "UDP" => Some(Protocol::Udp),
            "FIN" => Some(Protocol::Fin),
            "SYN" => Some(Protocol::Syn),
            "ACK" => Some(Protocol::Ack),
            "XMAS" => Some(Protocol::Xmas),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Icmp => "ICMP",
            Protocol::Arp => "ARP",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Fin => "FIN",
            Protocol::Syn => "SYN",
            Protocol::Ack => "ACK",
            Protocol::Xmas => "XMAS",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedArgs {
    pub process_type: ProcessType,
    pub protocols: Vec<Protocol>,
    pub addr: Option<String>,
    pub file: Option<String>,
    pub portlist: String,
    pub lang: Lang,
}

#[derive(Parser, Debug)]
#[command(author, version, about = "Stud_Scaner Rust", disable_help_subcommand = true)]
struct Cli {
    #[arg(long = "hostscan", num_args = 1.., value_name = "PROTO", conflicts_with = "portscan", required_unless_present = "portscan")]
    hostscan: Option<Vec<String>>,
    #[arg(long = "portscan", num_args = 1.., value_name = "PROTO", conflicts_with = "hostscan", required_unless_present = "hostscan")]
    portscan: Option<Vec<String>>,

    #[arg(long = "addr", value_name = "ADDR", conflicts_with = "file", required_unless_present = "file")]
    addr: Option<String>,
    #[arg(long = "file", value_name = "FILE", conflicts_with = "addr", required_unless_present = "addr")]
    file: Option<String>,

    #[arg(long = "portlist", value_name = "PORTLIST", default_value = "top50")]
    portlist: String,

    #[arg(long = "lang", value_name = "LANG")]
    lang: Option<String>,
}

fn normalize_args(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = raw.into_iter();
    if let Some(first) = iter.next() {
        out.push(first);
    }
    for arg in iter {
        let mapped = match arg.as_str() {
            "-hostscan" | "-hs" => "--hostscan",
            "-portscan" | "-ps" => "--portscan",
            "-addr" | "-a" => "--addr",
            "-file" | "-f" => "--file",
            "-portlist" | "-pl" => "--portlist",
            "-lang" => "--lang",
            _ => arg.as_str(),
        };
        if mapped == arg.as_str() {
            out.push(arg);
        } else {
            out.push(mapped.to_string());
        }
    }
    out
}

fn resolve_lang(lang_arg: Option<String>) -> Lang {
    if let Some(lang) = lang_arg {
        if let Some(parsed) = Lang::from_code(&lang) {
            return parsed;
        }
    }
    if let Ok(env_lang) = std::env::var("SCANER_LANG") {
        if let Some(parsed) = Lang::from_code(&env_lang) {
            return parsed;
        }
    }
    Lang::En
}

pub fn parse() -> Result<ParsedArgs, String> {
    let normalized = normalize_args(std::env::args());
    let cli = Cli::try_parse_from(normalized).map_err(|err| err.to_string())?;

    let (process_type, protocol_list) = match (cli.hostscan, cli.portscan) {
        (Some(protocols), None) => (ProcessType::HostScan, protocols),
        (None, Some(protocols)) => (ProcessType::PortScan, protocols),
        _ => return Err("Either hostscan or portscan must be specified".to_string()),
    };

    let mut protocols = Vec::new();
    for proto in protocol_list {
        let parsed = Protocol::from_code(&proto).ok_or_else(|| format!("Unsupported protocol: {}", proto))?;
        protocols.push(parsed);
    }

    let lang = resolve_lang(cli.lang);

    Ok(ParsedArgs {
        process_type,
        protocols,
        addr: cli.addr,
        file: cli.file,
        portlist: cli.portlist,
        lang,
    })
}
