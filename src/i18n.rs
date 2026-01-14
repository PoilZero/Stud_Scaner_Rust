use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

impl Lang {
    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim().to_lowercase().as_str() {
            "en" | "eng" | "english" => Some(Lang::En),
            "zh" | "cn" | "zh-cn" | "chinese" => Some(Lang::Zh),
            _ => None,
        }
    }

    pub fn as_code(&self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Zh => "zh",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct I18n {
    lang: Lang,
}

impl I18n {
    pub fn new(lang: Lang) -> Self {
        Self { lang }
    }

    pub fn lang(&self) -> Lang {
        self.lang
    }

    pub fn label_scan_mode(&self) -> &'static str {
        match self.lang {
            Lang::En => "Scan mode:",
            Lang::Zh => "扫描模式:",
        }
    }

    pub fn label_protocols(&self) -> &'static str {
        match self.lang {
            Lang::En => "Protocols:",
            Lang::Zh => "扫描以下协议类型：",
        }
    }

    pub fn label_targets(&self) -> &'static str {
        match self.lang {
            Lang::En => "Targets:",
            Lang::Zh => "扫描以下IP地址或域名：",
        }
    }

    pub fn label_ports(&self) -> &'static str {
        match self.lang {
            Lang::En => "Ports to scan:",
            Lang::Zh => "扫描端口号：",
        }
    }

    pub fn label_ports_file(&self) -> &'static str {
        match self.lang {
            Lang::En => "Ports file:",
            Lang::Zh => "扫描以下文件中包含的端口号：",
        }
    }

    pub fn label_targets_file(&self) -> &'static str {
        match self.lang {
            Lang::En => "Targets file:",
            Lang::Zh => "扫描以下文件中包含的IP地址或域名：",
        }
    }

    pub fn label_parse_network(&self) -> &'static str {
        match self.lang {
            Lang::En => "Parsing network:",
            Lang::Zh => "解析网段:",
        }
    }

    pub fn label_parse_single_ip(&self) -> &'static str {
        match self.lang {
            Lang::En => "Parsing single IP:",
            Lang::Zh => "解析单个IP:",
        }
    }

    pub fn label_resolve_domain(&self) -> &'static str {
        match self.lang {
            Lang::En => "Resolving domain:",
            Lang::Zh => "解析域名:",
        }
    }

    pub fn label_unresolvable_domain(&self) -> &'static str {
        match self.lang {
            Lang::En => "Unresolvable domain",
            Lang::Zh => "无法解析的域名",
        }
    }

    pub fn label_resolved_targets(&self) -> &'static str {
        match self.lang {
            Lang::En => "Resolved targets:",
            Lang::Zh => "IP地址或域名已解析:",
        }
    }

    pub fn label_start_scan(&self) -> &'static str {
        match self.lang {
            Lang::En => "== Start threaded scan",
            Lang::Zh => "== 启动多线程扫描",
        }
    }

    pub fn label_scan_finished(&self) -> &'static str {
        match self.lang {
            Lang::En => "Scan finished!",
            Lang::Zh => "扫描结束！",
        }
    }

    pub fn label_results(&self) -> &'static str {
        match self.lang {
            Lang::En => "== Results",
            Lang::Zh => "== 扫描结果",
        }
    }

    pub fn label_no_alive_hosts(&self) -> &'static str {
        match self.lang {
            Lang::En => "No alive hosts found",
            Lang::Zh => "未扫描到存活主机",
        }
    }

    pub fn label_no_open_ports(&self) -> &'static str {
        match self.lang {
            Lang::En => "No open ports found",
            Lang::Zh => "未扫描到开放端口",
        }
    }

    pub fn scan_took(&self, seconds: f64) -> String {
        match self.lang {
            Lang::En => format!("Scan took {:.3} seconds", seconds),
            Lang::Zh => format!("扫描耗时 {:.3} 秒", seconds),
        }
    }

    pub fn scanning_host(&self, ip: IpAddr) -> String {
        match self.lang {
            Lang::En => format!("= Scanning host {}", ip),
            Lang::Zh => format!("= 正在扫描主机 {}", ip),
        }
    }

    pub fn arp_alive(&self, ip: IpAddr, mac: &str) -> String {
        match self.lang {
            Lang::En => format!("ARP: {} alive, Mac={}", ip, mac),
            Lang::Zh => format!("ARP: {} 成功，Mac={}", ip, mac),
        }
    }

    pub fn icmp_alive(&self, ip: IpAddr, seconds: f64) -> String {
        match self.lang {
            Lang::En => format!("ICMP: {} alive, time={}s", ip, seconds),
            Lang::Zh => format!("ICMP: {} 成功，耗时{}s", ip, seconds),
        }
    }

    pub fn port_open(&self, proto: &str, ip: IpAddr, port: u16) -> String {
        match self.lang {
            Lang::En => format!("{}: {} port {} open", proto, ip, port),
            Lang::Zh => format!("{}: {} 端口 {} 开放", proto, ip, port),
        }
    }

    pub fn xmas_open_no_response(&self, ip: IpAddr, port: u16) -> String {
        match self.lang {
            Lang::En => format!("XMAS: {}:{} possibly open (no response)", ip, port),
            Lang::Zh => format!("XMas: {}:{} 可能是打开的（无响应）", ip, port),
        }
    }

    pub fn xmas_open(&self, ip: IpAddr, port: u16) -> String {
        match self.lang {
            Lang::En => format!("XMAS: {}:{} possibly open", ip, port),
            Lang::Zh => format!("XMas: {}:{} 可能是打开的", ip, port),
        }
    }

    pub fn brute_launch(&self, ip: IpAddr, port: u16) -> String {
        match self.lang {
            Lang::En => format!("Detected special {}:{}, launching brute window", ip, port),
            Lang::Zh => format!("检测特殊{}:{}端口, 正在启动爆破窗口", ip, port),
        }
    }

    pub fn press_enter(&self) -> &'static str {
        match self.lang {
            Lang::En => "Press Enter to exit",
            Lang::Zh => "按任意键结束进程",
        }
    }

    pub fn gui_title(&self, service: &str, ip: &str, port: u16) -> String {
        match self.lang {
            Lang::En => format!("{} brute suggestion ({}:{})", service, ip, port),
            Lang::Zh => format!("{}爆破建议({}:{})", service, ip, port),
        }
    }

    pub fn gui_choose_file(&self) -> &'static str {
        match self.lang {
            Lang::En => "Choose file",
            Lang::Zh => "选择文件",
        }
    }

    pub fn gui_start(&self) -> &'static str {
        match self.lang {
            Lang::En => "Start",
            Lang::Zh => "爆破",
        }
    }

    pub fn gui_cancel(&self) -> &'static str {
        match self.lang {
            Lang::En => "Close",
            Lang::Zh => "取消",
        }
    }

    pub fn gui_dict_label(&self) -> &'static str {
        match self.lang {
            Lang::En => "Dictionary file",
            Lang::Zh => "字典文件",
        }
    }

    pub fn gui_status_idle(&self) -> &'static str {
        match self.lang {
            Lang::En => "Idle",
            Lang::Zh => "等待开始",
        }
    }

    pub fn gui_status_running(&self) -> &'static str {
        match self.lang {
            Lang::En => "Running brute...",
            Lang::Zh => "正在爆破...",
        }
    }

    pub fn gui_status_success(&self, user: &str, pass: &str) -> String {
        match self.lang {
            Lang::En => format!("Success: {} / {}", user, pass),
            Lang::Zh => format!("爆破成功：{} / {}", user, pass),
        }
    }

    pub fn gui_status_failed(&self) -> &'static str {
        match self.lang {
            Lang::En => "Brute failed",
            Lang::Zh => "爆破失败",
        }
    }

    pub fn gui_status_file_missing(&self) -> &'static str {
        match self.lang {
            Lang::En => "Dictionary file not selected",
            Lang::Zh => "未选择字典文件",
        }
    }

    pub fn gui_status_file_loaded(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Loaded: {}", path),
            Lang::Zh => format!("已选择文件：{}", path),
        }
    }

    pub fn gui_status_error(&self, message: &str) -> String {
        match self.lang {
            Lang::En => format!("Error: {}", message),
            Lang::Zh => format!("错误：{}", message),
        }
    }
}
