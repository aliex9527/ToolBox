//! 网络工具：子网换算、端口列表解析、tracert 输出解析、公网地址查询。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// 子网换算的结果行（字段名, 值）。失败时返回单行「错误」。
pub fn subnet_rows(input: &str) -> Vec<(String, String)> {
    match compute_subnet(input) {
        Ok(rows) => rows,
        Err(msg) => vec![("错误".to_string(), msg)],
    }
}

fn ip_to_u32(ip: &str) -> Option<u32> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut value = 0u32;
    for p in parts {
        value = (value << 8) | p.parse::<u8>().ok()? as u32;
    }
    Some(value)
}

fn u32_to_ip(value: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (value >> 24) & 255,
        (value >> 16) & 255,
        (value >> 8) & 255,
        value & 255
    )
}

/// 把 `a.b.c.d/nn` 或 `a.b.c.d 掩码` 换算成一组字段。
pub fn compute_subnet(input: &str) -> Result<Vec<(String, String)>, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("请输入地址".into());
    }
    let (addr_part, mask_part) = match text.split_once('/') {
        Some((a, m)) => (a.trim().to_string(), Some(m.trim().to_string())),
        None => {
            let mut parts = text.split_whitespace();
            let a = parts.next().unwrap_or("").to_string();
            let m = parts.next().map(|s| s.to_string());
            (a, m)
        }
    };
    let addr = ip_to_u32(&addr_part).ok_or_else(|| "地址格式不正确".to_string())?;
    let prefix: u32 = match mask_part {
        None => 32,
        Some(m) => {
            if m.contains('.') {
                let mask = ip_to_u32(&m).ok_or_else(|| "掩码格式不正确".to_string())?;
                // 校验掩码连续性，例如 255.0.255.0 这种非法掩码
                let ones = mask.count_ones();
                let expect = if ones == 0 { 0 } else { u32::MAX << (32 - ones) };
                if mask != expect {
                    return Err("掩码不连续，不是合法的子网掩码".into());
                }
                ones
            } else {
                m.parse::<u32>().map_err(|_| "前缀长度不正确".to_string())?
            }
        }
    };
    if prefix > 32 {
        return Err("前缀长度必须在 0~32 之间".into());
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let wildcard = !mask;
    let network = addr & mask;
    let broadcast = network | wildcard;
    // /31 按 RFC 3021 两点互联，两个地址都可用；/32 单主机
    let usable: u64 = if prefix >= 31 {
        1u64 << (32 - prefix)
    } else {
        (1u64 << (32 - prefix)) - 2
    };
    let first = if prefix >= 31 { network } else { network + 1 };
    let last = if prefix >= 31 { broadcast } else { broadcast - 1 };

    let mut rows = vec![
        ("输入地址".to_string(), u32_to_ip(addr)),
        ("CIDR".to_string(), format!("{}/{}", u32_to_ip(network), prefix)),
        ("网络地址".to_string(), u32_to_ip(network)),
        ("广播地址".to_string(), u32_to_ip(broadcast)),
        ("子网掩码".to_string(), u32_to_ip(mask)),
        ("通配符掩码".to_string(), u32_to_ip(wildcard)),
        ("可用主机数".to_string(), format!("{usable} 个")),
    ];
    if prefix >= 31 {
        rows.push((
            "地址范围".to_string(),
            format!(
                "{} ~ {}（点对点，两端均可用）",
                u32_to_ip(network),
                u32_to_ip(broadcast)
            ),
        ));
    } else {
        rows.push((
            "地址范围".to_string(),
            format!("{} ~ {}", u32_to_ip(first), u32_to_ip(last)),
        ));
    }
    Ok(rows)
}

/// 解析端口列表：支持 `80,443`、`1-1024` 混写，去重排序，最多 512 个。
pub fn parse_ports(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for token in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((a, b)) = token.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                for p in lo..=hi {
                    out.push(p);
                    if out.len() >= 512 {
                        break;
                    }
                }
                continue;
            }
        }
        if let Ok(p) = token.parse::<u16>() {
            if p > 0 {
                out.push(p);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(512);
    out
}

/// 本机出口 IPv4（UDP connect 不产生流量）。
pub fn local_ipv4() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("223.5.5.5:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

/// 依次尝试若干公共 IPv4 回显服务，返回公网地址；全部失败返回 None。
/// 只用明文 HTTP/1.0（80 端口），不引入 TLS 依赖。
pub fn public_ipv4() -> Option<String> {
    const ENDPOINTS: [(&str, &str); 5] = [
        ("checkip.amazonaws.com", "/"),
        ("ip.3322.net", "/"),
        ("ipv4.icanhazip.com", "/"),
        ("members.3322.org", "/dyndns/getip"),
        ("ifconfig.me", "/ip"),
    ];
    for (host, path) in ENDPOINTS {
        if let Some(text) = http_get_text(host, path) {
            if let Some(ip) = find_public_ipv4(&text) {
                return Some(ip);
            }
        }
    }
    None
}

/// 发一个极简的 HTTP/1.0 GET，返回响应体。超时与失败都返回 None。
fn http_get_text(host: &str, path: &str) -> Option<String> {
    let addr = (host, 80u16).to_socket_addrs().ok()?.next()?;
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Toolbox/{}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
        crate::VERSION
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if buf.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Some(match text.split_once("\r\n\r\n") {
        Some((_, body)) => body.to_string(),
        None => text,
    })
}

/// 从任意文本里挑出第一个像公网 IPv4 的片段。
fn find_public_ipv4(text: &str) -> Option<String> {
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let token = token.trim_matches('.');
        if token.split('.').count() != 4 {
            continue;
        }
        let Ok(ip) = token.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            continue;
        }
        return Some(ip.to_string());
    }
    None
}

/// 单个端口的探测结果。
pub struct PortResult {
    pub port: u16,
    pub open: bool,
    pub ms: f64,
    pub note: String,
}

/// 依次探测端口；`on_row` 每完成一个端口回调一次，返回 false 表示提前中止。
pub fn probe<F: FnMut(&PortResult) -> bool>(
    ip: std::net::IpAddr,
    ports: &[u16],
    timeout: f64,
    mut on_row: F,
) -> bool {
    let dur = Duration::from_secs_f64(timeout.clamp(0.2, 10.0));
    let mut alive = false;
    for &port in ports {
        let started = Instant::now();
        let addr = SocketAddr::new(ip, port);
        let row = match TcpStream::connect_timeout(&addr, dur) {
            Ok(_) => {
                alive = true;
                PortResult {
                    port,
                    open: true,
                    ms: started.elapsed().as_secs_f64() * 1000.0,
                    note: String::new(),
                }
            }
            Err(e) => PortResult {
                port,
                open: false,
                ms: started.elapsed().as_secs_f64() * 1000.0,
                note: short_err(&e),
            },
        };
        if !on_row(&row) {
            return alive;
        }
    }
    alive
}

/// 解析主机名（优先 IPv4，避免 IPv6 未打通时整段超时）。
pub fn resolve(host: &str) -> Result<(String, std::net::IpAddr), String> {
    let (name, _) = split_host_port(host);
    let addrs: Vec<SocketAddr> = (name.as_str(), 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("解析失败：{e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("解析失败：没有可用地址".into());
    }
    let ip = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .map(|a| a.ip())
        .unwrap_or(addrs[0].ip());
    Ok((name, ip))
}

/// 从 `host:port` 里拆出主机与端口。
pub fn split_host_port(host: &str) -> (String, Option<u16>) {
    match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().ok())
        }
        _ => (host.to_string(), None),
    }
}

pub fn short_err(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::ConnectionRefused => "拒绝连接".into(),
        ErrorKind::TimedOut => "超时".into(),
        ErrorKind::NetworkUnreachable => "网络不可达".into(),
        ErrorKind::HostUnreachable => "主机不可达".into(),
        _ => {
            let s = e.to_string();
            if s.chars().count() > 42 {
                s.chars().take(42).collect()
            } else {
                s
            }
        }
    }
}

pub fn fmt_ms(ms: f64) -> String {
    if ms >= 1000.0 {
        format!("{:.1} s", ms / 1000.0)
    } else {
        format!("{:.0} ms", ms)
    }
}

/// 一跳路由记录。
#[derive(Clone)]
pub struct TraceHop {
    pub hop: u32,
    pub addr: String,
    /// 最快一次往返（毫秒）
    pub rtt: Option<f64>,
    /// 多次探测的平均往返（仅原生 ICMP 探测有）
    pub avg: Option<f64>,
    /// 丢包百分比（0 / 33 / 67 / 100）
    pub loss: u8,
    pub note: String,
}

/// 解析 tracert 文本（中英文输出都兼容：只看行首跳号与行内 IP、延迟数字）。
pub fn parse_tracert(text: &str) -> Vec<TraceHop> {
    let mut hops = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        let mut it = t.split_whitespace();
        let Some(first) = it.next() else { continue };
        let Ok(hop) = first.trim_end_matches('.').parse::<u32>() else {
            continue;
        };
        let rest: Vec<&str> = it.collect();
        if rest.is_empty() {
            continue;
        }
        // 地址：从后往前找第一个能解析成 IP 的 token（可能带 []）
        let mut addr = String::new();
        for tok in rest.iter().rev() {
            let cand = tok.trim_matches(|c| c == '[' || c == ']');
            if cand.parse::<std::net::IpAddr>().is_ok() {
                addr = cand.to_string();
                break;
            }
        }
        // 延迟：取第一个可解析的数字（"<1" 视为 1ms）
        let mut rtt = None;
        for tok in &rest {
            let cleaned = tok.trim_start_matches('<');
            if let Ok(v) = cleaned.parse::<f64>() {
                rtt = Some(v);
                break;
            }
            if *tok == "ms" {
                break;
            }
        }
        let note = if addr.is_empty() && rest.iter().any(|t| t.starts_with('*')) {
            "超时".to_string()
        } else {
            String::new()
        };
        let loss = if addr.is_empty() { 100 } else { 0 };
        hops.push(TraceHop {
            hop,
            addr,
            rtt,
            avg: None,
            loss,
            note,
        });
    }
    hops
}

/// 把控制台程序输出的原始字节解成 UTF-8。
///
/// 中文 Windows 上 tracert 按系统 ANSI 代码页（936/GBK）写字节，按 UTF-8 直接读会
/// 触发 `InvalidData`（std 的 read_line 会把这行丢掉），所以先按代码页转一次；
/// 转换失败再退回有损解码，至少 IP 与数字不会丢。
pub fn decode_console(bytes: &[u8]) -> String {
    {
        unsafe extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                flags: u32,
                multi_byte_str: *const u8,
                cb_multi_byte: i32,
                wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
        const CP_ACP: u32 = 0;
        if !bytes.is_empty() {
            let need = unsafe {
                MultiByteToWideChar(
                    CP_ACP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if need > 0 {
                let mut buf = vec![0u16; need as usize];
                let got = unsafe {
                    MultiByteToWideChar(
                        CP_ACP,
                        0,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        buf.as_mut_ptr(),
                        need,
                    )
                };
                if got > 0 {
                    buf.truncate(got as usize);
                    return String::from_utf16_lossy(&buf);
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}
