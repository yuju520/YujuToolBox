//! 网络信息：默认路由、监听端口（/proc 解析）与出口 IP / 运营商 / 时区查询。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::exec::read_or_empty;

/// `/proc/net/route` 中的 IPv4 默认路由：(接口, 网关)。
pub fn parse_default_route_v4(text: &str) -> Option<(String, Ipv4Addr)> {
    text.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[1] != "00000000" {
            return None;
        }
        let flags = u32::from_str_radix(f[3], 16).ok()?;
        if flags & 0x1 == 0 {
            return None; // RTF_UP
        }
        let gw = u32::from_str_radix(f[2], 16).ok()?;
        // 小端序
        Some((f[0].to_string(), Ipv4Addr::from(gw.swap_bytes())))
    })
}

/// `/proc/net/ipv6_route` 中的默认路由接口。
pub fn parse_default_route_v6(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[0] != "0".repeat(32) || f[1] != "00" || f[9] == "lo" {
            return None;
        }
        Some(f[9].to_string())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSocket {
    pub proto: &'static str,
    pub addr: SocketAddr,
    pub inode: u64,
}

/// 解析 `/proc/net/{tcp,tcp6,udp,udp6}`，返回监听中的套接字。
pub fn parse_proc_net_sockets(text: &str, proto: &'static str) -> Vec<ListenSocket> {
    let udp = proto.starts_with("udp");
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            // TCP_LISTEN = 0A；UDP 无连接，取未连接（07 = CLOSE）的绑定
            let state = f[3];
            if (!udp && state != "0A") || (udp && state != "07") {
                return None;
            }
            let addr = parse_hex_sockaddr(f[1])?;
            Some(ListenSocket {
                proto,
                addr,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

fn parse_hex_sockaddr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip: IpAddr = match ip.len() {
        8 => Ipv4Addr::from(u32::from_str_radix(ip, 16).ok()?.swap_bytes()).into(),
        32 => {
            // 4 个 32 位字，每个字按主机序（小端）存放
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.swap_bytes().to_be_bytes());
            }
            let v6 = Ipv6Addr::from(bytes);
            v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// 当前处于监听状态的 TCP 端口（IPv4 与 IPv6）。
pub fn listening_tcp_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = ["tcp", "tcp6"]
        .iter()
        .flat_map(|f| parse_proc_net_sockets(&read_or_empty(format!("/proc/net/{f}")), "tcp"))
        .map(|s| s.addr.port())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// 出口 IP 与运营商，供概览显示。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicInfo {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// 形如 `AS13335 Cloudflare`。
    pub isp: Option<String>,
    /// 出口 IP 所在地的 IANA 时区，如 `Asia/Tokyo`。
    pub timezone: Option<String>,
    /// 两位国家代码，如 `JP`。
    pub country: Option<String>,
    /// 城市（没有时为省 / 州），如 `Tokyo`。
    pub city: Option<String>,
}

/// 查询出口 IPv4/IPv6 与运营商（访问 ipinfo.io 与 ipify，需要 curl，单次最多约 5 秒）。
/// 没有 IPv6 默认路由时不查询 IPv6。
pub fn lookup_public() -> PublicInfo {
    let fetch = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("curl")
            .args(["-sS", "--max-time", "5"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let mut info = PublicInfo::default();
    if let Some(body) = fetch(&["-4", "https://ipinfo.io/json"]) {
        let v = parse_ipinfo(&body);
        info.ipv4 = v.ip;
        info.isp = v.isp;
        info.timezone = v.timezone;
        info.country = v.country;
        info.city = v.city;
    }
    if parse_default_route_v6(&read_or_empty("/proc/net/ipv6_route")).is_some() {
        info.ipv6 = fetch(&["-6", "https://api6.ipify.org"]).filter(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
    }
    info
}

/// ipinfo.io 返回的字段。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpInfo {
    pub ip: Option<String>,
    pub isp: Option<String>,
    pub timezone: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
}

/// 解析 ipinfo.io 的 JSON。
pub fn parse_ipinfo(body: &str) -> IpInfo {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return IpInfo::default();
    };
    let text = |k: &str| v[k].as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
    // 地名只保留可打印字符并限制长度，避免异常内容破坏界面
    let place = |k: &str| {
        text(k)
            .map(|s| s.chars().filter(|c| !c.is_control()).take(32).collect::<String>())
            .filter(|s| !s.trim().is_empty())
    };
    let city = place("city").or_else(|| place("region"));
    IpInfo {
        ip: text("ip").filter(|ip| ip.parse::<IpAddr>().is_ok()),
        isp: text("org").map(|o| short_org(&o)).filter(|s| !s.is_empty()),
        // 只接受合法的时区名，避免把异常内容传给 timedatectl
        timezone: text("timezone").filter(|tz| crate::ops::valid_tz_name(tz)),
        country: text("country").filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_uppercase())),
        city,
    }
}

/// 常见国家 / 地区代码的中文名，未收录的返回 None。
pub fn country_name(code: &str) -> Option<&'static str> {
    const NAMES: &[(&str, &str)] = &[
        ("CN", "中国"),
        ("HK", "中国香港"),
        ("MO", "中国澳门"),
        ("TW", "中国台湾"),
        ("JP", "日本"),
        ("KR", "韩国"),
        ("SG", "新加坡"),
        ("MY", "马来西亚"),
        ("TH", "泰国"),
        ("VN", "越南"),
        ("PH", "菲律宾"),
        ("ID", "印度尼西亚"),
        ("IN", "印度"),
        ("PK", "巴基斯坦"),
        ("BD", "孟加拉国"),
        ("KH", "柬埔寨"),
        ("MN", "蒙古"),
        ("KZ", "哈萨克斯坦"),
        ("AE", "阿联酋"),
        ("SA", "沙特阿拉伯"),
        ("IL", "以色列"),
        ("TR", "土耳其"),
        ("IR", "伊朗"),
        ("US", "美国"),
        ("CA", "加拿大"),
        ("MX", "墨西哥"),
        ("BR", "巴西"),
        ("AR", "阿根廷"),
        ("CL", "智利"),
        ("CO", "哥伦比亚"),
        ("PE", "秘鲁"),
        ("GB", "英国"),
        ("IE", "爱尔兰"),
        ("FR", "法国"),
        ("DE", "德国"),
        ("NL", "荷兰"),
        ("BE", "比利时"),
        ("LU", "卢森堡"),
        ("CH", "瑞士"),
        ("AT", "奥地利"),
        ("IT", "意大利"),
        ("ES", "西班牙"),
        ("PT", "葡萄牙"),
        ("SE", "瑞典"),
        ("NO", "挪威"),
        ("FI", "芬兰"),
        ("DK", "丹麦"),
        ("IS", "冰岛"),
        ("PL", "波兰"),
        ("CZ", "捷克"),
        ("HU", "匈牙利"),
        ("RO", "罗马尼亚"),
        ("BG", "保加利亚"),
        ("GR", "希腊"),
        ("UA", "乌克兰"),
        ("RU", "俄罗斯"),
        ("LT", "立陶宛"),
        ("LV", "拉脱维亚"),
        ("EE", "爱沙尼亚"),
        ("MD", "摩尔多瓦"),
        ("RS", "塞尔维亚"),
        ("AU", "澳大利亚"),
        ("NZ", "新西兰"),
        ("ZA", "南非"),
        ("EG", "埃及"),
        ("NG", "尼日利亚"),
        ("KE", "肯尼亚"),
    ];
    NAMES.iter().find(|(c, _)| *c == code).map(|(_, n)| *n)
}

/// 去掉运营商名称中冗长的公司后缀。
pub fn short_org(org: &str) -> String {
    let mut s = org.trim().to_string();
    for suffix in [
        "Company Limited",
        "Co., Ltd.",
        "Co.,Ltd.",
        "Co., Ltd",
        "Co.,Ltd",
        "Limited",
        "Ltd.",
        "Ltd",
        "LLC",
        "Inc.",
        "Inc",
        "Corporation",
        "GmbH",
    ] {
        if let Some(rest) = s.strip_suffix(suffix) {
            s = rest.trim_end_matches([' ', ',']).to_string();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipinfo_parsing() {
        let body = r#"{"ip": "203.0.113.7", "city": "Tokyo", "country": "JP", "timezone": "Asia/Tokyo",
            "org": "AS45090 Shenzhen Tencent Computer Systems Company Limited"}"#;
        let v = parse_ipinfo(body);
        assert_eq!(v.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(v.isp.as_deref(), Some("AS45090 Shenzhen Tencent Computer Systems"));
        assert_eq!(v.timezone.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(v.country.as_deref(), Some("JP"));
        assert_eq!(v.city.as_deref(), Some("Tokyo"));
        let v = parse_ipinfo(r#"{"city": "Los Angeles", "region": "California", "country": "US"}"#);
        assert_eq!(v.city.as_deref(), Some("Los Angeles"));
        assert_eq!(country_name("US"), Some("美国"));
        assert_eq!(country_name("XX"), None);
        assert_eq!(
            parse_ipinfo(r#"{"timezone": "../../etc/passwd", "country": "jp"}"#),
            IpInfo::default()
        );
        assert_eq!(short_org("AS13335 Cloudflare, Inc."), "AS13335 Cloudflare");
        assert_eq!(short_org("AS4134 CHINANET-BACKBONE"), "AS4134 CHINANET-BACKBONE");
        assert_eq!(parse_ipinfo("not json"), IpInfo::default());
        assert_eq!(parse_ipinfo(r#"{"ip":"bogus"}"#), IpInfo::default());
    }

    #[test]
    fn default_routes() {
        let t = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\nens3\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\nens3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(
            parse_default_route_v4(t),
            Some(("ens3".into(), Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(parse_default_route_v4("header\n"), None);
        let v6 = format!(
            "{} 00 {} 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ens3\n",
            "0".repeat(32),
            "0".repeat(32)
        );
        assert_eq!(parse_default_route_v6(&v6), Some("ens3".into()));
        let lo = format!(
            "{} 00 {} 00 {} ffffffff 00000001 00000000 00200200 lo\n",
            "0".repeat(32),
            "0".repeat(32),
            "0".repeat(32)
        );
        assert_eq!(parse_default_route_v6(&lo), None);
    }

    #[test]
    fn proc_net_tcp() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1\n   2: 0100007F:0CEA 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 333 1\n";
        let s = parse_proc_net_sockets(t, "tcp");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].addr, "0.0.0.0:22".parse().unwrap());
        assert_eq!(s[0].inode, 12345);
        assert_eq!(s[1].addr, "127.0.0.1:3306".parse().unwrap());
    }

    #[test]
    fn proc_net_tcp6() {
        let t = "header\n   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1\n   1: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 1000 1\n";
        let s = parse_proc_net_sockets(t, "tcp6");
        assert_eq!(s[0].addr, "[::1]:80".parse().unwrap());
        assert_eq!(s[1].addr, "127.0.0.1:8080".parse().unwrap());
    }

    #[test]
    fn udp_unconnected_sockets() {
        let t = "header\n  0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 77 2\n";
        let s = parse_proc_net_sockets(t, "udp");
        assert_eq!(s[0].addr.port(), 53);
    }
}
