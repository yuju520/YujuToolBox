//! 系统状态采集：读取 /proc 生成快照，并计算 CPU、网速等差分指标。

pub mod hints;
pub mod proc;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

use crate::exec::read_or_empty;
use proc::{CpuTimes, MemInfo};

#[derive(Debug, Clone, Serialize)]
pub struct DiskUsage {
    pub mountpoint: String,
    pub device: String,
    pub fstype: String,
    pub total: u64,
    pub used: u64,
    pub available: u64,
}

impl DiskUsage {
    pub fn percent(&self) -> f64 {
        // 与 df 一致：used / (used + available)
        let denom = self.used + self.available;
        if denom == 0 {
            0.0
        } else {
            self.used as f64 / denom as f64 * 100.0
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NetIf {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// 字节/秒
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub cpu: f64,
    pub rss: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_model: String,
    pub cpu_cores: usize,
    /// 主频（MHz），未知时为 0。
    pub cpu_mhz: f64,
    pub uptime_secs: u64,
    pub load: (f64, f64, f64),
    pub cpu_percent: f64,
    /// 每个逻辑核心的使用率（0–100）。
    pub core_percent: Vec<f64>,
    pub mem: MemInfo,
    pub disks: Vec<DiskUsage>,
    pub net: Vec<NetIf>,
    pub tcp_congestion: String,
    pub tcp_available_congestion: Vec<String>,
    /// 默认队列算法（net.core.default_qdisc）。
    pub qdisc: String,
    /// IPv4 默认路由所在接口。
    pub default_iface: Option<String>,
    pub timezone: String,
    /// 形如 `UTC+08:00`。
    pub utc_offset: String,
    pub locale: String,
    pub container: Option<String>,
    pub processes: Vec<ProcInfo>,
}

impl Snapshot {
    pub fn mem_percent(&self) -> f64 {
        pct(self.mem.used(), self.mem.total)
    }
    pub fn swap_percent(&self) -> f64 {
        pct(self.mem.swap_used(), self.mem.swap_total)
    }
}

fn pct(a: u64, b: u64) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 * 100.0 }
}

#[derive(Clone)]
struct StaticInfo {
    os: String,
    kernel: String,
    cpu_model: String,
    cpu_cores: usize,
    cpu_mhz: f64,
    locale: String,
}

/// 有状态的采集器：保存上一轮计数用于计算速率。
pub struct Collector {
    root: PathBuf,
    prev_cpu: Option<CpuTimes>,
    prev_cores: Vec<CpuTimes>,
    prev_net: HashMap<String, (u64, u64)>,
    prev_proc: HashMap<u32, u64>,
    prev_at: Option<Instant>,
    static_info: Option<StaticInfo>,
    /// (时区名, UTC 偏移)：时区名变化时重新计算偏移。
    tz_cache: Option<(String, String)>,
    page_size: u64,
    clk_tck: f64,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector {
    pub fn new() -> Self {
        Self::with_root("/")
    }

    /// 以指定目录作为根读取 proc/etc（测试用）。
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        let page_size = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
            .ok()
            .flatten()
            .unwrap_or(4096) as u64;
        let clk_tck = nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
            .ok()
            .flatten()
            .unwrap_or(100) as f64;
        Self {
            root: root.into(),
            prev_cpu: None,
            prev_cores: Vec::new(),
            prev_net: HashMap::new(),
            prev_proc: HashMap::new(),
            prev_at: None,
            static_info: None,
            tz_cache: None,
            page_size,
            clk_tck,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    fn read(&self, rel: &str) -> String {
        read_or_empty(self.path(rel))
    }

    pub fn collect(&mut self) -> Snapshot {
        let now = Instant::now();
        let dt = self
            .prev_at
            .map(|t| now.duration_since(t).as_secs_f64())
            .filter(|d| *d > 0.0);

        if self.static_info.is_none() {
            let os = proc::parse_os_release(&self.read("etc/os-release")).unwrap_or_else(|| "Linux".into());
            let kernel = self.read("proc/sys/kernel/osrelease").trim().to_string();
            let (cpu_model, cpu_cores, cpu_mhz) = proc::parse_cpuinfo(&self.read("proc/cpuinfo"));
            let mut locale_file = self.read("etc/default/locale");
            if locale_file.is_empty() {
                locale_file = self.read("etc/locale.conf");
            }
            let locale = proc::pick_locale(|k| std::env::var(k).ok(), &locale_file);
            self.static_info = Some(StaticInfo {
                os,
                kernel,
                cpu_model,
                cpu_cores,
                cpu_mhz,
                locale,
            });
        }
        let StaticInfo {
            os,
            kernel,
            cpu_model,
            cpu_cores,
            cpu_mhz,
            locale,
        } = self.static_info.clone().expect("set above");

        let stat = self.read("proc/stat");
        let cpu_now = proc::parse_cpu_times(&stat);
        let cores_now = proc::parse_core_times(&stat);
        let core_percent = if self.prev_cores.len() == cores_now.len() {
            self.prev_cores
                .iter()
                .zip(&cores_now)
                .map(|(a, b)| proc::cpu_usage(*a, *b))
                .collect()
        } else {
            vec![0.0; cores_now.len()]
        };
        self.prev_cores = cores_now;
        let cpu_percent = match (self.prev_cpu, cpu_now) {
            (Some(a), Some(b)) => proc::cpu_usage(a, b),
            _ => 0.0,
        };
        let cpu_total_delta = match (self.prev_cpu, cpu_now) {
            (Some(a), Some(b)) => b.total.saturating_sub(a.total),
            _ => 0,
        };
        self.prev_cpu = cpu_now;

        let net = self.collect_net(dt);
        let processes = self.collect_processes(cpu_total_delta, cpu_cores, dt);
        self.prev_at = Some(now);

        let available_cc = self
            .read("proc/sys/net/ipv4/tcp_available_congestion_control")
            .split_whitespace()
            .map(String::from)
            .collect();

        // 主机名与时区可能被 yuju 自己修改，每次都重新读取
        let hostname = self.read("proc/sys/kernel/hostname").trim().to_string();
        let timezone = self.timezone();
        let utc_offset = self.offset_for(&timezone);
        Snapshot {
            hostname,
            os,
            kernel,
            arch: std::env::consts::ARCH.to_string(),
            cpu_model,
            cpu_cores,
            cpu_mhz,
            uptime_secs: proc::parse_uptime(&self.read("proc/uptime")),
            load: proc::parse_loadavg(&self.read("proc/loadavg")),
            cpu_percent,
            core_percent,
            mem: proc::parse_meminfo(&self.read("proc/meminfo")),
            disks: self.collect_disks(),
            net,
            tcp_congestion: self.read("proc/sys/net/ipv4/tcp_congestion_control").trim().to_string(),
            tcp_available_congestion: available_cc,
            qdisc: self.read("proc/sys/net/core/default_qdisc").trim().to_string(),
            default_iface: crate::net::parse_default_route_v4(&self.read("proc/net/route")).map(|(i, _)| i),
            timezone,
            utc_offset,
            locale,
            container: self.detect_container(),
            processes,
        }
    }

    fn collect_disks(&self) -> Vec<DiskUsage> {
        proc::parse_mounts(&self.read("proc/mounts"))
            .into_iter()
            .filter_map(|m| {
                let st = nix::sys::statvfs::statvfs(Path::new(&m.mountpoint)).ok()?;
                let frag = st.fragment_size() as u64;
                let total = st.blocks() as u64 * frag;
                if total == 0 {
                    return None;
                }
                let free = st.blocks_free() as u64 * frag;
                let available = st.blocks_available() as u64 * frag;
                Some(DiskUsage {
                    mountpoint: m.mountpoint,
                    device: m.device,
                    fstype: m.fstype,
                    total,
                    used: total.saturating_sub(free),
                    available,
                })
            })
            .collect()
    }

    fn collect_net(&mut self, dt: Option<f64>) -> Vec<NetIf> {
        let addrs = interface_addrs();
        let counters = proc::parse_net_dev(&self.read("proc/net/dev"));
        let mut out = Vec::new();
        let mut next = HashMap::new();
        for c in counters {
            next.insert(c.name.clone(), (c.rx_bytes, c.tx_bytes));
            if c.name == "lo" {
                continue;
            }
            let (rx_rate, tx_rate) = match (self.prev_net.get(&c.name), dt) {
                (Some(&(rx, tx)), Some(dt)) => (
                    c.rx_bytes.saturating_sub(rx) as f64 / dt,
                    c.tx_bytes.saturating_sub(tx) as f64 / dt,
                ),
                _ => (0.0, 0.0),
            };
            out.push(NetIf {
                addrs: addrs.get(&c.name).cloned().unwrap_or_default(),
                name: c.name,
                rx_bytes: c.rx_bytes,
                tx_bytes: c.tx_bytes,
                rx_rate,
                tx_rate,
            });
        }
        self.prev_net = next;
        // 有地址、流量大的接口靠前，虚拟网桥（docker0、veth）靠后
        out.sort_by_key(|n| {
            (
                n.name.starts_with("veth") || n.name.starts_with("br-"),
                n.addrs.is_empty(),
                std::cmp::Reverse(n.rx_bytes + n.tx_bytes),
            )
        });
        out
    }

    fn collect_processes(&mut self, cpu_total_delta: u64, cores: usize, dt: Option<f64>) -> Vec<ProcInfo> {
        let mut list = Vec::new();
        let mut next = HashMap::new();
        let Ok(entries) = std::fs::read_dir(self.path("proc")) else {
            return list;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let dir = entry.path();
            let Some((name, ticks)) = proc::parse_pid_stat(&read_or_empty(dir.join("stat"))) else {
                continue;
            };
            let rss = proc::parse_statm_rss_pages(&read_or_empty(dir.join("statm"))) * self.page_size;
            next.insert(pid, ticks);
            let cpu = match (self.prev_proc.get(&pid), cpu_total_delta) {
                (Some(&prev), total) if total > 0 => {
                    // total 为所有核心的累计 tick，换算为“占单核百分比”与 top 一致
                    ticks.saturating_sub(prev) as f64 / total as f64 * 100.0 * cores as f64
                }
                (Some(&prev), _) => dt
                    .map(|dt| ticks.saturating_sub(prev) as f64 / self.clk_tck / dt * 100.0)
                    .unwrap_or(0.0),
                _ => 0.0,
            };
            list.push(ProcInfo { pid, name, cpu, rss });
        }
        self.prev_proc = next;
        list.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.rss.cmp(&a.rss)));
        list.truncate(30);
        list
    }

    fn timezone(&self) -> String {
        timezone_name(&self.path("etc/localtime"), &self.read("etc/timezone"))
    }

    /// 时区名对应的 UTC 偏移。C 库会缓存进程启动时的时区，修改时区后
    /// 本进程算出的偏移不变，因此时区名变化时改用新进程 `date +%z` 计算。
    fn offset_for(&mut self, tz: &str) -> String {
        match &self.tz_cache {
            Some((name, off)) if name == tz => off.clone(),
            cached => {
                let off = if cached.is_none() {
                    utc_offset()
                } else {
                    crate::ops::report::cmd("date", &["+%z"])
                        .as_deref()
                        .and_then(crate::ops::report::format_z)
                        .unwrap_or_else(utc_offset)
                };
                self.tz_cache = Some((tz.to_string(), off.clone()));
                off
            }
        }
    }

    pub fn detect_container(&self) -> Option<String> {
        if self.path(".dockerenv").exists() {
            return Some("docker".into());
        }
        if self.path("run/.containerenv").exists() {
            return Some("podman".into());
        }
        let env = self.read("proc/1/environ");
        if env.split('\0').any(|kv| kv == "container=lxc") {
            return Some("lxc".into());
        }
        if self.path("proc/vz").exists() && !self.path("proc/bc").exists() {
            return Some("openvz".into());
        }
        None
    }
}

/// 当前时区名：以 /etc/localtime 指向的时区文件为准（系统实际使用的），
/// 不是链接时才参考 /etc/timezone（timedatectl 不会更新它，旧系统上常常已过期）。
pub fn timezone_name(localtime: &Path, timezone_file: &str) -> String {
    std::fs::read_link(localtime)
        .ok()
        .and_then(|p| {
            let s = p.to_string_lossy().into_owned();
            s.split_once("zoneinfo/").map(|(_, z)| z.to_string())
        })
        .or_else(|| Some(timezone_file.trim().to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "UTC".into())
}

/// 本地时区相对 UTC 的偏移，形如 `UTC+08:00`。
pub fn utc_offset() -> String {
    use nix::libc;
    // SAFETY: localtime_r 只写入我们提供的 tm 结构体。
    let secs = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return "UTC".into();
        }
        tm.tm_gmtoff
    };
    format_offset(secs)
}

fn format_offset(secs: i64) -> String {
    let sign = if secs < 0 { '-' } else { '+' };
    let m = secs.unsigned_abs() / 60;
    format!("UTC{sign}{:02}:{:02}", m / 60, m % 60)
}

/// 每个接口的 IP 地址列表。
pub fn interface_addrs() -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return map;
    };
    for ifa in addrs {
        let Some(addr) = ifa.address else { continue };
        let text = if let Some(v4) = addr.as_sockaddr_in() {
            v4.ip().to_string()
        } else if let Some(v6) = addr.as_sockaddr_in6() {
            let ip = v6.ip();
            if ip.segments()[0] & 0xffc0 == 0xfe80 {
                continue; // 链路本地地址意义不大
            }
            ip.to_string()
        } else {
            continue;
        };
        map.entry(ifa.interface_name).or_default().push(text);
    }
    map
}

// ─── 格式化工具 ─────────────────────────────────────────────────

pub fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 6] = ["B", "K", "M", "G", "T", "P"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b}B")
    } else if v >= 100.0 {
        format!("{v:.0}{}", UNITS[i])
    } else {
        format!("{v:.1}{}", UNITS[i])
    }
}

pub fn human_rate(bps: f64) -> String {
    format!("{}/s", human_bytes(bps.max(0.0) as u64))
}

pub fn human_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    let zh = crate::i18n::is_zh();
    match (d, h) {
        (0, 0) if zh => format!("{m}分钟"),
        (0, _) if zh => format!("{h}小时{m}分"),
        _ if zh => format!("{d}天{h}小时"),
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_prefers_localtime_link() {
        let dir = std::env::temp_dir().join(format!("yuju-tz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("localtime");
        // 旧系统遗留的 /etc/timezone 已过期，以 /etc/localtime 指向的时区为准
        std::os::unix::fs::symlink("/usr/share/zoneinfo/Asia/Tokyo", &link).unwrap();
        assert_eq!(timezone_name(&link, "Asia/Shanghai\n"), "Asia/Tokyo");
        // 不是链接时参考 /etc/timezone
        let missing = dir.join("none");
        assert_eq!(timezone_name(&missing, "Europe/Berlin\n"), "Europe/Berlin");
        assert_eq!(timezone_name(&missing, ""), "UTC");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn formatting() {
        assert_eq!(human_bytes(512), "512B");
        assert_eq!(human_bytes(1536), "1.5K");
        assert_eq!(human_bytes(200 * 1024 * 1024), "200M");
        assert_eq!(human_rate(2048.0), "2.0K/s");
        assert_eq!(human_duration(59), "0分钟");
        assert_eq!(human_duration(3 * 3600 + 120), "3小时2分");
        assert_eq!(human_duration(2 * 86400 + 3600), "2天1小时");
        assert_eq!(format_offset(8 * 3600), "UTC+08:00");
        assert_eq!(format_offset(-(3 * 3600 + 1800)), "UTC-03:30");
        assert_eq!(format_offset(0), "UTC+00:00");
    }

    #[test]
    fn disk_percent_matches_df() {
        let d = DiskUsage {
            mountpoint: "/".into(),
            device: "x".into(),
            fstype: "ext4".into(),
            total: 100,
            used: 45,
            available: 45,
        };
        assert!((d.percent() - 50.0).abs() < 1e-9);
    }

    #[test]
    fn collector_with_fake_root() {
        let dir = std::env::temp_dir().join(format!("yuju-test-{}", std::process::id()));
        let w = |rel: &str, body: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w("proc/sys/kernel/hostname", "testhost\n");
        w("proc/sys/kernel/osrelease", "6.1.0-test\n");
        w("etc/os-release", "PRETTY_NAME=\"TestOS 1\"\n");
        w("etc/timezone", "Asia/Shanghai\n");
        w("proc/cpuinfo", "processor : 0\nmodel name : Fake CPU\nprocessor : 1\n");
        w("proc/stat", "cpu  100 0 100 800 0 0 0 0\n");
        w("proc/loadavg", "0.10 0.20 0.30 1/1 1\n");
        w("proc/uptime", "3600.0 1.0\n");
        w(
            "proc/meminfo",
            "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        );
        w(
            "proc/net/dev",
            "h1\nh2\n  eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n",
        );
        w("proc/sys/net/ipv4/tcp_congestion_control", "cubic\n");
        w(
            "proc/42/stat",
            "42 (worker) S 1 1 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 1 1 1",
        );
        w("proc/42/statm", "100 10 0 0 0 0 0");
        w(".dockerenv", "");

        let mut c = Collector::with_root(&dir);
        let s1 = c.collect();
        assert_eq!(s1.hostname, "testhost");
        assert_eq!(s1.os, "TestOS 1");
        assert_eq!(s1.cpu_cores, 2);
        assert_eq!(s1.timezone, "Asia/Shanghai");
        assert_eq!(s1.container.as_deref(), Some("docker"));
        assert!((s1.mem_percent() - 75.0).abs() < 1e-9);
        assert_eq!(s1.net[0].name, "eth0");
        assert_eq!(s1.processes[0].name, "worker");

        w("proc/stat", "cpu  200 0 200 900 0 0 0 0\n");
        w(
            "proc/42/stat",
            "42 (worker) S 1 1 1 0 -1 0 0 0 0 0 60 5 0 0 20 0 1 0 1 1 1",
        );
        let s2 = c.collect();
        assert!((s2.cpu_percent - 200.0 / 300.0 * 100.0).abs() < 1e-6);
        // 进程用了 50 tick / 全部 300 tick × 2 核
        assert!((s2.processes[0].cpu - 50.0 / 300.0 * 200.0).abs() < 1e-6);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
