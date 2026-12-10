//! `/proc` 与 `/etc` 文本的纯解析函数，便于用固定样本做单元测试。

use std::collections::HashMap;

/// `/proc/meminfo` 中关心的字段（单位：字节）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
    /// 可回收的缓存：Buffers + Cached + SReclaimable。
    pub cached: u64,
}

impl MemInfo {
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.available)
    }
    pub fn swap_used(&self) -> u64 {
        self.swap_total.saturating_sub(self.swap_free)
    }
}

pub fn parse_meminfo(text: &str) -> MemInfo {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next())
            && let Ok(v) = v.parse::<u64>()
        {
            map.insert(k.trim_end_matches(':'), v * 1024);
        }
    }
    let get = |k: &str| map.get(k).copied().unwrap_or(0);
    let available = map
        .get("MemAvailable")
        .copied()
        // 旧内核没有 MemAvailable
        .unwrap_or_else(|| get("MemFree") + get("Buffers") + get("Cached"));
    MemInfo {
        total: get("MemTotal"),
        available,
        swap_total: get("SwapTotal"),
        swap_free: get("SwapFree"),
        cached: get("Buffers") + get("Cached") + get("SReclaimable"),
    }
}

/// `/proc/stat` 首行的 CPU 时间累计值。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub idle: u64,
    pub total: u64,
}

pub fn parse_cpu_times(stat: &str) -> Option<CpuTimes> {
    parse_cpu_line(stat.lines().find(|l| l.starts_with("cpu "))?)
}

/// 每个逻辑核心（`cpu0`、`cpu1`…）的累计时间。
pub fn parse_core_times(stat: &str) -> Vec<CpuTimes> {
    stat.lines()
        .filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
        .filter_map(parse_cpu_line)
        .collect()
}

fn parse_cpu_line(line: &str) -> Option<CpuTimes> {
    let vals: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal（guest 已含在 user 中）
    let total: u64 = vals.iter().take(8).sum();
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    Some(CpuTimes { idle, total })
}

/// 两次采样之间的 CPU 使用率（0–100）。
pub fn cpu_usage(prev: CpuTimes, now: CpuTimes) -> f64 {
    let total = now.total.saturating_sub(prev.total);
    let idle = now.idle.saturating_sub(prev.idle);
    if total == 0 {
        return 0.0;
    }
    (total.saturating_sub(idle) as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
}

pub fn parse_loadavg(text: &str) -> (f64, f64, f64) {
    let v: Vec<f64> = text.split_whitespace().take(3).filter_map(|s| s.parse().ok()).collect();
    match v[..] {
        [a, b, c] => (a, b, c),
        _ => (0.0, 0.0, 0.0),
    }
}

pub fn parse_uptime(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

/// 从 `/etc/os-release` 取 PRETTY_NAME。
pub fn parse_os_release(text: &str) -> Option<String> {
    let fields: HashMap<&str, String> = text
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim().trim_matches('"').trim_matches('\'').to_string()))
        .collect();
    fields
        .get("PRETTY_NAME")
        .or_else(|| fields.get("NAME"))
        .cloned()
        .filter(|s| !s.is_empty())
}

/// 从 `/etc/os-release` 取 ID 与 ID_LIKE，用于判断发行版家族。
pub fn parse_os_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=')
            && (k == "ID" || k == "ID_LIKE")
        {
            ids.extend(v.trim_matches('"').split_whitespace().map(str::to_lowercase));
        }
    }
    ids
}

/// CPU 型号与逻辑核数。
/// 返回 (型号, 逻辑核心数, 主频 MHz)。主频取第一个 `cpu MHz`，没有时为 0。
pub fn parse_cpuinfo(text: &str) -> (String, usize, f64) {
    let mut model = None;
    let mut mhz = None;
    let mut count = 0;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k == "processor" {
                count += 1;
            } else if model.is_none() && (k == "model name" || k == "Hardware" || k == "cpu model") {
                model = Some(v.trim().to_string());
            } else if mhz.is_none() && k == "cpu MHz" {
                mhz = v.trim().parse::<f64>().ok();
            }
        }
    }
    (model.unwrap_or_else(|| "未知".into()), count.max(1), mhz.unwrap_or(0.0))
}

/// 去掉 CPU 型号里的商标符号、`CPU`/`Processor` 字样和标称主频，便于窄空间显示。
pub fn short_cpu_model(model: &str) -> String {
    let model = model.split(" @ ").next().unwrap_or(model);
    model
        .replace("(R)", "")
        .replace("(TM)", "")
        .replace("(tm)", "")
        .split_whitespace()
        .filter(|w| !matches!(*w, "CPU" | "Processor"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 当前语言：`LC_ALL` > `LC_MESSAGES` > `LANG` > 系统配置文件中的 `LANG=`，都没有时为 `C`。
pub fn pick_locale(env: impl Fn(&str) -> Option<String>, locale_file: &str) -> String {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|k| env(k))
        .find(|v| !v.is_empty())
        .or_else(|| {
            locale_file.lines().find_map(|l| {
                let v = l.trim().strip_prefix("LANG=")?.trim_matches('"').trim_matches('\'');
                (!v.is_empty()).then(|| v.to_string())
            })
        })
        .unwrap_or_else(|| "C".into())
}

/// `/proc/net/dev` 中的一行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn parse_net_dev(text: &str) -> Vec<IfCounters> {
    text.lines()
        .skip(2)
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            if f.len() < 9 {
                return None;
            }
            Some(IfCounters {
                name: name.trim().to_string(),
                rx_bytes: f[0],
                tx_bytes: f[8],
            })
        })
        .collect()
}

/// `/proc/mounts` 中的一项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
}

const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "jfs", "reiserfs",
    "bcachefs", "fuseblk",
];

/// 解析挂载表，只保留真实磁盘文件系统，并按设备去重（btrfs 子卷等）。
pub fn parse_mounts(text: &str) -> Vec<Mount> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (device, mountpoint, fstype) = (f[0], unescape_mount(f[1]), f[2]);
        // 容器中根目录通常是 overlay，也值得展示
        let is_root_overlay = fstype == "overlay" && mountpoint == "/";
        if !REAL_FS.contains(&fstype) && !is_root_overlay {
            continue;
        }
        if mountpoint.starts_with("/snap/") || mountpoint.starts_with("/var/lib/docker/") {
            continue;
        }
        if !seen.insert(device.to_string()) {
            continue;
        }
        out.push(Mount {
            device: device.to_string(),
            mountpoint,
            fstype: fstype.to_string(),
        });
    }
    out
}

/// /proc/mounts 用八进制转义空格等字符。
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 4]).unwrap_or("x"), 8)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `/proc/[pid]/stat` 中的进程名、状态与 CPU 时间（utime+stime，单位 tick）。
pub fn parse_pid_stat(text: &str) -> Option<(String, u64)> {
    // comm 可能包含空格与括号，取第一个 '(' 和最后一个 ')'
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 2..)?.split_whitespace().collect();
    // rest[0] 是 state（字段 3），utime 是字段 14，stime 是字段 15
    let utime: u64 = rest.get(11)?.parse().ok()?;
    let stime: u64 = rest.get(12)?.parse().ok()?;
    Some((comm, utime + stime))
}

/// `/proc/[pid]/statm` 第二列为常驻页数。
pub fn parse_statm_rss_pages(text: &str) -> u64 {
    text.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:        8000000 kB\nMemFree:          100000 kB\nMemAvailable:    2000000 kB\nBuffers:           10 kB\nSwapTotal:       1000000 kB\nSwapFree:         250000 kB\n";

    #[test]
    fn meminfo() {
        let m = parse_meminfo(MEMINFO);
        assert_eq!(m.total, 8_000_000 * 1024);
        assert_eq!(m.available, 2_000_000 * 1024);
        assert_eq!(m.used(), 6_000_000 * 1024);
        assert_eq!(m.swap_used(), 750_000 * 1024);
    }

    #[test]
    fn meminfo_without_available() {
        let m = parse_meminfo("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 5 kB\n");
        assert_eq!(m.available, 20 * 1024);
    }

    #[test]
    fn cpu_times_and_usage() {
        let a = parse_cpu_times("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3 4\n").unwrap();
        let b = parse_cpu_times("cpu  150 0 150 900 0 0 0 0 0 0\n").unwrap();
        assert_eq!(a.total, 1000);
        assert!((cpu_usage(a, b) - 50.0).abs() < 1e-9);
        assert_eq!(cpu_usage(b, b), 0.0);
        assert!(parse_cpu_times("garbage").is_none());
        let cores = parse_core_times("cpu  1 1 1 1\ncpu0 1 0 1 8\ncpu1 5 0 5 0\nintr 1 2\n");
        assert_eq!(cores.len(), 2);
        assert_eq!(cores[1], CpuTimes { idle: 0, total: 10 });
    }

    #[test]
    fn loadavg_and_uptime() {
        assert_eq!(parse_loadavg("0.50 1.00 1.50 1/200 1234"), (0.5, 1.0, 1.5));
        assert_eq!(parse_loadavg(""), (0.0, 0.0, 0.0));
        assert_eq!(parse_uptime("12345.67 999.0"), 12345);
    }

    #[test]
    fn os_release() {
        let t = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n";
        assert_eq!(parse_os_release(t).unwrap(), "Debian GNU/Linux 13 (trixie)");
        assert_eq!(parse_os_ids("ID=ubuntu\nID_LIKE=debian\n"), ["ubuntu", "debian"]);
        assert_eq!(
            parse_os_ids("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"),
            ["rocky", "rhel", "centos", "fedora"]
        );
    }

    #[test]
    fn cpuinfo() {
        let t = "processor\t: 0\nmodel name\t: AMD EPYC 7B13\nprocessor\t: 1\nmodel name\t: AMD EPYC 7B13\n";
        assert_eq!(parse_cpuinfo(t).0, "AMD EPYC 7B13");
        assert_eq!(parse_cpuinfo(t).1, 2);
        assert_eq!(parse_cpuinfo("").1, 1);
        assert_eq!(parse_cpuinfo("processor : 0\ncpu MHz\t\t: 2645.030\n").2, 2645.03);
        assert_eq!(
            short_cpu_model("Intel(R) Xeon(R) Platinum 8255C CPU @ 2.50GHz"),
            "Intel Xeon Platinum 8255C"
        );
        assert_eq!(
            short_cpu_model("AMD EPYC 7B13 64-Core Processor"),
            "AMD EPYC 7B13 64-Core"
        );
        assert_eq!(short_cpu_model("AMD EPYC Processor"), "AMD EPYC");
    }

    #[test]
    fn locale_sources() {
        let env = |k: &str| match k {
            "LANG" => Some("zh_CN.UTF-8".to_string()),
            _ => None,
        };
        assert_eq!(pick_locale(env, ""), "zh_CN.UTF-8");
        let lc_all = |k: &str| (k == "LC_ALL").then(|| "C.UTF-8".to_string());
        assert_eq!(pick_locale(lc_all, ""), "C.UTF-8");
        assert_eq!(pick_locale(|_| None, "# x\nLANG=\"en_US.UTF-8\"\n"), "en_US.UTF-8");
        assert_eq!(pick_locale(|_| None, ""), "C");
    }

    #[test]
    fn net_dev() {
        let t = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 123456 100 0 0 0 0 0 0 654321 90 0 0 0 0 0 0\n";
        let v = parse_net_dev(t);
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[1],
            IfCounters {
                name: "eth0".into(),
                rx_bytes: 123456,
                tx_bytes: 654321
            }
        );
    }

    #[test]
    fn mounts_filter_and_dedupe() {
        let t = "proc /proc proc rw 0 0\n/dev/sda1 / ext4 rw 0 0\n/dev/sda2 /home btrfs rw 0 0\n/dev/sda2 /home/sub btrfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n/dev/loop0 /snap/core/1 squashfs ro 0 0\n";
        let m = parse_mounts(t);
        let points: Vec<&str> = m.iter().map(|m| m.mountpoint.as_str()).collect();
        assert_eq!(points, ["/", "/home", "/mnt/my disk"]);
    }

    #[test]
    fn overlay_root_is_kept() {
        let m = parse_mounts("overlay / overlay rw 0 0\noverlay /other overlay rw 0 0\n");
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn pid_stat_with_spaces_in_name() {
        let t = "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 100 1000 50";
        assert_eq!(parse_pid_stat(t), Some(("my (weird) proc".to_string(), 300)));
        assert_eq!(parse_statm_rss_pages("1000 250 100 1 0 200 0"), 250);
    }
}
