//! 根据系统快照给出体检结论：只提示问题与建议，不自动修改系统。

use super::{Snapshot, human_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Crit,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Hint {
    pub level: Level,
    pub text: String,
    pub advice: Option<String>,
}

fn hint(level: Level, text: impl Into<String>, advice: Option<&str>) -> Hint {
    Hint {
        level,
        text: text.into(),
        advice: advice.map(String::from),
    }
}

pub fn analyze(s: &Snapshot) -> Vec<Hint> {
    let mut out = Vec::new();

    for d in &s.disks {
        let p = d.percent();
        if p >= 90.0 {
            out.push(hint(
                Level::Crit,
                format!("磁盘 {} 已用 {p:.0}%，仅剩 {}", d.mountpoint, human_bytes(d.available)),
                Some("在「系统」页执行「系统清理」，Docker 主机可在「Docker」页执行「清理 Docker」；也可用 gdu/ncdu 查找大文件"),
            ));
        } else if p >= 80.0 {
            out.push(hint(
                Level::Warn,
                format!("磁盘 {} 已用 {p:.0}%", d.mountpoint),
                Some("留意增长趋势，及时清理日志与缓存"),
            ));
        }
    }

    if s.mem.total > 0 {
        let avail = s.mem.available as f64 / s.mem.total as f64 * 100.0;
        if avail < 10.0 {
            out.push(hint(
                Level::Crit,
                format!("可用内存仅 {avail:.0}%（{}）", human_bytes(s.mem.available)),
                Some("检查下方进程列表中的高内存进程"),
            ));
        }
        if s.mem.swap_total == 0 && s.mem.total < 2 * 1024 * 1024 * 1024 && s.container.is_none() {
            out.push(hint(
                Level::Info,
                format!("内存 {} 且未配置 SWAP", human_bytes(s.mem.total)),
                Some("小内存机器建议添加 SWAP：在「系统」页执行「SWAP」，选 auto 按内存自动计算大小"),
            ));
        }
        if s.mem.swap_total > 0 && s.swap_percent() > 80.0 {
            out.push(hint(
                Level::Warn,
                format!("SWAP 已用 {:.0}%", s.swap_percent()),
                Some("系统可能内存不足，性能会明显下降"),
            ));
        }
    }

    let cores = s.cpu_cores.max(1) as f64;
    if s.load.1 > cores * 1.5 {
        out.push(hint(
            Level::Warn,
            format!("5 分钟负载 {:.2} 超过核数 {} 的 1.5 倍", s.load.1, s.cpu_cores),
            Some("查看进程列表，或检查是否有 I/O 等待"),
        ));
    }

    if !s.tcp_congestion.is_empty() && s.tcp_congestion != "bbr" && s.container.is_none() {
        let advice = if s.tcp_available_congestion.iter().any(|c| c == "bbr") {
            "内核已支持 BBR：在「系统」页执行「安装并启用 BBR」"
        } else {
            "内核 4.9 以上即可使用 BBR：在「系统」页执行「安装并启用 BBR」会自动加载模块"
        };
        out.push(hint(
            Level::Info,
            format!("TCP 拥塞控制为 {}，高延迟线路下 BBR 通常更快", s.tcp_congestion),
            Some(advice),
        ));
    }

    if out.is_empty() {
        out.push(hint(Level::Ok, "未发现明显问题", None));
    }
    out.sort_by_key(|h| std::cmp::Reverse(h.level));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::DiskUsage;
    use crate::system::proc::MemInfo;

    pub fn sample() -> Snapshot {
        Snapshot {
            hostname: "h".into(),
            os: "os".into(),
            kernel: "6.1".into(),
            arch: "x86_64".into(),
            cpu_model: "cpu".into(),
            cpu_cores: 2,
            cpu_mhz: 2400.0,
            uptime_secs: 100,
            load: (0.1, 0.1, 0.1),
            cpu_percent: 5.0,
            core_percent: vec![5.0, 5.0],
            mem: MemInfo {
                total: 8 << 30,
                available: 4 << 30,
                swap_total: 1 << 30,
                swap_free: 1 << 30,
                cached: 1 << 30,
            },
            disks: vec![],
            net: vec![],
            tcp_congestion: "bbr".into(),
            tcp_available_congestion: vec!["reno".into(), "cubic".into(), "bbr".into()],
            qdisc: "fq".into(),
            default_iface: None,
            timezone: "UTC".into(),
            utc_offset: "UTC+00:00".into(),
            locale: "C.UTF-8".into(),
            container: None,
            processes: vec![],
        }
    }

    #[test]
    fn healthy_system() {
        let h = analyze(&sample());
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].level, Level::Ok);
    }

    #[test]
    fn detects_problems_sorted_by_severity() {
        let mut s = sample();
        s.tcp_congestion = "cubic".into();
        s.load = (5.0, 5.0, 5.0);
        s.disks.push(DiskUsage {
            mountpoint: "/".into(),
            device: "d".into(),
            fstype: "ext4".into(),
            total: 100,
            used: 95,
            available: 5,
        });
        let h = analyze(&s);
        assert_eq!(h[0].level, Level::Crit);
        assert!(h.iter().any(|x| x.text.contains("负载")));
        let bbr = h.iter().find(|x| x.text.contains("BBR")).unwrap();
        assert!(bbr.advice.as_ref().unwrap().contains("安装并启用 BBR"));
    }

    #[test]
    fn small_memory_without_swap() {
        let mut s = sample();
        s.mem = MemInfo {
            total: 1 << 30,
            available: 512 << 20,
            swap_total: 0,
            swap_free: 0,
            cached: 0,
        };
        assert!(analyze(&s).iter().any(|h| h.text.contains("SWAP")));
        s.container = Some("docker".into());
        assert!(!analyze(&s).iter().any(|h| h.text.contains("SWAP")));
    }
}
