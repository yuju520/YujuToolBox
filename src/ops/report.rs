//! 执行结果汇总用的工具：在任务结束时读取系统的当前状态。
//!
//! 这些函数在执行任务的线程中运行（不是生成计划时），读取的是真实系统，
//! 只做不需要 root 的读取。

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use crate::pkg::PackageManager;
use crate::system::human_bytes;

/// 输出回调。
pub type Out<'a> = &'a dyn Fn(String);

pub fn ok(out: Out, s: impl AsRef<str>) {
    out(format!("✔ {}", s.as_ref()));
}

pub fn warn(out: Out, s: impl AsRef<str>) {
    out(format!("! {}", s.as_ref()));
}

/// 修改没有生效：输出 ✘ 行，任务结束后标记为失败（见 [`crate::exec::report_failed`]）。
pub fn fail(out: Out, s: impl AsRef<str>) {
    crate::exec::report_failed(s.as_ref());
    out(format!("✘ {}", s.as_ref()));
}

/// 检查发现的严重问题（如体检结论）：与 [`fail`] 同样显示，但不代表这次执行失败。
pub fn crit(out: Out, s: impl AsRef<str>) {
    out(format!("✘ {}", s.as_ref()));
}

/// 需要重启才能完成配置的标记行；界面据此询问是否立即重启。
pub const REBOOT_MARK: &str = "! 需要重启：";

pub fn reboot(out: Out, reason: impl AsRef<str>) {
    out(format!("{REBOOT_MARK}{}", reason.as_ref()));
}

pub fn info(out: Out, s: impl AsRef<str>) {
    out(format!("  {}", s.as_ref()));
}

/// 需要用户接着处理的事项的小标题（如「接下来请处理：」）：红色加粗。
/// 颜色写成 SGR 序列，模拟终端与真实终端都按红色显示，复制或保存执行记录时去掉。
pub fn todo_head(out: Out, s: impl AsRef<str>) {
    out(format!("\x1b[1;31m! {}\x1b[0m", s.as_ref()));
}

/// 需要用户接着处理的事项（列在 [`todo_head`] 下面）：红色。
pub fn todo(out: Out, s: impl AsRef<str>) {
    out(format!("\x1b[31m  {}\x1b[0m", s.as_ref()));
}

/// 运行命令并返回标准输出（失败时为 None）。
pub fn cmd(program: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

pub fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn sysctl(key: &str) -> String {
    read(&format!("/proc/sys/{}", key.replace('.', "/"))).trim().to_string()
}

/// 对照 sysctl 配置文件检查各参数是否已生效，返回 (参数总数, 未生效的说明)。
pub fn verify_sysctl(conf: &str) -> (usize, Vec<String>) {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut total = 0;
    let mut bad = Vec::new();
    for line in conf.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        total += 1;
        let path = format!("/proc/sys/{}", k.replace('.', "/"));
        match std::fs::read_to_string(&path) {
            Ok(actual) if norm(&actual) == norm(v) => {}
            Ok(actual) => bad.push(format!("{k}：期望 {v}，当前 {}", norm(&actual))),
            Err(_) => bad.push(format!("{k}：当前内核没有这个参数")),
        }
    }
    (total, bad)
}

/// 输出 sysctl 检查结果。
pub fn sysctl_result(out: Out, conf: &str, what: &str, file: &str) {
    let (total, bad) = verify_sysctl(conf);
    if bad.is_empty() {
        ok(out, format!("{what}：{total} 项内核参数全部生效"));
    } else {
        warn(
            out,
            format!(
                "{what}：{}/{total} 项生效，以下未生效（内核不支持、在容器中，或被其他配置覆盖）：",
                total - bad.len()
            ),
        );
        for b in &bad {
            info(out, b);
        }
    }
    info(out, format!("配置已写入 {file}，重启后保持"));
}

pub fn hostname() -> String {
    read("/proc/sys/kernel/hostname").trim().to_string()
}

/// 当前时区名与 UTC 偏移（由新进程 date 计算，不受本进程时区缓存影响）。
pub fn timezone() -> String {
    let name = crate::system::timezone_name(std::path::Path::new("/etc/localtime"), &read("/etc/timezone"));
    match cmd("date", &["+%z"]).as_deref().and_then(format_z) {
        Some(off) => format!("{name} ({off})"),
        None => name,
    }
}

/// `+0800` → `UTC+08:00`。
pub fn format_z(z: &str) -> Option<String> {
    let z = z.trim();
    if z.len() != 5 || !matches!(&z[..1], "+" | "-") || !z[1..].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(format!("UTC{}{}:{}", &z[..1], &z[1..3], &z[3..]))
}

/// 把时间格式化为本地时间 `2026-12-03 23:10:05`。
// libc 在 musl 目标上把 time_t 标记为弃用（32 位平台将改为 64 位）；
// 发布的 x86_64 / aarch64 上它本来就是 64 位，不受影响
#[allow(deprecated)]
pub fn format_local(t: std::time::SystemTime) -> String {
    use nix::libc;
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    // SAFETY: tzset 重新读取时区；localtime_r 只写入我们提供的 tm 结构体。
    unsafe {
        unsafe extern "C" {
            fn tzset();
        }
        tzset();
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return String::new();
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

pub fn local_time() -> String {
    cmd("date", &["+%Y-%m-%d %H:%M:%S"]).unwrap_or_default()
}

/// `/proc/swaps` 中的 (文件, 字节)。
pub fn swaps() -> Vec<(String, u64)> {
    super::system::parse_swaps(&read("/proc/swaps"))
}

pub fn swap_summary() -> String {
    let s = swaps();
    if s.is_empty() {
        "未启用".into()
    } else {
        let total: u64 = s.iter().map(|x| x.1).sum();
        format!(
            "{}（{}）",
            human_bytes(total),
            s.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join("、")
        )
    }
}

/// 根分区 (可用字节, 总字节)。
pub fn root_space() -> Option<(u64, u64)> {
    space("/")
}

/// 某路径所在分区的 (可用字节, 总字节)。
#[allow(clippy::unnecessary_cast)] // 32 位系统上 statvfs 字段不是 u64
pub fn space(path: &str) -> Option<(u64, u64)> {
    let st = nix::sys::statvfs::statvfs(path).ok()?;
    let frag = st.fragment_size() as u64;
    Some((st.blocks_available() as u64 * frag, st.blocks() as u64 * frag))
}

/// journald 日志占用（字节）。
pub fn journal_usage() -> Option<u64> {
    let text = cmd("journalctl", &["--disk-usage"])?;
    // "Archived and active journals take up 120.0M in the file system."
    let size = text.split_whitespace().find(|w| {
        w.trim_end_matches(['B', '.'])
            .chars()
            .last()
            .is_some_and(|c| "KMGT".contains(c) || c.is_ascii_digit())
            && w.chars().next().is_some_and(|c| c.is_ascii_digit())
    })?;
    super::parse_size(size.trim_end_matches('.').trim_end_matches('B'))
}

pub fn listening(port: u16) -> bool {
    crate::net::listening_tcp_ports().contains(&port)
}

/// 服务是否在运行。
pub fn service_active(unit: &str) -> bool {
    if crate::exec::which("systemctl").is_some() {
        return Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .stdin(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    }
    cmd("rc-service", &[unit, "status"]).is_some() || cmd("service", &[unit, "status"]).is_some()
}

/// 已安装的软件包及版本。
pub fn packages(pm: PackageManager) -> BTreeMap<String, String> {
    let (prog, args): (&str, &[&str]) = match pm {
        PackageManager::Apt => (
            "dpkg-query",
            &["-W", "-f=${db:Status-Abbrev} ${binary:Package} ${Version}\n"],
        ),
        PackageManager::Dnf | PackageManager::Yum | PackageManager::Zypper => (
            "rpm",
            &["-qa", "--qf", "ii %{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"],
        ),
        PackageManager::Pacman => ("pacman", &["-Q"]),
        PackageManager::Apk => ("apk", &["info", "-v"]),
    };
    let text = cmd(prog, args).unwrap_or_default();
    parse_packages(pm, &text)
}

pub fn parse_packages(pm: PackageManager, text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match pm {
            PackageManager::Pacman => {
                if let [name, ver] = f[..] {
                    map.insert(name.to_string(), ver.to_string());
                }
            }
            PackageManager::Apk => {
                // name-1.2.3-r0：版本从倒数第二个连字符开始
                if let [nv] = f[..] {
                    let parts: Vec<&str> = nv.rsplitn(3, '-').collect();
                    if let [rel, ver, name] = parts[..] {
                        map.insert(name.to_string(), format!("{ver}-{rel}"));
                    }
                }
            }
            _ => {
                // dpkg 只统计已安装（ii）的包
                if let [status, name, ver] = f[..]
                    && status.starts_with("ii")
                {
                    map.insert(name.to_string(), ver.to_string());
                }
            }
        }
    }
    map
}

/// 软件包变化：(升级的 (名称, 旧版本, 新版本), 新安装, 删除)。
pub type PkgDiff = (Vec<(String, String, String)>, Vec<String>, Vec<String>);

pub fn diff_packages(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> PkgDiff {
    let mut upgraded = Vec::new();
    let mut added = Vec::new();
    for (name, ver) in after {
        match before.get(name) {
            Some(old) if old != ver => upgraded.push((name.clone(), old.clone(), ver.clone())),
            Some(_) => {}
            None => added.push(name.clone()),
        }
    }
    let removed = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
    (upgraded, added, removed)
}

/// 列出前若干项，其余以「等 N 个」概括。
pub fn list_some(items: &[String], max: usize) -> String {
    let shown = items.iter().take(max).cloned().collect::<Vec<_>>().join("、");
    if items.len() > max {
        format!("{shown} 等 {} 个", items.len())
    } else {
        shown
    }
}

/// 是否需要重启（Debian 的标记文件，或升级了内核）。
pub fn reboot_reason(upgraded: &[(String, String, String)], added: &[String]) -> Option<String> {
    if std::path::Path::new("/var/run/reboot-required").exists() {
        let pkgs: Vec<String> = read("/var/run/reboot-required.pkgs")
            .lines()
            .map(str::to_string)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        return Some(if pkgs.is_empty() {
            "系统提示需要重启".into()
        } else {
            format!("以下软件包更新后需要重启：{}", list_some(&pkgs, 6))
        });
    }
    let kernel = |n: &str| {
        let n = n.split('.').next().unwrap_or(n);
        n.starts_with("linux-image") || n == "kernel" || n == "kernel-core" || n == "linux" || n == "linux-lts"
    };
    let touched = upgraded.iter().any(|u| kernel(&u.0)) || added.iter().any(|a| kernel(a));
    touched.then(|| "内核已更新，重启后才会使用新内核".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_parsing_and_diff() {
        let before = parse_packages(
            PackageManager::Apt,
            "ii  curl 7.88\nii  openssl 3.0.1\nrc  oldpkg 1.0\nii  vim 9.0\n",
        );
        assert_eq!(before.len(), 3);
        let after = parse_packages(
            PackageManager::Apt,
            "ii  curl 7.88\nii  openssl 3.0.2\nii  linux-image-amd64 6.1\n",
        );
        let (up, add, rm) = diff_packages(&before, &after);
        assert_eq!(up, vec![("openssl".into(), "3.0.1".into(), "3.0.2".into())]);
        assert_eq!(add, vec!["linux-image-amd64".to_string()]);
        assert_eq!(rm, vec!["vim".to_string()]);
        let apk = parse_packages(PackageManager::Apk, "musl-utils-1.2.4-r2\nbusybox-1.36.1-r5\n");
        assert_eq!(apk.get("musl-utils").map(String::as_str), Some("1.2.4-r2"));
        assert_eq!(list_some(&["a".into(), "b".into(), "c".into()], 2), "a、b 等 3 个");
    }

    #[test]
    fn offset_format() {
        assert_eq!(format_z("+0800").as_deref(), Some("UTC+08:00"));
        assert_eq!(format_z("-0330").as_deref(), Some("UTC-03:30"));
        assert_eq!(format_z("bad"), None);
    }
}
