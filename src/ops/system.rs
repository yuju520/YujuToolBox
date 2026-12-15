//! 系统相关：主机名、更新、清理、TCP/BBR、时区、SWAP、SSH、fail2ban、自动更新、journald。

use super::report::{self, fail, info, ok, warn};
use super::sshd::{self, Edit};
use super::{
    Category, Ctx, Family, Input, Item, PickSpec, Plan, Risk, TextSpec, backup, conf_value, enable_now, no_status,
    parse_size, random_u64, service, sysctl_file, valid_tz_name,
};
use crate::exec::{CommandSpec, OutputFormat};
use crate::system::human_bytes;
use std::sync::{Arc, Mutex};

pub fn items() -> Vec<Item> {
    vec![
        Item {
            id: "sys.hostname",
            title: "修改主机名",
            category: Category::System,
            summary: "设置静态主机名，同步更新 /etc/hosts；云服务器会同时阻止 cloud-init 在重启后改回。",
            input: Input::Text {
                prompt: "新主机名",
                hint: "字母、数字、连字符，可用点分隔，最长 63 字符",
                default: |c| c.hostname(),
                example: Some(|c| {
                    if c.hostname().eq_ignore_ascii_case("my-server") {
                        "my-vps".into()
                    } else {
                        "my-server".into()
                    }
                }),
            },
            status: |c| Some(c.hostname()),
            plan: hostname,
        },
        Item {
            id: "sys.update",
            title: "更新系统软件包",
            category: Category::System,
            summary: "刷新软件源索引并升级全部已安装的软件包；内核等更新需要重启时会提示。",
            input: Input::None,
            status: update_status,
            plan: update,
        },
        Item {
            id: "sys.clean",
            title: "系统清理",
            category: Category::System,
            summary: "卸载不再需要的依赖与旧内核、清空软件包缓存、清理系统日志（在「journald 日志」中设置过时按设置清理，否则只保留最近 7 天），并显示释放的空间。",
            input: Input::None,
            status: no_status,
            plan: clean,
        },
        Item {
            id: "sys.ntp",
            title: "时间同步",
            category: Category::System,
            summary: "开启 NTP 自动校时：系统时间不准会导致 HTTPS 证书校验失败、定时任务错乱、日志时间对不上。没有时间同步服务时自动安装（Debian/Ubuntu 用 systemd-timesyncd，RHEL 系用 chrony）；已在用 chrony 或 ntpd 的保持不变。",
            input: Input::None,
            status: |c| {
                Some(
                    if NTP_ALT.iter().any(|u| c.active(u)) {
                        "已开启（chrony/ntpd）"
                    } else if c.active("systemd-timesyncd") {
                        "已开启"
                    } else {
                        "未开启"
                    }
                    .into(),
                )
            },
            plan: ntp,
        },
        Item {
            id: "sys.timezone",
            title: "时区修改",
            category: Category::System,
            summary: "按出口 IP 的所在地自动选择时区，或从常用时区中选择、手动输入。",
            input: Input::Choice {
                prompt: "时区",
                options: &[
                    ("auto", "auto：按出口 IP 所在地自动选择"),
                    ("Asia/Shanghai", "Asia/Shanghai（中国 UTC+8）"),
                    ("Asia/Hong_Kong", "Asia/Hong_Kong（香港 UTC+8）"),
                    ("Asia/Tokyo", "Asia/Tokyo（日本 UTC+9）"),
                    ("Asia/Singapore", "Asia/Singapore（新加坡 UTC+8）"),
                    ("America/Los_Angeles", "America/Los_Angeles（美西）"),
                    ("Europe/London", "Europe/London（英国）"),
                    ("UTC", "UTC（协调世界时）"),
                ],
                custom: Some(TextSpec {
                    prompt: "时区",
                    hint: "IANA 时区名，如 Europe/Berlin、America/New_York",
                    default: current_timezone,
                }),
                pick: None,
            },
            status: |c| Some(current_timezone(c)),
            plan: timezone,
        },
        Item {
            id: "sys.swap",
            title: "SWAP",
            category: Category::System,
            summary: "创建 /swapfile 并写入 fstab，会检查磁盘剩余空间。auto 按内存大小计算：内存小于 2G 时为 2 倍，小于 8G 时等于内存，小于 64G 时 8G，更大时 16G。",
            input: Input::Choice {
                prompt: "SWAP 大小",
                options: &[
                    ("auto", "auto：按内存大小自动计算"),
                    ("1G", "1G"),
                    ("2G", "2G"),
                    ("4G", "4G"),
                    ("0", "关闭并删除 /swapfile"),
                ],
                custom: Some(TextSpec {
                    prompt: "SWAP 大小",
                    hint: "如 1G、512M、3G，或 2048（单位 MB）",
                    default: |_| String::new(),
                }),
                pick: None,
            },
            status: |c| {
                let total: u64 = parse_swaps(&c.read("/proc/swaps")).iter().map(|s| s.1).sum();
                Some(if total == 0 {
                    "未启用".into()
                } else {
                    human_bytes(total)
                })
            },
            plan: swap,
        },
        Item {
            id: "sys.auto_update",
            title: "开启自动安全更新",
            category: Category::System,
            summary: "Debian/Ubuntu 使用 unattended-upgrades，RHEL 系使用 dnf-automatic，每天自动安装安全更新。",
            input: Input::Choice {
                prompt: "自动安全更新",
                options: &[("on", "开启"), ("off", "关闭")],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(
                    if auto_update_enabled(c) {
                        "已开启"
                    } else {
                        "未开启"
                    }
                    .into(),
                )
            },
            plan: auto_update,
        },
        Item {
            id: "sys.journald",
            title: "journald 日志",
            category: Category::System,
            summary: "显示系统日志占用的空间、容量上限与过期时间；也可以设置上限。",
            input: Input::Choice {
                prompt: "journald",
                options: &[
                    ("show", "查看大小与过期时间"),
                    ("limit", "限制为 500M、保留 30 天"),
                    ("default", "恢复默认设置"),
                ],
                custom: Some(TextSpec {
                    prompt: "自定义上限与保留时间",
                    hint: "依次填写：最大占用 保留时间，如 1G 7d、200M 2w、2G 3mo；保留时间填 0 表示不按时间删除",
                    default: journald_input,
                }),
                pick: None,
            },
            status: journald_status,
            plan: journald,
        },
        Item {
            id: "sys.checkup",
            title: "系统体检",
            category: Category::System,
            summary: "检查磁盘、内存、SWAP、负载与 TCP 拥塞控制等状态，列出发现的问题和处理建议；只读取，不修改系统。",
            input: Input::None,
            status: no_status,
            plan: checkup,
        },
        Item {
            id: "sys.tcp",
            title: "TCP 调优",
            category: Category::Network,
            summary: "按内存大小设置 TCP 缓冲区上限，开启 TFO、MTU 探测、空闲后不降速等参数，并提高文件描述符上限。",
            input: Input::Choice {
                prompt: "TCP 调优",
                options: &[
                    ("apply", "应用调优参数"),
                    ("revert", "删除调优配置（重启后完全恢复默认）"),
                ],
                custom: None,
                pick: None,
            },
            status: |c| Some(if c.exists(TCP_CONF) { "已调优" } else { "默认" }.into()),
            plan: tcp,
        },
        Item {
            id: "sys.bbr",
            title: "安装并启用 BBR",
            category: Category::Network,
            summary: "使用当前内核自带的 BBR（4.9+），可选搭配的队列算法，写入开机配置并让默认网卡立即生效。不更换内核。",
            input: Input::Choice {
                prompt: "拥塞控制 + 队列算法",
                options: &[
                    ("fq", "BBR + fq（推荐：BBR 官方搭配，按流调度发包节奏）"),
                    ("cake", "BBR + cake（自带公平队列与延迟控制，适合带宽较小的线路）"),
                    ("fq_codel", "BBR + fq_codel（只换拥塞算法，保留系统默认队列）"),
                    ("disable", "恢复系统默认 cubic + fq_codel"),
                ],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(format!(
                    "{} + {}",
                    c.sysctl("net.ipv4.tcp_congestion_control"),
                    c.sysctl("net.core.default_qdisc")
                ))
            },
            plan: bbr,
        },
        Item {
            id: "sys.ssh_key",
            title: "密钥管理",
            category: Category::Security,
            summary: "查看可以登录的公钥（指纹、备注、当前连接使用的是哪一个）、自动生成新的密钥对、导入已有公钥（支持 gh:用户名 从 GitHub 导入），或删除不再使用的公钥。",
            input: Input::Choice {
                prompt: "密钥管理",
                options: &[
                    ("show", "查看已有公钥"),
                    ("generate", "自动生成新的密钥对（私钥显示一次后从服务器删除）"),
                    ("remove", "删除公钥…"),
                ],
                custom: Some(TextSpec {
                    prompt: "已有公钥",
                    hint: "粘贴 ssh-ed25519 AAAA… 整行，或输入 gh:GitHub用户名",
                    default: |_| String::new(),
                }),
                pick: Some(PickSpec {
                    options: &["remove"],
                    prompt: "勾选要删除的公钥",
                    items: |c, _| super::keys::pick_items(c),
                    danger: &["remove"],
                }),
            },
            status: |c| {
                let path = authorized_keys(c);
                c.read_priv(&path)
                    .map(|t| format!("{} 个公钥", super::keys::parse_file(&t).0.len()))
            },
            plan: ssh_key,
        },
        Item {
            id: "sys.ssh_password",
            title: "关闭密码登录",
            category: Category::Security,
            summary: "只允许密钥登录：关闭密码与键盘交互认证，root 仅允许密钥。会先确认目标用户已有公钥。",
            input: Input::Choice {
                prompt: "密码登录",
                options: &[("off", "关闭密码登录（仅密钥）"), ("on", "重新允许密码登录")],
                custom: None,
                pick: None,
            },
            status: |c| {
                sshd::Config::load(c).ok().map(|cfg| {
                    match cfg.effective("PasswordAuthentication").as_deref() {
                        Some("no") => "已关闭",
                        _ => "允许",
                    }
                    .into()
                })
            },
            plan: ssh_password,
        },
        Item {
            id: "sys.ssh_port",
            title: "SSH 端口",
            category: Category::Security,
            summary: "修改 sshd 监听端口，自动放行 ufw/firewalld 与 SELinux，校验配置后重启 sshd（不会断开当前连接）。",
            input: Input::Choice {
                prompt: "SSH 端口",
                options: &[
                    ("random", "auto：随机选择未占用的高位端口（20000-60999）"),
                    ("22", "恢复默认端口 22"),
                ],
                custom: Some(TextSpec {
                    prompt: "SSH 端口",
                    hint: "1-65535 之间未被占用的端口",
                    default: |_| String::new(),
                }),
                pick: None,
            },
            status: |c| {
                sshd::Config::load(c)
                    .ok()
                    .map(|cfg| cfg.ports().iter().map(u16::to_string).collect::<Vec<_>>().join(","))
            },
            plan: ssh_port,
        },
        Item {
            id: "sys.fail2ban",
            title: "fail2ban",
            category: Category::Security,
            summary: "防 SSH 暴力破解：失败 5 次封禁 1 小时，再犯时间递增。自动适配 journald / nftables，并把当前登录 IP 加入白名单。可调整封禁规则，管理白名单（白名单中的 IP 输错密码再多也不会被封禁）。",
            input: Input::Choice {
                prompt: "fail2ban",
                options: &[
                    ("enable", "安装并启用 SSH 防护"),
                    ("status", "查看封禁状态"),
                    ("standard", "调整为标准：10 分钟内失败 5 次封禁 1 小时（最长 1 周）"),
                    ("strict", "调整为严格：1 小时内失败 3 次封禁 1 天（最长 4 周）"),
                    ("loose", "调整为宽松：10 分钟内失败 10 次封禁 10 分钟（最长 1 天）"),
                    ("ignore_me", "白名单：加入当前登录 IP"),
                    ("ignore_remove", "白名单：移除 IP…"),
                    ("remove", "停用并卸载"),
                ],
                custom: Some(TextSpec {
                    prompt: "封禁规则或白名单 IP",
                    hint: "调整规则：依次填写 失败次数 检测时间 封禁时间 最长封禁，如 5 10m 1h 1w（单位 s/m/h/d/w）；添加白名单：填写 IP 或网段，多个用空格分隔，如 203.0.113.9 10.0.0.0/8",
                    default: |c| f2b_rules_input(&f2b_current(c).unwrap_or_default()),
                }),
                pick: Some(PickSpec {
                    options: &["ignore_remove"],
                    prompt: "勾选要移出白名单的 IP",
                    items: f2b_ignore_picks,
                    danger: &[],
                }),
            },
            status: |c| {
                let state = if c.active("fail2ban") {
                    "运行中"
                } else if c.has("fail2ban-client") {
                    "已停止"
                } else {
                    "未安装"
                };
                Some(match f2b_current(c) {
                    Some(r) if c.has("fail2ban-client") => format!("{state} · {}", f2b_rules_text(&r)),
                    _ => state.into(),
                })
            },
            plan: fail2ban,
        },
    ]
}

// ─── 主机名 ─────────────────────────────────────────────────────

pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && h.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// 更新 /etc/hosts：回环地址行里的旧主机名替换为新主机名；没有时补一行 127.0.1.1。
pub fn update_hosts(text: &str, old: &str, new: &str) -> String {
    let short_new = new.split('.').next().unwrap_or(new);
    let mut found = false;
    let mut lines: Vec<String> = text
        .lines()
        .map(|line| {
            let body = line.split('#').next().unwrap_or("");
            let mut f = body.split_whitespace();
            let Some(addr) = f.next() else {
                return line.to_string();
            };
            if !matches!(addr, "127.0.0.1" | "127.0.1.1" | "::1") {
                return line.to_string();
            }
            let names: Vec<&str> = f.collect();
            if !old.is_empty() && names.contains(&old) {
                found = true;
                let renamed: Vec<&str> = names.iter().map(|n| if *n == old { new } else { *n }).collect();
                return format!("{addr}\t{}", renamed.join(" "));
            }
            if names.contains(&new) {
                found = true;
            }
            line.to_string()
        })
        .collect();
    if !found {
        let entry = if short_new != new {
            format!("127.0.1.1\t{new} {short_new}")
        } else {
            format!("127.0.1.1\t{new}")
        };
        // 放在 127.0.0.1 行之后，保持文件的常见顺序
        let pos = lines
            .iter()
            .position(|l| l.starts_with("127.0.0.1"))
            .map(|i| i + 1)
            .unwrap_or(0);
        lines.insert(pos, entry);
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn hostname(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let new = input.trim().to_string();
    if !valid_hostname(&new) {
        return Err("主机名只能包含字母、数字、连字符和点，且每段不能以连字符开头或结尾".into());
    }
    let old = ctx.hostname();
    // 主机名不区分大小写
    if new.eq_ignore_ascii_case(&old) {
        return Err(format!("主机名已经是 {new}"));
    }
    let mut p = Plan::new(Risk::Change);
    if ctx.has("hostnamectl") && ctx.systemd {
        p.run(CommandSpec::new("hostnamectl", ["set-hostname", &new]).root());
    } else {
        p.run(CommandSpec::write_file("/etc/hostname", format!("{new}\n")));
        p.run(CommandSpec::new("hostname", [new.as_str()]).root());
    }
    let hosts = ctx.read("/etc/hosts");
    let updated = update_hosts(&hosts, &old, &new);
    if updated != hosts {
        p.run(backup("/etc/hosts"));
        p.run(CommandSpec::edit_file("/etc/hosts", &hosts, updated));
    }
    if ctx.exists("/etc/cloud/cloud.cfg") {
        p.run(CommandSpec::write_file(
            "/etc/cloud/cloud.cfg.d/99-yuju-hostname.cfg",
            "# yuju: 保留手动设置的主机名\npreserve_hostname: true\n",
        ));
        p.note("检测到 cloud-init，已设置 preserve_hostname，重启后不会被改回");
    }
    p.note("新主机名在重新登录后显示在命令提示符中");
    let cloud = ctx.exists("/etc/cloud/cloud.cfg");
    p.report(move |out| {
        let now = report::hostname();
        if now.eq_ignore_ascii_case(&new) {
            ok(out, format!("主机名：{old} → {now}"));
            info(out, "/etc/hosts 已同步更新");
            if cloud {
                info(out, "已阻止 cloud-init 在重启后改回");
            }
            info(out, "当前终端提示符中的旧名字，重新登录后更新");
        } else {
            fail(out, format!("当前主机名仍是 {now}，没有改为 {new}"));
        }
        Ok(())
    });
    Ok(p)
}

// ─── 更新与清理 ─────────────────────────────────────────────────

/// 软件源索引上次刷新的时间（按包管理器缓存目录的修改时间），以及是否有待重启的更新。
fn update_status(ctx: &Ctx) -> Option<String> {
    let pm = ctx.pm?;
    let marker = match pm {
        crate::pkg::PackageManager::Apt => "/var/lib/apt/lists",
        crate::pkg::PackageManager::Dnf => "/var/cache/dnf",
        crate::pkg::PackageManager::Yum => "/var/cache/yum",
        crate::pkg::PackageManager::Pacman => "/var/lib/pacman/sync",
        crate::pkg::PackageManager::Apk => "/var/cache/apk",
        crate::pkg::PackageManager::Zypper => "/var/cache/zypp/raw",
    };
    let modified = std::fs::metadata(ctx.path(marker)).and_then(|m| m.modified()).ok()?;
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .unwrap_or_default();
    let mut s = match age.as_secs() / 86400 {
        0 => "今天".to_string(),
        d => format!("{d} 天前"),
    };
    if ctx.exists("/var/run/reboot-required") {
        s.push_str(" · 有更新等待重启");
    }
    Some(s)
}

fn update(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let mut p = Plan::new(Risk::Change);
    // 记录升级前的软件包版本，结束后对比出升级了哪些
    let before = Arc::new(Mutex::new(None));
    let b = before.clone();
    p.snapshot(move || *b.lock().expect("lock") = Some(report::packages(pm)));
    p.runs(pm.upgrade());
    p.report(move |out| {
        update_report(out, pm, before.lock().expect("lock").take());
        Ok(())
    });
    Ok(p)
}

fn update_report(
    out: report::Out,
    pm: crate::pkg::PackageManager,
    before: Option<std::collections::BTreeMap<String, String>>,
) {
    let after = report::packages(pm);
    let Some(before) = before.filter(|b| !b.is_empty() && !after.is_empty()) else {
        ok(
            out,
            "软件源已刷新，软件包已升级到最新版本（无法读取软件包列表，未统计数量）",
        );
        return;
    };
    let (upgraded, added, removed) = report::diff_packages(&before, &after);
    if upgraded.is_empty() && added.is_empty() && removed.is_empty() {
        ok(
            out,
            format!("系统已是最新，{} 个已安装的软件包都没有可用的更新", after.len()),
        );
    } else {
        ok(
            out,
            format!("已升级 {} 个软件包（共安装 {} 个）", upgraded.len(), after.len()),
        );
        const MAX: usize = 12;
        for (name, old, new) in upgraded.iter().take(MAX) {
            info(out, format!("{name}  {old} → {new}"));
        }
        if upgraded.len() > MAX {
            info(out, format!("…其余 {} 个见上方输出", upgraded.len() - MAX));
        }
        if !added.is_empty() {
            info(
                out,
                format!("新安装依赖 {} 个：{}", added.len(), report::list_some(&added, 6)),
            );
        }
        if !removed.is_empty() {
            info(
                out,
                format!("移除 {} 个：{}", removed.len(), report::list_some(&removed, 6)),
            );
        }
    }
    // apt upgrade 不会升级需要新增或删除依赖的包
    if pm == crate::pkg::PackageManager::Apt
        && let Some(sim) = report::cmd("apt-get", &["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"])
    {
        let held: Vec<String> = sim
            .lines()
            .filter_map(|l| l.strip_prefix("Inst "))
            .filter_map(|l| l.split_whitespace().next().map(str::to_string))
            .collect();
        if !held.is_empty() {
            warn(
                out,
                format!(
                    "还有 {} 个软件包因依赖变化被保留（kept back）：{}，可运行 apt full-upgrade 升级",
                    held.len(),
                    report::list_some(&held, 5)
                ),
            );
        }
    }
    match report::reboot_reason(&upgraded, &added) {
        Some(r) => report::reboot(out, r),
        None => ok(out, "无需重启"),
    }
}

/// 系统清理时 journald 日志的清理参数与说明：设置过上限或保留时间时按设置清理，
/// 不会把用户选择的「保留 30 天」或「不按时间删除」删成 7 天；否则只保留最近 7 天。
fn clean_journal_args(ctx: &Ctx) -> (Vec<String>, String) {
    let settings = journald_settings(ctx);
    let get = |k: &str| {
        settings
            .iter()
            .find(|(n, _)| *n == k)
            .and_then(|(_, v)| v.clone())
            .filter(|v| !v.trim().is_empty())
    };
    let size = get("SystemMaxUse");
    let time = get("MaxRetentionSec");
    if size.is_none() && time.is_none() {
        return (vec!["--vacuum-time=7d".into()], "只保留最近 7 天".into());
    }
    let mut args = Vec::new();
    let mut text = vec![];
    if let Some(v) = &size {
        args.push(format!("--vacuum-size={v}"));
        text.push(format!("最多占用 {v}"));
    }
    match time.as_deref().and_then(journal_span).zip(time.as_deref()) {
        Some((span, v)) => {
            args.push(format!("--vacuum-time={v}"));
            text.push(format!("只保留最近 {span}"));
        }
        None => text.push("不按时间删除".into()),
    }
    (args, format!("按 journald 设置：{}", text.join("，")))
}

/// 系统体检：执行时重新采样，按快照给出结论与建议。
fn checkup(_: &Ctx, _: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Safe);
    p.note("只读取系统状态，不做任何修改");
    p.report(|out| {
        use crate::system::hints::{Level, analyze};
        let snap = crate::system::Collector::new().collect();
        let hints = analyze(&snap);
        let issues = hints.iter().filter(|h| h.level != Level::Ok).count();
        for h in &hints {
            match h.level {
                Level::Ok => ok(out, &h.text),
                Level::Info => info(out, format!("· {}", h.text)),
                Level::Warn => warn(out, &h.text),
                // 体检发现的问题不是执行失败
                Level::Crit => report::crit(out, &h.text),
            }
            if let Some(a) = &h.advice {
                info(out, format!("  建议：{a}"));
            }
        }
        if hints.is_empty() {
            ok(out, "体检正常，没有发现需要处理的问题");
        } else if issues > 0 {
            info(out, format!("共 {issues} 条建议"));
        }
        Ok(())
    });
    Ok(p)
}

fn clean(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let mut p = Plan::new(Risk::Change);
    let before = Arc::new(Mutex::new((None, None)));
    let b = before.clone();
    p.snapshot(move || *b.lock().expect("lock") = (report::root_space(), report::journal_usage()));
    match pm {
        crate::pkg::PackageManager::Apt => {
            // --purge 同时删除旧内核等残留配置；apt 的 autoremove 会保留当前与上一个内核
            p.run(
                CommandSpec::new("apt-get", ["autoremove", "--purge", "-y"])
                    .root()
                    .env("DEBIAN_FRONTEND", "noninteractive"),
            );
            p.run(CommandSpec::new("apt-get", ["clean"]).root());
        }
        crate::pkg::PackageManager::Dnf | crate::pkg::PackageManager::Yum => {
            p.runs(pm.clean());
            // 旧内核按 installonly_limit 保留，此处额外清理超出部分；没有可删的时会返回非零
            p.run(
                CommandSpec::new(pm.binary(), ["remove", "-y", "--oldinstallonly"])
                    .root()
                    .allow_fail(),
            );
        }
        _ => {
            p.runs(pm.clean());
        }
    }
    let (vacuum, keep) = clean_journal_args(ctx);
    if ctx.has("journalctl") {
        p.run(CommandSpec::new("journalctl", vacuum).root());
    }
    p.note("不会删除 Docker 镜像与数据卷（请使用 Docker 页的清理功能）");
    let docker = ctx.has("docker");
    p.report(move |out| {
        let (space0, journal0) = *before.lock().expect("lock");
        let space1 = report::root_space();
        let used = |(avail, total): (u64, u64)| (total.saturating_sub(avail)) as f64 * 100.0 / total.max(1) as f64;
        match (space0, space1) {
            (Some(s0), Some(s1)) => {
                let freed = s1.0.saturating_sub(s0.0);
                if freed >= 1 << 20 {
                    ok(out, format!("共释放 {} 磁盘空间", human_bytes(freed)));
                } else {
                    ok(out, "系统已经很干净，本次几乎没有可释放的空间");
                }
                info(
                    out,
                    format!(
                        "根分区可用 {} → {}（已用 {:.0}% → {:.0}%）",
                        human_bytes(s0.0),
                        human_bytes(s1.0),
                        used(s0),
                        used(s1)
                    ),
                );
            }
            (_, Some(s1)) => ok(out, format!("清理完成，根分区可用 {}", human_bytes(s1.0))),
            _ => ok(out, "清理完成"),
        }
        if let (Some(j0), Some(j1)) = (journal0, report::journal_usage()) {
            info(
                out,
                format!("系统日志：{} → {}（{keep}）", human_bytes(j0), human_bytes(j1)),
            );
        }
        info(out, "已清理：不再需要的依赖与旧内核、软件包缓存");
        if docker {
            info(out, "Docker 镜像与数据卷未动，可在 Docker 页使用「清理 Docker」");
        }
        Ok(())
    });
    Ok(p)
}

// ─── TCP 与 BBR ────────────────────────────────────────────────

pub const TCP_CONF: &str = "/etc/sysctl.d/99-yuju-tcp.conf";
pub const NOFILE_CONF: &str = "/etc/security/limits.d/99-yuju-nofile.conf";
pub const BBR_CONF: &str = "/etc/sysctl.d/99-yuju-bbr.conf";

/// 单个连接的缓冲区上限：小内存机器不宜过大。
pub fn tcp_buffer_max(mem: u64) -> u64 {
    match mem {
        m if m <= 1 << 30 => 16 << 20,
        m if m <= 4 << 30 => 32 << 20,
        _ => 64 << 20,
    }
}

pub fn tcp_conf(mem: u64) -> String {
    let max = tcp_buffer_max(mem);
    format!(
        "# yuju: TCP 调优（内存 {mem_h} → 单连接缓冲上限 {max_h}）
net.core.rmem_max = {max}
net.core.wmem_max = {max}
net.ipv4.tcp_rmem = 4096 131072 {max}
net.ipv4.tcp_wmem = 4096 16384 {max}
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.tcp_fin_timeout = 30
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10240 65535
fs.file-max = 1048576
",
        mem_h = human_bytes(mem),
        max_h = human_bytes(max),
    )
}

fn tcp(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    ctx.require_host("修改内核网络参数")?;
    let mut p = Plan::new(Risk::Change);
    if input == "revert" {
        p.run(CommandSpec::new("rm", ["-f", TCP_CONF, NOFILE_CONF]).root());
        p.note("当前生效的参数会保持到重启；重启后恢复内核默认值");
        p.report(|out| {
            ok(out, format!("已删除 {TCP_CONF} 与 {NOFILE_CONF}"));
            report::reboot(out, "当前生效的 TCP 参数会保持到下次重启，重启后才恢复内核默认值");
            Ok(())
        });
        return Ok(p);
    }
    let mut conf = tcp_conf(ctx.mem_total);
    // 新内核的 fs.file-max 默认已是极大值，只在当前值更小时才设置，避免反而调低
    let file_max: u64 = ctx.sysctl("fs.file-max").parse().unwrap_or(0);
    if file_max >= 1_048_576 {
        conf = conf
            .lines()
            .filter(|l| !l.starts_with("fs.file-max"))
            .map(|l| format!("{l}\n"))
            .collect();
    }
    let buf = human_bytes(tcp_buffer_max(ctx.mem_total));
    let mem = human_bytes(ctx.mem_total);
    sysctl_file(&mut p, TCP_CONF, conf.clone());
    p.run(CommandSpec::write_file(
        NOFILE_CONF,
        "# yuju: 提高文件描述符上限\n* soft nofile 1048576\n* hard nofile 1048576\nroot soft nofile 1048576\nroot hard nofile 1048576\n",
    ));
    p.note("未修改 tcp_mem（由内核按内存自动计算），也不设置 conntrack，避免影响未加载该模块的系统");
    p.note("文件描述符上限对新登录的会话生效");
    p.report(move |out| {
        report::sysctl_result(out, &conf, "TCP 调优", TCP_CONF);
        info(
            out,
            format!("内存 {mem} → 单连接缓冲上限 {buf}；已开启 TFO、MTU 探测、空闲后不降速"),
        );
        info(out, "文件描述符上限 1048576，对新登录的会话生效（当前会话不变）");
        Ok(())
    });
    Ok(p)
}

fn default_iface(ctx: &Ctx) -> Option<String> {
    crate::net::parse_default_route_v4(&ctx.read("/proc/net/route")).map(|(i, _)| i)
}

fn bbr(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let available = ctx.sysctl("net.ipv4.tcp_available_congestion_control");
    let has_bbr = available.split_whitespace().any(|a| a == "bbr");
    let mut p = Plan::new(Risk::Change);
    if input == "disable" {
        p.run(CommandSpec::new("rm", ["-f", BBR_CONF, "/etc/modules-load.d/yuju-bbr.conf"]).root());
        p.run(
            CommandSpec::new(
                "sysctl",
                [
                    "-w",
                    "net.ipv4.tcp_congestion_control=cubic",
                    "net.core.default_qdisc=fq_codel",
                ],
            )
            .root(),
        );
        if let Some(iface) = default_iface(ctx).filter(|_| ctx.has("tc")) {
            p.run(
                CommandSpec::new("tc", ["qdisc", "replace", "dev", &iface, "root", "fq_codel"])
                    .root()
                    .allow_fail(),
            );
        }
        let old = (
            ctx.sysctl("net.ipv4.tcp_congestion_control"),
            ctx.sysctl("net.core.default_qdisc"),
        );
        let iface = default_iface(ctx);
        p.report(move |out| {
            bbr_report(out, &old, "cubic", "fq_codel", iface.as_deref());
            info(out, format!("已删除 {BBR_CONF}，重启后也保持系统默认"));
            Ok(())
        });
        return Ok(p);
    }
    // 旧版本的取值 enable 等同于 fq
    let qdisc = match input {
        "" | "enable" | "fq" => "fq",
        "cake" => "cake",
        "fq_codel" => "fq_codel",
        other => return Err(format!("未知选项 {other}，可选 fq、cake、fq_codel、disable")),
    };
    if ctx.container.is_some() && !has_bbr {
        ctx.require_host("加载 BBR 内核模块")?;
    }
    if !has_bbr && !ctx.kernel_at_least(4, 9) {
        return Err(format!(
            "当前内核 {} 低于 4.9，不支持 BBR。请先通过系统更新升级内核",
            ctx.kernel
        ));
    }
    if qdisc == "cake" && !ctx.kernel_at_least(4, 19) {
        return Err(format!("cake 队列需要 4.19 以上内核，当前为 {}；请选择 fq", ctx.kernel));
    }
    let current = (
        ctx.sysctl("net.ipv4.tcp_congestion_control"),
        ctx.sysctl("net.core.default_qdisc"),
    );
    if current.0 == "bbr" && current.1 == qdisc {
        p.note("已经是该组合，本次会把配置写入开机文件以确保重启后仍然生效");
    }
    if ctx.container.is_none() {
        let modules = if qdisc == "cake" {
            "tcp_bbr\nsch_cake\n"
        } else {
            "tcp_bbr\n"
        };
        p.run(CommandSpec::write_file("/etc/modules-load.d/yuju-bbr.conf", modules));
        // 内核内置模块时 modprobe 会失败，属正常
        p.run(CommandSpec::new("modprobe", ["tcp_bbr"]).root().allow_fail());
        if qdisc == "cake" {
            p.run(CommandSpec::new("modprobe", ["sch_cake"]).root().allow_fail());
        }
    }
    sysctl_file(
        &mut p,
        BBR_CONF,
        format!("# yuju: BBR 拥塞控制\nnet.core.default_qdisc = {qdisc}\nnet.ipv4.tcp_congestion_control = bbr\n"),
    );
    // default_qdisc 只影响之后创建的队列，默认网卡立即切换
    if let Some(iface) = default_iface(ctx).filter(|_| ctx.has("tc")) {
        p.run(
            CommandSpec::new("tc", ["qdisc", "replace", "dev", &iface, "root", qdisc])
                .root()
                .allow_fail(),
        );
    }
    p.note("BBRv3 等新版本需要更换第三方内核（如 XanMod），风险较大且需重启，本工具箱不提供");
    let iface = default_iface(ctx);
    p.report(move |out| {
        bbr_report(out, &current, "bbr", qdisc, iface.as_deref());
        info(out, format!("已写入开机配置 {BBR_CONF}，重启后保持"));
        info(out, "已建立的连接继续使用原算法，新连接使用 BBR");
        Ok(())
    });
    Ok(p)
}

/// 对比拥塞控制与队列算法的前后值，并检查默认网卡当前的队列。
fn bbr_report(out: report::Out, old: &(String, String), cc: &str, qdisc: &str, iface: Option<&str>) {
    let now_cc = report::sysctl("net.ipv4.tcp_congestion_control");
    let now_q = report::sysctl("net.core.default_qdisc");
    if now_cc == cc {
        ok(out, format!("拥塞控制：{} → {now_cc}", old.0));
    } else {
        fail(out, format!("拥塞控制当前为 {now_cc}，没有切换到 {cc}"));
    }
    if now_q == qdisc {
        ok(out, format!("默认队列：{} → {now_q}", old.1));
    } else {
        fail(out, format!("默认队列当前为 {now_q}，没有切换到 {qdisc}"));
    }
    if let Some(i) = iface
        && let Some(text) = report::cmd("tc", &["qdisc", "show", "dev", i])
    {
        // 「qdisc fq 8001: root refcnt 2 …」，取 root 那一行
        let kind = text
            .lines()
            .find(|l| l.contains(" root"))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("");
        if kind == qdisc {
            ok(out, format!("网卡 {i} 已立即切换到 {kind}"));
        } else if !kind.is_empty() {
            warn(out, format!("网卡 {i} 当前队列为 {kind}，重启后才会使用 {qdisc}"));
        }
    }
}

// ─── 时区 ───────────────────────────────────────────────────────

pub fn current_timezone(ctx: &Ctx) -> String {
    crate::system::timezone_name(&ctx.path("/etc/localtime"), &ctx.read("/etc/timezone"))
}

/// 解析时区输入：auto 取出口 IP 时区，否则校验名称并确认系统中存在。
pub fn resolve_timezone(ctx: &Ctx, input: &str) -> Result<String, String> {
    let tz =
        match input.trim() {
            "" | "auto" => ctx.public.as_ref().and_then(|p| p.timezone.clone()).ok_or(
                "还没有获取到出口 IP 的时区（需要联网，且配置中 lookup_public_ip 未关闭）；也可以直接输入时区名",
            )?,
            other => other.to_string(),
        };
    if !valid_tz_name(&tz) {
        return Err(format!("时区名称无效：{tz}"));
    }
    if !ctx.exists(&format!("/usr/share/zoneinfo/{tz}")) {
        return Err(format!("系统中没有时区 {tz}（可运行 timedatectl list-timezones 查看）"));
    }
    Ok(tz)
}

pub fn set_timezone_steps(ctx: &Ctx, tz: &str) -> Vec<CommandSpec> {
    if ctx.systemd && ctx.has("timedatectl") {
        let mut v = vec![CommandSpec::new("timedatectl", ["set-timezone", tz]).root()];
        // timedatectl 只修改 /etc/localtime；旧系统遗留的 /etc/timezone 一并更新，避免两处不一致
        if ctx.exists("/etc/timezone") {
            v.push(CommandSpec::write_file("/etc/timezone", format!("{tz}\n")).label("同步更新 /etc/timezone"));
        }
        v
    } else {
        let mut v =
            vec![CommandSpec::new("ln", ["-sf", &format!("/usr/share/zoneinfo/{tz}"), "/etc/localtime"]).root()];
        if ctx.exists("/etc/timezone") {
            v.push(CommandSpec::write_file("/etc/timezone", format!("{tz}\n")));
        }
        v
    }
}

fn timezone(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let tz = resolve_timezone(ctx, input)?;
    let mut p = Plan::new(Risk::Change);
    if input.trim() == "auto" {
        p.say(format!("出口 IP 所在时区：{tz}"));
    }
    if tz == current_timezone(ctx) {
        p.note(format!("当前已经是 {tz}"));
    }
    let before = Arc::new(Mutex::new(String::new()));
    let b = before.clone();
    p.snapshot(move || *b.lock().expect("lock") = report::timezone());
    p.runs(set_timezone_steps(ctx, &tz));
    p.report(move |out| {
        timezone_report(out, &before.lock().expect("lock"), &tz);
        Ok(())
    });
    Ok(p)
}

pub fn timezone_report(out: report::Out, before: &str, tz: &str) {
    let now = report::timezone();
    if now.split(' ').next() == Some(tz) {
        if before == now {
            ok(out, format!("时区保持为 {now}"));
        } else {
            ok(out, format!("时区：{before} → {now}"));
        }
        info(out, format!("当前时间：{}", report::local_time()));
        info(out, "已在运行的服务（如 cron）重启后才使用新时区；yuju 信息栏已刷新");
    } else {
        fail(out, format!("当前时区为 {now}，没有切换到 {tz}"));
    }
}

// ─── SWAP ───────────────────────────────────────────────────────

pub const SWAPFILE: &str = "/swapfile";

/// `/proc/swaps`：(文件名, 字节数)。
pub fn parse_swaps(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((f.first()?.to_string(), f.get(2)?.parse::<u64>().ok()? * 1024))
        })
        .collect()
}

/// 自动大小：内存 <2G 取 2 倍，<8G 取等量，<64G 取 8G，更大取 16G。
pub fn auto_swap_size(mem: u64) -> u64 {
    const G: u64 = 1 << 30;
    let size = match mem {
        m if m < 2 * G => m * 2,
        m if m < 8 * G => m,
        m if m < 64 * G => 8 * G,
        _ => 16 * G,
    };
    // 取整到 MB
    size / (1 << 20) * (1 << 20)
}

/// 去掉 fstab 中 /swapfile 的条目，按需追加新条目。
pub fn fstab_with_swap(text: &str, add: bool) -> String {
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(SWAPFILE))
        .collect();
    let entry = format!("{SWAPFILE} none swap sw 0 0");
    if add {
        lines.push(&entry);
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn swap(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    ctx.require_host("配置 SWAP")?;
    let input = input.trim().to_ascii_lowercase();
    let swaps = parse_swaps(&ctx.read("/proc/swaps"));
    let ours_active = swaps.iter().find(|s| s.0 == SWAPFILE).map(|s| s.1);
    let fstab = ctx.read("/etc/fstab");
    let remove_only = matches!(input.as_str(), "0" | "off" | "删除" | "关闭");
    let size = if remove_only {
        0
    } else if input == "auto" || input.is_empty() {
        auto_swap_size(ctx.mem_total)
    } else {
        parse_size(&input).ok_or("大小格式无效，例如 1G、512M 或 2048（单位 MB）")?
    };
    if !remove_only && size < 64 << 20 {
        return Err("SWAP 至少 64M".into());
    }
    let mut p = Plan::new(Risk::Change);
    let others: Vec<&String> = swaps.iter().filter(|s| s.0 != SWAPFILE).map(|s| &s.0).collect();
    if !others.is_empty() {
        p.note(format!(
            "已有其他 SWAP（{}），保持不变",
            others.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("、")
        ));
    }
    // 移除旧的 /swapfile
    if ours_active.is_some() {
        p.run(CommandSpec::new("swapoff", [SWAPFILE]).root());
        if ctx.mem_total < 1 << 30 {
            p.note("内存较小，关闭现有 SWAP 时若内存不足可能触发 OOM");
        }
    }
    let file_exists = ctx.exists(SWAPFILE);
    if file_exists || ours_active.is_some() {
        p.run(CommandSpec::new("rm", ["-f", SWAPFILE]).root());
    } else if remove_only {
        return Err("没有找到 /swapfile，无需删除".into());
    }
    if !remove_only {
        let freed = if file_exists { ours_active.unwrap_or(0) } else { 0 };
        let free = ctx.root_fs.1 + freed;
        if size > free / 2 {
            return Err(format!(
                "根分区可用 {}，创建 {} 的 SWAP 后剩余空间过少",
                human_bytes(free),
                human_bytes(size)
            ));
        }
        let mb = (size >> 20).to_string();
        match ctx.root_fs.0.as_str() {
            "btrfs" => {
                // btrfs 上的 swapfile 需要禁用写时复制
                p.run(CommandSpec::new("truncate", ["-s", "0", SWAPFILE]).root());
                p.run(CommandSpec::new("chattr", ["+C", SWAPFILE]).root());
                p.run(CommandSpec::new("fallocate", ["-l", &format!("{mb}M"), SWAPFILE]).root());
            }
            "ext4" | "xfs" if ctx.has("fallocate") => {
                p.run(CommandSpec::new("fallocate", ["-l", &format!("{mb}M"), SWAPFILE]).root());
            }
            _ => {
                p.run(CommandSpec::new("dd", ["if=/dev/zero", "of=/swapfile", "bs=1M", &format!("count={mb}")]).root());
            }
        }
        p.run(CommandSpec::new("chmod", ["600", SWAPFILE]).root());
        p.run(CommandSpec::new("mkswap", [SWAPFILE]).root());
        p.run(CommandSpec::new("swapon", [SWAPFILE]).root());
        if input == "auto" || input.is_empty() {
            p.say(format!(
                "物理内存 {}，自动选择 SWAP {}",
                human_bytes(ctx.mem_total),
                human_bytes(size)
            ));
        }
    }
    let new_fstab = fstab_with_swap(&fstab, !remove_only);
    if new_fstab != fstab {
        p.run(backup("/etc/fstab"));
        p.run(CommandSpec::edit_file("/etc/fstab", &fstab, new_fstab));
    }
    let mem = ctx.mem_total;
    p.report(move |out| {
        let now = report::swaps();
        let ours = now.iter().find(|s| s.0 == SWAPFILE).map(|s| s.1);
        if remove_only {
            if ours.is_none() {
                ok(out, format!("已关闭并删除 {SWAPFILE}，并从 /etc/fstab 移除"));
            } else {
                fail(out, format!("{SWAPFILE} 仍在使用中"));
            }
        } else {
            match ours {
                Some(sz) => {
                    ok(out, format!("SWAP 已启用：{SWAPFILE} {}", human_bytes(sz)));
                    info(out, "已写入 /etc/fstab，重启后自动启用");
                }
                None => fail(out, format!("{SWAPFILE} 没有出现在 /proc/swaps 中，SWAP 未启用")),
            }
        }
        info(
            out,
            format!("物理内存 {}，当前 SWAP：{}", human_bytes(mem), report::swap_summary()),
        );
        let swappiness = report::sysctl("vm.swappiness");
        if !swappiness.is_empty() && !now.is_empty() {
            info(out, format!("vm.swappiness = {swappiness}（数值越小越少使用 SWAP）"));
        }
        Ok(())
    });
    Ok(p)
}

// ─── SSH 端口 ───────────────────────────────────────────────────

fn selinux_enforcing(ctx: &Ctx) -> bool {
    ctx.read("/sys/fs/selinux/enforce").trim() == "1"
}

/// 在 20000–60999 中选一个未被监听的端口。
pub fn random_port(taken: &[u16]) -> u16 {
    let mut seed = random_u64();
    loop {
        let port = 20000 + (seed % 41000) as u16;
        if !taken.contains(&port) {
            return port;
        }
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    }
}

fn ssh_port(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let (port, mut p) = ssh_port_prepare(ctx, input)?;
    let port_s = port.to_string();
    let undo = sshd::change(ctx, &mut p, &[Edit::Set("Port", &port_s)], true)?;
    if !undo.is_empty() {
        p.run(sshd::verify_listening(port, undo));
    }
    p.run(sshd::show_effective(&["port"]));
    ssh_port_notes(&mut p);
    let (user, addr) = (ctx.user.name.clone(), server_addr(ctx));
    p.report(move |out| {
        ssh_port_report(out, port, &user, &addr);
        Ok(())
    });
    Ok(p)
}

/// 服务器的公网 IPv4（未知时用占位文字），用于提示登录命令。
pub fn server_addr(ctx: &Ctx) -> String {
    ctx.public
        .as_ref()
        .and_then(|p| p.ipv4.clone())
        .unwrap_or_else(|| crate::i18n::pick("服务器IP", "SERVER_IP").into())
}

pub fn ssh_port_report(out: report::Out, port: u16, user: &str, addr: &str) {
    // sshd 重启后稍等片刻再检查监听
    for _ in 0..10 {
        if report::listening(port) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    // 登录相关的提醒按界面语言输出：只读英文的用户也要能看懂
    use crate::i18n::pick;
    if report::listening(port) {
        ok(
            out,
            pick(
                format!("sshd 已在新端口 {port} 上监听"),
                format!("sshd is listening on the new port {port}"),
            ),
        );
    } else {
        warn(
            out,
            pick(
                format!("没有检测到端口 {port} 在监听，请查看上面 sshd -T 的输出"),
                format!("Port {port} is not listening; check the sshd -T output above"),
            ),
        );
    }
    warn(
        out,
        pick(
            "现在不要断开当前连接！请按以下步骤确认：",
            "Do not disconnect yet! Confirm with these steps:",
        ),
    );
    info(
        out,
        pick(
            format!("1. 云服务器先在控制台的安全组 / 防火墙中放行 {port}/tcp"),
            format!("1. On a cloud server, first allow {port}/tcp in the console's security group / firewall"),
        ),
    );
    info(
        out,
        pick(
            format!("2. 新开一个终端执行：ssh -p {port} {user}@{addr}"),
            format!("2. In a new terminal run: ssh -p {port} {user}@{addr}"),
        ),
    );
    info(
        out,
        pick(
            "3. 新端口能登录后，再关闭当前连接",
            "3. Close this connection only after logging in on the new port works",
        ),
    );
}

pub fn ssh_port_notes(p: &mut Plan) {
    p.note("不要关闭当前连接！先在新终端用 ssh -p 新端口 测试登录成功后再断开");
    p.note("如果使用云服务器，还需要在控制台的安全组中放行该端口");
    p.note("旧端口的防火墙规则不会删除，确认新端口可用后可自行移除");
}

/// 确定新端口并放行防火墙 / SELinux；不修改 sshd 配置（由调用方与其他修改合并）。
pub fn ssh_port_prepare(ctx: &Ctx, input: &str) -> Result<(u16, Plan), String> {
    let cfg = sshd::Config::load(ctx)?;
    let current = cfg.ports();
    let input = input.trim();
    let port: u16 = if input.is_empty() || input == "random" {
        let mut taken = ctx.listening.clone();
        taken.extend(&current);
        random_port(&taken)
    } else {
        input
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or("端口应为 1-65535 的整数，或输入 random")?
    };
    if current == [port] {
        return Err(format!("SSH 已经在使用端口 {port}"));
    }
    if ctx.listening.contains(&port) && !current.contains(&port) {
        return Err(format!("端口 {port} 已被其他程序占用"));
    }
    let mut p = Plan::new(Risk::Danger);
    p.say(format!(
        "SSH 端口：{} → {port}",
        current.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
    ));
    let rule = format!("{port}/tcp");
    if super::firewall::ufw_active(ctx) {
        p.run(CommandSpec::new("ufw", ["allow", &rule]).root());
    }
    if ctx.active("firewalld") {
        p.run(CommandSpec::new("firewall-cmd", ["--permanent", &format!("--add-port={rule}")]).root());
        p.run(CommandSpec::new("firewall-cmd", ["--reload"]).root());
    }
    // yuju 管理的防火墙（nftables / iptables / ufw）同时放行新端口
    super::firewall::allow_ssh_port(ctx, &mut p, port);
    if selinux_enforcing(ctx) {
        if !ctx.has("semanage") {
            return Err("SELinux 处于强制模式但没有 semanage，请先安装 policycoreutils-python-utils".into());
        }
        // 端口已登记时 -a 会失败，属正常
        p.run(
            CommandSpec::new(
                "semanage",
                ["port", "-a", "-t", "ssh_port_t", "-p", "tcp", &port.to_string()],
            )
            .root()
            .allow_fail(),
        );
    }
    Ok((port, p))
}

// ─── fail2ban ──────────────────────────────────────────────────

pub const F2B_JAIL: &str = "/etc/fail2ban/jail.d/yuju-sshd.local";

/// fail2ban 的封禁规则（写在 yuju 管理的 jail 文件的 [DEFAULT] 中）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F2bRules {
    /// 检测时间内失败多少次后封禁。
    pub maxretry: u32,
    pub findtime: String,
    pub bantime: String,
    /// 再次被封时封禁时间翻倍，最长到这个时间。
    pub maxtime: String,
    /// 额外的白名单（不含本机地址）。
    pub ignore: Vec<String>,
}

impl Default for F2bRules {
    fn default() -> Self {
        Self {
            maxretry: 5,
            findtime: "10m".into(),
            bantime: "1h".into(),
            maxtime: "1w".into(),
            ignore: Vec::new(),
        }
    }
}

const F2B_LOCAL: [&str; 2] = ["127.0.0.1/8", "::1"];

/// 预设的封禁规则：(选项值, 失败次数, 检测时间, 封禁时间, 最长封禁)。
const F2B_PRESETS: &[(&str, u32, &str, &str, &str)] = &[
    ("standard", 5, "10m", "1h", "1w"),
    ("strict", 3, "1h", "1d", "4w"),
    ("loose", 10, "10m", "10m", "1d"),
];

/// 从 jail 文件中读取封禁规则（缺少的项使用默认值）。
pub fn f2b_rules(text: &str) -> F2bRules {
    let mut r = F2bRules::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.starts_with('#') || v.is_empty() {
            continue;
        }
        match k {
            "maxretry" => r.maxretry = v.parse().unwrap_or(r.maxretry),
            "findtime" => r.findtime = v.into(),
            "bantime" => r.bantime = v.into(),
            "bantime.maxtime" => r.maxtime = v.into(),
            "ignoreip" => {
                r.ignore = v
                    .split([' ', ','])
                    .filter(|x| !x.is_empty() && !F2B_LOCAL.contains(x))
                    .map(String::from)
                    .collect()
            }
            _ => {}
        }
    }
    r
}

/// yuju 管理的 jail 文件中的当前规则（未用 yuju 启用过时为 None）。
pub fn f2b_current(ctx: &Ctx) -> Option<F2bRules> {
    ctx.read_priv(F2B_JAIL).map(|t| f2b_rules(&t))
}

/// fail2ban 的时间写法（10m、1h、1d、1w、1mo）。
pub fn f2b_time_valid(v: &str) -> bool {
    let n = v.chars().take_while(char::is_ascii_digit).count();
    n > 0
        && v[..n].parse::<u64>().is_ok_and(|x| x > 0)
        && matches!(&v[n..], "" | "s" | "m" | "h" | "d" | "w" | "mo" | "y")
}

/// 时间的中文写法：10m → 10 分钟。
pub fn f2b_time_zh(v: &str) -> String {
    let n = v.chars().take_while(char::is_ascii_digit).count();
    let unit = match &v[n..] {
        "" | "s" => "秒",
        "m" => "分钟",
        "h" => "小时",
        "d" => "天",
        "w" => "周",
        "mo" => "个月",
        "y" => "年",
        _ => return v.to_string(),
    };
    format!("{} {unit}", &v[..n])
}

/// 规则的一句话说明。
pub fn f2b_rules_text(r: &F2bRules) -> String {
    let mut s = format!(
        "{}内失败 {} 次封禁 {}，再犯翻倍（最长 {}）",
        f2b_time_zh(&r.findtime),
        r.maxretry,
        f2b_time_zh(&r.bantime),
        f2b_time_zh(&r.maxtime)
    );
    if !r.ignore.is_empty() {
        s.push_str(&format!("；白名单 {}", r.ignore.join(" ")));
    }
    s
}

/// 自定义输入框中的写法：`5 10m 1h 1w`。
pub fn f2b_rules_input(r: &F2bRules) -> String {
    format!("{} {} {} {}", r.maxretry, r.findtime, r.bantime, r.maxtime)
}

/// 解析自定义输入 `失败次数 检测时间 封禁时间 最长封禁`（白名单沿用 `ignore`）。
pub fn parse_f2b_rules(input: &str, ignore: Vec<String>) -> Result<F2bRules, String> {
    let f: Vec<&str> = input.split([' ', ',', '，']).filter(|x| !x.is_empty()).collect();
    if f.len() < 4 {
        return Err("请依次填写：失败次数 检测时间 封禁时间 最长封禁，例如 5 10m 1h 1w".into());
    }
    let maxretry: u32 = f[0]
        .parse()
        .ok()
        .filter(|n| (1..=100).contains(n))
        .ok_or("失败次数应为 1-100 的整数")?;
    for (v, name) in [(f[1], "检测时间"), (f[2], "封禁时间"), (f[3], "最长封禁")] {
        if !f2b_time_valid(v) {
            return Err(format!("{name}「{v}」无效：写成数字加单位 s/m/h/d/w，如 10m、1h、1d"));
        }
    }
    let secs = |v: &str| {
        let n = v.chars().take_while(char::is_ascii_digit).count();
        let x: u64 = v[..n].parse().unwrap_or(0);
        x * match &v[n..] {
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            "w" => 604_800,
            "mo" => 2_592_000,
            "y" => 31_536_000,
            _ => 1,
        }
    };
    if secs(f[3]) < secs(f[2]) {
        return Err("最长封禁时间不能短于封禁时间".into());
    }
    if f.len() > 4 {
        return Err("调整规则只需填写 4 项；添加白名单请单独输入 IP".into());
    }
    Ok(F2bRules {
        maxretry,
        findtime: f[1].into(),
        bantime: f[2].into(),
        maxtime: f[3].into(),
        ignore,
    })
}

/// 校验白名单条目：IP 地址或网段（如 10.0.0.0/8、2001:db8::/32）。
pub fn valid_ignore_ip(v: &str) -> bool {
    let (addr, prefix) = match v.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (v, None),
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.is_none_or(|p| p.parse::<u8>().is_ok_and(|n| n <= max))
}

/// 修改 jail 文件中的规则，其余内容（端口、后端、封禁方式）保持不变。
pub fn f2b_set_rules(text: &str, r: &F2bRules) -> String {
    let mut ignore = F2B_LOCAL.join(" ");
    for ip in &r.ignore {
        ignore.push(' ');
        ignore.push_str(ip);
    }
    let values = [
        ("ignoreip", ignore),
        ("bantime", r.bantime.clone()),
        ("bantime.maxtime", r.maxtime.clone()),
        ("findtime", r.findtime.clone()),
        ("maxretry", r.maxretry.to_string()),
    ];
    let mut seen = Vec::new();
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("# 再次被封时封禁时间翻倍") {
                return format!("# 再次被封时封禁时间翻倍，最长 {}", f2b_time_zh(&r.maxtime));
            }
            let key = l.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
            match values.iter().find(|(k, _)| *k == key) {
                Some((k, v)) if !l.trim_start().starts_with('#') => {
                    seen.push(*k);
                    format!("{k} = {v}")
                }
                _ => l.to_string(),
            }
        })
        .collect();
    // 缺少的项补在 [DEFAULT] 下
    let missing: Vec<String> = values
        .iter()
        .filter(|(k, _)| !seen.contains(k))
        .map(|(k, v)| format!("{k} = {v}"))
        .collect();
    if !missing.is_empty() {
        match lines.iter().position(|l| l.trim() == "[DEFAULT]") {
            Some(i) => {
                for (j, m) in missing.into_iter().enumerate() {
                    lines.insert(i + 1 + j, m);
                }
            }
            None => {
                lines.insert(0, "[DEFAULT]".into());
                for (j, m) in missing.into_iter().enumerate() {
                    lines.insert(1 + j, m);
                }
            }
        }
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

pub fn fail2ban_jail(ports: &[u16], backend: &str, banaction: Option<&str>, ignore: Option<&str>) -> String {
    let rules = F2bRules {
        ignore: ignore.map(|i| vec![i.to_string()]).unwrap_or_default(),
        ..Default::default()
    };
    fail2ban_jail_with(ports, backend, banaction, &rules)
}

pub fn fail2ban_jail_with(ports: &[u16], backend: &str, banaction: Option<&str>, r: &F2bRules) -> String {
    let ports = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    let mut ignoreip = F2B_LOCAL.join(" ");
    for ip in &r.ignore {
        ignoreip.push(' ');
        ignoreip.push_str(ip);
    }
    let mut s = format!(
        "# yuju: SSH 防暴力破解
[DEFAULT]
# 白名单：本机与配置时的登录 IP
ignoreip = {ignoreip}
bantime = {}
# 再次被封时封禁时间翻倍，最长 {}
bantime.increment = true
bantime.maxtime = {}
findtime = {}
maxretry = {}
",
        r.bantime,
        f2b_time_zh(&r.maxtime),
        r.maxtime,
        r.findtime,
        r.maxretry
    );
    if let Some(a) = banaction {
        s.push_str(&format!("banaction = {a}\nbanaction_allports = nftables-allports\n"));
    }
    s.push_str(&format!(
        "\n[sshd]\nenabled = true\nport = {ports}\nbackend = {backend}\n"
    ));
    s
}

/// 等待 fail2ban 就绪并汇总 sshd 规则的状态；超时则输出服务日志并以失败结束。
fn f2b_check(wait_secs: u32, ports: Option<(&[u16], &F2bRules)>) -> CommandSpec {
    let rules = match ports {
        Some((p, r)) => format!(
            "echo \"✔ SSH 防护已启用：监控端口 {}，{}\"\n",
            p.iter().map(u16::to_string).collect::<Vec<_>>().join(","),
            f2b_rules_text(r)
        ),
        None => String::new(),
    };
    let script = format!(
        r#"i=0
while ! fail2ban-client ping >/dev/null 2>&1; do
  i=$((i+1))
  if [ "$i" -ge {wait_secs} ]; then
    echo "✘ fail2ban 服务没有运行（等待 {wait_secs} 秒后仍无法连接）。服务状态与最近的日志："
    if command -v systemctl >/dev/null 2>&1; then
      systemctl status fail2ban --no-pager -l 2>&1 | tail -n 12
      journalctl -u fail2ban -n 25 --no-pager 2>&1
    else
      tail -n 25 /var/log/fail2ban.log 2>&1
    fi
    echo "可以把以上内容发给开发者，或运行 fail2ban-client -t 检查配置"
    exit 1
  fi
  [ $((i % 5)) -eq 0 ] && echo "… 仍在等待 fail2ban 启动（已等待 $i 秒，最多 {wait_secs} 秒），请稍候，不要退出"
  sleep 1
done
s=$(fail2ban-client status sshd 2>&1) || {{ echo "$s"; echo "✘ fail2ban 已运行，但 sshd 规则没有启用"; exit 1; }}
echo "$s"
echo
echo "── 执行结果 ──"
echo "✔ fail2ban 正在运行"
{rules}banned=$(echo "$s" | sed -n 's/.*Currently banned:[[:space:]]*//p')
total=$(echo "$s" | sed -n 's/.*Total banned:[[:space:]]*//p')
failed=$(echo "$s" | sed -n 's/.*Currently failed:[[:space:]]*//p')
echo "  当前封禁 ${{banned:-0}} 个 IP（累计 ${{total:-0}} 个），正在计数的失败登录 ${{failed:-0}} 次"
echo "  查看：fail2ban-client status sshd    解封：fail2ban-client set sshd unbanip <IP>"
"#
    );
    CommandSpec::shell(&script)
        .root()
        .label("检查 fail2ban 运行状态与 sshd 规则")
}

fn fail2ban(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    fail2ban_with(ctx, input, None)
}

/// `ports_override`：一键优化同时修改 SSH 端口时，按新端口配置封禁规则。
pub fn fail2ban_with(ctx: &Ctx, input: &str, ports_override: Option<u16>) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    // 预设或自定义（以数字开头）的封禁规则
    if let Some(&(_, maxretry, findtime, bantime, maxtime)) = F2B_PRESETS.iter().find(|x| x.0 == input) {
        let ignore = f2b_current(ctx).map(|r| r.ignore).unwrap_or_default();
        let rules = F2bRules {
            maxretry,
            findtime: findtime.into(),
            bantime: bantime.into(),
            maxtime: maxtime.into(),
            ignore,
        };
        return f2b_adjust(ctx, &rules);
    }
    // 白名单
    if input == "ignore_me" {
        return f2b_ignore(ctx, "add_me");
    }
    if let Some(rest) = input.strip_prefix("ignore_remove") {
        return f2b_ignore(ctx, &format!("remove{rest}"));
    }
    if input
        .split_whitespace()
        .next()
        .is_some_and(|f| f.contains(['.', ':', '/']))
    {
        return f2b_ignore(ctx, input);
    }
    if input.trim().starts_with(|c: char| c.is_ascii_digit()) {
        let ignore = f2b_current(ctx).map(|r| r.ignore).unwrap_or_default();
        return f2b_adjust(ctx, &parse_f2b_rules(input, ignore)?);
    }
    match input {
        "status" => {
            if !ctx.has("fail2ban-client") {
                return Err("fail2ban 尚未安装".into());
            }
            let mut p = Plan::new(Risk::Safe);
            p.run(f2b_check(5, None));
            if let Some(r) = f2b_current(ctx) {
                p.note(format!("当前规则：{}", f2b_rules_text(&r)));
                let me = ctx.ssh_client.map(|ip| ip.to_string());
                let list: Vec<String> = r
                    .ignore
                    .iter()
                    .map(|ip| {
                        if me.as_ref() == Some(ip) {
                            format!("{ip}（当前登录 IP）")
                        } else {
                            ip.clone()
                        }
                    })
                    .collect();
                p.note(format!(
                    "白名单：本机地址{}",
                    if list.is_empty() {
                        String::new()
                    } else {
                        format!("、{}", list.join("、"))
                    }
                ));
                if let Some(ip) = me.filter(|ip| !r.ignore.contains(ip)) {
                    p.note(format!(
                        "当前登录 IP {ip} 不在白名单中，可选择「白名单：加入当前登录 IP」"
                    ));
                }
            }
            Ok(p)
        }
        "remove" => {
            let mut p = Plan::new(Risk::Change);
            if ctx.systemd {
                p.run(
                    CommandSpec::new("systemctl", ["disable", "--now", "fail2ban"])
                        .root()
                        .allow_fail(),
                );
            }
            p.run(CommandSpec::new("rm", ["-f", F2B_JAIL]).root());
            p.runs(pm.remove(&["fail2ban"]));
            p.report(|out| {
                if report::cmd("sh", &["-c", "command -v fail2ban-client"]).is_none() {
                    ok(out, "fail2ban 已卸载，SSH 防暴力破解规则已移除");
                } else {
                    warn(out, "fail2ban-client 仍然存在，可能还有残留的软件包");
                }
                Ok(())
            });
            Ok(p)
        }
        _ => {
            let mut p = Plan::new(Risk::Change);
            let family = ctx.family();
            let mut pkgs = vec!["fail2ban"];
            // systemd 系统上 sshd 的日志一定在 journald 中，直接读取 journal 最可靠：
            // Debian 12+ 默认没有 rsyslog，/var/log/auth.log 不存在或早已停止写入，
            // 使用文件后端时 fail2ban 会因「Have not found any log file for sshd jail」无法启动
            let backend = if ctx.systemd { "systemd" } else { "auto" };
            // 读取 journal 需要 Python 的 systemd 绑定
            if backend == "systemd" {
                match family {
                    Family::Debian => pkgs.push("python3-systemd"),
                    Family::Rhel => pkgs.push("fail2ban-systemd"),
                    Family::Arch => pkgs.push("python-systemd"),
                    _ => {}
                }
            }
            // Debian 12+ 默认只有 nftables，没有 iptables 命令
            let banaction = if ctx.has("iptables") {
                None
            } else {
                if !ctx.has("nft") && family == Family::Debian {
                    pkgs.push("nftables");
                }
                Some("nftables-multiport")
            };
            if family == Family::Rhel && ctx.os_id != "fedora" && !ctx.exists("/etc/yum.repos.d/epel.repo") {
                // RHEL 系的 fail2ban 在 EPEL 中
                p.runs(pm.install(&["epel-release"]));
            }
            p.runs(pm.install(&pkgs));
            let ports = ports_override
                .map(|p| vec![p])
                .unwrap_or_else(|| sshd::Config::load(ctx).map(|c| c.ports()).unwrap_or_else(|_| vec![22]));
            let client = ctx.ssh_client.map(|ip| ip.to_string());
            // 重新启用时保留之前调整过的规则与白名单
            let mut rules = f2b_current(ctx).unwrap_or_default();
            if let Some(ip) = &client
                && !rules.ignore.contains(ip)
            {
                rules.ignore.push(ip.clone());
            }
            p.run(CommandSpec::write_file(
                F2B_JAIL,
                fail2ban_jail_with(&ports, backend, banaction, &rules),
            ));
            p.say("… 正在启动 fail2ban 并等待它就绪，小内存机器上可能需要 10–30 秒，期间没有输出属于正常，请稍候，不要退出");
            p.runs(enable_now(ctx, "fail2ban"));
            p.run(service(ctx, "restart", "fail2ban"));
            // 小内存机器上 fail2ban 启动较慢，等待其就绪后再查询；启动失败时输出服务日志
            p.run(f2b_check(30, Some((&ports, &rules))));
            if let Some(ip) = client {
                p.note(format!(
                    "当前登录 IP {ip} 已加入白名单；若你的 IP 经常变化，可编辑 {F2B_JAIL}"
                ));
            }
            Ok(p)
        }
    }
}

const F2B_NOT_ENABLED: &str = "还没有用本工具箱启用 fail2ban，请先选择「安装并启用 SSH 防护」";

fn f2b_ignore_picks(ctx: &Ctx, _: &str) -> Result<Vec<super::PickItem>, String> {
    let r = f2b_current(ctx).ok_or(F2B_NOT_ENABLED)?;
    if r.ignore.is_empty() {
        return Err("白名单中只有本机地址，没有可以移除的 IP".into());
    }
    let me = ctx.ssh_client.map(|ip| ip.to_string());
    Ok(r.ignore
        .iter()
        .map(|ip| {
            let note = if me.as_deref() == Some(ip.as_str()) {
                format!("{ip}  （当前登录 IP）")
            } else {
                ip.clone()
            };
            (ip.clone(), note)
        })
        .collect())
}

/// 白名单管理（fail2ban 的子功能）：查看、添加（当前 IP 或手动输入）、移除。
fn f2b_ignore(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if !ctx.has("fail2ban-client") {
        return Err("fail2ban 尚未安装，请先选择「安装并启用 SSH 防护」".into());
    }
    let mut rules = f2b_current(ctx).ok_or(F2B_NOT_ENABLED)?;
    let me = ctx.ssh_client.map(|ip| ip.to_string());
    let (action, list) = input.split_once(':').unwrap_or((input, ""));
    match action {
        "list" | "" => {
            let mut p = Plan::new(Risk::Safe);
            p.say(format!("本机地址（始终在白名单中）：{}", F2B_LOCAL.join(" ")));
            if rules.ignore.is_empty() {
                p.say("其他白名单：无");
            } else {
                for ip in &rules.ignore {
                    let tag = if me.as_deref() == Some(ip.as_str()) {
                        "（当前登录 IP）"
                    } else {
                        ""
                    };
                    p.say(format!("白名单：{ip}{tag}"));
                }
            }
            if let Some(ip) = &me
                && !rules.ignore.contains(ip)
            {
                p.note(format!(
                    "当前登录 IP {ip} 不在白名单中，可选择「白名单：加入当前登录 IP」"
                ));
            }
            Ok(p)
        }
        "remove" => {
            let names: Vec<&str> = list.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
            if names.is_empty() {
                return Err("请勾选要移除的 IP（空格勾选）".into());
            }
            if let Some(bad) = names.iter().find(|n| !rules.ignore.iter().any(|x| x == *n)) {
                return Err(format!("白名单中没有 {bad}，列表可能已变化，请重新选择"));
            }
            rules.ignore.retain(|x| !names.contains(&x.as_str()));
            f2b_adjust(ctx, &rules)
        }
        _ => {
            let add: Vec<String> = if action == "add_me" {
                vec![
                    me.clone()
                        .ok_or("没有检测到当前 SSH 登录 IP（可能不是通过 SSH 登录），请手动输入 IP")?,
                ]
            } else {
                let items: Vec<&str> = input.split([' ', ',', '，']).filter(|x| !x.is_empty()).collect();
                if items.is_empty() {
                    return Err("请输入要加入白名单的 IP 或网段".into());
                }
                if let Some(bad) = items.iter().find(|x| !valid_ignore_ip(x)) {
                    return Err(format!("「{bad}」不是有效的 IP 地址或网段，如 203.0.113.9、10.0.0.0/8"));
                }
                items.into_iter().map(String::from).collect()
            };
            let mut new: Vec<String> = Vec::new();
            for ip in add {
                if !rules.ignore.contains(&ip) && !F2B_LOCAL.contains(&ip.as_str()) && !new.contains(&ip) {
                    new.push(ip);
                }
            }
            if new.is_empty() {
                return Err("这些 IP 已经在白名单中".into());
            }
            rules.ignore.extend(new.iter().cloned());
            let mut p = f2b_adjust(ctx, &rules)?;
            // 已被封禁的单个 IP 立即解封
            for ip in new.iter().filter(|ip| !ip.contains('/')) {
                p.run(
                    CommandSpec::new("fail2ban-client", ["unban", ip.as_str()])
                        .root()
                        .label(format!("解除对 {ip} 的封禁（未被封禁时忽略）"))
                        .allow_fail(),
                );
            }
            Ok(p)
        }
    }
}

/// 调整封禁规则：只修改 jail 文件中的规则项，重新加载 fail2ban。
fn f2b_adjust(ctx: &Ctx, rules: &F2bRules) -> Result<Plan, String> {
    if !ctx.has("fail2ban-client") {
        return Err("fail2ban 尚未安装，请先选择「安装并启用 SSH 防护」".into());
    }
    let old = ctx
        .read_priv(F2B_JAIL)
        .ok_or_else(|| format!("没有找到 {F2B_JAIL}，请先选择「安装并启用 SSH 防护」"))?;
    let new = f2b_set_rules(&old, rules);
    let ports: Vec<u16> = old
        .lines()
        .find_map(|l| l.trim().strip_prefix("port").and_then(|r| r.trim().strip_prefix('=')))
        .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .filter(|v: &Vec<u16>| !v.is_empty())
        .unwrap_or_else(|| vec![22]);
    let mut p = Plan::new(Risk::Change);
    p.say(format!("新规则：{}", f2b_rules_text(rules)));
    if new == old {
        p.say("jail 文件已是这个规则，无需修改");
    } else {
        p.run(super::backup(F2B_JAIL));
        p.run(CommandSpec::edit_file(F2B_JAIL, &old, new));
        p.run(
            CommandSpec::new("fail2ban-client", ["reload"])
                .root()
                .label("重新加载 fail2ban（失败时还原）")
                .rollback(vec![super::restore(F2B_JAIL)]),
        );
    }
    p.run(f2b_check(15, Some((&ports, rules))));
    p.note("已被封禁的 IP 保持原来的封禁时间；新规则对之后的失败登录生效");
    if let Some(ip) = ctx.ssh_client
        && !rules.ignore.iter().any(|x| x == &ip.to_string())
    {
        p.note(format!("当前登录 IP {ip} 不在白名单中，输错密码过多也会被封禁"));
    }
    Ok(p)
}

// ─── 密钥管理 ───────────────────────────────────────────────────

pub const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// 公钥：(类型, base64 主体, 注释)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubKey {
    pub kind: String,
    pub body: String,
    pub comment: String,
}

impl PubKey {
    pub fn line(&self) -> String {
        if self.comment.is_empty() {
            format!("{} {}", self.kind, self.body)
        } else {
            format!("{} {} {}", self.kind, self.body, self.comment)
        }
    }

    pub fn short(&self) -> String {
        let tail = &self.body[self.body.len().saturating_sub(10)..];
        format!("{} …{tail} {}", self.kind, self.comment)
    }
}

/// 校验 OpenSSH 公钥格式：类型已知，base64 可解码，且内部声明的类型与前缀一致。
pub fn parse_pubkey(line: &str) -> Result<PubKey, String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Err("空行".into());
    }
    let mut parts = line.splitn(3, char::is_whitespace);
    let kind = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("").trim();
    let comment = parts.next().unwrap_or("").trim();
    if !KEY_TYPES.contains(&kind) {
        if line.contains("PRIVATE KEY") {
            return Err("这是私钥！请粘贴 .pub 公钥文件的内容，私钥不要上传到服务器".into());
        }
        return Err(format!(
            "不支持的公钥类型：{kind}（应以 ssh-ed25519 / ssh-rsa / ecdsa-… 开头）"
        ));
    }
    let blob = super::keys::b64_decode(body).ok_or("公钥内容不是有效的 base64")?;
    let n = blob
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let inner = n.and_then(|n| blob.get(4..4 + n));
    if inner != Some(kind.as_bytes()) {
        return Err("公钥内容与类型不匹配，可能复制不完整".into());
    }
    Ok(PubKey {
        kind: kind.into(),
        body: body.into(),
        comment: comment.into(),
    })
}

pub fn authorized_keys(ctx: &Ctx) -> String {
    format!("{}/.ssh/authorized_keys", ctx.user.home.trim_end_matches('/'))
}

fn github_keys(user: &str) -> Result<String, String> {
    if user.is_empty() || user.len() > 39 || !user.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("GitHub 用户名无效".into());
    }
    crate::exec::capture(
        &CommandSpec::new(
            "curl",
            ["-fsSL", "--max-time", "8", &format!("https://github.com/{user}.keys")],
        ),
        std::time::Duration::from_secs(10),
    )
    .map_err(|e| format!("从 GitHub 获取公钥失败：{e}"))
}

/// 在服务器上生成 ECDSA P-384 密钥对，公钥写入 authorized_keys。
///
/// 私钥不进入执行记录：命令输出中的私钥被截留在内存中（[`OutputFormat::PrivateKey`]），
/// 全部步骤结束后显示在这次输出的最后，只显示一次（[`crate::exec::Reveal`]）。
/// 服务器上的临时文件随临时目录删除。sshd 不接受 P-384 公钥时在生成前停止，
/// 一键优化中随后的「关闭密码登录」也就不会执行。
pub fn ssh_keygen(ctx: &Ctx, port_override: Option<u16>) -> Result<Plan, String> {
    use crate::i18n::pick;
    // 缺少 ssh-keygen 时先安装 OpenSSH 客户端
    let install = if ctx.has("ssh-keygen") {
        None
    } else {
        let pm = ctx
            .require_pm()
            .map_err(|_| "没有找到 ssh-keygen，且无法自动安装（未识别包管理器）".to_string())?;
        let pkg = match ctx.family() {
            Family::Debian => "openssh-client",
            Family::Rhel => "openssh-clients",
            Family::Alpine => "openssh-keygen",
            _ => "openssh",
        };
        Some(pm.install(&[pkg]))
    };
    let q = crate::exec::shell_quote;
    let home = ctx.user.home.trim_end_matches('/');
    let dir = format!("{home}/.ssh");
    let path = authorized_keys(ctx);
    // 主机名只保留安全字符，用于注释和建议的本地文件名
    let host: String = ctx
        .hostname()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        .collect();
    let host = if host.is_empty() { "server".to_string() } else { host };
    let comment = format!("yuju@{host}");
    let local = format!("~/.ssh/{}_ecdsa", host.split('.').next().unwrap_or("server"));
    let port = port_override
        .or_else(|| sshd::Config::load(ctx).ok().and_then(|c| c.ports().first().copied()))
        .unwrap_or(22);
    let addr = ctx
        .public
        .as_ref()
        .and_then(|p| p.ipv4.clone())
        .unwrap_or_else(|| pick("服务器IP", "SERVER_IP").into());
    let owner = if ctx.user_is_self() {
        String::new()
    } else {
        format!("chown {}:{} {} {}\n", ctx.user.uid, ctx.user.gid, q(&dir), q(&path))
    };
    let slot = crate::exec::secret_slot();
    // sshd -T 列出生效的公钥算法（需要 root；读不到时不检查）。最后一行 cat 的私钥
    // 由 OutputFormat::PrivateKey 截留，不显示也不记录
    let script = format!(
        r#"set -e
umask 077
sshd_bin=$(command -v sshd || echo /usr/sbin/sshd)
if [ -x "$sshd_bin" ] && cfg=$("$sshd_bin" -T 2>/dev/null); then
  algs=$(printf '%s\n' "$cfg" | awk '$1 == "pubkeyacceptedalgorithms" || $1 == "pubkeyacceptedkeytypes" {{ print $2; exit }}')
  case ",$algs," in
    ,,|*,ecdsa-sha2-nistp384,*) ;;
    *) printf '%s\n' {rejected} >&2; exit 1 ;;
  esac
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ssh-keygen -q -t ecdsa -b 384 -N '' -C {comment} -f "$tmp/key"
mkdir -p {dir}
chmod 700 {dir}
if [ -s {path} ] && [ -n "$(tail -c1 {path})" ]; then echo >> {path}; fi
cat "$tmp/key.pub" >> {path}
chmod 600 {path}
{owner}printf '%s\n' {added}
printf '%s%s\n' {fp} "$(ssh-keygen -lf "$tmp/key.pub")"
cat "$tmp/key"
"#,
        comment = q(&comment),
        dir = q(&dir),
        path = q(&path),
        added = q(&pick(
            format!("公钥已写入 {path}"),
            format!("Public key added to {path}")
        )),
        fp = q(pick("公钥指纹：", "Fingerprint: ")),
        rejected = q(pick(
            "sshd 不接受 ECDSA P-384 公钥（生效的 PubkeyAcceptedAlgorithms 中没有 ecdsa-sha2-nistp384），为避免无法登录已停止，没有生成密钥",
            "sshd does not accept ECDSA P-384 keys (ecdsa-sha2-nistp384 is not in the effective PubkeyAcceptedAlgorithms); stopped without generating a key so you are not locked out",
        )),
    );
    let mut cmd = CommandSpec::shell(&script)
        .format(OutputFormat::PrivateKey(slot))
        .label(pick(
            format!("生成 ECDSA P-384 密钥对，公钥写入 {path}（私钥在全部步骤结束后显示）"),
            format!("Generate an ECDSA P-384 key pair and add the public key to {path} (the private key is shown after all steps)"),
        ));
    if !ctx.user_is_self() {
        cmd = cmd.root();
    }
    let mut p = Plan::new(Risk::Change);
    if let Some(steps) = install {
        p.runs(steps);
    }
    p.run(cmd);
    let user = &ctx.user.name;
    p.reveal = Some(crate::exec::Reveal {
        slot,
        lines: vec![
            pick("在你的电脑上：", "On your own computer:").to_string(),
            pick(
                format!("  1. 把下面从 BEGIN 到 END 的全部内容保存为 {local}（END 行后要有换行，否则 ssh 读不了这个私钥）"),
                format!("  1. Save everything below, from BEGIN to END, as {local} (keep a newline after the END line, or ssh cannot load the key)"),
            ),
            format!("  2. chmod 600 {local}"),
            pick(
                format!("  3. 测试登录：ssh -i {local} -p {port} {user}@{addr}"),
                format!("  3. Test logging in: ssh -i {local} -p {port} {user}@{addr}"),
            ),
            pick(
                "私钥没有留在服务器上，也没有写入执行记录；保存后建议清空终端的回滚记录",
                "The private key is not kept on the server or in the job log; after saving it, consider clearing the terminal scrollback",
            )
            .to_string(),
        ],
    });
    p.note(pick(
        "私钥不写入执行记录：全部步骤结束后显示在输出的最后，只显示一次，请立即保存，否则只能重新生成",
        "The private key is not saved in the job log: it is shown once, at the end of the output, after all steps. Save it right away, or you will have to generate a new one",
    ));
    p.note(pick(
        "更安全的做法是在自己电脑上运行 ssh-keygen -t ecdsa -b 384，再在「密钥管理」中选择「手动输入…」粘贴公钥",
        "Safer: run ssh-keygen -t ecdsa -b 384 on your own computer, then paste the public key via Manual input in Key management",
    ));
    p.note(pick(
        format!("确认能用新私钥登录用户 {user} 后，再执行「关闭密码登录」"),
        format!("Disable password login only after logging in as {user} with the new key works"),
    ));
    Ok(p)
}

fn ssh_key(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let input = input.trim();
    match input {
        "show" => return Ok(super::keys::show(ctx)),
        "generate" => return ssh_keygen(ctx, None),
        "remove" => return Err("请勾选要删除的公钥".into()),
        _ => {}
    }
    if let Some(list) = input.strip_prefix("remove:") {
        let fps: Vec<&str> = list.split(',').map(str::trim).filter(|f| !f.is_empty()).collect();
        return super::keys::remove(ctx, &fps);
    }
    if input.is_empty() {
        return Err("请粘贴公钥，或输入 gh:GitHub用户名".into());
    }
    let (source, text) = match input.strip_prefix("gh:") {
        Some(user) => (format!("GitHub 用户 {user}"), github_keys(user.trim())?),
        None => ("输入".to_string(), input.to_string()),
    };
    let mut keys = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        keys.push(parse_pubkey(line)?);
    }
    if keys.is_empty() {
        return Err(format!("{source} 没有公钥"));
    }
    let path = authorized_keys(ctx);
    // 已有的公钥（含带 from="…" 等选项前缀的行）
    let existing: Vec<PubKey> = super::keys::parse_file(&ctx.read_priv(&path).unwrap_or_default())
        .0
        .into_iter()
        .map(|e| e.key)
        .collect();
    let new: Vec<PubKey> = keys
        .into_iter()
        .filter(|k| !existing.iter().any(|e| e.kind == k.kind && e.body == k.body))
        .collect();
    if new.is_empty() {
        return Err(format!("这些公钥已在 {path} 中"));
    }
    let mut p = Plan::new(Risk::Change);
    for k in &new {
        p.say(format!("添加公钥：{}", k.short()));
    }
    let dir = format!("{}/.ssh", ctx.user.home.trim_end_matches('/'));
    let content: String = new.iter().map(|k| format!("{}\n", k.line())).collect();
    // 已有文件末尾没有换行时，先补一个
    let content = match ctx.read_priv(&path) {
        Some(t) if !t.is_empty() && !t.ends_with('\n') => format!("\n{content}"),
        _ => content,
    };
    if ctx.user_is_self() {
        p.run(CommandSpec::new("install", ["-d", "-m", "700", &dir]));
        p.run(
            CommandSpec::new("tee", ["-a", &path])
                .input(content)
                .label(format!("追加到 {path}")),
        );
        p.run(CommandSpec::new("chmod", ["600", &path]));
    } else {
        let (uid, gid) = (ctx.user.uid.to_string(), ctx.user.gid.to_string());
        p.run(CommandSpec::new("install", ["-d", "-m", "700", "-o", &uid, "-g", &gid, &dir]).root());
        p.run(CommandSpec::append_file(&path, content));
        p.run(CommandSpec::new("chown", [format!("{uid}:{gid}"), path.clone()]).root());
        p.run(CommandSpec::new("chmod", ["600", &path]).root());
    }
    if ctx.family() == Family::Rhel && selinux_enforcing(ctx) {
        p.run(CommandSpec::new("restorecon", ["-R", &dir]).root().allow_fail());
    }
    p.note(format!(
        "公钥将添加给用户 {}；确认可以用密钥登录后，再执行「关闭密码登录」",
        ctx.user.name
    ));
    let added: Vec<String> = new.iter().map(PubKey::short).collect();
    let (user, addr) = (ctx.user.name.clone(), server_addr(ctx));
    let port = sshd::Config::load(ctx)
        .ok()
        .and_then(|c| c.ports().first().copied())
        .unwrap_or(22);
    p.report(move |out| {
        ok(out, format!("已为用户 {user} 添加 {} 个公钥：", added.len()));
        for k in &added {
            info(out, k);
        }
        info(out, format!("公钥文件：{path}（权限 600）"));
        info(
            out,
            format!("下一步：在你的电脑上用对应私钥测试 ssh -p {port} {user}@{addr}"),
        );
        info(out, "确认能用密钥登录后，再执行「关闭密码登录」");
        Ok(())
    });
    Ok(p)
}

fn ssh_password(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let cfg = sshd::Config::load(ctx)?;
    if input == "on" {
        let mut p = Plan::new(Risk::Change);
        sshd::change(ctx, &mut p, &[Edit::Set("PasswordAuthentication", "yes")], true)?;
        p.run(sshd::show_effective(&["passwordauthentication"]));
        p.report(|out| {
            ok(out, "已重新允许密码登录（sshd 已重新加载）");
            info(out, "建议使用高强度密码，或配合 fail2ban 防止暴力破解");
            Ok(())
        });
        return Ok(p);
    }
    let mut p = Plan::new(Risk::Danger);
    let edits = password_off_edits(ctx, &cfg, &mut p, false)?;
    sshd::change(ctx, &mut p, &edits, true)?;
    p.run(sshd::show_effective(&[
        "passwordauthentication",
        "kbdinteractiveauthentication",
        "pubkeyauthentication",
        "permitrootlogin",
    ]));
    p.note("不要关闭当前连接！先在新终端确认密钥可以登录，再断开");
    let (user, addr) = (ctx.user.name.clone(), server_addr(ctx));
    p.report(move |out| {
        password_off_report(out, &user, &addr);
        Ok(())
    });
    Ok(p)
}

pub fn password_off_report(out: report::Out, user: &str, addr: &str) {
    use crate::i18n::pick;
    ok(
        out,
        pick(
            "已关闭密码登录，只允许密钥登录（sshd 已重新加载，生效的配置见上方）",
            "Password login is disabled; only key login is allowed (sshd reloaded, effective settings above)",
        ),
    );
    warn(
        out,
        pick(
            "现在不要断开当前连接！请新开一个终端，用密钥登录测试：",
            "Do not disconnect yet! Open a new terminal and test logging in with your key:",
        ),
    );
    info(
        out,
        pick(
            format!("ssh -i 你的私钥 {user}@{addr}"),
            format!("ssh -i YOUR_PRIVATE_KEY {user}@{addr}"),
        ),
    );
    info(
        out,
        pick(
            "如果无法登录，在当前连接中执行「关闭密码登录」→ 重新允许密码登录即可恢复",
            "If you cannot log in, use this connection to run Disable password login → allow password login again",
        ),
    );
}

/// 关闭密码登录所需的 sshd 修改。`key_pending`：同一次执行中会先生成密钥，跳过“已有公钥”检查。
pub fn password_off_edits(
    ctx: &Ctx,
    cfg: &sshd::Config,
    p: &mut Plan,
    key_pending: bool,
) -> Result<Vec<Edit<'static>>, String> {
    let path = authorized_keys(ctx);
    // sshd 改用了别的公钥文件：无法确认密钥登录可用，跳过
    if let Some(files) = cfg.effective("AuthorizedKeysFile")
        && !files
            .split_whitespace()
            .any(|f| f.trim_start_matches("%h/") == ".ssh/authorized_keys")
    {
        return Err(format!(
            "sshd 的 AuthorizedKeysFile 为 {files}，无法确认密钥登录可用，为避免无法登录已跳过"
        ));
    }
    match ctx.read_priv(&path) {
        _ if key_pending => {}
        Some(t) if t.lines().any(|l| parse_pubkey(l).is_ok()) => {}
        None if ctx.exists(&path) => {
            return Err(format!(
                "无法读取 {path}，不能确认其中有可用的公钥，为避免无法登录已跳过"
            ));
        }
        _ => {
            return Err(format!(
                "用户 {} 还没有配置公钥（{path}），关闭密码登录后将无法登录。请先使用「密钥管理」添加公钥",
                ctx.user.name
            ));
        }
    }
    // sshd 的 StrictModes 会拒绝其他用户可写的 ~/.ssh 与 authorized_keys，密钥登录会静默失败：先修正权限
    let dir = path.trim_end_matches("/authorized_keys").to_string();
    let loose = |abs: &str| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(ctx.path(abs)).is_ok_and(|m| m.permissions().mode() & 0o022 != 0)
    };
    if !key_pending && (loose(&dir) || loose(&path)) {
        p.run(CommandSpec::new("chmod", ["go-w", dir.as_str(), path.as_str()]).root());
        p.note(crate::i18n::pick(
            format!("{dir} 或 authorized_keys 允许其他用户写入，sshd 会拒绝密钥登录，已先去掉写权限"),
            format!("{dir} or authorized_keys is writable by other users, so sshd would refuse key login; write access is removed first"),
        ));
    }
    let mut edits = vec![
        Edit::Set("PubkeyAuthentication", "yes"),
        Edit::Set("PasswordAuthentication", "no"),
        Edit::Set("KbdInteractiveAuthentication", "no"),
    ];
    let root_login = cfg.effective("PermitRootLogin");
    if root_login.as_deref() == Some("yes") {
        edits.push(Edit::Set("PermitRootLogin", "prohibit-password"));
    }
    Ok(edits)
}

// ─── 自动安全更新 ───────────────────────────────────────────────

const APT_AUTO: &str = "/etc/apt/apt.conf.d/20auto-upgrades";
const DNF_AUTO: &str = "/etc/dnf/automatic.conf";

fn auto_update_enabled(ctx: &Ctx) -> bool {
    match ctx.family() {
        Family::Debian => ctx.read(APT_AUTO).contains("Unattended-Upgrade \"1\""),
        Family::Rhel => ctx.active("dnf-automatic.timer"),
        _ => false,
    }
}

fn auto_update(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let on = input != "off";
    let mut p = Plan::new(Risk::Change);
    match ctx.family() {
        Family::Debian => {
            let flag = if on { "1" } else { "0" };
            if on {
                p.runs(pm.install(&["unattended-upgrades"]));
            }
            p.run(CommandSpec::write_file(
                APT_AUTO,
                format!(
                    "// yuju: 自动安全更新\nAPT::Periodic::Update-Package-Lists \"{flag}\";\nAPT::Periodic::Unattended-Upgrade \"{flag}\";\nAPT::Periodic::AutocleanInterval \"7\";\n"
                ),
            ));
            if on && ctx.systemd {
                p.run(
                    CommandSpec::new("systemctl", ["enable", "--now", "unattended-upgrades"])
                        .root()
                        .allow_fail(),
                );
                p.run(
                    CommandSpec::new("systemctl", ["list-timers", "apt-daily-upgrade.timer", "--no-pager"])
                        .allow_fail(),
                );
            }
            if on {
                p.note("默认只自动安装安全更新（见 /etc/apt/apt.conf.d/50unattended-upgrades），不会自动重启");
            }
            p.report(move |out| {
                if on {
                    ok(out, "已开启自动安全更新：每天自动刷新软件源，并安装安全更新");
                    if let Some(next) = timer_next("apt-daily-upgrade.timer") {
                        info(out, format!("下次自动更新：{next}"));
                    }
                    info(out, "不会自动重启；记录位于 /var/log/unattended-upgrades/");
                } else {
                    ok(out, "已关闭自动更新，之后需要手动执行「更新系统软件包」");
                }
                Ok(())
            });
        }
        Family::Rhel => {
            ctx.require_systemd()?;
            if on {
                p.runs(pm.install(&["dnf-automatic"]));
                if ctx.exists(DNF_AUTO) {
                    p.run(backup(DNF_AUTO));
                }
                p.run(CommandSpec::write_file(
                    DNF_AUTO,
                    "# yuju: 自动安全更新\n[commands]\nupgrade_type = security\ndownload_updates = yes\napply_updates = yes\n\n[emitters]\nemit_via = stdio\n",
                ));
                p.run(CommandSpec::new("systemctl", ["enable", "--now", "dnf-automatic.timer"]).root());
            } else {
                p.run(CommandSpec::new("systemctl", ["disable", "--now", "dnf-automatic.timer"]).root());
            }
            p.report(move |out| {
                let active = report::service_active("dnf-automatic.timer");
                match (on, active) {
                    (true, true) => {
                        ok(out, "已开启自动安全更新：dnf-automatic 每天自动安装安全更新");
                        if let Some(next) = timer_next("dnf-automatic.timer") {
                            info(out, format!("下次自动更新：{next}"));
                        }
                        info(out, "不会自动重启");
                    }
                    (true, false) => fail(out, "dnf-automatic.timer 没有运行"),
                    (false, false) => ok(out, "已关闭自动更新，之后需要手动执行「更新系统软件包」"),
                    (false, true) => fail(out, "dnf-automatic.timer 仍在运行"),
                }
                Ok(())
            });
        }
        _ => return Err("目前支持 Debian/Ubuntu（unattended-upgrades）与 RHEL 系（dnf-automatic）".into()),
    }
    Ok(p)
}

/// 只记录状态、不输出的内部步骤（需要插入到计划开头时使用）。
fn snapshot_step(f: impl Fn() + Send + Sync + 'static) -> crate::exec::Step {
    let mut p = Plan::new(Risk::Safe);
    p.snapshot(f);
    p.steps.remove(0)
}

/// systemd 定时器下次触发的时间。
fn timer_next(unit: &str) -> Option<String> {
    let text = report::cmd("systemctl", &["list-timers", unit, "--no-legend", "--no-pager"])?;
    // 「Thu 2026-12-04 06:12:31 CST 7h left …」：取前 4 列
    let f: Vec<&str> = text.lines().next()?.split_whitespace().collect();
    (f.len() >= 4 && f[1].contains('-')).then(|| format!("{} {}", f[1], f[2]))
}

// ─── journald ───────────────────────────────────────────────────

const JOURNAL_DROPIN: &str = "/etc/systemd/journald.conf.d/99-yuju.conf";

/// 日志目录的总大小（字节），目录不可读时返回 None。
pub fn journal_size(ctx: &Ctx) -> Option<u64> {
    fn walk(p: &std::path::Path) -> Option<u64> {
        let mut total = 0;
        for e in std::fs::read_dir(p).ok()?.flatten() {
            let m = e.metadata().ok()?;
            total += if m.is_dir() {
                walk(&e.path()).unwrap_or(0)
            } else {
                m.len()
            };
        }
        Some(total)
    }
    ["/var/log/journal", "/run/log/journal"]
        .iter()
        .filter_map(|d| walk(&ctx.path(d)))
        .reduce(|a, b| a + b)
}

/// 功能说明中的当前情况：占用、上限与保留时间。
pub fn journald_status(ctx: &Ctx) -> Option<String> {
    if !ctx.has("journalctl") {
        return None;
    }
    let settings = journald_settings(ctx);
    let get = |k: &str| {
        settings
            .iter()
            .find(|(n, _)| *n == k)
            .and_then(|(_, v)| v.clone())
            .filter(|v| !v.trim().is_empty())
    };
    let size = journal_size(ctx).map(human_bytes).unwrap_or_else(|| "无法读取".into());
    let max = match get("SystemMaxUse").and_then(|v| parse_size(&v)) {
        Some(m) => human_bytes(m),
        None => {
            // 默认：日志所在分区的 10%，最多 4G
            let dir = if ctx.path("/var/log/journal").is_dir() {
                "/var/log/journal"
            } else {
                "/"
            };
            match report::space(&ctx.path(dir).to_string_lossy()) {
                Some((_, total)) => format!("{}（默认）", human_bytes((total / 10).min(4 << 30))),
                None => "分区的 10%（默认）".into(),
            }
        }
    };
    let keep = get("MaxRetentionSec")
        .and_then(|v| journal_span(&v))
        .map(|s| format!("只保留最近 {s}"))
        .unwrap_or_else(|| "不按时间过期".into());
    Some(format!("占用 {size}，上限 {max}，{keep}"))
}

/// journald 的生效设置：主文件后叠加 drop-in（后者覆盖前者）。
pub fn journald_settings(ctx: &Ctx) -> Vec<(&'static str, Option<String>)> {
    let mut texts = vec![ctx.read("/etc/systemd/journald.conf")];
    for dir in ["/usr/lib/systemd/journald.conf.d", "/etc/systemd/journald.conf.d"] {
        texts.extend(ctx.list_dir(dir, ".conf").iter().map(|p| ctx.read(p)));
    }
    [
        "Storage",
        "SystemMaxUse",
        "SystemKeepFree",
        "MaxRetentionSec",
        "MaxFileSec",
    ]
    .into_iter()
    .map(|k| (k, texts.iter().filter_map(|t| conf_value(t, k)).next_back()))
    .collect()
}

/// journald 的上限与保留时间。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalLimit {
    pub size: u64,
    /// (数量, systemd 单位 day/week/month)；None 表示不按时间删除。
    pub keep: Option<(u64, &'static str)>,
}

fn journal_size_conf(b: u64) -> String {
    if b.is_multiple_of(1 << 30) {
        format!("{}G", b >> 30)
    } else {
        format!("{}M", (b >> 20).max(1))
    }
}

/// 解析自定义输入 `最大占用 [保留时间]`，如 `1G 7d`、`200M 0`。
pub fn parse_journal_limit(input: &str) -> Result<JournalLimit, String> {
    let f: Vec<&str> = input.split([' ', ',', '，']).filter(|x| !x.is_empty()).collect();
    if f.is_empty() || f.len() > 2 {
        return Err("请依次填写：最大占用 保留时间，如 1G 7d；保留时间填 0 表示不按时间删除".into());
    }
    let size = super::parse_size(f[0]).ok_or_else(|| format!("最大占用「{}」无效：写成 200M、1G 这样的形式", f[0]))?;
    if size < 16 << 20 {
        return Err("最大占用至少 16M，太小会频繁丢失日志".into());
    }
    if size > 1 << 40 {
        return Err("最大占用过大，请填写 1T 以内的值".into());
    }
    let keep = match f.get(1).copied() {
        None | Some("0") => None,
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            let n = lower.chars().take_while(char::is_ascii_digit).count();
            let num: u64 = lower[..n]
                .parse()
                .ok()
                .filter(|x| *x > 0 && *x <= 3650)
                .ok_or_else(|| format!("保留时间「{v}」无效：写成 7d、2w、3mo，或 0 表示不按时间删除"))?;
            let unit = match &lower[n..] {
                "" | "d" | "day" | "days" | "天" => "day",
                "w" | "week" | "weeks" | "周" => "week",
                "mo" | "month" | "months" | "月" | "个月" => "month",
                _ => return Err(format!("保留时间「{v}」的单位无效：可用 d（天）、w（周）、mo（月）")),
            };
            Some((num, unit))
        }
    };
    Ok(JournalLimit { size, keep })
}

fn journal_limit_text(l: &JournalLimit) -> String {
    let keep = match l.keep {
        Some((n, u)) => format!("只保留最近 {}", journal_span(&format!("{n}{u}")).unwrap_or_default()),
        None => "不按时间删除".into(),
    };
    format!("最多占用 {}，{keep}", journal_size_conf(l.size))
}

/// 自定义输入框的预填内容：当前设置，没有则为 500M 30d。
fn journald_input(ctx: &Ctx) -> String {
    let settings = journald_settings(ctx);
    let get = |k: &str| settings.iter().find(|(n, _)| *n == k).and_then(|(_, v)| v.clone());
    let size = get("SystemMaxUse")
        .and_then(|v| super::parse_size(&v))
        .map(journal_size_conf)
        .unwrap_or_else(|| "500M".into());
    let keep = match get("MaxRetentionSec") {
        Some(v) => {
            let n = v.chars().take_while(char::is_ascii_digit).count();
            let unit = match v[n..].trim() {
                "d" | "day" | "days" => "d",
                "w" | "week" | "weeks" => "w",
                "M" | "month" | "months" => "mo",
                _ => "",
            };
            if n == 0 || unit.is_empty() {
                "0".into()
            } else {
                format!("{}{unit}", &v[..n])
            }
        }
        None if get("SystemMaxUse").is_some() => "0".into(),
        None => "30d".into(),
    };
    format!("{size} {keep}")
}

fn journald_limit(l: &JournalLimit) -> Result<Plan, String> {
    let size = journal_size_conf(l.size);
    let mut conf = format!("# yuju: 限制日志大小与保留时间\n[Journal]\nSystemMaxUse={size}\n");
    let mut vacuum = vec![format!("--vacuum-size={size}")];
    if let Some((n, u)) = l.keep {
        conf.push_str(&format!("MaxRetentionSec={n}{u}\n"));
        vacuum.push(format!("--vacuum-time={n}{u}"));
    }
    let summary = journal_limit_text(l);
    let mut p = Plan::new(Risk::Change);
    p.say(format!("新设置：{summary}"));
    p.run(CommandSpec::write_file(JOURNAL_DROPIN, conf));
    p.run(CommandSpec::new("systemctl", ["restart", "systemd-journald"]).root());
    p.run(CommandSpec::new("journalctl", vacuum).root());

    let before = Arc::new(Mutex::new(None));
    let b = before.clone();
    p.steps.insert(
        0,
        snapshot_step(move || *b.lock().expect("lock") = report::journal_usage()),
    );
    p.report(move |out| {
        ok(out, format!("已限制系统日志：{summary}"));
        let now = report::journal_usage();
        match (*before.lock().expect("lock"), now) {
            (Some(a), Some(b)) => info(out, format!("日志占用：{} → {}", human_bytes(a), human_bytes(b))),
            (_, Some(b)) => info(out, format!("当前日志占用：{}", human_bytes(b))),
            _ => {}
        }
        info(out, format!("配置文件：{JOURNAL_DROPIN}，重启后保持"));
        Ok(())
    });
    Ok(p)
}

fn journald(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if !ctx.has("journalctl") {
        return Err("系统未使用 systemd-journald".into());
    }
    match input {
        "limit" => journald_limit(&JournalLimit {
            size: 500 << 20,
            keep: Some((30, "day")),
        }),
        "default" => {
            let mut p = Plan::new(Risk::Change);
            p.run(CommandSpec::new("rm", ["-f", JOURNAL_DROPIN]).root());
            p.run(CommandSpec::new("systemctl", ["restart", "systemd-journald"]).root());
            p.report(|out| {
                ok(
                    out,
                    "已恢复 journald 默认设置：最多占用所在分区的 10%（上限 4G），不按时间过期",
                );
                Ok(())
            });
            Ok(p)
        }
        "show" | "" => {
            let mut p = Plan::new(Risk::Safe);
            let settings = journald_settings(ctx);
            let persistent = ctx.path("/var/log/journal").is_dir();
            p.steps.push(crate::exec::Step::Report(
                "journald 日志概况".into(),
                crate::exec::native(move |out| {
                    let dir = if persistent {
                        "/var/log/journal"
                    } else {
                        "/run/log/journal"
                    };
                    let fs = report::space(dir).map(|(avail, total)| (total, avail));
                    let facts = JournalFacts {
                        settings: settings.clone(),
                        persistent,
                        usage: report::journal_usage(),
                        fs,
                        oldest_days: journal_oldest_days(),
                    };
                    for line in journald_overview(&facts) {
                        out(line);
                    }
                    Ok(())
                }),
            ));
            Ok(p)
        }
        custom => journald_limit(&parse_journal_limit(custom)?),
    }
}

/// 生成 journald 概况所需的数据（执行时读取）。
pub struct JournalFacts {
    pub settings: Vec<(&'static str, Option<String>)>,
    /// 存在 /var/log/journal：日志保存在磁盘上，否则只在内存中（重启后丢失）。
    pub persistent: bool,
    pub usage: Option<u64>,
    /// 日志所在分区的 (总大小, 可用)。
    pub fs: Option<(u64, u64)>,
    pub oldest_days: Option<u64>,
}

/// 最早一条日志距今的天数。
fn journal_oldest_days() -> Option<u64> {
    let line = report::cmd(
        "sh",
        &["-c", "journalctl -q --no-pager -o short-unix 2>/dev/null | head -n 1"],
    )?;
    let ts: f64 = line.split_whitespace().next()?.parse().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs_f64();
    Some(((now - ts).max(0.0) / 86400.0) as u64)
}

/// journald 的时间设置（如 `30day`、`1month`、`2w`）转成中文；0 或未设置返回 None。
fn journal_span(v: &str) -> Option<String> {
    let v = v.trim();
    let split = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let (num, unit) = v.split_at(split);
    let n: u64 = num.parse().ok()?;
    if n == 0 {
        return None;
    }
    let unit = match unit.trim() {
        "" | "s" | "sec" | "second" | "seconds" => "秒",
        "m" | "min" | "minute" | "minutes" => "分钟",
        "h" | "hr" | "hour" | "hours" => "小时",
        "d" | "day" | "days" => "天",
        "w" | "week" | "weeks" => "周",
        "M" | "month" | "months" => "个月",
        "y" | "year" | "years" => "年",
        other => return Some(format!("{n}{other}")),
    };
    Some(format!("{n} {unit}"))
}

/// 用通俗的话说明日志占了多少、最多能占多少、保留多久。
pub fn journald_overview(f: &JournalFacts) -> Vec<String> {
    const FOUR_G: u64 = 4 << 30;
    let get = |k: &str| {
        f.settings
            .iter()
            .find(|(n, _)| *n == k)
            .and_then(|(_, v)| v.clone())
            .filter(|v| !v.trim().is_empty())
    };
    let storage = get("Storage").unwrap_or_else(|| "auto".into());
    let mut lines = Vec::new();
    let place = match storage.as_str() {
        "none" => "不保存日志（Storage=none）".to_string(),
        "volatile" => "只保存在内存中，重启后清空（Storage=volatile）".to_string(),
        _ if f.persistent => "保存在磁盘上（/var/log/journal），重启后仍保留".to_string(),
        _ => "只保存在内存中，重启后清空（没有 /var/log/journal 目录）".to_string(),
    };
    let usage = f.usage.map(human_bytes).unwrap_or_else(|| "无法读取".into());
    lines.push(format!("  当前占用：{usage}"));
    // 容量上限：设置值，或默认的分区 10%（最多 4G）
    let set_max = get("SystemMaxUse").and_then(|v| parse_size(&v));
    let max = set_max.or_else(|| f.fs.map(|(total, _)| (total / 10).min(FOUR_G)));
    let max_text = match (set_max, max) {
        (Some(m), _) => format!("{}（已手动设置）", human_bytes(m)),
        (None, Some(m)) => format!("{}（默认：所在分区的 10%，最多 4G）", human_bytes(m)),
        (None, None) => "所在分区的 10%，最多 4G（默认）".to_string(),
    };
    lines.push(format!("  最多占用：{max_text}"));
    let retention = get("MaxRetentionSec").and_then(|v| journal_span(&v));
    lines.push(match &retention {
        Some(span) => format!("  保留时间：{span}，更早的日志会被自动删除"),
        None => "  保留时间：不限时间，占满上限后自动删除最旧的日志".to_string(),
    });
    if let Some(d) = f.oldest_days {
        let age = if d == 0 {
            "今天".to_string()
        } else {
            format!("{d} 天前")
        };
        lines.push(format!("  最早日志：{age}"));
    }
    lines.push(format!("  保存位置：{place}"));
    if let Some((total, avail)) = f.fs {
        lines.push(format!(
            "  所在分区：共 {}，剩余 {}",
            human_bytes(total),
            human_bytes(avail)
        ));
    }
    lines.push(String::new());
    // 结论
    let big = 1u64 << 30;
    match (f.usage, max) {
        (Some(u), Some(_)) if u >= big && set_max.is_none() => lines.push(format!(
            "! 日志已占用 {}，如果磁盘紧张，可选择「限制为 500M、保留 30 天」",
            human_bytes(u)
        )),
        (Some(u), Some(m)) if m > 0 && u * 10 >= m * 9 => lines.push(format!(
            "✔ 日志即将达到上限 {}，之后会自动删除最旧的日志，不会继续增长",
            human_bytes(m)
        )),
        (Some(_), Some(m)) => lines.push(format!(
            "✔ 日志占用正常，最多只会增长到 {}{}",
            human_bytes(m),
            if retention.is_some() {
                "，过期的日志会自动删除"
            } else {
                ""
            }
        )),
        _ => lines.push("✔ 已读取 journald 设置；当前占用需要 root 权限才能读取".to_string()),
    }
    lines
}

/// 系统时间同步服务（systemd-timesyncd 之外的）。
const NTP_ALT: &[&str] = &["chrony", "chronyd", "ntp", "ntpsec"];

/// 开启 NTP 自动校时：没有任何时间同步服务时按发行版安装一个，再 `timedatectl set-ntp true`。
pub fn ntp(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    if !ctx.systemd || !ctx.has("timedatectl") {
        return Err("未使用 systemd，无法用 timedatectl 开启时间同步".into());
    }
    if ctx.container.is_some() {
        return Err("容器内的时间由宿主机管理".into());
    }
    if NTP_ALT.iter().any(|u| ctx.active(u)) {
        return Err("已在用 chrony/ntpd 同步时间，保持不变".into());
    }
    let mut p = Plan::new(Risk::Change);
    if !super::privacy::NTP_UNITS.iter().any(|u| ctx.unit_exists(u)) {
        let pm = ctx.require_pm()?;
        let pkg = if ctx.family() == Family::Rhel {
            "chrony"
        } else {
            "systemd-timesyncd"
        };
        p.runs(pm.install(&[pkg]));
    }
    p.run(CommandSpec::new("timedatectl", ["set-ntp", "true"]).root());
    p.report(|out| {
        match report::cmd("timedatectl", &["show", "-p", "NTP", "--value"]).as_deref() {
            Some("yes") => {}
            _ => {
                fail(out, "时间同步没有开启");
                return Ok(());
            }
        }
        match report::cmd("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]).as_deref() {
            Some("yes") => ok(out, "已开启 NTP 自动校时，时钟已同步"),
            _ => ok(out, "已开启 NTP 自动校时（首次同步可能需要几分钟）"),
        }
        Ok(())
    });
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn fail2ban_rules_adjust() {
        let jail = fail2ban_jail(&[2222], "systemd", None, Some("203.0.113.9"));
        let r = f2b_rules(&jail);
        assert_eq!(
            r,
            F2bRules {
                ignore: vec!["203.0.113.9".into()],
                ..Default::default()
            }
        );
        assert_eq!(
            f2b_rules_text(&r),
            "10 分钟内失败 5 次封禁 1 小时，再犯翻倍（最长 1 周）；白名单 203.0.113.9"
        );
        assert_eq!(f2b_rules_input(&r), "5 10m 1h 1w");
        let (dir, mut ctx) = fake_root("f2badj", &[(F2B_JAIL, jail.as_str())]);
        ctx.cmds.insert("fail2ban-client".into());
        let written = |p: &Plan| {
            p.commands()
                .find(|c| c.written_path() == Some(F2B_JAIL))
                .and_then(|c| c.stdin.clone())
                .unwrap_or_default()
        };
        // 预设：保留白名单、端口与后端
        let p = fail2ban(&ctx, "strict").unwrap();
        let w = written(&p);
        assert!(
            w.contains("maxretry = 3") && w.contains("bantime = 1d") && w.contains("bantime.maxtime = 4w"),
            "{w}"
        );
        assert!(
            w.contains("ignoreip = 127.0.0.1/8 ::1 203.0.113.9") && w.contains("port = 2222"),
            "{w}"
        );
        assert!(w.contains("最长 4 周"), "{w}");
        let t = text(&p);
        assert!(
            t.contains("fail2ban-client reload") && t.contains("1 小时内失败 3 次封禁 1 天"),
            "{t}"
        );
        // 自定义
        let w = written(&fail2ban(&ctx, "4 30m 2h 2w").unwrap());
        assert!(
            w.contains("ignoreip = 127.0.0.1/8 ::1 203.0.113.9") && w.contains("findtime = 30m"),
            "{w}"
        );
        assert!(fail2ban(&ctx, "0 10m 1h 1w").unwrap_err().contains("失败次数"));
        assert!(fail2ban(&ctx, "5 10x 1h 1w").unwrap_err().contains("检测时间"));
        assert!(fail2ban(&ctx, "5 10m 1d 1h").unwrap_err().contains("最长封禁"));
        assert!(fail2ban(&ctx, "5 10m 1h 1w 1.2.3.4").unwrap_err().contains("白名单"));
        // 白名单管理
        let w = written(&f2b_ignore(&ctx, "10.0.0.0/8 198.51.100.7").unwrap());
        assert!(
            w.contains("ignoreip = 127.0.0.1/8 ::1 203.0.113.9 10.0.0.0/8 198.51.100.7"),
            "{w}"
        );
        let t = text(&f2b_ignore(&ctx, "198.51.100.7").unwrap());
        assert!(t.contains("fail2ban-client unban 198.51.100.7"), "{t}");
        assert!(f2b_ignore(&ctx, "203.0.113.9").unwrap_err().contains("已经在白名单"));
        assert!(f2b_ignore(&ctx, "10.0.0.0/33").unwrap_err().contains("不是有效"));
        let w = written(&f2b_ignore(&ctx, "remove:203.0.113.9").unwrap());
        assert!(w.contains("ignoreip = 127.0.0.1/8 ::1\n"), "{w}");
        assert!(f2b_ignore(&ctx, "remove:1.1.1.1").unwrap_err().contains("没有"));
        assert_eq!(f2b_ignore_picks(&ctx, "remove").unwrap()[0].0, "203.0.113.9");
        assert!(text(&f2b_ignore(&ctx, "list").unwrap()).contains("白名单：203.0.113.9"));
        assert!(f2b_ignore(&ctx, "add_me").unwrap_err().contains("没有检测到"));
        // 通过 fail2ban 的选项使用白名单
        let w = written(&fail2ban(&ctx, "10.0.0.0/8").unwrap());
        assert!(w.contains("ignoreip = 127.0.0.1/8 ::1 203.0.113.9 10.0.0.0/8"), "{w}");
        let w = written(&fail2ban(&ctx, "ignore_remove:203.0.113.9").unwrap());
        assert!(w.contains("ignoreip = 127.0.0.1/8 ::1\n"), "{w}");
        assert!(fail2ban(&ctx, "ignore_me").unwrap_err().contains("没有检测到"));
        // 与当前相同：不修改文件
        assert!(written(&fail2ban(&ctx, "standard").unwrap()).is_empty());
        // 状态中显示规则
        let item = super::super::find("sys.fail2ban").unwrap();
        assert!((item.status)(&ctx).unwrap().contains("10 分钟内失败 5 次封禁 1 小时"));
        let _ = std::fs::remove_dir_all(dir);
        // 没有用 yuju 启用过时不能调整
        let (dir, mut ctx) = fake_root("f2bnone", &[]);
        ctx.cmds.insert("fail2ban-client".into());
        assert!(fail2ban(&ctx, "strict").unwrap_err().contains("安装并启用"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn clean_respects_journald_settings() {
        let (dir, mut ctx) = fake_root("cleanj", &[]);
        ctx.pm = Some(crate::pkg::PackageManager::Apt);
        ctx.cmds.insert("journalctl".into());
        assert!(text(&clean(&ctx, "").unwrap()).contains("journalctl --vacuum-time=7d"));
        std::fs::create_dir_all(dir.join("etc/systemd/journald.conf.d")).unwrap();
        std::fs::write(
            dir.join(JOURNAL_DROPIN.trim_start_matches('/')),
            "[Journal]\nSystemMaxUse=1G\n",
        )
        .unwrap();
        let t = text(&clean(&ctx, "").unwrap());
        assert!(
            t.contains("journalctl --vacuum-size=1G") && !t.contains("vacuum-time"),
            "{t}"
        );
        assert_eq!(
            clean_journal_args(&ctx).1,
            "按 journald 设置：最多占用 1G，不按时间删除"
        );
        std::fs::write(
            dir.join(JOURNAL_DROPIN.trim_start_matches('/')),
            "[Journal]\nSystemMaxUse=1G\nMaxRetentionSec=30day\n",
        )
        .unwrap();
        assert!(text(&clean(&ctx, "").unwrap()).contains("--vacuum-size=1G --vacuum-time=30day"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn journald_custom_limit() {
        assert_eq!(
            parse_journal_limit("1G 7d").unwrap(),
            JournalLimit {
                size: 1 << 30,
                keep: Some((7, "day"))
            }
        );
        assert_eq!(parse_journal_limit("200M 0").unwrap().keep, None);
        assert_eq!(parse_journal_limit("2G 3mo").unwrap().keep, Some((3, "month")));
        assert!(parse_journal_limit("1M 7d").unwrap_err().contains("至少 16M"));
        assert!(parse_journal_limit("1G 7x").unwrap_err().contains("单位"));
        assert!(parse_journal_limit("abc").unwrap_err().contains("最大占用"));
        let (dir, mut ctx) = fake_root("jcustom", &[]);
        ctx.cmds.insert("journalctl".into());
        assert_eq!(journald_input(&ctx), "500M 30d");
        let t = text(&journald(&ctx, "1G 2w").unwrap());
        assert!(
            t.contains("SystemMaxUse=1G") && t.contains("MaxRetentionSec=2week"),
            "{t}"
        );
        assert!(
            t.contains("--vacuum-size=1G --vacuum-time=2week") && t.contains("只保留最近 2 周"),
            "{t}"
        );
        let t = text(&journald(&ctx, "300M 0").unwrap());
        assert!(!t.contains("MaxRetentionSec") && t.contains("不按时间删除"), "{t}");
        let _ = std::fs::remove_dir_all(dir);
        let (dir, mut ctx) = fake_root(
            "jcustom2",
            &[(JOURNAL_DROPIN, "[Journal]\nSystemMaxUse=1G\nMaxRetentionSec=2week\n")],
        );
        ctx.cmds.insert("journalctl".into());
        assert_eq!(journald_input(&ctx), "1G 2w");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn journald_status_in_detail() {
        let (dir, mut ctx) = fake_root(
            "jstatus",
            &[(
                "/etc/systemd/journald.conf.d/99-yuju.conf",
                "[Journal]\nSystemMaxUse=500M\nMaxRetentionSec=30day\n",
            )],
        );
        ctx.cmds.insert("journalctl".into());
        std::fs::create_dir_all(dir.join("var/log/journal/abc")).unwrap();
        std::fs::write(dir.join("var/log/journal/abc/system.journal"), vec![0u8; 2 << 20]).unwrap();
        assert_eq!(journald_status(&ctx).unwrap(), "占用 2.0M，上限 500M，只保留最近 30 天");
        std::fs::remove_file(dir.join("etc/systemd/journald.conf.d/99-yuju.conf")).unwrap();
        let s = journald_status(&ctx).unwrap();
        assert!(s.contains("（默认）") && s.ends_with("不按时间过期"), "{s}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn journald_overview_is_plain() {
        let g = 1u64 << 30;
        let mut f = JournalFacts {
            settings: vec![("Storage", None), ("SystemMaxUse", None), ("MaxRetentionSec", None)],
            persistent: true,
            usage: Some(120 << 20),
            fs: Some((40 * g, 30 * g)),
            oldest_days: Some(64),
        };
        let t = journald_overview(&f).join("\n");
        assert!(t.contains("当前占用：120M"), "{t}");
        assert!(t.contains("最多占用：4.0G（默认"), "{t}");
        assert!(t.contains("不限时间"), "{t}");
        assert!(t.contains("最早日志：64 天前"), "{t}");
        assert!(t.contains("✔ 日志占用正常"), "{t}");
        f.settings = vec![
            ("SystemMaxUse", Some("500M".into())),
            ("MaxRetentionSec", Some("30day".into())),
        ];
        f.persistent = false;
        let t = journald_overview(&f).join("\n");
        assert!(t.contains("500M（已手动设置）"), "{t}");
        assert!(t.contains("保留时间：30 天"), "{t}");
        assert!(t.contains("重启后清空"), "{t}");
        assert_eq!(journal_span("1month").as_deref(), Some("1 个月"));
        assert_eq!(journal_span("0"), None);
    }

    #[test]
    fn hostname_validation_and_hosts() {
        assert!(valid_hostname("web-01"));
        assert!(valid_hostname("node1.example.com"));
        assert!(!valid_hostname("-bad"));
        assert!(!valid_hostname("bad_name"));
        assert!(!valid_hostname(&"a".repeat(64)));
        let hosts = "127.0.0.1\tlocalhost\n127.0.1.1\told-host\n::1 localhost ip6-localhost\n";
        let new = update_hosts(hosts, "old-host", "web-01");
        assert!(new.contains("127.0.1.1\tweb-01") && !new.contains("old-host"));
        // 原来没有主机名条目时补一行
        let new = update_hosts("127.0.0.1 localhost\n", "x", "web-01");
        assert_eq!(new, "127.0.0.1 localhost\n127.0.1.1\tweb-01\n");
        let new = update_hosts("127.0.0.1 localhost\n", "x", "a.example.com");
        assert!(new.contains("127.0.1.1\ta.example.com a"));
    }

    #[test]
    fn hostname_plan_handles_cloud_init() {
        let (dir, ctx) = fake_root(
            "host",
            &[
                ("/proc/sys/kernel/hostname", "old\n"),
                ("/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 old\n"),
                ("/etc/cloud/cloud.cfg", ""),
            ],
        );
        let t = text(&hostname(&ctx, "new-host").unwrap());
        assert!(t.contains("hostnamectl set-hostname new-host"));
        assert!(t.contains("127.0.1.1\tnew-host"));
        assert!(hostname(&ctx, "OLD").is_err(), "大小写不同视为同一主机名");
        assert!(t.contains("preserve_hostname: true"));
        assert!(hostname(&ctx, "old").unwrap_err().contains("主机名已经是 old"));
        assert!(hostname(&ctx, "a b").is_err());
        // 预览使用示例主机名，不会因为「与当前相同」而显示无法执行
        let item = super::super::find("sys.hostname").unwrap();
        assert_eq!(item.default_input(&ctx), "old");
        let example = item.preview_input(&ctx);
        assert_eq!(example, "my-server");
        assert!(hostname(&ctx, &example).is_ok());
        assert!(t.contains("report"), "执行后汇总结果");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tcp_buffers_scale_with_memory() {
        assert_eq!(tcp_buffer_max(512 << 20), 16 << 20);
        assert_eq!(tcp_buffer_max(2 << 30), 32 << 20);
        assert_eq!(tcp_buffer_max(16 << 30), 64 << 20);
        let conf = tcp_conf(2 << 30);
        assert!(conf.contains("net.ipv4.tcp_rmem = 4096 131072 33554432"));
        assert!(!conf.contains("tcp_mem"));
        let mut ctx = Ctx::fake("/nonexistent");
        ctx.container = Some("lxc".into());
        assert!(tcp(&ctx, "apply").is_err());
        // fs.file-max 已经很大时不再设置，避免调低
        let (dir, ctx) = fake_root("tcp-filemax", &[("/proc/sys/fs/file-max", "9223372036854775807\n")]);
        assert!(!text(&tcp(&ctx, "apply").unwrap()).contains("fs.file-max"));
        let (dir2, ctx) = fake_root("tcp-filemax2", &[("/proc/sys/fs/file-max", "65536\n")]);
        assert!(text(&tcp(&ctx, "apply").unwrap()).contains("fs.file-max = 1048576"));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn bbr_requires_new_kernel() {
        let (dir, mut ctx) = fake_root(
            "bbr",
            &[
                ("/proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n"),
                ("/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n"),
                (
                    "/proc/net/route",
                    "Iface\tDestination\tGateway\tFlags\nens3\t00000000\t0101A8C0\t0003\n",
                ),
            ],
        );
        ctx.cmds.insert("tc".into());
        let t = text(&bbr(&ctx, "enable").unwrap());
        assert!(t.contains("net.ipv4.tcp_congestion_control = bbr"));
        assert!(t.contains("modprobe tcp_bbr"));
        assert!(t.contains("tc qdisc replace dev ens3 root fq"));
        assert!(t.contains("sysctl -e -p /etc/sysctl.d/99-yuju-bbr.conf"));
        // 可选队列算法
        let t = text(&bbr(&ctx, "cake").unwrap());
        assert!(t.contains("net.core.default_qdisc = cake") && t.contains("modprobe sch_cake"));
        assert!(t.contains("tc qdisc replace dev ens3 root cake"));
        assert!(text(&bbr(&ctx, "fq_codel").unwrap()).contains("default_qdisc = fq_codel"));
        assert!(text(&bbr(&ctx, "disable").unwrap()).contains("root fq_codel"));
        assert!(bbr(&ctx, "nope").is_err());
        ctx.kernel = "4.14.0".into();
        assert!(bbr(&ctx, "cake").unwrap_err().contains("4.19"));
        ctx.kernel = "3.10.0".into();
        assert!(bbr(&ctx, "enable").unwrap_err().contains("4.9"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn timezone_auto_and_validation() {
        let (dir, mut ctx) = fake_root("tz", &[("/usr/share/zoneinfo/Asia/Tokyo", "")]);
        assert!(timezone(&ctx, "auto").is_err());
        ctx.public = Some(crate::net::PublicInfo {
            timezone: Some("Asia/Tokyo".into()),
            ..Default::default()
        });
        let t = text(&timezone(&ctx, "auto").unwrap());
        assert!(t.contains("timedatectl set-timezone Asia/Tokyo"));
        assert!(timezone(&ctx, "Mars/Base").unwrap_err().contains("没有时区"));
        assert!(timezone(&ctx, "../x").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn swap_sizes_and_fstab() {
        const G: u64 = 1 << 30;
        assert_eq!(auto_swap_size(G), 2 * G);
        assert_eq!(auto_swap_size(4 * G), 4 * G);
        assert_eq!(auto_swap_size(16 * G), 8 * G);
        assert_eq!(auto_swap_size(128 * G), 16 * G);
        let fstab = "UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n";
        assert_eq!(fstab_with_swap(fstab, false), "UUID=x / ext4 defaults 0 1\n");
        assert_eq!(fstab_with_swap(fstab, true), fstab);
        assert_eq!(
            parse_swaps("Filename Type Size Used Priority\n/swapfile file 1048572 0 -2\n"),
            vec![("/swapfile".to_string(), 1048572 * 1024)]
        );
    }

    #[test]
    fn swap_plan_replaces_existing_file() {
        let (dir, mut ctx) = fake_root(
            "swap",
            &[
                (
                    "/proc/swaps",
                    "Filename Type Size Used Priority\n/swapfile file 524284 0 -2\n",
                ),
                ("/swapfile", ""),
                ("/etc/fstab", "UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"),
            ],
        );
        let t = text(&swap(&ctx, "1G").unwrap());
        let order = [
            "swapoff /swapfile",
            "rm -f /swapfile",
            "fallocate -l 1024M",
            "mkswap",
            "swapon",
        ];
        let mut last = 0;
        for o in order {
            let i = t.find(o).unwrap_or_else(|| panic!("{o} missing:\n{t}"));
            assert!(i >= last, "{o} out of order");
            last = i;
        }
        // fstab 已有条目时不重写
        assert!(!t.contains("cat > /etc/fstab"));
        let t = text(&swap(&ctx, "0").unwrap());
        assert!(t.contains("cat > /etc/fstab") && !t.contains("mkswap"));
        ctx.root_fs = ("btrfs".into(), 50 << 30);
        assert!(text(&swap(&ctx, "2G").unwrap()).contains("chattr +C /swapfile"));
        ctx.root_fs.1 = 1 << 30;
        assert!(swap(&ctx, "4G").unwrap_err().contains("可用"));
        assert!(swap(&ctx, "lots").is_err());
        ctx.container = Some("openvz".into());
        assert!(swap(&ctx, "1G").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ssh_port_plan() {
        let (dir, mut ctx) = fake_root(
            "sshport",
            &[
                (
                    "/etc/ssh/sshd_config",
                    "Include /etc/ssh/sshd_config.d/*.conf\n#Port 22\n",
                ),
                ("/etc/ssh/sshd_config.d/10-port.conf", "Port 2200\n"),
                ("/lib/systemd/system/ssh.service", ""),
                ("/etc/ufw/ufw.conf", "ENABLED=yes\n"),
            ],
        );
        ctx.cmds.insert("ufw".into());
        let plan = ssh_port(&ctx, "40022").unwrap();
        assert_eq!(plan.risk, Risk::Danger);
        let t = text(&plan);
        assert!(t.contains("ufw allow 40022/tcp"));
        assert!(t.contains("  Port 40022"));
        assert!(t.contains("#Port 2200"), "drop-in Port must be disabled:\n{t}");
        assert!(t.contains("sshd -t"));
        assert!(t.contains("失败时: cp -p /etc/ssh/sshd_config.yuju-bak /etc/ssh/sshd_config"));
        assert!(t.contains("systemctl restart ssh"));
        ctx.active_units.insert("ssh.socket".into());
        assert!(text(&ssh_port(&ctx, "40022").unwrap()).contains("systemctl restart ssh.socket"));
        // 随机端口落在高位且避开已占用端口
        let p = random_port(&[]);
        assert!((20000..61000).contains(&p));
        ctx.listening = vec![22, 8080];
        assert!(ssh_port(&ctx, "8080").unwrap_err().contains("占用"));
        assert!(ssh_port(&ctx, "70000").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fail2ban_adapts_to_environment() {
        // 即使存在 /var/log/auth.log（可能早已停止写入），systemd 系统也读取 journal
        let (dir, mut ctx) = fake_root(
            "f2b",
            &[("/etc/ssh/sshd_config", "Port 2222\n"), ("/var/log/auth.log", "")],
        );
        ctx.ssh_client = Some("203.0.113.9".parse().unwrap());
        let t = text(&fail2ban(&ctx, "enable").unwrap());
        assert!(t.contains("apt-get install -y fail2ban python3-systemd nftables"));
        assert!(t.contains("backend = systemd"));
        assert!(t.contains("banaction = nftables-multiport"));
        assert!(t.contains("port = 2222"));
        assert!(t.contains("ignoreip = 127.0.0.1/8 ::1 203.0.113.9"));
        ctx.cmds.insert("iptables".into());
        assert!(!text(&fail2ban(&ctx, "enable").unwrap()).contains("banaction"));
        assert!(fail2ban(&ctx, "status").is_err());
        // 启动后等待服务就绪再查询，超时时输出服务日志
        assert!(
            t.contains("fail2ban-client ping") && t.contains("journalctl -u fail2ban"),
            "{t}"
        );
        assert!(t.contains("监控端口 2222"));
        assert!(!t.contains("sleep 2; fail2ban-client"));
        ctx.systemd = false;
        assert!(text(&fail2ban(&ctx, "enable").unwrap()).contains("backend = auto"));
        let _ = std::fs::remove_dir_all(dir);
    }

    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop";

    #[test]
    fn pubkey_validation() {
        let k = parse_pubkey(ED25519).unwrap();
        assert_eq!(k.kind, "ssh-ed25519");
        assert_eq!(k.comment, "me@laptop");
        assert!(parse_pubkey("ssh-ed25519 AAAAB3NzaC1yc2E").is_err(), "type mismatch");
        assert!(parse_pubkey("ssh-dss AAAA").is_err());
        assert!(
            parse_pubkey("-----BEGIN OPENSSH PRIVATE KEY-----")
                .unwrap_err()
                .contains("私钥")
        );
        assert!(parse_pubkey("ssh-ed25519 !!!").is_err());
    }

    #[test]
    fn ssh_key_and_password_plans() {
        let (dir, ctx) = fake_root("keys", &[("/etc/ssh/sshd_config", "PermitRootLogin yes\n")]);
        // 尚无公钥时拒绝关闭密码登录
        assert!(ssh_password(&ctx, "off").unwrap_err().contains("公钥"));
        let t = text(&ssh_key(&ctx, ED25519).unwrap());
        assert!(t.contains("/root/.ssh/authorized_keys"));
        assert!(t.contains(ED25519));
        // 写入后再次添加相同公钥会被拒绝
        std::fs::create_dir_all(dir.join("root/.ssh")).unwrap();
        std::fs::write(dir.join("root/.ssh/authorized_keys"), format!("{ED25519}\n")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            for (p, m) in [("root/.ssh", 0o700), ("root/.ssh/authorized_keys", 0o600)] {
                std::fs::set_permissions(dir.join(p), std::fs::Permissions::from_mode(m)).unwrap();
            }
        }
        assert!(ssh_key(&ctx, ED25519).unwrap_err().contains("已在"));
        let plan = ssh_password(&ctx, "off").unwrap();
        let t = text(&plan);
        assert!(t.contains("PasswordAuthentication no"));
        assert!(t.contains("KbdInteractiveAuthentication no"));
        assert!(t.contains("PermitRootLogin prohibit-password"));
        assert_eq!(plan.risk, Risk::Danger);
        assert!(!t.contains("chmod go-w"), "权限正常时不改");
        // 其他用户可写：sshd 会拒绝密钥登录，先去掉写权限
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("root/.ssh"), std::fs::Permissions::from_mode(0o777)).unwrap();
        let t = text(&ssh_password(&ctx, "off").unwrap());
        assert!(t.contains("chmod go-w /root/.ssh /root/.ssh/authorized_keys"), "{t}");
        std::fs::set_permissions(dir.join("root/.ssh"), std::fs::Permissions::from_mode(0o700)).unwrap();
        // 公钥文件改到别处：无法确认，跳过
        std::fs::write(dir.join("etc/ssh/sshd_config"), "AuthorizedKeysFile /etc/ssh/keys/%u\n").unwrap();
        assert!(ssh_password(&ctx, "off").unwrap_err().contains("AuthorizedKeysFile"));
        std::fs::write(
            dir.join("etc/ssh/sshd_config"),
            "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n",
        )
        .unwrap();
        assert!(ssh_password(&ctx, "off").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ssh_key_generate_plan() {
        let (dir, mut ctx) = fake_root("keygen", &[("/etc/ssh/sshd_config", "Port 2222\n")]);
        // 没有 ssh-keygen 时先安装客户端
        let plan = ssh_key(&ctx, "generate").unwrap();
        // 在模拟终端中执行：私钥被截留，全部步骤结束后在终端显示（说明在前、私钥在最后）
        assert!(!plan.foreground);
        let reveal = plan.reveal.as_ref().expect("reveal");
        let keygen = plan.commands().last().unwrap();
        assert_eq!(keygen.format, OutputFormat::PrivateKey(reveal.slot));
        assert!(reveal.lines.iter().any(|l| l.contains("-p 2222")), "{:?}", reveal.lines);
        let t = text(&plan);
        assert!(t.contains("apt-get install -y openssh-client"));
        assert!(t.contains("ssh-keygen -q -t ecdsa -b 384"));
        assert!(t.contains("pubkeyacceptedalgorithms"), "生成前检查 sshd 是否接受 P-384");
        assert!(t.contains("trap"), "临时目录在退出时删除");
        assert!(t.contains("/root/.ssh/authorized_keys"));
        // 私钥是脚本的最后输出，之后没有别的内容
        assert!(t.contains("cat \"$tmp/key\"\n'"), "{t}");
        ctx.cmds.insert("ssh-keygen".into());
        assert!(!text(&ssh_key(&ctx, "generate").unwrap()).contains("openssh-client"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// sshd 生效的公钥算法里没有 ecdsa-sha2-nistp384 时，生成前就停止（不写入公钥），
    /// 避免一键优化随后关闭密码登录后无法登录；接受时照常生成（本机没有 ssh-keygen 时跳过）。
    #[test]
    fn ssh_keygen_stops_when_sshd_rejects_p384() {
        use std::os::unix::fs::PermissionsExt;
        if crate::exec::which("ssh-keygen").is_none() {
            return;
        }
        let (dir, mut ctx) = fake_root("keygen-p384", &[("/etc/ssh/sshd_config", "Port 22\n")]);
        ctx.cmds.insert("ssh-keygen".into());
        let home = dir.join("home");
        ctx.user = crate::ops::User {
            name: "tester".into(),
            home: home.to_string_lossy().into_owned(),
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let plan = ssh_keygen(&ctx, None).unwrap();
        let script = plan.commands().last().unwrap().args[1].clone();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let run = |algs: &str| {
            // 假的 sshd：sshd -T 只输出公钥算法
            let fake = bin.join("sshd");
            std::fs::write(
                &fake,
                format!("#!/bin/sh\nprintf 'port 22\\npubkeyacceptedalgorithms {algs}\\n'\n"),
            )
            .unwrap();
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .env("PATH", path)
                .output()
                .unwrap()
        };
        let auth = home.join(".ssh/authorized_keys");
        let out = run("ssh-ed25519,rsa-sha2-512");
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("不接受 ECDSA P-384"));
        assert!(!auth.exists(), "没有写入公钥");
        let out = run("ssh-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            std::fs::read_to_string(&auth)
                .unwrap()
                .starts_with("ecdsa-sha2-nistp384 ")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 真实运行生成密钥的脚本（本机没有 ssh-keygen 时跳过）：公钥写入目标用户的
    /// authorized_keys，执行输出中没有私钥，暂存的私钥完整可用（能推导出同一个公钥）。
    #[test]
    fn ssh_keygen_holds_back_a_working_private_key() {
        use crate::exec::{JobManager, JobStatus, Privilege};
        use std::os::unix::fs::OpenOptionsExt;
        if crate::exec::which("ssh-keygen").is_none() {
            return;
        }
        let (dir, mut ctx) = fake_root("keygen-run", &[("/etc/ssh/sshd_config", "Port 2222\n")]);
        ctx.cmds.insert("ssh-keygen".into());
        let home = dir.join("home");
        ctx.user = crate::ops::User {
            name: "tester".into(),
            home: home.to_string_lossy().into_owned(),
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let plan = ssh_keygen(&ctx, None).unwrap();
        let reveal = plan.reveal.clone().expect("reveal");
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps("keygen", "sys.ssh_key", plan.steps);
        let job = jm.wait(id, std::time::Duration::from_secs(30)).expect("job");
        assert_eq!(job.status, JobStatus::Succeeded, "{:?}", job.lines);
        let output: Vec<&String> = job.lines.iter().filter(|l| !l.starts_with("$ ")).collect();
        assert!(!output.iter().any(|l| l.contains("PRIVATE KEY")), "{output:?}");
        assert!(output.iter().any(|l| l.contains("SHA256:")), "{output:?}");
        let auth = std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap();
        assert!(
            auth.starts_with("ecdsa-sha2-nistp384 ") && auth.contains("yuju@"),
            "{auth}"
        );
        let key = crate::exec::take_secret(reveal.slot).expect("private key held back");
        assert!(key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"), "{key}");
        assert!(key.ends_with("\n-----END OPENSSH PRIVATE KEY-----"), "{key}");
        // 按说明保存（END 行后有换行、权限 600）后，ssh-keygen 能读取并推导出写入的公钥
        let file = dir.join("saved_key");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{key}\n").as_bytes()))
            .unwrap();
        let derived = std::process::Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(&file)
            .output()
            .unwrap();
        assert!(derived.status.success(), "{}", String::from_utf8_lossy(&derived.stderr));
        let derived = String::from_utf8_lossy(&derived.stdout);
        let body = derived.split_whitespace().nth(1).expect("public key body");
        assert!(auth.contains(body), "{auth}\n{derived}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_update_and_journald() {
        let (dir, mut ctx) = fake_root(
            "auto",
            &[(
                "/etc/systemd/journald.conf",
                "[Journal]\n#SystemMaxUse=\nSystemMaxUse=1G\n",
            )],
        );
        let t = text(&auto_update(&ctx, "on").unwrap());
        assert!(t.contains("unattended-upgrades"));
        assert!(t.contains("APT::Periodic::Unattended-Upgrade \"1\";"));
        ctx.cmds.insert("journalctl".into());
        assert!(journald_settings(&ctx).contains(&("SystemMaxUse", Some("1G".into()))));
        let show = journald(&ctx, "show").unwrap();
        assert!(matches!(&show.steps[..], [crate::exec::Step::Report(t, _)] if t.contains("概况")));
        assert!(text(&journald(&ctx, "limit").unwrap()).contains("SystemMaxUse=500M"));
        ctx.os_id = "alpine".into();
        assert!(auto_update(&ctx, "on").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
