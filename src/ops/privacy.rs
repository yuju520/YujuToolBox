//! AI 相关：统一时区语言与时钟、关闭系统 IPv6、锁定公共 DNS、关闭遥测与广播服务。
//!
//! 这些设置影响的是服务器上运行的程序所看到的环境（时区、语言、DNS、出口协议），
//! 与浏览器端的指纹无关。

use super::report::{self, fail, info, ok, warn};
use super::sshd::{self, Edit};
use super::system::{resolve_timezone, set_timezone_steps};
use super::{Category, Ctx, Family, Input, Item, Plan, Risk, backup, conf_value, restore, sysctl_file};
use crate::exec::CommandSpec;
use std::sync::{Arc, Mutex};

pub const IPV6_CONF: &str = "/etc/sysctl.d/99-disable-ipv6.conf";
pub const RESOLVED_DROPIN: &str = "/etc/systemd/resolved.conf.d/dns_servers.conf";
pub const PING_CONF: &str = "/etc/sysctl.d/99-ignore-ping.conf";
const LOCALE: &str = "en_US.UTF-8";

pub fn items() -> Vec<Item> {
    vec![
        Item {
            id: "ai.locale",
            title: "对齐时区语言与时钟",
            category: Category::Ai,
            summary: "时区对齐出口 IP 所在地，开启 NTP 网络授时，硬件时钟（RTC）使用 UTC；生成并锁定英文区域 en_US.UTF-8，sshd 不再接受客户端传来的语言环境变量。",
            input: Input::None,
            status: |c| Some(system_lang(c).unwrap_or_else(|| "未设置".into())),
            plan: locale,
        },
        Item {
            id: "ai.ipv6",
            title: "关闭系统 IPv6",
            category: Category::Ai,
            summary: "通过 sysctl 关闭全部网卡的 IPv6，避免双栈出口不一致。当前 SSH 连接走 IPv6 或没有 IPv4 网络时会拒绝执行。",
            input: Input::Choice {
                prompt: "系统 IPv6",
                options: &[("off", "关闭 IPv6"), ("on", "恢复 IPv6")],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(
                    if c.sysctl("net.ipv6.conf.all.disable_ipv6") == "1" {
                        "已关闭"
                    } else {
                        "开启"
                    }
                    .into(),
                )
            },
            plan: ipv6,
        },
        Item {
            id: "ai.dns",
            title: "锁定海外公共 DNS",
            category: Category::Ai,
            summary: "用 Cloudflare 与 Google 公共 DNS 覆盖机房 DHCP 下发的 DNS，systemd-resolved 下优先使用 DNS over TLS。",
            input: Input::Choice {
                prompt: "DNS",
                options: &[("lock", "锁定为 1.1.1.1 / 8.8.8.8"), ("restore", "恢复为系统默认")],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(
                    if c.exists(RESOLVED_DROPIN) || c.read("/etc/resolv.conf").contains("# yuju") {
                        "已锁定".into()
                    } else {
                        c.read("/etc/resolv.conf")
                            .lines()
                            .find_map(|l| l.strip_prefix("nameserver "))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|| "-".into())
                    },
                )
            },
            plan: dns,
        },
        Item {
            id: "ai.quiet",
            title: "关闭遥测与广播",
            category: Category::Ai,
            summary: "停用崩溃上报（apport/whoopsie）、动态 MOTD 新闻与局域网广播发现（avahi/cups-browsed/ModemManager），只处理已安装的服务。",
            input: Input::None,
            status: |c| {
                let on = NOISY_UNITS.iter().filter(|u| c.active_units.contains(**u)).count();
                Some(if on == 0 {
                    "未运行".into()
                } else {
                    format!("{on} 个服务运行中")
                })
            },
            plan: quiet,
        },
        Item {
            id: "ai.ping",
            title: "屏蔽 Ping",
            category: Category::Ai,
            summary: "忽略 ICMP Ping（IPv4 与 IPv6），减少被扫描发现；基于 Ping 的监控会显示离线，TCP 端口不受影响。",
            input: Input::Choice {
                prompt: "Ping",
                options: &[("block", "屏蔽 Ping"), ("restore", "恢复 Ping 响应")],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(
                    if c.sysctl("net.ipv4.icmp_echo_ignore_all") == "1" {
                        "已屏蔽 Ping"
                    } else {
                        "响应 Ping"
                    }
                    .into(),
                )
            },
            plan: ping,
        },
        Item {
            id: "ai.fix",
            title: "AI 环境处理",
            category: Category::Ai,
            summary: "按 AI 检测页勾选的项目依次处理：环境设置（时区语言与时钟、IPv6、DNS、遥测与广播、Ping）以及 AI 命令行工具的安装与更新。",
            input: Input::None,
            status: super::no_status,
            plan: fix,
        },
        Item {
            id: "ai.all",
            title: "一键执行全部环境设置",
            category: Category::Ai,
            summary: "依次执行上面五项环境设置：对齐时区语言与时钟、关闭系统 IPv6、锁定公共 DNS、关闭遥测与广播、屏蔽 Ping（不包括 AI 管理）。不满足条件的项会跳过并说明原因。",
            input: Input::None,
            status: super::no_status,
            plan: all,
        },
    ]
}

// ─── 环境检测（AI 控制台「环境检测」页） ─────────────────────────

/// 一项环境检测：`ok` 为 Some(true) 正常、Some(false) 建议处理、None 仅供参考；
/// `fix` 为处理它的功能 id。
#[derive(Debug, Clone, PartialEq)]
pub struct EnvCheck {
    pub label: &'static str,
    pub value: String,
    pub ok: Option<bool>,
    pub fix: &'static str,
    pub hint: &'static str,
}

/// 时区、时钟、语言、DNS、IPv6、遥测、广播与 Ping 的当前情况（只读）。
pub fn env_checks(ctx: &Ctx) -> Vec<EnvCheck> {
    let mut v = Vec::new();
    let tz = super::system::current_timezone(ctx);
    let tz_name = tz.split(" (").next().unwrap_or(&tz).to_string();
    let public_tz = ctx.public.as_ref().and_then(|p| p.timezone.clone());
    let country = ctx.public.as_ref().and_then(|p| p.country.clone()).unwrap_or_default();
    v.push(match &public_tz {
        Some(p) if *p == tz_name => EnvCheck {
            label: "时区",
            value: format!("{tz}，与出口 IP 所在地（{country}）一致"),
            ok: Some(true),
            fix: "ai.locale",
            hint: "",
        },
        Some(p) => EnvCheck {
            label: "时区",
            value: format!("{tz}，出口 IP 位于 {country}（{p}）"),
            ok: Some(false),
            fix: "ai.locale",
            hint: "时区与出口 IP 所在地不一致，建议对齐",
        },
        None => EnvCheck {
            label: "时区",
            value: format!("{tz}（出口 IP 所在地未知）"),
            ok: None,
            fix: "ai.locale",
            hint: "需要联网查询出口 IP 后才能比较",
        },
    });
    // 时钟同步与硬件时钟（只在真实系统上查询）
    let td = if ctx.root == std::path::Path::new("/") && ctx.has("timedatectl") {
        report::cmd("timedatectl", &["show", "-p", "NTPSynchronized", "-p", "LocalRTC"]).unwrap_or_default()
    } else {
        String::new()
    };
    let td_val = |k: &str| {
        td.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|s| s.trim().to_string())
    };
    if let Some(sync) = td_val("NTPSynchronized") {
        let ok = sync == "yes";
        v.push(EnvCheck {
            label: "时钟同步",
            value: if ok {
                "已与网络时间同步（NTP）".into()
            } else {
                "未同步".into()
            },
            ok: Some(ok),
            fix: "ai.locale",
            hint: if ok { "" } else { "建议开启 NTP 网络授时" },
        });
    }
    if let Some(rtc) = td_val("LocalRTC") {
        let ok = rtc == "no";
        v.push(EnvCheck {
            label: "硬件时钟",
            value: if ok { "UTC".into() } else { "本地时间".into() },
            ok: Some(ok),
            fix: "ai.locale",
            hint: if ok { "" } else { "建议硬件时钟使用 UTC" },
        });
    }
    let lang = system_lang(ctx).unwrap_or_else(|| "未设置".into());
    let lang_ok = lang == LOCALE;
    v.push(EnvCheck {
        label: "语言",
        value: lang.clone(),
        ok: Some(lang_ok),
        fix: "ai.locale",
        hint: if lang_ok { "" } else { "建议使用 en_US.UTF-8" },
    });
    let resolv = ctx.read("/etc/resolv.conf");
    let servers: Vec<&str> = resolv
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver "))
        .map(str::trim)
        .collect();
    let locked = ctx.exists(RESOLVED_DROPIN) || resolv.contains("# yuju");
    let mut dns = if servers.is_empty() {
        "-".to_string()
    } else {
        servers.join("、")
    };
    if servers == ["127.0.0.53"] {
        dns.push_str("（systemd-resolved）");
    }
    v.push(EnvCheck {
        label: "DNS",
        value: if locked {
            format!("{dns}，已锁定公共 DNS")
        } else {
            dns
        },
        ok: if locked { Some(true) } else { None },
        fix: "ai.dns",
        hint: if locked {
            ""
        } else {
            "使用机房下发的 DNS，可锁定为 1.1.1.1 / 8.8.8.8"
        },
    });
    let v6_off = ctx.sysctl("net.ipv6.conf.all.disable_ipv6") == "1";
    v.push(EnvCheck {
        label: "IPv6",
        value: if v6_off { "已关闭".into() } else { "开启".into() },
        ok: None,
        fix: "ai.ipv6",
        hint: "双栈出口不一致时可以关闭 IPv6",
    });
    let running = |units: &[&str]| -> Vec<String> {
        units
            .iter()
            .filter(|u| ctx.active_units.contains(**u))
            .map(|u| u.trim_end_matches(".service").to_string())
            .collect()
    };
    let tele = running(&["apport.service", "whoopsie.service"]);
    v.push(EnvCheck {
        label: "遥测",
        value: if tele.is_empty() {
            "未运行崩溃上报服务".into()
        } else {
            format!("运行中：{}", tele.join("、"))
        },
        ok: Some(tele.is_empty()),
        fix: "ai.quiet",
        hint: if tele.is_empty() { "" } else { "建议停用" },
    });
    let bcast = running(&["avahi-daemon.service", "cups-browsed.service", "ModemManager.service"]);
    v.push(EnvCheck {
        label: "广播",
        value: if bcast.is_empty() {
            "未运行局域网广播服务".into()
        } else {
            format!("运行中：{}", bcast.join("、"))
        },
        ok: Some(bcast.is_empty()),
        fix: "ai.quiet",
        hint: if bcast.is_empty() { "" } else { "建议停用" },
    });
    let ping_off = ctx.sysctl("net.ipv4.icmp_echo_ignore_all") == "1";
    v.push(EnvCheck {
        label: "Ping",
        value: if ping_off {
            "已屏蔽".into()
        } else {
            "响应 Ping".into()
        },
        ok: if ping_off { Some(true) } else { None },
        fix: "ai.ping",
        hint: if ping_off {
            ""
        } else {
            "可以屏蔽 Ping，减少被扫描"
        },
    });
    v
}

// ─── 时区、语言、时钟 ───────────────────────────────────────────

fn system_lang(ctx: &Ctx) -> Option<String> {
    let text = ctx.read("/etc/default/locale") + &ctx.read("/etc/locale.conf");
    conf_value(&text, "LC_ALL").or_else(|| conf_value(&text, "LANG"))
}

/// 在 /etc/locale.gen 中启用 en_US.UTF-8（取消注释，没有则追加）。
pub fn enable_locale_gen(text: &str) -> String {
    let target = format!("{LOCALE} UTF-8");
    let mut found = false;
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let bare = l.trim_start_matches('#').trim();
            if bare == target {
                found = true;
                target.clone()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(target);
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

pub(super) const NTP_UNITS: &[&str] = &[
    "systemd-timesyncd.service",
    "chrony.service",
    "chronyd.service",
    "ntp.service",
    "ntpsec.service",
];

fn locale(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let family = ctx.family();
    if !matches!(family, Family::Debian | Family::Rhel | Family::Arch) {
        return Err("目前支持 Debian/Ubuntu、RHEL 系与 Arch".into());
    }
    let mut p = Plan::new(Risk::Change);
    // 时区对齐出口 IP
    let before = Arc::new(Mutex::new(String::new()));
    let b = before.clone();
    p.snapshot(move || *b.lock().expect("lock") = report::timezone());
    let tz = match resolve_timezone(ctx, "auto") {
        Ok(tz) => {
            p.say(format!("时区对齐出口 IP：{tz}"));
            p.runs(set_timezone_steps(ctx, &tz));
            Some(tz)
        }
        Err(e) => {
            p.say(format!("跳过时区：{e}"));
            None
        }
    };
    let ntp = ctx.systemd && ctx.has("timedatectl") && ctx.container.is_none();
    // NTP 与 RTC
    if ctx.systemd && ctx.has("timedatectl") {
        if ctx.container.is_some() {
            p.say("容器内的时间由宿主机管理，跳过 NTP 与 RTC 设置");
        } else {
            if !NTP_UNITS.iter().any(|u| ctx.unit_exists(u)) {
                let pkg = if family == Family::Rhel {
                    "chrony"
                } else {
                    "systemd-timesyncd"
                };
                p.runs(pm.install(&[pkg]));
            }
            p.run(CommandSpec::new("timedatectl", ["set-ntp", "true"]).root());
            // 部分虚拟机没有可写的 RTC，失败不影响其他设置
            p.run(
                CommandSpec::new("timedatectl", ["set-local-rtc", "0"])
                    .root()
                    .allow_fail(),
            );
        }
    } else {
        p.say("未使用 systemd，跳过 NTP 与 RTC 设置");
    }
    // 区域
    match family {
        Family::Debian => {
            p.runs(pm.install(&["locales"]));
            if ctx.os_id == "ubuntu" {
                p.run(CommandSpec::new("locale-gen", [LOCALE]).root());
            } else {
                let old = ctx.read("/etc/locale.gen");
                let locale_gen = enable_locale_gen(&old);
                if locale_gen != old {
                    p.run(CommandSpec::edit_file("/etc/locale.gen", &old, locale_gen));
                }
                p.run(CommandSpec::new("locale-gen", Vec::<String>::new()).root());
            }
            p.run(
                CommandSpec::new(
                    "update-locale",
                    [
                        format!("LANG={LOCALE}"),
                        format!("LC_ALL={LOCALE}"),
                        "LANGUAGE=en_US:en".to_string(),
                    ],
                )
                .root(),
            );
        }
        Family::Rhel => {
            p.runs(pm.install(&["glibc-langpack-en"]));
            p.run(CommandSpec::new("localectl", ["set-locale", &format!("LANG={LOCALE}")]).root());
            p.note("RHEL 系的 localectl 不支持 LC_ALL，已设置 LANG（其余区域类别默认跟随 LANG）");
        }
        _ => {
            let old = ctx.read("/etc/locale.gen");
            let locale_gen = enable_locale_gen(&old);
            if locale_gen != old {
                p.run(CommandSpec::edit_file("/etc/locale.gen", &old, locale_gen));
            }
            p.run(CommandSpec::new("locale-gen", Vec::<String>::new()).root());
            p.run(CommandSpec::new("localectl", ["set-locale", &format!("LANG={LOCALE}")]).root());
        }
    }
    // sshd 不再接受客户端传入的 LANG / LC_*
    if ctx.has("sshd") && ctx.exists(sshd::MAIN) {
        sshd::change(ctx, &mut p, &[Edit::Comment("AcceptEnv")], true)?;
    }
    p.note("语言设置在重新登录后生效；已运行的服务需重启后才会使用新的区域");
    p.report(move |out| {
        match &tz {
            Some(tz) => super::system::timezone_report(out, &before.lock().expect("lock"), tz),
            None => warn(out, "时区未修改：没有获取到出口 IP 所在的时区"),
        }
        if ntp {
            let synced = report::cmd("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]);
            match synced.as_deref() {
                Some("yes") => ok(out, "已开启 NTP 自动校时，时钟已同步"),
                _ => ok(out, "已开启 NTP 自动校时（首次同步可能需要几分钟）"),
            }
        }
        ok(out, format!("系统语言已设为 {LOCALE}，重新登录后生效"));
        info(out, "sshd 不再接受客户端传入的语言变量，登录后的语言由服务器决定");
        Ok(())
    });
    Ok(p)
}

// ─── IPv6 ──────────────────────────────────────────────────────

fn ipv6(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    ctx.require_host("关闭系统 IPv6")?;
    let mut p = Plan::new(Risk::Change);
    if input == "on" {
        p.run(CommandSpec::new("rm", ["-f", IPV6_CONF]).root());
        p.run(
            CommandSpec::new(
                "sysctl",
                [
                    "-w",
                    "net.ipv6.conf.all.disable_ipv6=0",
                    "net.ipv6.conf.default.disable_ipv6=0",
                    "net.ipv6.conf.lo.disable_ipv6=0",
                ],
            )
            .root(),
        );
        p.note("网卡的 IPv6 地址可能需要重启网络服务或重启系统后才会重新获取");
        p.report(|out| {
            if report::sysctl("net.ipv6.conf.all.disable_ipv6") == "0" {
                ok(out, "已恢复系统 IPv6");
                report::reboot(out, "网卡的 IPv6 地址需要重启后才会重新获取");
            } else {
                fail(out, "IPv6 仍处于关闭状态");
            }
            Ok(())
        });
        return Ok(p);
    }
    if let Some(ip) = ctx.ssh_client
        && ip.is_ipv6()
        && !matches!(ip, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
    {
        return Err(format!("当前 SSH 连接来自 IPv6 地址 {ip}，关闭 IPv6 会立即断开连接"));
    }
    if crate::net::parse_default_route_v4(&ctx.read("/proc/net/route")).is_none() {
        return Err("没有 IPv4 默认路由（纯 IPv6 机器），关闭 IPv6 后将无法联网".into());
    }
    sysctl_file(
        &mut p,
        IPV6_CONF,
        "net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\nnet.ipv6.conf.lo.disable_ipv6 = 1\n"
            .into(),
    );
    if super::docker::load(ctx)
        .ok()
        .and_then(|m| m.get("ipv6").and_then(serde_json::Value::as_bool))
        == Some(true)
    {
        p.note("Docker 已开启 IPv6，系统关闭 IPv6 后需先在「Docker IPv6」中选择关闭，否则 Docker 可能无法启动");
    }
    p.note("只监听 IPv6 地址（如 ::1）的服务将无法访问；如需恢复，选择「恢复 IPv6」");
    p.report(|out| {
        if report::sysctl("net.ipv6.conf.all.disable_ipv6") == "1" {
            ok(out, "已关闭系统 IPv6，程序只会通过 IPv4 访问网络");
            info(
                out,
                format!("配置文件 {IPV6_CONF}，重启后保持；需要时选择「恢复 IPv6」"),
            );
        } else {
            fail(out, "IPv6 仍处于开启状态");
        }
        Ok(())
    });
    Ok(p)
}

// ─── DNS ───────────────────────────────────────────────────────

pub fn resolved_conf() -> String {
    "# yuju: 固定公共 DNS，覆盖 DHCP 下发的 DNS
[Resolve]
DNS=1.1.1.1 8.8.8.8
FallbackDNS=1.0.0.1 8.8.4.4
DNSOverTLS=opportunistic
# 所有域名都优先发往上面的全局 DNS
Domains=~.
"
    .into()
}

const DHCLIENT: &str = "/etc/dhcp/dhclient.conf";
const DHCLIENT_MARK: &str = "# yuju: 不使用 DHCP 下发的 DNS";

/// 去掉 yuju 追加到 dhclient.conf 的固定 DNS：标记行、紧随其后的 supersede 行，
/// 以及追加时多出的空行。没有标记时原样返回。
pub fn strip_dhclient_dns(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let Some(i) = lines.iter().position(|l| l.trim() == DHCLIENT_MARK) else {
        return text.to_string();
    };
    let mut end = i + 1;
    if lines
        .get(end)
        .is_some_and(|l| l.trim_start().starts_with("supersede domain-name-servers"))
    {
        end += 1;
    }
    let start = if i > 0 && lines[i - 1].trim().is_empty() {
        i - 1
    } else {
        i
    };
    let mut out = lines[..start].to_vec();
    out.extend(&lines[end..]);
    let mut s = out.join("\n");
    if text.ends_with('\n') && !s.is_empty() {
        s.push('\n');
    }
    s
}

fn resolved_in_use(ctx: &Ctx) -> bool {
    ctx.active("systemd-resolved") || ctx.exists("/run/systemd/resolve/stub-resolv.conf")
}

fn dns(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Change);
    let resolv_is_link = std::fs::symlink_metadata(ctx.path("/etc/resolv.conf"))
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if resolved_in_use(ctx) {
        if input == "restore" {
            p.run(CommandSpec::new("rm", ["-f", RESOLVED_DROPIN]).root());
        } else {
            p.run(CommandSpec::write_file(RESOLVED_DROPIN, resolved_conf()));
        }
        p.run(CommandSpec::new("systemctl", ["restart", "systemd-resolved"]).root());
        p.run(CommandSpec::new("resolvectl", ["dns"]).allow_fail());
        if input != "restore" && !resolv_is_link {
            p.note("/etc/resolv.conf 不是指向 systemd-resolved 的链接，部分程序可能仍读取其中的 DNS");
        }
        let restore = input == "restore";
        p.report(move |out| {
            dns_report(out, restore);
            if !restore && !resolv_is_link {
                warn(
                    out,
                    "/etc/resolv.conf 不是指向 systemd-resolved 的链接，部分程序可能仍读取其中的 DNS",
                );
            }
            Ok(())
        });
        return Ok(p);
    }
    if ctx.active("NetworkManager") {
        return Err(
            "DNS 由 NetworkManager 管理，请用 nmcli 设置：nmcli con mod <连接名> ipv4.dns \"1.1.1.1 8.8.8.8\" ipv4.ignore-auto-dns yes"
                .into(),
        );
    }
    if resolv_is_link {
        return Err("/etc/resolv.conf 是指向其他程序（如 resolvconf）的链接，为避免冲突不直接修改".into());
    }
    const RESOLV: &str = "/etc/resolv.conf";
    if input == "restore" {
        // 同时去掉写入 dhclient.conf 的固定 DNS，否则 DHCP 续租时又会写回公共 DNS
        let dh = ctx.read(DHCLIENT);
        let dh_new = strip_dhclient_dns(&dh);
        let has_backup = ctx.exists(&super::backup_path(RESOLV));
        if !has_backup && dh_new == dh {
            return Err("没有找到 yuju 的备份 /etc/resolv.conf.yuju-bak".into());
        }
        if has_backup {
            p.run(restore(RESOLV));
        }
        if dh_new != dh {
            p.run(CommandSpec::edit_file(DHCLIENT, &dh, dh_new));
        }
        p.report(|out| {
            dns_report(out, true);
            Ok(())
        });
        return Ok(p);
    }
    if ctx.exists(RESOLV) && !ctx.read(RESOLV).contains("# yuju") {
        p.run(backup(RESOLV));
    }
    // resolv.conf 最多使用 3 个 nameserver
    p.run(CommandSpec::write_file(
        RESOLV,
        "# yuju: 固定公共 DNS\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.0.0.1\noptions timeout:2 attempts:2\n",
    ));
    if ctx.exists(DHCLIENT) && !ctx.read(DHCLIENT).contains("supersede domain-name-servers") {
        p.run(CommandSpec::append_file(
            DHCLIENT,
            format!("\n{DHCLIENT_MARK}\nsupersede domain-name-servers 1.1.1.1, 8.8.8.8, 1.0.0.1;\n"),
        ));
    }
    p.note("系统未使用 systemd-resolved，直接写入 /etc/resolv.conf（不支持 DNS over TLS）");
    p.report(|out| {
        dns_report(out, false);
        Ok(())
    });
    Ok(p)
}

/// 汇总 DNS 设置，并实际解析一个域名确认可用。
fn dns_report(out: report::Out, restore: bool) {
    if restore {
        ok(out, "已恢复原来的 DNS 设置");
    } else {
        ok(
            out,
            "已锁定公共 DNS：1.1.1.1、8.8.8.8（备用 1.0.0.1、8.8.4.4），不再使用 DHCP 下发的 DNS",
        );
    }
    let servers: Vec<String> = report::read("/etc/resolv.conf")
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|s| s.trim().to_string())
        .collect();
    if !servers.is_empty() {
        info(out, format!("/etc/resolv.conf 中的 DNS：{}", servers.join("、")));
    }
    match report::cmd("getent", &["hosts", "example.com"]) {
        Some(_) => ok(out, "域名解析正常（example.com）"),
        None => fail(out, "域名解析失败，请检查网络或 DNS 设置"),
    }
}

// ─── 遥测、广播、Ping ───────────────────────────────────────────

const NOISY_UNITS: &[&str] = &[
    "apport.service",
    "whoopsie.service",
    "avahi-daemon.service",
    "avahi-daemon.socket",
    "cups-browsed.service",
    "ModemManager.service",
];

const MOTD_SCRIPTS: &[&str] = &["/etc/update-motd.d/10-help-text", "/etc/update-motd.d/50-motd-news"];

fn quiet(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Change);
    let units: Vec<&str> = NOISY_UNITS.iter().copied().filter(|u| ctx.unit_exists(u)).collect();
    if units.is_empty() {
        p.say("未安装 apport / whoopsie / avahi / cups-browsed / ModemManager，无需停用");
    } else if ctx.systemd {
        let mut args = vec!["disable", "--now"];
        args.extend(&units);
        p.run(CommandSpec::new("systemctl", args).root().allow_fail());
    }
    let motd = "/etc/default/motd-news";
    if ctx.exists(motd) {
        let text = ctx.read(motd);
        let new: String = text
            .lines()
            .map(|l| if l.trim() == "ENABLED=1" { "ENABLED=0" } else { l })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        if new != text {
            p.run(CommandSpec::edit_file(motd, &text, new));
        }
    }
    if ctx.systemd && ctx.unit_exists("motd-news.timer") {
        p.run(
            CommandSpec::new("systemctl", ["disable", "--now", "motd-news.timer"])
                .root()
                .allow_fail(),
        );
    }
    let scripts: Vec<&str> = MOTD_SCRIPTS.iter().copied().filter(|s| ctx.exists(s)).collect();
    if !scripts.is_empty() {
        let mut args = vec!["-x"];
        args.extend(&scripts);
        p.run(CommandSpec::new("chmod", args).root());
    }
    let stopped: Vec<String> = units.iter().map(|u| u.to_string()).collect();
    let motd_news = ctx.exists(motd) || ctx.unit_exists("motd-news.timer");
    p.report(move |out| {
        if stopped.is_empty() {
            ok(out, "没有需要停用的遥测与广播服务");
        } else {
            let still: Vec<&String> = stopped.iter().filter(|u| report::service_active(u)).collect();
            if still.is_empty() {
                ok(out, format!("已停用 {} 个服务：{}", stopped.len(), stopped.join("、")));
            } else {
                warn(
                    out,
                    format!(
                        "以下服务仍在运行：{}",
                        still.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("、")
                    ),
                );
            }
        }
        if motd_news {
            info(out, "Ubuntu 的登录广告（motd-news）已关闭");
        }
        Ok(())
    });
    Ok(p)
}

/// 屏蔽或恢复 ICMP Ping。
fn ping(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Change);
    let v6_ping = ctx.exists("/proc/sys/net/ipv6/icmp/echo_ignore_all");
    if input == "restore" {
        p.run(CommandSpec::new("rm", ["-f", PING_CONF]).root());
        let mut args = vec!["-w", "net.ipv4.icmp_echo_ignore_all=0"];
        if v6_ping {
            args.push("net.ipv6.icmp.echo_ignore_all=0");
        }
        p.run(CommandSpec::new("sysctl", args).root());
        p.report(|out| {
            if report::sysctl("net.ipv4.icmp_echo_ignore_all") == "0" {
                ok(out, "已恢复响应 Ping");
            } else {
                fail(out, "仍在屏蔽 Ping");
            }
            Ok(())
        });
        return Ok(p);
    }
    let mut conf = "net.ipv4.icmp_echo_ignore_all = 1\n".to_string();
    if v6_ping {
        conf.push_str("net.ipv6.icmp.echo_ignore_all = 1\n");
    }
    sysctl_file(&mut p, PING_CONF, conf);
    p.note("屏蔽 Ping 后，基于 Ping 的监控与延迟测试会显示服务器离线；TCP 端口不受影响");
    p.report(|out| {
        if report::sysctl("net.ipv4.icmp_echo_ignore_all") == "1" {
            ok(out, "已屏蔽 Ping：服务器不再响应 ICMP Echo（TCP 端口不受影响）");
        } else {
            fail(out, "屏蔽 Ping 没有生效");
        }
        Ok(())
    });
    Ok(p)
}

/// AI 检测页勾选的项目：`locale`、`ipv6:off|on`、`dns:lock|restore`、`quiet`、`ping:block|restore`、
/// `install:<工具>`、`update:<工具>`，逗号分隔；环境设置在前，AI 工具在后（同类工具合并为一步）。
fn fix(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let ids: Vec<&str> = input.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if ids.is_empty() {
        return Err("请先勾选要处理的项目（空格勾选）".into());
    }
    let mut parts: Vec<(String, super::PlanFn, String)> = Vec::new();
    let env: [(&str, &str, super::PlanFn); 5] = [
        ("locale", "对齐时区语言与时钟", locale),
        ("ipv6", "IPv6", ipv6),
        ("dns", "DNS", dns),
        ("quiet", "关闭遥测与广播", quiet),
        ("ping", "Ping", ping),
    ];
    for (key, title, f) in env {
        for id in &ids {
            let (k, arg) = id.split_once(':').unwrap_or((id, ""));
            if k != key {
                continue;
            }
            let title = match (key, arg) {
                ("ipv6", "on") => "恢复 IPv6",
                ("ipv6", _) => "关闭系统 IPv6",
                ("dns", "restore") => "恢复系统默认 DNS",
                ("dns", _) => "锁定海外公共 DNS",
                ("ping", "restore") => "恢复 Ping 响应",
                ("ping", _) => "屏蔽 Ping",
                _ => title,
            };
            parts.push((title.to_string(), f, arg.to_string()));
        }
    }
    let cli = super::find("ai.cli").map(|i| i.plan);
    for action in ["install", "update"] {
        let tools: Vec<&str> = ids
            .iter()
            .filter_map(|id| id.strip_prefix(&format!("{action}:")[..]))
            .collect();
        if let (false, Some(cli)) = (tools.is_empty(), cli) {
            let title = if action == "install" {
                "安装 AI 工具"
            } else {
                "更新 AI 工具"
            };
            parts.push((title.to_string(), cli, format!("{action}:{}", tools.join(","))));
        }
    }
    if parts.is_empty() {
        return Err(format!("未知的项目：{input}"));
    }
    let mut total = Plan::new(Risk::Change);
    let mut done = 0;
    for (title, f, arg) in parts {
        match f(ctx, &arg) {
            Ok(mut plan) => {
                total.say(format!("━━ {title} ━━"));
                plan.name_reports(&title);
                total.extend(plan);
                done += 1;
            }
            Err(e) => {
                total.say(format!("━━ 跳过「{title}」：{e}"));
                total.note(format!("跳过「{title}」：{e}"));
            }
        }
    }
    if done == 0 {
        return Err("所选项目都不满足执行条件".into());
    }
    Ok(total)
}

fn all(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let mut total = Plan::new(Risk::Change);
    let parts: [(&str, super::PlanFn, &str); 5] = [
        ("对齐时区语言与时钟", locale, ""),
        ("关闭系统 IPv6", ipv6, "off"),
        ("锁定海外公共 DNS", dns, "lock"),
        ("关闭遥测与广播", quiet, ""),
        ("屏蔽 Ping", ping, "block"),
    ];
    let mut done = 0;
    for (title, f, input) in parts {
        match f(ctx, input) {
            Ok(mut plan) => {
                total.say(format!("━━ {title} ━━"));
                plan.name_reports(title);
                total.extend(plan);
                done += 1;
            }
            Err(e) => {
                total.say(format!("━━ 跳过「{title}」：{e}"));
                total.note(format!("跳过「{title}」：{e}"));
            }
        }
    }
    if done == 0 {
        return Err("所有项目都不满足执行条件".into());
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn locale_gen_editing() {
        let t = enable_locale_gen("# en_GB.UTF-8 UTF-8\n# en_US.UTF-8 UTF-8\n");
        assert!(t.contains("\nen_US.UTF-8 UTF-8\n"));
        assert_eq!(enable_locale_gen(""), "en_US.UTF-8 UTF-8\n");
        assert_eq!(enable_locale_gen(&t), t);
    }

    #[test]
    fn locale_plan_debian_and_ubuntu() {
        let (dir, mut ctx) = fake_root(
            "locale",
            &[
                ("/etc/locale.gen", "# en_US.UTF-8 UTF-8\n"),
                ("/etc/ssh/sshd_config", "AcceptEnv LANG LC_*\n"),
                ("/lib/systemd/system/systemd-timesyncd.service", ""),
                ("/usr/share/zoneinfo/Asia/Tokyo", ""),
            ],
        );
        ctx.public = Some(crate::net::PublicInfo {
            timezone: Some("Asia/Tokyo".into()),
            ..Default::default()
        });
        let t = text(&locale(&ctx, "").unwrap());
        for want in [
            "timedatectl set-timezone Asia/Tokyo",
            "timedatectl set-ntp true",
            "timedatectl set-local-rtc 0",
            "apt-get install -y locales",
            "  en_US.UTF-8 UTF-8",
            "locale-gen",
            "update-locale LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 LANGUAGE=en_US:en",
            "#AcceptEnv LANG LC_*",
            "sshd -t",
        ] {
            assert!(t.contains(want), "missing {want}:\n{t}");
        }
        assert!(!t.contains("systemd-timesyncd\n"), "NTP 服务已存在时不重复安装");
        ctx.os_id = "ubuntu".into();
        assert!(text(&locale(&ctx, "").unwrap()).contains("locale-gen en_US.UTF-8"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ipv6_guards() {
        let route = "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0101A8C0\t0003\n";
        let (dir, mut ctx) = fake_root("v6", &[("/proc/net/route", route)]);
        let t = text(&ipv6(&ctx, "off").unwrap());
        assert!(t.contains("net.ipv6.conf.all.disable_ipv6 = 1"));
        assert!(t.contains("sysctl -e -p /etc/sysctl.d/99-disable-ipv6.conf"));
        ctx.ssh_client = Some("2001:db8::1".parse().unwrap());
        assert!(ipv6(&ctx, "off").unwrap_err().contains("IPv6"));
        ctx.ssh_client = Some("::ffff:203.0.113.5".parse().unwrap());
        assert!(ipv6(&ctx, "off").is_ok(), "IPv4 映射地址视为 IPv4");
        std::fs::write(dir.join("proc/net/route"), "Iface\tDestination\n").unwrap();
        assert!(ipv6(&ctx, "off").unwrap_err().contains("IPv4"));
        assert!(text(&ipv6(&ctx, "on").unwrap()).contains("disable_ipv6=0"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dns_modes() {
        let (dir, mut ctx) = fake_root("dns", &[("/etc/resolv.conf", "nameserver 10.0.0.2\n")]);
        // 未使用 systemd-resolved：直接写 resolv.conf 并备份
        let t = text(&dns(&ctx, "lock").unwrap());
        assert!(t.contains("cp -p /etc/resolv.conf /etc/resolv.conf.yuju-bak"));
        assert!(t.contains("nameserver 1.1.1.1"));
        assert!(dns(&ctx, "restore").is_err(), "没有备份时无法恢复");
        ctx.active_units.insert("systemd-resolved".into());
        let t = text(&dns(&ctx, "lock").unwrap());
        assert!(t.contains("DNS=1.1.1.1 8.8.8.8"));
        assert!(t.contains("DNSOverTLS=opportunistic"));
        assert!(t.contains("systemctl restart systemd-resolved"));
        ctx.active_units.clear();
        ctx.active_units.insert("NetworkManager".into());
        assert!(dns(&ctx, "lock").unwrap_err().contains("nmcli"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dns_restore_also_cleans_dhclient() {
        let dh = "send host-name = gethostname();\n";
        let appended = format!("{dh}\n{DHCLIENT_MARK}\nsupersede domain-name-servers 1.1.1.1, 8.8.8.8, 1.0.0.1;\n");
        assert_eq!(strip_dhclient_dns(&appended), dh);
        assert_eq!(strip_dhclient_dns(dh), dh, "没有标记时原样返回");
        let (dir, ctx) = fake_root(
            "dns-restore",
            &[
                ("/etc/resolv.conf", "# yuju: 固定公共 DNS\nnameserver 1.1.1.1\n"),
                ("/etc/resolv.conf.yuju-bak", "nameserver 10.0.0.2\n"),
                (DHCLIENT, &appended),
            ],
        );
        // 锁定时不重复追加
        assert!(!text(&dns(&ctx, "lock").unwrap()).contains("追加到 /etc/dhcp/dhclient.conf"));
        let p = dns(&ctx, "restore").unwrap();
        let t = text(&p);
        assert!(t.contains("cp -p /etc/resolv.conf.yuju-bak /etc/resolv.conf"), "{t}");
        let w = p
            .commands()
            .find(|c| c.written_path() == Some(DHCLIENT))
            .and_then(|c| c.stdin.clone())
            .unwrap();
        assert_eq!(w, dh);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn quiet_only_touches_existing_units() {
        let (dir, ctx) = fake_root(
            "quiet",
            &[
                ("/lib/systemd/system/avahi-daemon.service", ""),
                ("/etc/default/motd-news", "ENABLED=1\n"),
                ("/etc/update-motd.d/50-motd-news", ""),
                ("/proc/sys/net/ipv6/icmp/echo_ignore_all", "0\n"),
            ],
        );
        let t = text(&quiet(&ctx, "").unwrap());
        assert!(t.contains("systemctl disable --now avahi-daemon.service"));
        assert!(!t.contains("whoopsie"));
        assert!(t.contains("  ENABLED=0"));
        assert!(t.contains("chmod -x /etc/update-motd.d/50-motd-news"));
        assert!(!t.contains("10-help-text"));
        assert!(!t.contains("icmp"), "屏蔽 Ping 是单独的一项");
        let t = text(&ping(&ctx, "block").unwrap());
        assert!(t.contains("net.ipv4.icmp_echo_ignore_all = 1"));
        assert!(t.contains("net.ipv6.icmp.echo_ignore_all = 1"));
        assert!(text(&ping(&ctx, "restore").unwrap()).contains("icmp_echo_ignore_all=0"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fix_runs_selected_in_order() {
        let (dir, ctx) = fake_root("aifix", &[("/etc/resolv.conf", "nameserver 10.0.0.2\n")]);
        let t = text(&fix(&ctx, "ping:block,dns:lock").unwrap());
        let dns_at = t.find("锁定海外公共 DNS").unwrap();
        let ping_at = t.find("屏蔽 Ping").unwrap();
        assert!(dns_at < ping_at, "环境设置按固定顺序执行\n{t}");
        assert!(!t.contains("IPv6"));
        assert!(fix(&ctx, "").is_err());
        let t = text(&fix(&ctx, "ping:restore").unwrap());
        assert!(t.contains("icmp_echo_ignore_all=0"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn all_skips_with_reasons() {
        let (dir, ctx) = fake_root("aiall", &[("/etc/resolv.conf", "nameserver 10.0.0.2\n")]);
        // 没有 IPv4 默认路由：关闭 IPv6 被跳过，其余照常
        let plan = all(&ctx, "").unwrap();
        let t = text(&plan);
        assert!(t.contains("跳过「关闭系统 IPv6」"));
        assert!(t.contains("nameserver 1.1.1.1"));
        assert!(t.contains("icmp_echo_ignore_all"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
