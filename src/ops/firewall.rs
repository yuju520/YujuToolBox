//! 系统防火墙：安装并启用 nftables（默认）/ ufw / iptables，放行或关闭端口，查看规则。
//!
//! yuju 把放行的端口记录在 [`CONF`] 中，三种后端按同一份列表生成规则：
//! - nftables：只管理自己的 `inet yuju` 表（不 flush 整个规则集，不影响 Docker 等其他规则）；
//! - iptables：只管理自己的 `YUJU-INPUT` 链（IPv4 与 IPv6），由 INPUT 链跳转；
//! - ufw：用 ufw 自己的命令（默认拒绝入站、逐条放行）。
//!
//! nftables / iptables 的规则由 [`SCRIPT`] 生成，开机时由 `yuju-firewall.service` 加载。
//! 任何时候都会放行 SSH 端口，避免把自己锁在外面。

use super::report::{info, ok, warn};
use super::{Category, Ctx, Input, Item, PickItem, PickSpec, Plan, Risk, TextSpec, sshd};
use crate::exec::CommandSpec;

/// 后端与放行端口的记录。
pub const CONF: &str = "/etc/yuju/firewall.conf";
/// 加载 / 移除 nftables、iptables 规则的脚本。
pub const SCRIPT: &str = "/etc/yuju/firewall.sh";
/// 开机加载规则的 systemd 单元。
pub const UNIT: &str = "/etc/systemd/system/yuju-firewall.service";
const UNIT_NAME: &str = "yuju-firewall.service";

/// 支持的后端：(值, 软件包)。
const BACKENDS: [(&str, &str); 3] = [("nftables", "nftables"), ("ufw", "ufw"), ("iptables", "iptables")];

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "sys.firewall",
        title: "系统防火墙",
        category: Category::Security,
        summary: "安装并启用防火墙（可选 nftables、ufw、iptables，默认 nftables）：默认拒绝入站，始终放行 SSH 端口，首次启用时同时放行当前正在监听的端口；之后可以放行或关闭端口、查看规则。只管理 yuju 自己的规则，不影响 Docker 等其他程序的规则。",
        input: Input::Choice {
            prompt: "防火墙",
            options: &[
                ("nftables", "安装并启用 nftables（推荐）"),
                ("ufw", "安装并启用 ufw"),
                ("iptables", "安装并启用 iptables"),
                ("status", "查看防火墙规则"),
                ("close", "关闭端口…"),
                ("disable", "停用防火墙"),
            ],
            custom: Some(TextSpec {
                prompt: "放行端口",
                hint: "填写端口，多个用空格分隔；默认 TCP，UDP 加 /udp，范围用 -，如 80 443 8000-9000 51820/udp",
                default: |_| String::new(),
            }),
            pick: Some(PickSpec {
                options: &["close"],
                prompt: "勾选要关闭的端口（SSH 端口不能关闭）",
                items: |c, _| close_items(c),
                danger: &["close"],
            }),
        },
        status: |c| {
            let conf = Conf::load(c);
            let backend = conf.backend.as_deref().filter(|b| *b != "off");
            Some(match backend {
                Some(b) => format!("{b} · 放行 {} 个端口", conf.allow.len()),
                None if c.active("firewalld") => "firewalld 运行中（非 yuju 管理）".into(),
                None if ufw_active(c) => "ufw 已启用（非 yuju 管理）".into(),
                None => "未启用".into(),
            })
        },
        plan,
    }]
}

/// yuju 记录的防火墙状态。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Conf {
    /// nftables / ufw / iptables，停用后为 off。
    pub backend: Option<String>,
    /// 放行的端口，形如 `22/tcp`、`8000-9000/udp`。
    pub allow: Vec<String>,
}

impl Conf {
    pub fn load(ctx: &Ctx) -> Self {
        Self::parse(&ctx.read_priv(CONF).unwrap_or_default())
    }

    pub fn parse(text: &str) -> Self {
        let mut c = Conf::default();
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("backend", v)) => c.backend = Some(v.trim().to_string()),
                Some(("allow", v)) => c.allow = v.split_whitespace().map(String::from).collect(),
                _ => {}
            }
        }
        c
    }

    pub fn render(&self) -> String {
        format!(
            "# 由 yuju 管理（系统安全 → 系统防火墙），请勿手动修改\nbackend={}\nallow={}\n",
            self.backend.as_deref().unwrap_or("off"),
            self.allow.join(" ")
        )
    }
}

/// ufw 已安装且已启用（/etc/ufw/ufw.conf 中 ENABLED=yes）。
pub fn ufw_active(ctx: &Ctx) -> bool {
    ctx.has("ufw") && super::conf_value(&ctx.read("/etc/ufw/ufw.conf"), "ENABLED").as_deref() == Some("yes")
}

fn ssh_ports(ctx: &Ctx) -> Vec<u16> {
    sshd::Config::load(ctx).map(|c| c.ports()).unwrap_or_else(|_| vec![22])
}

/// 规范化端口写法：`80` → `80/tcp`，`8000-9000/UDP` → `8000-9000/udp`。
pub fn parse_port(s: &str) -> Result<String, String> {
    let (num, proto) = match s.split_once('/') {
        Some((n, p)) => (n, p.to_ascii_lowercase()),
        None => (s, "tcp".to_string()),
    };
    if proto != "tcp" && proto != "udp" {
        return Err(format!("「{s}」的协议只能是 tcp 或 udp"));
    }
    let valid = |n: &str| n.parse::<u16>().ok().filter(|p| *p > 0);
    let range = match num.split_once('-') {
        Some((a, b)) => match (valid(a), valid(b)) {
            (Some(a), Some(b)) if a < b => format!("{a}-{b}"),
            _ => return Err(format!("「{s}」不是有效的端口范围（如 8000-9000）")),
        },
        None => valid(num)
            .map(|p| p.to_string())
            .ok_or_else(|| format!("「{s}」不是有效的端口（1-65535）"))?,
    };
    Ok(format!("{range}/{proto}"))
}

fn push_unique(list: &mut Vec<String>, v: String) {
    if !list.contains(&v) {
        list.push(v);
    }
}

/// 关闭端口的勾选列表（SSH 端口不列出）。
fn close_items(ctx: &Ctx) -> Result<Vec<PickItem>, String> {
    let conf = Conf::load(ctx);
    if conf.backend.as_deref().is_none_or(|b| b == "off") {
        return Err("防火墙尚未启用".into());
    }
    let ssh: Vec<String> = ssh_ports(ctx).iter().map(|p| format!("{p}/tcp")).collect();
    let items: Vec<PickItem> = conf
        .allow
        .iter()
        .filter(|p| !ssh.contains(p))
        .map(|p| (p.clone(), p.clone()))
        .collect();
    if items.is_empty() {
        return Err("除 SSH 端口外没有放行其他端口".into());
    }
    Ok(items)
}

/// nftables / iptables 的规则脚本：不带参数时加载规则，`stop` 时移除 yuju 的规则。
///
/// 加载顺序保证中途失败时不会只生效一部分规则：nftables 在同一个事务中替换整张表
/// （失败时原来的规则不变）；iptables 先建好整条链再接入 INPUT。两种后端都在新规则
/// 加载成功后才移除另一种后端的旧规则，失败时脚本以非零状态退出。
pub fn script(backend: &str, allow: &[String]) -> String {
    let split = |proto: &str| -> Vec<String> {
        allow
            .iter()
            .filter_map(|a| a.strip_suffix(&format!("/{proto}")).map(String::from))
            .collect()
    };
    let (tcp, udp) = (split("tcp"), split("udp"));
    let mut s = String::from(
        "#!/bin/sh\n# 由 yuju 生成（系统安全 → 系统防火墙），请勿手动修改；放行的端口记录在 /etc/yuju/firewall.conf\n",
    );
    s.push_str(
        "stop_nft() {\n  command -v nft >/dev/null 2>&1 && nft delete table inet yuju 2>/dev/null\n  return 0\n}\nstop_ipt() {\n  for ipt in iptables ip6tables; do\n    command -v $ipt >/dev/null 2>&1 || continue\n    $ipt -D INPUT -j YUJU-INPUT 2>/dev/null\n    $ipt -F YUJU-INPUT 2>/dev/null\n    $ipt -X YUJU-INPUT 2>/dev/null\n  done\n  return 0\n}\n[ \"$1\" = stop ] && { stop_nft; stop_ipt; exit 0; }\n",
    );
    if backend == "nftables" {
        let set = |v: &[String]| v.join(", ");
        // 先声明表（不存在时创建）再删除，然后重建：三步在同一个事务中完成
        s.push_str("nft -f - <<'NFT' || exit 1\ntable inet yuju\ndelete table inet yuju\ntable inet yuju {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    ct state established,related accept\n    ct state invalid drop\n    iif lo accept\n    meta l4proto { icmp, ipv6-icmp } accept\n    # DHCP 客户端与 Docker 容器访问宿主机\n    udp dport { 68, 546 } accept\n    iifname \"docker0\" accept\n    iifname \"br-*\" accept\n");
        if !tcp.is_empty() {
            s.push_str(&format!("    tcp dport {{ {} }} accept\n", set(&tcp)));
        }
        if !udp.is_empty() {
            s.push_str(&format!("    udp dport {{ {} }} accept\n", set(&udp)));
        }
        s.push_str("  }\n}\nNFT\n# 从 iptables 切换过来时移除旧规则\nstop_ipt\n");
    } else {
        s.push_str("stop_ipt\nloaded=0\nfor ipt in iptables ip6tables; do\n  command -v $ipt >/dev/null 2>&1 || continue\n  # 内核没有对应的协议栈或模块（如关闭了 IPv6）时跳过\n  $ipt -S INPUT >/dev/null 2>&1 || continue\n  $ipt -N YUJU-INPUT || exit 1\n  r() { $ipt -A YUJU-INPUT \"$@\" || exit 1; }\n  r -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n  r -m conntrack --ctstate INVALID -j DROP\n  r -i lo -j ACCEPT\n  if [ $ipt = iptables ]; then r -p icmp -j ACCEPT; else r -p ipv6-icmp -j ACCEPT; fi\n  r -p udp --dport 68 -j ACCEPT\n  r -p udp --dport 546 -j ACCEPT\n  r -i docker0 -j ACCEPT\n  r -i br-+ -j ACCEPT\n");
        for p in &tcp {
            s.push_str(&format!("  r -p tcp --dport {} -j ACCEPT\n", p.replace('-', ":")));
        }
        for p in &udp {
            s.push_str(&format!("  r -p udp --dport {} -j ACCEPT\n", p.replace('-', ":")));
        }
        s.push_str("  r -j DROP\n  # 整条链建好后再接入 INPUT\n  $ipt -I INPUT 1 -j YUJU-INPUT || exit 1\n  [ $ipt = iptables ] && loaded=1\ndone\n[ $loaded = 1 ] || { echo \"iptables 无法使用，防火墙规则没有加载\" >&2; exit 1; }\n# 从 nftables 切换过来时移除旧规则\nstop_nft\n");
    }
    s
}

/// 开机加载规则的服务。修改规则时用 reload（只执行加载脚本，不先移除旧规则），
/// nftables 后端因此可以原子替换。
pub fn unit() -> String {
    format!(
        "[Unit]\nDescription=yuju firewall\nWants=network-pre.target\nBefore=network-pre.target\nDefaultDependencies=no\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh {SCRIPT}\nExecReload=/bin/sh {SCRIPT}\nExecStop=/bin/sh {SCRIPT} stop\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// 移除 nftables / iptables 的 yuju 规则并停止开机加载。
fn stop_script_rules(ctx: &Ctx, p: &mut Plan) {
    if ctx.systemd && ctx.exists(UNIT) {
        p.run(
            CommandSpec::new("systemctl", ["disable", "--now", UNIT_NAME])
                .root()
                .allow_fail(),
        );
    }
    if ctx.exists(SCRIPT) {
        p.run(
            CommandSpec::new("sh", [SCRIPT, "stop"])
                .root()
                .allow_fail()
                .label("移除 yuju 的防火墙规则"),
        );
    }
}

/// 按 `conf` 生成并加载规则。状态文件在规则加载成功后才写入，加载失败时仍记录原来的状态。
fn apply(ctx: &Ctx, p: &mut Plan, conf: &Conf, previous: Option<&str>) {
    let backend = conf.backend.as_deref().unwrap_or("nftables");
    if backend == "ufw" {
        p.run(CommandSpec::new("ufw", ["default", "deny", "incoming"]).root());
        p.run(CommandSpec::new("ufw", ["default", "allow", "outgoing"]).root());
        for a in &conf.allow {
            p.run(CommandSpec::new("ufw", ["allow", &a.replace('-', ":")]).root());
        }
        p.run(CommandSpec::new("ufw", ["--force", "enable"]).root());
        // ufw 启用成功后再移除原来的 nftables / iptables 规则
        if matches!(previous, Some("nftables" | "iptables")) {
            stop_script_rules(ctx, p);
        }
        p.run(CommandSpec::write_file(CONF, conf.render()));
        return;
    }
    p.run(CommandSpec::write_file(SCRIPT, script(backend, &conf.allow)));
    if ctx.systemd {
        p.run(CommandSpec::write_file(UNIT, unit()));
        p.run(CommandSpec::new("systemctl", ["daemon-reload"]).root());
        p.run(CommandSpec::new("systemctl", ["enable", UNIT_NAME]).root());
        // 已在运行时只重新执行加载脚本（reload），不先移除旧规则
        p.run(
            CommandSpec::new("systemctl", ["reload-or-restart", UNIT_NAME])
                .root()
                .label("加载防火墙规则"),
        );
    } else {
        p.run(CommandSpec::new("sh", [SCRIPT]).root().label("加载防火墙规则"));
        p.note("没有 systemd：规则重启后不会自动加载，请把 sh /etc/yuju/firewall.sh 加入开机脚本");
    }
    // 新规则加载成功后再停用 ufw
    if previous == Some("ufw") || ufw_active(ctx) {
        p.run(CommandSpec::new("ufw", ["--force", "disable"]).root().allow_fail());
    }
    p.run(CommandSpec::write_file(CONF, conf.render()));
}

/// 修改 SSH 端口时调用：yuju 启用了防火墙就同时放行新端口（ufw 的放行命令由调用方执行）。
pub fn allow_ssh_port(ctx: &Ctx, p: &mut Plan, port: u16) {
    let conf = Conf::load(ctx);
    let Some(backend) = conf.backend.clone().filter(|b| b != "off") else {
        return;
    };
    let mut new = conf;
    push_unique(&mut new.allow, format!("{port}/tcp"));
    if backend == "ufw" {
        p.run(CommandSpec::write_file(CONF, new.render()));
    } else {
        apply(ctx, p, &new, Some(&backend));
    }
}

/// 查看当前规则的命令。
fn show(backend: &str) -> CommandSpec {
    match backend {
        "ufw" => CommandSpec::new("ufw", ["status", "verbose"]).root(),
        "iptables" => {
            CommandSpec::shell("iptables -S YUJU-INPUT; command -v ip6tables >/dev/null && ip6tables -S YUJU-INPUT")
                .root()
                .allow_fail()
        }
        _ => CommandSpec::new("nft", ["list", "table", "inet", "yuju"]).root(),
    }
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let conf = Conf::load(ctx);
    let current = conf.backend.clone().filter(|b| b != "off");
    let ssh: Vec<String> = ssh_ports(ctx).iter().map(|p| format!("{p}/tcp")).collect();
    // 启用某个后端
    if let Some(&(backend, pkg)) = BACKENDS.iter().find(|b| b.0 == input) {
        if ctx.active("firewalld") {
            return Err("firewalld 正在运行，两个防火墙同时启用会互相冲突：请先停用 firewalld（systemctl disable --now firewalld）".into());
        }
        let pm = ctx.require_pm()?;
        let mut p = Plan::new(Risk::Danger);
        let mut allow = conf.allow.clone();
        let first = allow.is_empty();
        for s in &ssh {
            push_unique(&mut allow, s.clone());
        }
        if first {
            // 首次启用：放行当前正在监听的端口，避免已有的网站等服务无法访问
            for port in &ctx.listening {
                push_unique(&mut allow, format!("{port}/tcp"));
            }
        }
        if !ctx.has(match backend {
            "nftables" => "nft",
            other => other,
        }) {
            p.runs(pm.install(&[pkg]));
        }
        let new = Conf {
            backend: Some(backend.to_string()),
            allow: allow.clone(),
        };
        apply(ctx, &mut p, &new, current.as_deref());
        p.run(show(backend));
        // 确认框中的注意事项按界面语言生成
        use crate::i18n::pick;
        p.note(pick(
            format!("默认拒绝所有入站连接，SSH 端口 {} 始终放行", ssh.join(" ")),
            format!(
                "All inbound connections are denied by default; SSH port {} is always allowed",
                ssh.join(" ")
            ),
        ));
        p.note(pick(
            format!("放行的端口：{}", allow.join(" ")),
            format!("Allowed ports: {}", allow.join(" ")),
        ));
        if let Some(c) = current.as_deref().filter(|c| *c != backend) {
            p.note(pick(
                format!("将从 {c} 切换到 {backend}，旧的规则会被移除"),
                format!("Switching from {c} to {backend}; the old rules will be removed"),
            ));
        }
        if ctx.has("docker") {
            p.note(if backend == "ufw" {
                "Docker 发布的端口不经过 ufw 的入站规则，容器端口仍然可以从外部访问"
            } else {
                "Docker 发布的端口（-p）经转发链进入容器，不经过这里的入站规则，容器端口仍然可以从外部访问"
            });
        }
        p.note("云服务器的安全组是另一层防火墙，需要在控制台中另外放行");
        let ports = allow.clone();
        p.report(move |out| {
            ok(
                out,
                pick(
                    format!("防火墙（{backend}）已启用"),
                    format!("Firewall ({backend}) enabled"),
                ),
            );
            info(
                out,
                pick(
                    format!("放行的端口：{}", ports.join(" ")),
                    format!("Allowed ports: {}", ports.join(" ")),
                ),
            );
            warn(
                out,
                pick(
                    "请新开一个终端确认 SSH 仍能登录，再关闭当前连接",
                    "Open a new terminal and confirm SSH login still works before closing this connection",
                ),
            );
            Ok(())
        });
        return Ok(p);
    }
    let Some(backend) = current else {
        return match input {
            "status" | "close" | "disable" => {
                Err("防火墙尚未由 yuju 启用：先选择 nftables、ufw 或 iptables 启用".into())
            }
            _ if input.starts_with("close:") => Err("防火墙尚未启用".into()),
            _ => Err("防火墙尚未启用：先选择 nftables、ufw 或 iptables 启用，再放行端口".into()),
        };
    };
    match input {
        "status" => {
            let mut p = Plan::new(Risk::Safe);
            p.say(format!("后端：{backend}；放行的端口：{}", conf.allow.join(" ")));
            p.run(show(&backend));
            Ok(p)
        }
        "close" => Err("请勾选要关闭的端口".into()),
        "disable" => {
            let mut p = Plan::new(Risk::Danger);
            if backend == "ufw" {
                p.run(CommandSpec::new("ufw", ["--force", "disable"]).root());
            } else {
                stop_script_rules(ctx, &mut p);
            }
            let off = Conf {
                backend: Some("off".into()),
                allow: conf.allow.clone(),
            };
            p.run(CommandSpec::write_file(CONF, off.render()));
            p.note("停用后所有端口都可以从外部访问；放行列表会保留，重新启用时沿用");
            Ok(p)
        }
        _ => {
            let mut new = conf.clone();
            if let Some(picked) = input.strip_prefix("close:") {
                let close: Vec<&str> = picked.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                if close.is_empty() {
                    return Err("没有勾选任何端口".into());
                }
                if let Some(s) = close.iter().find(|c| ssh.iter().any(|s| s == *c)) {
                    return Err(format!("{s} 是 SSH 端口，关闭后会无法登录，不能关闭"));
                }
                new.allow.retain(|a| !close.contains(&a.as_str()));
                let mut p = Plan::new(Risk::Change);
                if backend == "ufw" {
                    p.run(CommandSpec::write_file(CONF, new.render()));
                    for c in &close {
                        p.run(
                            CommandSpec::new("ufw", ["delete", "allow", &c.replace('-', ":")])
                                .root()
                                .allow_fail(),
                        );
                    }
                } else {
                    apply(ctx, &mut p, &new, Some(&backend));
                }
                p.run(show(&backend));
                p.note(format!("关闭端口：{}", close.join(" ")));
                return Ok(p);
            }
            // 放行端口
            let ports = input
                .split_whitespace()
                .map(parse_port)
                .collect::<Result<Vec<_>, _>>()?;
            if ports.is_empty() {
                return Err("请填写要放行的端口".into());
            }
            for port in &ports {
                push_unique(&mut new.allow, port.clone());
            }
            let mut p = Plan::new(Risk::Change);
            if backend == "ufw" {
                p.run(CommandSpec::write_file(CONF, new.render()));
                for port in &ports {
                    p.run(CommandSpec::new("ufw", ["allow", &port.replace('-', ":")]).root());
                }
            } else {
                apply(ctx, &mut p, &new, Some(&backend));
            }
            p.run(show(&backend));
            p.note(format!("放行端口：{}", ports.join(" ")));
            p.note("云服务器的安全组需要在控制台中另外放行");
            Ok(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn ports_parse() {
        assert_eq!(parse_port("80").unwrap(), "80/tcp");
        assert_eq!(parse_port("51820/UDP").unwrap(), "51820/udp");
        assert_eq!(parse_port("8000-9000").unwrap(), "8000-9000/tcp");
        assert!(parse_port("0").is_err());
        assert!(parse_port("9000-8000").is_err());
        assert!(parse_port("80/icmp").is_err());
        assert!(parse_port("abc").is_err());
    }

    #[test]
    fn conf_roundtrip() {
        let c = Conf {
            backend: Some("nftables".into()),
            allow: vec!["22/tcp".into(), "53/udp".into()],
        };
        assert_eq!(Conf::parse(&c.render()), c);
    }

    #[test]
    fn nft_script_keeps_ssh_and_does_not_flush() {
        let s = script("nftables", &["22/tcp".into(), "8000-9000/tcp".into(), "53/udp".into()]);
        assert!(s.contains("tcp dport { 22, 8000-9000 } accept"), "{s}");
        assert!(s.contains("udp dport { 53 } accept"), "{s}");
        assert!(
            s.contains("policy drop") && s.contains("ct state established,related accept"),
            "{s}"
        );
        assert!(!s.contains("flush ruleset"), "{s}");
        // 同一个事务中替换整张表，加载失败时原来的规则不变；成功后才移除 iptables 的旧规则
        assert!(
            s.contains("nft -f - <<'NFT' || exit 1\ntable inet yuju\ndelete table inet yuju\ntable inet yuju {"),
            "{s}"
        );
        assert!(
            s.find("NFT\n# 从 iptables").unwrap() < s.rfind("stop_ipt").unwrap(),
            "{s}"
        );
        let i = script("iptables", &["22/tcp".into(), "8000-9000/tcp".into()]);
        assert!(
            i.contains("r -p tcp --dport 8000:9000 -j ACCEPT") && i.contains("r -j DROP"),
            "{i}"
        );
        // 整条链建好后再接入 INPUT
        assert!(
            i.find("r -j DROP").unwrap() < i.find("-I INPUT 1 -j YUJU-INPUT").unwrap(),
            "{i}"
        );
        assert!(i.contains("$ipt -S INPUT >/dev/null 2>&1 || continue"), "{i}");
    }

    #[test]
    fn enable_allows_ssh_and_listening() {
        let (_d, mut ctx) = fake_root("fw1", &[("/etc/ssh/sshd_config", "Port 2222\n")]);
        ctx.listening = vec![80, 2222];
        let p = plan(&ctx, "nftables").unwrap();
        assert_eq!(p.risk, Risk::Danger);
        let t = text(&p);
        assert!(t.contains("allow=2222/tcp 80/tcp"), "{t}");
        assert!(t.contains("tcp dport { 2222, 80 } accept"), "{t}");
        assert!(
            t.contains("systemctl enable yuju-firewall.service") || !ctx.systemd,
            "{t}"
        );
        assert!(t.contains("systemctl reload-or-restart yuju-firewall.service"), "{t}");
        // 状态文件在规则加载成功后才写入
        assert!(
            t.find("reload-or-restart").unwrap() < t.find("allow=2222/tcp 80/tcp").unwrap(),
            "{t}"
        );
        // 未启用时不能放行 / 关闭
        assert!(plan(&ctx, "80").is_err());
        assert!(plan(&ctx, "status").is_err());
    }

    #[test]
    fn allow_close_and_protect_ssh() {
        let (_d, ctx) = fake_root(
            "fw2",
            &[
                ("/etc/ssh/sshd_config", "Port 22\n"),
                (CONF, "backend=nftables\nallow=22/tcp 80/tcp\n"),
            ],
        );
        let t = text(&plan(&ctx, "443 51820/udp").unwrap());
        assert!(t.contains("allow=22/tcp 80/tcp 443/tcp 51820/udp"), "{t}");
        let items = close_items(&ctx).unwrap();
        assert_eq!(items, vec![("80/tcp".to_string(), "80/tcp".to_string())]);
        let t = text(&plan(&ctx, "close:80/tcp").unwrap());
        assert!(
            t.contains("allow=22/tcp\n") && t.contains("tcp dport { 22 } accept"),
            "{t}"
        );
        assert!(plan(&ctx, "close:22/tcp").unwrap_err().contains("SSH"));
        let mut p = Plan::new(Risk::Change);
        allow_ssh_port(&ctx, &mut p, 2222);
        let t = text(&p);
        assert!(
            t.contains("allow=22/tcp 80/tcp 2222/tcp") && t.contains("tcp dport { 22, 80, 2222 }"),
            "{t}"
        );
        let t = text(&plan(&ctx, "disable").unwrap());
        assert!(t.contains("backend=off"), "{t}");
    }
}
