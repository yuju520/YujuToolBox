//! 一键优化：把系统、工具、Docker 中常用的优化项按推荐顺序组合成一次执行。
//!
//! 各项仍由原功能生成计划；SSH 相关的几项需要协同：
//! - 端口、关闭密码登录对 sshd 的修改合并为一次写入（分别写入会互相覆盖）；
//! - fail2ban 按新端口配置封禁规则，生成密钥后提示的登录命令也使用新端口；
//! - 同时生成密钥时，关闭密码登录不再要求“已有公钥”，且密钥在修改 sshd 之前生成。

use super::sshd::{self, Edit};
use super::{Category, Ctx, Input, Item, Plan, Risk, no_status};
use super::{report, system};
use crate::exec::{Privilege, Step};

/// (值, 说明)。显示顺序即执行顺序：先软件与内核参数，最后处理 SSH。
pub const OPTIONS: &[(&str, &str)] = &[
    ("update", "更新系统软件包"),
    ("tools", "安装常用工具（curl、wget、unzip、htop、jq、mtr）"),
    ("clean", "系统清理"),
    ("tcp", "TCP 调优"),
    ("bbr", "安装并启用 BBR（BBR + fq）"),
    ("timezone", "时区修改（auto：按出口 IP）"),
    ("ntp", "开启时间同步（NTP）"),
    ("swap", "SWAP（auto：按内存，已有则跳过）"),
    ("auto_update", "开启自动安全更新"),
    ("journald", "限制 journald 日志（500M、保留 30 天）"),
    ("zsh", "zsh + Starship 终端美化（纯文本图标）"),
    ("docker", "安装 Docker（按出口 IP 选源）"),
    ("fail2ban", "fail2ban（防 SSH 暴力破解）"),
    ("ssh_port", "SSH 端口（随机未占用的高位端口）"),
    ("ssh_key", "密钥登录（自动生成，私钥显示一次）"),
    ("ssh_password", "关闭密码登录（仅允许密钥）"),
];

/// 默认不勾选的项目：zsh 与 Docker 属于个人选择，不算通用优化。
/// SSH 的三项默认勾选（大多数用户都需要），但会改变登录方式，界面与确认框中有醒目的提示。
pub const DEFAULT_OFF: &[&str] = &["zsh", "docker"];

/// 一键安装的常用工具（软件包目录中的 id）。
const TOOLS: &str = "curl,wget,unzip,htop,jq,mtr";

pub fn item() -> Item {
    Item {
        id: "oneclick",
        title: "一键优化",
        category: Category::OneClick,
        summary: "按推荐顺序执行多项常用优化，可勾选增减项目；执行前列出全部步骤确认。不满足条件的项目会跳过并说明原因。SSH 端口、密钥登录与关闭密码登录会改变登录方式：执行后请保存私钥，并在新终端用新端口测试登录成功后再断开当前连接。zsh 与 Docker 默认不勾选。",
        input: Input::Multi {
            prompt: "勾选要执行的优化项目",
            options: OPTIONS,
        },
        status: no_status,
        plan,
    }
}

/// 不涉及 SSH 协同的项目：(值, 功能 id, 输入)。
const SIMPLE: &[(&str, &str, &str)] = &[
    ("update", "sys.update", ""),
    ("tools", "tools.common", TOOLS),
    ("clean", "sys.clean", ""),
    ("tcp", "sys.tcp", "apply"),
    ("bbr", "sys.bbr", "fq"),
    ("timezone", "sys.timezone", "auto"),
    ("ntp", "sys.ntp", ""),
    ("swap", "sys.swap", "auto"),
    ("auto_update", "sys.auto_update", "on"),
    ("journald", "sys.journald", "limit"),
    ("zsh", "tools.zsh", "plain"),
    ("docker", "docker.install", "auto"),
];

fn title(key: &str) -> &'static str {
    OPTIONS.iter().find(|o| o.0 == key).map(|o| o.1).unwrap_or("")
}

struct Builder {
    total: Plan,
    done: usize,
    skipped: Vec<String>,
    /// 已加入计划的项目名称，用于最后的总结。
    names: Vec<String>,
}

impl Builder {
    fn add(&mut self, key: &str, result: Result<Plan, String>) -> bool {
        let name = title(key);
        match result {
            Ok(mut plan) => {
                self.total.say(format!("━━ {name} ━━"));
                // 各项的注意事项写在执行输出中该项的标题下面，确认框只列关键提醒
                for n in std::mem::take(&mut plan.notes) {
                    self.total.say(format!("  ! {n}"));
                }
                plan.name_reports(name);
                self.total.extend(plan);
                self.done += 1;
                self.names.push(name.to_string());
                true
            }
            Err(e) => {
                self.total.say(format!("━━ 跳过「{name}」：{e}"));
                self.skipped.push(format!("跳过「{name}」：{}", brief(&e)));
                false
            }
        }
    }
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let wanted: Vec<&str> = input.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if wanted.is_empty() {
        return Err("请至少勾选一个项目（空格勾选）".into());
    }
    if let Some(bad) = wanted.iter().find(|w| !OPTIONS.iter().any(|o| o.0 == **w)) {
        return Err(format!(
            "未知项目 {bad}，可选：{}",
            OPTIONS.iter().map(|o| o.0).collect::<Vec<_>>().join(",")
        ));
    }
    let on = |k: &str| wanted.contains(&k);
    let mut b = Builder {
        total: Plan::new(Risk::Change),
        done: 0,
        skipped: Vec::new(),
        names: Vec::new(),
    };

    for (key, id, arg) in SIMPLE {
        if !on(key) {
            continue;
        }
        // 常用工具只装缺少的
        let missing: Vec<&str> = TOOLS
            .split(',')
            .filter(|id| {
                crate::pkg::CATALOG
                    .iter()
                    .find(|t| t.id == *id)
                    .is_some_and(|t| !ctx.has(t.binary))
            })
            .collect();
        let result = if *key == "swap" && !system::parse_swaps(&ctx.read("/proc/swaps")).is_empty() {
            Err("已有 SWAP，保持不变".to_string())
        } else if *key == "tools" && missing.is_empty() {
            Err("都已安装".to_string())
        } else if *key == "tools" {
            (super::find(id).expect("known item").plan)(ctx, &missing.join(","))
        } else {
            let item = super::find(id).expect("known item");
            (item.plan)(ctx, arg)
        };
        b.add(key, result);
    }

    // ── SSH：先确定新端口，fail2ban 与登录提示都使用它
    let mut new_port = None;
    let mut port_plan = None;
    if on("ssh_port") {
        match system::ssh_port_prepare(ctx, "random") {
            Ok((port, p)) => {
                new_port = Some(port);
                port_plan = Some(p);
            }
            Err(e) => {
                b.add("ssh_port", Err(e));
            }
        }
    }
    if on("fail2ban") {
        b.add("fail2ban", system::fail2ban_with(ctx, "enable", new_port));
    }
    // 密钥在修改 sshd 之前生成：生成失败时任务停止，不会关闭密码登录
    let key_added = on("ssh_key") && b.add("ssh_key", system::ssh_keygen(ctx, new_port));

    let mut edits: Vec<Edit> = Vec::new();
    let port_s = new_port.map(|p| p.to_string());
    let mut sshd_plan = Plan::new(Risk::Change);
    if let (Some(p), Some(port_s)) = (port_plan.take(), port_s.as_deref()) {
        sshd_plan.extend(p);
        edits.push(Edit::Set("Port", port_s));
    }
    let mut password_ok = false;
    if on("ssh_password") {
        let mut notes = Plan::new(Risk::Danger);
        match sshd::Config::load(ctx).and_then(|cfg| system::password_off_edits(ctx, &cfg, &mut notes, key_added)) {
            Ok(e) => {
                edits.extend(e);
                sshd_plan.extend(notes);
                password_ok = true;
            }
            Err(e) => {
                b.add("ssh_password", Err(e));
            }
        }
    }
    if !edits.is_empty() {
        let label = match (new_port, password_ok) {
            (Some(p), true) => format!("SSH 端口改为 {p}，并关闭密码登录"),
            (Some(p), false) => format!("SSH 端口改为 {p}"),
            _ => "关闭密码登录".to_string(),
        };
        let (user, addr) = (ctx.user.name.clone(), system::server_addr(ctx));
        let result = sshd::change(ctx, &mut sshd_plan, &edits, true).map(|undo| {
            // 新端口没有监听时还原全部 sshd 修改（包括关闭密码登录），保持原来的登录方式
            if let Some(port) = new_port
                && !undo.is_empty()
            {
                sshd_plan.run(sshd::verify_listening(port, undo));
            }
            sshd_plan.run(sshd::show_effective(&[
                "port",
                "passwordauthentication",
                "pubkeyauthentication",
            ]));
            sshd_plan.report(move |out| {
                if password_ok {
                    system::password_off_report(out, &user, &addr);
                }
                if let Some(port) = new_port {
                    system::ssh_port_report(out, port, &user, &addr);
                }
                Ok(())
            });
            sshd_plan.name_reports(&label);
            sshd_plan
        });
        b.total.say(format!("━━ {label} ━━"));
        match result {
            Ok(mut p) => {
                for n in std::mem::take(&mut p.notes) {
                    b.total.say(format!("  ! {n}"));
                }
                b.total.extend(p);
                b.done += 1;
                b.names.push(label.clone());
                b.total.risk = Risk::Danger;
                if new_port.is_some() {
                    let mut notes = Plan::new(Risk::Change);
                    system::ssh_port_notes(&mut notes);
                    for n in notes.notes {
                        b.total.say(format!("  ! {n}"));
                    }
                }
            }
            Err(e) => b.skipped.push(format!("跳过「{label}」：{e}")),
        }
    }

    if b.done == 0 {
        return Err(format!("所有项目都不满足执行条件：{}", b.skipped.join("；")));
    }
    // 最后汇总：完成了哪些、跳过了哪些，以及需要用户处理的事项
    let (names, skipped) = (b.names.clone(), b.skipped.clone());
    let keygen = key_added;
    b.total.report(move |out| {
        report::ok(out, format!("已完成 {} 项：", names.len()));
        for n in &names {
            report::info(out, format!("· {n}"));
        }
        for s in &skipped {
            report::warn(out, s);
        }
        use crate::i18n::pick;
        let mut todo = Vec::new();
        if let Some(port) = new_port {
            todo.push(pick(
                format!("新的 SSH 端口为 {port}：先在安全组放行，并在新终端测试登录，成功后再断开当前连接"),
                format!("The new SSH port is {port}: allow it in the security group and test logging in from a new terminal before disconnecting"),
            ));
        }
        if keygen {
            todo.push(
                pick(
                    "私钥显示在下方（只显示一次）：完整保存到自己的电脑，再用它测试登录",
                    "The private key is shown below (only once): save all of it on your computer, then use it to test logging in",
                )
                .to_string(),
            );
        }
        let reboot = std::path::Path::new("/var/run/reboot-required").exists();
        if !todo.is_empty() {
            out(String::new());
            report::todo_head(out, pick("接下来请处理：", "Next, please:"));
            for (i, t) in todo.iter().enumerate() {
                report::todo(out, format!("{}. {t}", i + 1));
            }
        }
        if reboot {
            report::reboot(out, "有系统更新需要重启后才能生效");
        }
        Ok(())
    });
    if let Some(Step::Report(t, _)) = b.total.steps.last_mut() {
        *t = "一键优化总结".into();
    }
    let mut total = b.total;
    dedupe_index_refresh(&mut total);
    // 确认框只列关键提醒（逐项的说明在执行输出中）：会影响登录的改动、要保存的私钥、跳过的项目
    total.notes.clear();
    if new_port.is_some() || key_added || password_ok {
        total.note("本次会改变 SSH 登录方式，执行后请按以下提示操作，否则可能无法再登录服务器：");
    }
    if let Some(port) = new_port {
        total.note(crate::i18n::pick(
            format!("SSH 端口将改为 {port}：先在安全组放行，用新端口测试登录成功后再断开当前连接"),
            format!("The SSH port will change to {port}: allow it in the security group, and disconnect only after logging in on the new port works"),
        ));
    }
    if key_added {
        total.note(crate::i18n::pick(
            "私钥不写入执行记录：全部步骤结束后显示在输出的最后，只显示一次，请立即保存",
            "The private key is not saved in the job log: it is shown once, at the end of the output, after all steps; save it right away",
        ));
    }
    if password_ok {
        total.note("将关闭密码登录，之后只能用密钥登录");
    }
    total.notes.extend(b.skipped);
    Ok(total)
}

/// 跳过原因只保留第一句（括号里的补充说明与「也可以…」的建议去掉），确认框中一行能读完。
fn brief(reason: &str) -> &str {
    let end = reason.find(['（', '；', '(']).unwrap_or(reason.len());
    reason[..end].trim_end_matches(['，', '。', ' '])
}

/// 多个项目各自安装软件包时都会先刷新软件源索引（apt-get update），只保留第一次。
/// 中间若有修改软件源的步骤则保留下一次刷新。
fn dedupe_index_refresh(plan: &mut Plan) {
    let mut seen = false;
    plan.steps.retain(|step| {
        let Step::Run(c) = step else { return true };
        let text = c.summary(Privilege::Root);
        if text.contains("sources.list") || text.contains(".repo") || text.contains("repos.d") {
            seen = false;
            return true;
        }
        let refresh = text.ends_with("apt-get update") || text == "apk update";
        if !refresh {
            return true;
        }
        let keep = !seen;
        seen = true;
        keep
    });
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    const SSHD: &str = "Port 22\nPasswordAuthentication yes\n";

    #[test]
    fn rejects_empty_and_unknown() {
        let ctx = Ctx::fake("/nonexistent");
        assert!(plan(&ctx, "").is_err());
        assert!(plan(&ctx, "update,nope").unwrap_err().contains("nope"));
    }

    #[test]
    fn combines_items_and_dedupes_refresh() {
        let (dir, ctx) = fake_root("oneclick", &[("/etc/ssh/sshd_config", SSHD)]);
        let p = plan(&ctx, "update,zsh,auto_update").unwrap();
        let t = text(&p);
        assert!(t.contains("━━ 更新系统软件包 ━━") && t.contains("━━ zsh + Starship"));
        assert_eq!(t.matches("apt-get update").count(), 1, "{t}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ssh_changes_are_merged() {
        let (dir, mut ctx) = fake_root("oneclick-ssh", &[("/etc/ssh/sshd_config", SSHD)]);
        ctx.cmds.insert("sshd".into());
        ctx.cmds.insert("ssh-keygen".into());
        let p = plan(&ctx, "fail2ban,ssh_port,ssh_key,ssh_password").unwrap();
        let t = text(&p);
        assert_eq!(p.risk, Risk::Danger);
        // 整个任务留在模拟终端中执行，私钥在全部步骤结束后单独显示
        assert!(!p.foreground);
        assert!(
            p.reveal
                .as_ref()
                .is_some_and(|r| r.lines.iter().any(|l| l.contains("ssh -i")))
        );
        // 同一次写入同时包含新端口与关闭密码登录
        assert_eq!(t.matches("cat > /etc/ssh/sshd_config").count(), 1, "{t}");
        assert!(t.contains("PasswordAuthentication no"));
        let port = t
            .lines()
            .find_map(|l| l.strip_prefix("# SSH 端口：22 → "))
            .expect("new port")
            .to_string();
        assert!(t.contains(&format!("Port {port}")));
        // fail2ban 与登录提示使用新端口
        assert!(t.contains(&format!("port = {port}")), "{t}");
        let reveal = p.reveal.as_ref().expect("reveal");
        assert!(reveal.lines.iter().any(|l| l.contains(&format!("-p {port}"))));
        // 结果汇总：SSH 一节与最后的总结
        assert!(t.contains("report"), "{t}");
        // 生成密钥在修改 sshd 之前
        assert!(t.find("ssh-keygen -q").unwrap() < t.find("cat > /etc/ssh/sshd_config").unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concise_notes_and_new_items() {
        assert_eq!(
            brief("还没有获取到出口 IP 的时区（需要联网）；也可以直接输入时区名"),
            "还没有获取到出口 IP 的时区"
        );
        let (dir, mut ctx) = fake_root("oneclick-ntp", &[("/etc/ssh/sshd_config", SSHD)]);
        // 没有 timedatectl：跳过时间同步；常用工具都装好了：跳过
        for t in ["curl", "wget", "unzip", "htop", "jq", "mtr"] {
            ctx.cmds.insert(t.into());
        }
        ctx.cmds.remove("timedatectl");
        let p = plan(&ctx, "tools,ntp,tcp").unwrap();
        assert!(
            p.notes.iter().any(|n| n.contains("跳过「开启时间同步")),
            "{:?}",
            p.notes
        );
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("跳过「安装常用工具") && n.contains("都已安装"))
        );
        // 各项自己的注意事项写进执行输出，不进确认框
        assert!(p.notes.iter().all(|n| n.starts_with("跳过")), "{:?}", p.notes);
        assert!(text(&p).contains("  ! "), "{}", text(&p));
        ctx.cmds.insert("timedatectl".into());
        ctx.cmds.remove("jq");
        let t = text(&plan(&ctx, "tools,ntp").unwrap());
        assert!(t.contains("timedatectl set-ntp true"), "{t}");
        assert!(t.contains("apt-get install -y jq\n"), "只装缺少的\n{t}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn password_off_without_key_is_skipped() {
        let (dir, mut ctx) = fake_root("oneclick-nokey", &[("/etc/ssh/sshd_config", SSHD)]);
        ctx.cmds.insert("sshd".into());
        let p = plan(&ctx, "tcp,ssh_password").unwrap();
        assert!(p.notes.iter().any(|n| n.contains("跳过「关闭密码登录")));
        assert!(!text(&p).contains("PasswordAuthentication no"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
