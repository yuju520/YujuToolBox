//! sshd 配置编辑。
//!
//! OpenSSH 对大多数选项采用“首次出现生效”，而 Debian/Ubuntu/RHEL 的主配置在开头
//! `Include /etc/ssh/sshd_config.d/*.conf`，云镜像常在其中放 `PasswordAuthentication yes`。
//! 因此修改时：主配置的全局段（第一个 `Match` 之前）设置新值，同时把 drop-in 中
//! 同名的生效行注释掉；写入前备份，`sshd -t` 校验失败时自动还原。

use super::{Ctx, Plan, backup, restore};
use crate::exec::CommandSpec;

pub const MAIN: &str = "/etc/ssh/sshd_config";
pub const DROPIN_DIR: &str = "/etc/ssh/sshd_config.d";

/// 对某个选项的修改。
#[derive(Debug, Clone, Copy)]
pub enum Edit<'a> {
    Set(&'a str, &'a str),
    /// 注释掉所有生效行（含 Match 段）。
    Comment(&'a str),
}

/// 行首关键字（忽略大小写），`commented` 表示该行以 `#` 注释。
fn keyword(line: &str) -> Option<(String, bool)> {
    let t = line.trim_start();
    let (commented, body) = match t.strip_prefix('#') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, t),
    };
    let word: String = body.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
    // 关键字后必须是空白或 `=`，排除普通注释句子
    let rest = &body[word.len()..];
    if word.is_empty() || !(rest.starts_with([' ', '\t', '='])) {
        return None;
    }
    Some((word.to_ascii_lowercase(), commented))
}

fn is_match(line: &str) -> bool {
    matches!(keyword(line), Some((k, false)) if k == "match")
}

/// 在全局段设置 `key value`：替换第一个生效行（没有则替换第一个注释行，再没有则插入到
/// 第一个 Match 之前），全局段中其余的生效行注释掉。
pub fn set_option(text: &str, key: &str, value: &str) -> String {
    let lower = key.to_ascii_lowercase();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let global_end = lines.iter().position(|l| is_match(l)).unwrap_or(lines.len());
    let active: Vec<usize> = (0..global_end)
        .filter(|&i| keyword(&lines[i]) == Some((lower.clone(), false)))
        .collect();
    let commented = (0..global_end).find(|&i| keyword(&lines[i]) == Some((lower.clone(), true)));
    let new_line = format!("{key} {value}");
    match (active.first(), commented) {
        (Some(&first), _) => {
            lines[first] = new_line;
            for &i in &active[1..] {
                lines[i] = format!("#{}", lines[i]);
            }
        }
        (None, Some(i)) => lines[i] = new_line,
        (None, None) => lines.insert(global_end, new_line),
    }
    join(lines)
}

/// 注释掉所有生效的 `key` 行。
pub fn comment_option(text: &str, key: &str) -> String {
    let lower = key.to_ascii_lowercase();
    join(
        text.lines()
            .map(|l| {
                if keyword(l) == Some((lower.clone(), false)) {
                    format!("#{l}")
                } else {
                    l.to_string()
                }
            })
            .collect(),
    )
}

fn join(lines: Vec<String>) -> String {
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

/// 全局段中某选项的生效值（首次出现）。
pub fn get_option(text: &str, key: &str) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    text.lines()
        .take_while(|l| !is_match(l))
        .find(|l| keyword(l) == Some((lower.clone(), false)))
        .map(|l| {
            l.trim()
                .split_once([' ', '\t', '='])
                .map(|x| x.1)
                .unwrap_or("")
                .trim_start_matches([' ', '\t', '='])
                .trim()
                .to_string()
        })
}

/// 读取到的 sshd 配置：主文件与 drop-in。
pub struct Config {
    pub main: String,
    pub dropins: Vec<(String, String)>,
}

impl Config {
    pub fn load(ctx: &Ctx) -> Result<Self, String> {
        let main = ctx.read_priv(MAIN).ok_or_else(|| {
            if ctx.exists(MAIN) {
                "无法读取 /etc/ssh/sshd_config，请以 root 或 sudo 运行 yuju".to_string()
            } else {
                "未找到 /etc/ssh/sshd_config（未安装 OpenSSH 服务端？）".to_string()
            }
        })?;
        let includes = main
            .lines()
            .any(|l| matches!(keyword(l), Some((k, false)) if k == "include") && l.contains("sshd_config.d"));
        let dropins = if includes {
            ctx.list_dir(DROPIN_DIR, ".conf")
                .into_iter()
                .filter_map(|p| ctx.read_priv(&p).map(|t| (p, t)))
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self { main, dropins })
    }

    /// 按 sshd 的读取顺序（drop-in 先于主文件其余部分）取生效值。
    pub fn effective(&self, key: &str) -> Option<String> {
        self.dropins
            .iter()
            .find_map(|(_, t)| get_option(t, key))
            .or_else(|| get_option(&self.main, key))
    }

    /// 所有生效的 Port（可多次出现）。
    pub fn ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = std::iter::once(self.main.as_str())
            .chain(self.dropins.iter().map(|(_, t)| t.as_str()))
            .flat_map(|t| {
                t.lines()
                    .take_while(|l| !is_match(l))
                    .filter(|l| keyword(l) == Some(("port".into(), false)))
                    .filter_map(|l| l.split_whitespace().nth(1)?.parse().ok())
                    .collect::<Vec<u16>>()
            })
            .collect();
        if ports.is_empty() {
            ports.push(22);
        }
        ports
    }

    /// 应用修改，返回 (路径, 新内容) 中实际有变化的文件。
    pub fn apply(&self, edits: &[Edit]) -> Vec<(String, String)> {
        let mut changed = Vec::new();
        let mut main = self.main.clone();
        for e in edits {
            main = match *e {
                Edit::Set(k, v) => set_option(&main, k, v),
                Edit::Comment(k) => comment_option(&main, k),
            };
        }
        if main != self.main {
            changed.push((MAIN.to_string(), main));
        }
        for (path, text) in &self.dropins {
            let mut new = text.clone();
            for e in edits {
                let key = match *e {
                    Edit::Set(k, _) | Edit::Comment(k) => k,
                };
                new = comment_option(&new, key);
            }
            if new != *text {
                changed.push((path.clone(), new));
            }
        }
        changed
    }
}

/// 生成“备份 → 写入 → sshd -t 校验（失败还原）→ 重新加载（失败还原并再次重启）”的步骤。
///
/// 返回撤销这次修改的步骤（还原改过的文件并重启 sshd），调用方可以挂在后续的检查上，
/// 例如 [`verify_listening`]；配置没有变化或不重启时为空。
pub fn change(ctx: &Ctx, plan: &mut Plan, edits: &[Edit], restart: bool) -> Result<Vec<CommandSpec>, String> {
    if !ctx.has("sshd") {
        return Err("未找到 sshd（未安装 OpenSSH 服务端？）".into());
    }
    let cfg = Config::load(ctx)?;
    let changed = cfg.apply(edits);
    if changed.is_empty() {
        plan.say("sshd 配置已是目标状态，无需修改");
    }
    for (path, content) in &changed {
        let old = if path == MAIN {
            cfg.main.as_str()
        } else {
            cfg.dropins
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, t)| t.as_str())
                .unwrap_or("")
        };
        plan.run(backup(path));
        plan.run(CommandSpec::edit_file(path, old, content.clone()));
    }
    // 配置没有变化时无需校验与重启
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    let restore_all: Vec<CommandSpec> = changed.iter().map(|(p, _)| restore(p)).collect();
    plan.run(
        CommandSpec::new("sshd", ["-t"])
            .root()
            .label("校验 sshd 配置（失败自动还原）")
            .rollback(restore_all.clone()),
    );
    if !restart {
        return Ok(Vec::new());
    }
    // 服务或 socket 重启失败时还原配置并再次重启，尽量恢复原来的监听与认证方式
    let mut undo = restore_all;
    undo.extend(restart_steps(ctx));
    for step in restart_steps(ctx) {
        plan.run(step.rollback(undo.clone()));
    }
    Ok(undo)
}

/// 确认 sshd（或 ssh.socket）已在 `port` 上监听：10 秒内没有监听时执行 `undo`
/// （还原配置并重启），避免新端口没有生效、旧端口又已关闭，断开后无法再登录。
/// 读取 /proc/net/tcp 与 tcp6 中状态为 LISTEN（0A）的本地端口。
pub fn verify_listening(port: u16, undo: Vec<CommandSpec>) -> CommandSpec {
    let script = format!(
        "i=0
while [ $i -lt 10 ]; do
  grep -qs \":{port:04X} [0-9A-F]*:[0-9A-F]* 0A \" /proc/net/tcp /proc/net/tcp6 && exit 0
  i=$((i + 1))
  sleep 1
done
echo \"sshd 没有在端口 {port} 上监听，将还原原来的 SSH 配置\"
exit 1"
    );
    CommandSpec::shell(&script)
        .label(format!("确认 sshd 已在新端口 {port} 监听（10 秒内没有监听则还原配置）"))
        .rollback(undo)
}

/// 使配置生效。Ubuntu 22.10+ 默认由 ssh.socket 监听端口，需要重新生成 socket 配置。
/// 重启 sshd 不会断开已建立的会话。
pub fn restart_steps(ctx: &Ctx) -> Vec<CommandSpec> {
    if !ctx.systemd {
        let name = if ctx.has("rc-service") { "sshd" } else { "ssh" };
        return vec![super::service(ctx, "restart", name)];
    }
    if ctx.active("ssh.socket") {
        return vec![
            CommandSpec::new("systemctl", ["daemon-reload"]).root(),
            CommandSpec::new("systemctl", ["restart", "ssh.socket"]).root(),
            // 已有的 ssh.service 实例需要重启才能读到新的认证配置
            CommandSpec::new("systemctl", ["try-restart", "ssh.service"]).root(),
        ];
    }
    vec![CommandSpec::new("systemctl", ["restart", service_name(ctx)]).root()]
}

/// Debian/Ubuntu 叫 ssh，RHEL/Arch/SUSE 叫 sshd。
pub fn service_name(ctx: &Ctx) -> &'static str {
    if ctx.unit_exists("ssh.service") { "ssh" } else { "sshd" }
}

/// 打印关键的生效配置，便于确认结果。
pub fn show_effective(keys: &[&str]) -> CommandSpec {
    let pattern = keys.join("|");
    CommandSpec::shell(&format!("sshd -T 2>/dev/null | grep -Ei '^({pattern}) ' || true"))
        .root()
        .label("显示生效的 sshd 配置")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBIAN: &str = "Include /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\n#PasswordAuthentication yes\nKbdInteractiveAuthentication no\nAcceptEnv LANG LC_*\nSubsystem sftp /usr/lib/openssh/sftp-server\n\nMatch User anoncvs\n\tPasswordAuthentication yes\n";

    #[test]
    fn set_replaces_commented_and_respects_match() {
        let t = set_option(DEBIAN, "Port", "2222");
        assert!(t.contains("\nPort 2222\n") && !t.contains("#Port 22"));
        let t = set_option(&t, "PasswordAuthentication", "no");
        assert!(t.contains("\nPasswordAuthentication no\n"));
        // Match 段内的设置保持不变
        assert!(t.contains("\tPasswordAuthentication yes"));
        let t = set_option(&t, "PermitRootLogin", "prohibit-password");
        let pos = |s: &str| t.find(s).unwrap();
        assert!(pos("PermitRootLogin prohibit-password") < pos("Match User"));
        assert_eq!(get_option(&t, "port").as_deref(), Some("2222"));
        assert_eq!(get_option(&t, "PasswordAuthentication").as_deref(), Some("no"));
    }

    #[test]
    fn duplicates_are_commented_and_comment_option_works() {
        let t = set_option("Port 22\nPort 2200\n", "Port", "40000");
        assert_eq!(t, "Port 40000\n#Port 2200\n");
        let t = comment_option(DEBIAN, "AcceptEnv");
        assert!(t.contains("#AcceptEnv LANG LC_*"));
        // 普通注释句子不当作关键字
        assert_eq!(keyword("# This is the sshd server config"), Some(("this".into(), true)));
        assert_eq!(keyword("#Port=22"), Some(("port".into(), true)));
        assert_eq!(keyword("   "), None);
    }

    #[test]
    fn restart_failure_and_missing_listener_roll_back() {
        use crate::ops::testutil::{fake_root, text};
        let (dir, mut ctx) = fake_root("sshd-undo", &[(MAIN, DEBIAN)]);
        ctx.cmds.insert("sshd".into());
        let mut p = Plan::new(crate::ops::Risk::Change);
        let undo = change(&ctx, &mut p, &[Edit::Set("Port", "40000")], true).unwrap();
        // 撤销 = 还原配置 + 重启
        assert!(
            undo.iter()
                .any(|c| c.args.contains(&"/etc/ssh/sshd_config.yuju-bak".to_string()))
        );
        assert!(undo.iter().any(|c| c.program == "systemctl" && c.args[0] == "restart"));
        // 重启步骤失败时执行撤销
        let restart = p.commands().last().unwrap();
        assert_eq!(restart.program, "systemctl");
        assert_eq!(restart.rollback, undo);
        let check = verify_listening(40000, undo.clone());
        assert_eq!(check.rollback, undo);
        // 40000 = 0x9C40，只匹配状态为 LISTEN（0A）的本地端口
        assert!(
            check.args[1].contains("\":9C40 [0-9A-F]*:[0-9A-F]* 0A \""),
            "{}",
            check.args[1]
        );
        let t = text(&p);
        assert!(
            t.contains("↳ 失败时: cp -p /etc/ssh/sshd_config.yuju-bak /etc/ssh/sshd_config"),
            "{t}"
        );
        // 已是目标状态：不修改，也就没有撤销步骤
        let mut p = Plan::new(crate::ops::Risk::Change);
        let none = change(&ctx, &mut p, &[Edit::Comment("NoSuchOption")], true).unwrap();
        assert!(none.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn listening_check_matches_proc_net_tcp() {
        // 用真实的 /proc/net/tcp 格式验证匹配规则：只认本地端口且状态为 LISTEN
        let script = verify_listening(22, Vec::new()).args[1].clone();
        let pattern = script.split('"').nth(1).unwrap().to_string();
        let dir = std::env::temp_dir().join(format!("yuju-listen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tcp = dir.join("tcp");
        let probe = |content: &str| {
            std::fs::write(&tcp, content).unwrap();
            std::process::Command::new("grep")
                .args(["-qs", &pattern, tcp.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        };
        let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        assert!(probe(&format!(
            "{head}   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
        )));
        // 已建立的连接（01）不算监听
        assert!(!probe(&format!(
            "{head}   1: 0100007F:0016 0100007F:D1F2 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0 20 4 30 10 -1\n"
        )));
        // 远端端口是 22 不算
        assert!(!probe(&format!(
            "{head}   2: 0100007F:D1F2 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0 20 4 30 10 -1\n"
        )));
        // IPv6 的监听
        assert!(probe(&format!(
            "{head}   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0\n"
        )));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dropins_override_and_are_neutralised() {
        let cfg = Config {
            main: DEBIAN.into(),
            dropins: vec![(
                "/etc/ssh/sshd_config.d/50-cloud-init.conf".into(),
                "PasswordAuthentication yes\n".into(),
            )],
        };
        assert_eq!(cfg.effective("PasswordAuthentication").as_deref(), Some("yes"));
        assert_eq!(cfg.ports(), vec![22]);
        let changed = cfg.apply(&[Edit::Set("PasswordAuthentication", "no")]);
        assert_eq!(changed.len(), 2);
        assert!(changed[1].1.starts_with("#PasswordAuthentication yes"));
        let after = Config {
            main: changed[0].1.clone(),
            dropins: vec![(changed[1].0.clone(), changed[1].1.clone())],
        };
        assert_eq!(after.effective("PasswordAuthentication").as_deref(), Some("no"));
        // 已是目标状态时不产生修改
        assert!(after.apply(&[Edit::Set("PasswordAuthentication", "no")]).is_empty());
    }
}
