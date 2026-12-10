//! 终端美化中提示符以外的内容：SSH 登录后的欢迎信息。
//!
//! 欢迎信息写入 /etc/profile.d/yuju-motd.sh（bash / sh 登录 shell 加载）；系统装有 zsh 时
//! 在 zlogin 中也加载它（zsh 不读 /etc/profile.d）。选择 yuju 的欢迎信息时同时隐藏系统自带的
//! 冗长信息（/etc/motd 备份后清空、motd 新闻与帮助链接取消执行权限），「恢复系统默认」全部还原。

use super::report::{self, fail, info, ok};
use super::{Category, Ctx, Input, Item, Plan, Risk, Seg, TextSpec};
use crate::exec::{CommandSpec, shell_quote};

pub const MOTD: &str = "/etc/profile.d/yuju-motd.sh";
const ZLOGIN_BEGIN: &str = "# >>> yuju motd >>>";
const ZLOGIN_END: &str = "# <<< yuju motd <<<";
/// 隐藏系统自带信息时取消执行权限的脚本（Debian / Ubuntu）。
const NOISY: &[&str] = &[
    "/etc/update-motd.d/10-help-text",
    "/etc/update-motd.d/50-motd-news",
    "/etc/update-motd.d/91-release-upgrade",
];
const CUSTOM_MAX: usize = 600;

/// 登录信息的选项：(选项, 说明)。「自定义」由输入框提供。
pub const STYLES: &[(&str, &str)] = &[
    ("yuju", "YujuToolBox 风格：樱桃标志、彩色资源条与常用提示"),
    ("simple", "简洁：主机、系统、运行时间、负载、内存、磁盘、IP"),
    ("default", "恢复系统默认（移除 yuju 的欢迎信息）"),
];

/// 没有保存过自定义文字时的示例。
pub const CUSTOM_EXAMPLE: &str = "欢迎回来，{user}！\\n{host} · {ip} · {os}";

/// 自定义文字的预览：`\n` 分行，占位符换成示例值（与其他预览的示例主机一致）。
pub fn custom_preview(text: &str) -> Vec<String> {
    const SAMPLE: &[(&str, &str)] = &[
        ("{user}", "root"),
        ("{host}", "web-01"),
        ("{ip}", "203.0.113.7"),
        ("{os}", "Debian GNU/Linux 13"),
        ("{uptime}", "15 days"),
        ("{load}", "0.08 0.03 0.01"),
        ("{mem}", "1.7G / 5.8G"),
        ("{disk}", "8.5G / 98G"),
        ("{date}", "2026-12-09 09:30"),
    ];
    text.split("\\n")
        .map(|l| SAMPLE.iter().fold(l.to_string(), |acc, (k, v)| acc.replace(k, v)))
        .collect()
}

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "beauty.motd",
        title: "登录信息",
        category: Category::Beautify,
        summary: "SSH 登录后显示的欢迎信息：恢复系统默认、简洁的系统信息、YujuToolBox 风格（樱桃标志与彩色资源条），或自定义文字（可插入主机名、IP 等）。选择 yuju 的欢迎信息时会隐藏系统自带的冗长信息，恢复默认时还原；bash 与 zsh 都会显示。",
        input: Input::Choice {
            prompt: "登录信息（切换时下方预览效果）",
            options: STYLES,
            custom: Some(TextSpec {
                prompt: "自定义欢迎文字",
                hint: "用 \\n 换行；可插入 {user} {host} {ip} {os} {uptime} {load} {mem} {disk} {date}，如：欢迎回来 {user}\\n{host} · {ip}",
                default: |c| custom_text(c).unwrap_or_else(|| CUSTOM_EXAMPLE.into()),
            }),
            pick: None,
        },
        status: |c| {
            Some(
                match style_of(c) {
                    Some("yuju") => "YujuToolBox 风格",
                    Some("simple") => "简洁",
                    Some("custom") => "自定义",
                    Some(_) => "yuju 欢迎信息",
                    None => "系统默认",
                }
                .into(),
            )
        },
        plan: motd,
    }]
}

/// 当前 yuju 欢迎信息的风格（脚本第二行的标记）。
pub fn style_of(ctx: &Ctx) -> Option<&'static str> {
    let s = ctx.read_priv(MOTD)?;
    Some(
        ["yuju", "simple", "custom"]
            .into_iter()
            .find(|k| s.contains(&format!("# yuju-style: {k}\n")))
            .unwrap_or("other"),
    )
}

/// 已保存的自定义文字（脚本中的标记行），用作下次编辑的预填内容。
pub fn custom_text(ctx: &Ctx) -> Option<String> {
    let s = ctx.read_priv(MOTD)?;
    s.lines()
        .find_map(|l| l.strip_prefix("# yuju-text: "))
        .map(str::to_string)
}

/// 所有风格共用的开头：只在交互式 shell 中显示一次，并采集要用到的信息。
fn header(style: &str) -> String {
    format!(
        r#"# yuju 登录信息（由 yuju 生成；在 yuju「终端美化 › 登录信息」中可恢复系统默认）
# yuju-style: {style}
case $- in *i*) ;; *) return 0 2>/dev/null || exit 0 ;; esac
[ -n "$YUJU_MOTD_SHOWN" ] && return 0
export YUJU_MOTD_SHOWN=1
_y_user=${{USER:-$(id -un)}}
_y_host=$(hostname 2>/dev/null || cat /etc/hostname)
_y_os=$( . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME" )
_y_up=$(uptime -p 2>/dev/null | sed 's/^up //')
_y_load=$(cut -d' ' -f1-3 /proc/loadavg)
_y_mem=$(free -h 2>/dev/null | awk '/^Mem:/ {{print $3 " / " $2}}')
_y_memp=$(free 2>/dev/null | awk '/^Mem:/ {{if ($2) printf "%d", $3*100/$2; else print 0}}')
_y_disk=$(df -h / 2>/dev/null | awk 'NR==2 {{print $3 " / " $2}}')
_y_diskp=$(df / 2>/dev/null | awk 'NR==2 {{gsub("%","",$5); print $5+0}}')
_y_ip=$(hostname -I 2>/dev/null | awk '{{print $1}}')
_y_date=$(date '+%Y-%m-%d %H:%M')
"#
    )
}

const FOOTER: &str = "unset _y_user _y_host _y_os _y_up _y_load _y_mem _y_memp _y_disk _y_diskp _y_ip _y_date\n";

fn simple_script() -> String {
    let (up, load, mem, disk) = labels();
    format!(
        r#"{}printf '\n  \033[1;35m%s\033[0m  \033[2m%s\033[0m\n' "$_y_host" "$_y_os"
printf '  \033[2m{up}\033[0m %s    \033[2m{load}\033[0m %s\n' "$_y_up" "$_y_load"
printf '  \033[2m{mem}\033[0m %s    \033[2m{disk}\033[0m %s    \033[2mIP\033[0m %s\n\n' "$_y_mem" "$_y_disk" "$_y_ip"
{FOOTER}"#,
        header("simple")
    )
}

/// 像素樱桃（与界面右下角的小樱桃同一风格，放大成两行）：每两行像素合成一行字符（▀ ▄）。
/// g 深绿果梗、G 浅绿叶子、H 高光、R 果实、D 暗部。
const CHERRY: [&str; 4] = ["...gGG", "..g.g.", ".HR.HR", ".RD.RD"];

/// 像素颜色：(256 色编号, 对应的 RGB，用于预览)。
type Pixel = Option<(u8, u32)>;

fn cherry_color(c: u8) -> Pixel {
    Some(match c {
        b'g' => (28, 0x008700),
        b'G' => (113, 0x87d75f),
        b'H' => (204, 0xff5f87),
        b'R' => (160, 0xd70000),
        b'D' => (88, 0x870000),
        _ => return None,
    })
}

/// 第 `row` 行字符（0 或 1）的每一格：(字符, 前景, 背景)。
fn cherry_cells(row: usize) -> Vec<(&'static str, Pixel, Pixel)> {
    CHERRY[row * 2]
        .bytes()
        .zip(CHERRY[row * 2 + 1].bytes())
        .map(|(a, b)| match (cherry_color(a), cherry_color(b)) {
            (None, None) => (" ", None, None),
            (Some(a), None) => ("▀", Some(a), None),
            (None, Some(b)) => ("▄", Some(b), None),
            (Some(a), Some(b)) => ("▀", Some(a), Some(b)),
        })
        .collect()
}

/// 樱桃第 `row` 行的终端转义序列（256 色）。
fn cherry_ansi(row: usize) -> String {
    let mut out = String::new();
    for (ch, fg, bg) in cherry_cells(row) {
        if let Some((c, _)) = fg {
            out.push_str(&format!("\\033[38;5;{c}m"));
        }
        if let Some((c, _)) = bg {
            out.push_str(&format!("\\033[48;5;{c}m"));
        }
        out.push_str(ch);
        if fg.is_some() || bg.is_some() {
            out.push_str("\\033[0m");
        }
    }
    out
}

fn yuju_script() -> String {
    let (up, load, mem, disk) = labels();
    let tip = crate::i18n::pick("输入 yuju 打开工具箱", "type yuju to open the toolbox");
    format!(
        r#"{}# 20 格 ■ 资源条：绿 → 黄（70%）→ 红（90%）
_y_bar() {{ awk -v p="$1" 'BEGIN {{ n = int(p * 20 / 100 + 0.5); c = (p >= 90) ? "31" : (p >= 70) ? "33" : "32"; s = ""; for (i = 0; i < 20; i++) s = s ((i < n) ? "\033[" c "m■" : "\033[2;37m■"); printf "%s\033[0m", s }}'; }}
printf '\n'
printf '  {c0}  \033[1;35mYujuToolBox\033[0m \033[2m·\033[0m \033[1m%s\033[0m\n' "$_y_host"
printf '  {c1}  \033[2m%s · {up} %s · %s\033[0m\n\n' "$_y_os" "$_y_up" "$_y_date"
printf '  \033[2m{mem}\033[0m  %s \033[1m%3s%%\033[0m  \033[2m%s\033[0m\n' "$(_y_bar "$_y_memp")" "$_y_memp" "$_y_mem"
printf '  \033[2m{disk}\033[0m  %s \033[1m%3s%%\033[0m  \033[2m%s\033[0m\n' "$(_y_bar "$_y_diskp")" "$_y_diskp" "$_y_disk"
printf '  \033[2m{load}\033[0m  %s    \033[2mIP\033[0m %s\n\n' "$_y_load" "$_y_ip"
command -v yuju >/dev/null 2>&1 && printf '  \033[2m✿ {tip}\033[0m\n\n'
unset -f _y_bar
{FOOTER}"#,
        header("yuju"),
        c0 = cherry_ansi(0),
        c1 = cherry_ansi(1),
    )
}

/// 自定义文字：`\n` 换行，`{host}` 等占位符替换为对应的信息；其余文字原样显示。
fn custom_script(text: &str) -> String {
    const VARS: &[(&str, &str)] = &[
        ("{user}", "${_y_user}"),
        ("{host}", "${_y_host}"),
        ("{ip}", "${_y_ip}"),
        ("{os}", "${_y_os}"),
        ("{uptime}", "${_y_up}"),
        ("{load}", "${_y_load}"),
        ("{mem}", "${_y_mem}"),
        ("{disk}", "${_y_disk}"),
        ("{date}", "${_y_date}"),
    ];
    let mut out = header("custom");
    out.push_str(&format!("# yuju-text: {text}\nprintf '\\n'\n"));
    for line in text.split("\\n") {
        // 双引号中的 \ " $ ` 需要转义，占位符换成变量
        let mut s = String::new();
        let mut rest = line;
        'outer: while !rest.is_empty() {
            for (k, v) in VARS {
                if let Some(r) = rest.strip_prefix(k) {
                    s.push_str(v);
                    rest = r;
                    continue 'outer;
                }
            }
            let c = rest.chars().next().unwrap_or(' ');
            if matches!(c, '\\' | '"' | '$' | '`') {
                s.push('\\');
            }
            s.push(c);
            rest = &rest[c.len_utf8()..];
        }
        out.push_str(&format!("printf '  \\033[1;35m%s\\033[0m\\n' \"{s}\"\n"));
    }
    out.push_str("printf '\\n'\n");
    out.push_str(FOOTER);
    out
}

fn labels() -> (&'static str, &'static str, &'static str, &'static str) {
    if crate::i18n::is_zh() {
        ("运行", "负载", "内存", "磁盘")
    } else {
        ("Up", "Load", "Mem ", "Disk")
    }
}

/// zsh 的 zlogin 文件（Debian / Ubuntu / Alpine 在 /etc/zsh 下）。
fn zlogin(ctx: &Ctx) -> &'static str {
    if ctx.exists("/etc/zsh") {
        "/etc/zsh/zlogin"
    } else {
        "/etc/zlogin"
    }
}

/// 在 zsh 的 zlogin 中加载（或移除）欢迎信息；没有 zsh 或无需改动时返回空。
pub fn zsh_hook(ctx: &Ctx, on: bool) -> Vec<CommandSpec> {
    let path = zlogin(ctx);
    let existing = ctx.read_priv(path).unwrap_or_default();
    if on && !ctx.has("zsh") && !ctx.exists("/etc/zsh") {
        return Vec::new();
    }
    let line = format!("[ -r {MOTD} ] && . {MOTD}");
    let new = merge_block(&existing, ZLOGIN_BEGIN, ZLOGIN_END, on.then_some(line.as_str()));
    if new == existing {
        return Vec::new();
    }
    let mut w = CommandSpec::write_file(path, new.clone()).label(if on {
        format!("在 {path} 中加载欢迎信息（zsh 不读 /etc/profile.d）")
    } else {
        format!("从 {path} 中移除 yuju 的欢迎信息")
    });
    w.preview = Some(crate::exec::line_diff(&existing, &new));
    vec![w]
}

/// 正在安装 zsh 时加载欢迎信息（此时 zsh 可能还没装上，按发行版选 zlogin 位置）。
pub fn zsh_hook_installing(ctx: &Ctx) -> Vec<CommandSpec> {
    if ctx.has("zsh") || ctx.exists("/etc/zsh") {
        return zsh_hook(ctx, true);
    }
    let path = match ctx.family() {
        super::Family::Debian | super::Family::Alpine => "/etc/zsh/zlogin",
        _ => "/etc/zlogin",
    };
    let existing = ctx.read_priv(path).unwrap_or_default();
    let line = format!("[ -r {MOTD} ] && . {MOTD}");
    let new = merge_block(&existing, ZLOGIN_BEGIN, ZLOGIN_END, Some(line.as_str()));
    if new == existing {
        return Vec::new();
    }
    vec![CommandSpec::write_file(path, new).label(format!("在 {path} 中加载欢迎信息（zsh 不读 /etc/profile.d）"))]
}

/// 替换（或移除）配置文件中 yuju 的配置块，其余内容保持不变。
pub fn merge_block(existing: &str, begin: &str, end: &str, block: Option<&str>) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in existing.lines() {
        if line.trim() == begin {
            skipping = true;
            continue;
        }
        if skipping {
            skipping = line.trim() != end;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if let Some(b) = block {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&format!("{begin}\n{b}\n{end}\n"));
    } else {
        while out.ends_with("\n\n") {
            out.pop();
        }
    }
    out
}

fn motd(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Change);
    let input = input.trim();
    if input == "default" {
        let backup = super::backup_path("/etc/motd");
        let hidden: Vec<&str> = NOISY.iter().copied().filter(|f| ctx.exists(f)).collect();
        let zsh = zsh_hook(ctx, false);
        if !ctx.exists(MOTD) && !ctx.exists(&backup) && zsh.is_empty() {
            return Err("没有 yuju 的欢迎信息，已是系统默认".into());
        }
        if ctx.exists(MOTD) {
            p.run(
                CommandSpec::new("rm", ["-f", MOTD])
                    .root()
                    .label(format!("删除 {MOTD}")),
            );
        }
        p.runs(zsh);
        if ctx.exists(&backup) {
            p.run(
                CommandSpec::new("mv", ["-f", backup.as_str(), "/etc/motd"])
                    .root()
                    .label("还原系统自带的 /etc/motd"),
            );
        }
        if !hidden.is_empty() {
            let files = hidden.iter().map(|f| shell_quote(f)).collect::<Vec<_>>().join(" ");
            p.run(
                CommandSpec::shell(&format!("chmod +x {files}"))
                    .root()
                    .label("恢复 motd 新闻、帮助链接与版本升级提示"),
            );
        }
        p.note("下次 SSH 登录时显示系统自带的欢迎信息");
        p.report(|out| {
            if std::path::Path::new(MOTD).exists() {
                fail(out, format!("{MOTD} 仍然存在"));
            } else {
                ok(out, "已恢复系统默认的登录信息，下次 SSH 登录时生效");
            }
            Ok(())
        });
        return Ok(p);
    }
    let script = match input {
        "yuju" => yuju_script(),
        "simple" => simple_script(),
        text => {
            if text.is_empty() {
                return Err("请填写欢迎文字".into());
            }
            if text.chars().count() > CUSTOM_MAX {
                return Err(format!("欢迎文字太长（最多 {CUSTOM_MAX} 个字符）"));
            }
            if text.chars().any(char::is_control) {
                return Err("欢迎文字不能包含控制字符，换行请用 \\n".into());
            }
            custom_script(text)
        }
    };
    p.run(CommandSpec::write_file(MOTD, script));
    p.runs(zsh_hook(ctx, true));
    // 隐藏系统自带的冗长信息（可在「恢复系统默认」中还原）
    let backup = super::backup_path("/etc/motd");
    if ctx.read_priv("/etc/motd").is_some_and(|s| !s.trim().is_empty()) && !ctx.exists(&backup) {
        p.run(super::backup("/etc/motd"));
        p.run(CommandSpec::write_file("/etc/motd", ""));
    }
    let noisy: Vec<String> = NOISY.iter().filter(|f| ctx.exists(f)).map(|f| shell_quote(f)).collect();
    if !noisy.is_empty() {
        p.run(
            CommandSpec::shell(&format!("chmod -x {}", noisy.join(" ")))
                .root()
                .label("隐藏 motd 新闻、帮助链接与版本升级提示"),
        );
    }
    p.note("下次 SSH 登录时显示（bash 与 zsh 都会显示）；系统自带的冗长信息已隐藏，选择「恢复系统默认」可还原");
    let style = match input {
        "yuju" | "simple" => input.to_string(),
        _ => "custom".to_string(),
    };
    p.report(move |out| {
        let label = match style.as_str() {
            "yuju" => "YujuToolBox 风格",
            "simple" => "简洁",
            _ => "自定义文字",
        };
        if !report::read(MOTD).contains(&format!("# yuju-style: {style}")) {
            fail(out, format!("{MOTD} 没有写入成功"));
            return Ok(());
        }
        ok(
            out,
            format!("登录信息已设置为「{label}」，下次 SSH 登录时显示（bash 与 zsh 都会显示）"),
        );
        info(out, "系统自带的冗长信息已隐藏，选择「恢复系统默认」可还原");
        // 按登录时的方式运行一次，显示实际效果
        let shown = std::process::Command::new("sh")
            .args(["-ic", &format!(". {MOTD}")])
            .env_remove("YUJU_MOTD_SHOWN")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim_matches('\n').to_string());
        if let Some(text) = shown.filter(|t| !t.trim().is_empty()) {
            out(String::new());
            info(out, "登录时的效果：");
            for line in text.lines() {
                out(line.to_string());
            }
        }
        Ok(())
    });
    Ok(p)
}

/// 樱桃第 `row` 行的预览片段。
fn cherry_segs(row: usize) -> Vec<Seg> {
    cherry_cells(row)
        .into_iter()
        .map(|(ch, fg, bg)| Seg::new(ch, fg.map(|c| c.1), bg.map(|c| c.1), false))
        .collect()
}

/// 选项效果预览（示例主机 web-01）。
pub fn preview(option: &str) -> Option<Vec<Vec<Seg>>> {
    const PINK: u32 = 0xc678dd;
    const DIM: u32 = 0x7f848e;
    const GREEN: u32 = 0x98c379;
    const FG: u32 = 0xc8ccd4;
    let t = |text: &'static str, fg: u32| Seg::new(text, Some(fg), None, false);
    let b = |text: &'static str, fg: u32| Seg::new(text, Some(fg), None, true);
    let zh = crate::i18n::is_zh();
    let pk = |z: &'static str, e: &'static str| if zh { z } else { e };
    Some(match option {
        "yuju" => vec![
            [vec![t(" ", FG)], cherry_segs(0), vec![t("  ", FG)]]
                .concat()
                .into_iter()
                .chain([b("YujuToolBox", PINK), t(" · ", DIM), b("web-01", FG)])
                .collect(),
            [vec![t(" ", FG)], cherry_segs(1), vec![t("  ", FG)]]
                .concat()
                .into_iter()
                .chain([t(
                    pk(
                        "Debian GNU/Linux 13 · 运行 15 天 · 2026-12-09 09:30",
                        "Debian GNU/Linux 13 · Up 15 days · 2026-12-09 09:30",
                    ),
                    DIM,
                )])
                .collect(),
            vec![
                t(pk(" 内存  ", " Mem   "), DIM),
                t("■■■■■■", GREEN),
                t("■■■■■■■■■■■■■■", 0x3e4451),
                b("  30%", FG),
                t("  1.7G / 5.8G", DIM),
            ],
            vec![
                t(pk(" 磁盘  ", " Disk  "), DIM),
                t("■■", GREEN),
                t("■■■■■■■■■■■■■■■■■■", 0x3e4451),
                b("   8%", FG),
                t("  8.3G / 98G", DIM),
            ],
            vec![
                t(pk(" 负载  ", " Load  "), DIM),
                t("0.12 0.10 0.05", FG),
                t("    IP ", DIM),
                t("203.0.113.7", FG),
            ],
            vec![t(
                pk(" ✿ 输入 yuju 打开工具箱", " ✿ type yuju to open the toolbox"),
                DIM,
            )],
        ],
        "simple" => vec![
            vec![b("web-01", PINK), t("  Debian GNU/Linux 13 (trixie)", DIM)],
            vec![
                t(pk("运行 ", "Up "), DIM),
                t(pk("15 days, 2 hours", "15 days, 2 hours"), FG),
                t(pk("    负载 ", "    Load "), DIM),
                t("0.12 0.10 0.05", FG),
            ],
            vec![
                t(pk("内存 ", "Mem "), DIM),
                t("1.7G / 5.8G", FG),
                t(pk("    磁盘 ", "    Disk "), DIM),
                t("8.3G / 98G", FG),
                t("    IP ", DIM),
                t("203.0.113.7", FG),
            ],
        ],
        "default" => vec![
            vec![t("Linux web-01 6.12.38+deb13-amd64 #1 SMP x86_64", FG)],
            vec![t(
                "The programs included with the Debian GNU/Linux system are free software;",
                DIM,
            )],
            vec![t(
                "the exact distribution terms for each program are described in the",
                DIM,
            )],
            vec![t("individual files in /usr/share/doc/*/copyright.", DIM)],
            vec![t("Last login: Tue Dec  9 09:30:12 2026 from 198.51.100.7", FG)],
        ],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::testutil::{fake_root, text};

    #[test]
    fn merge_block_replaces_and_removes() {
        let rc = "export A=1\n";
        let on = merge_block(rc, ZLOGIN_BEGIN, ZLOGIN_END, Some("x"));
        assert_eq!(on, format!("export A=1\n\n{ZLOGIN_BEGIN}\nx\n{ZLOGIN_END}\n"));
        assert_eq!(merge_block(&on, ZLOGIN_BEGIN, ZLOGIN_END, Some("x")), on);
        assert_eq!(merge_block(&on, ZLOGIN_BEGIN, ZLOGIN_END, None), "export A=1\n");
    }

    #[test]
    fn motd_plans() {
        let (dir, ctx) = fake_root(
            "motd",
            &[
                ("/etc/motd", "Welcome\n"),
                ("/etc/update-motd.d/50-motd-news", "#!/bin/sh\n"),
                ("/etc/zsh/zshrc", ""),
            ],
        );
        let t = text(&motd(&ctx, "yuju").unwrap());
        assert!(t.contains(MOTD) && t.contains("# yuju-style: yuju"), "{t}");
        assert!(
            t.contains("/etc/motd.yuju-bak") && t.contains("chmod -x") && t.contains("50-motd-news"),
            "{t}"
        );
        assert!(t.contains("/etc/zsh/zlogin"), "zsh 也加载\n{t}");
        let has_report = |p: Plan| p.steps.iter().any(|s| matches!(s, crate::exec::Step::Report(..)));
        assert!(has_report(motd(&ctx, "yuju").unwrap()), "完成后给出结果与效果");
        assert!(text(&motd(&ctx, "simple").unwrap()).contains("# yuju-style: simple"));
        // 没有 yuju 的欢迎信息时无需恢复
        assert!(motd(&ctx, "default").is_err());
        assert!(motd(&ctx, "").is_err());
        assert!(motd(&ctx, &"x".repeat(700)).is_err());
        let _ = std::fs::remove_dir_all(dir);

        let (dir, ctx) = fake_root(
            "motd-restore",
            &[
                (MOTD, "# yuju-style: yuju\n"),
                ("/etc/motd.yuju-bak", "Welcome\n"),
                ("/etc/update-motd.d/50-motd-news", "#!/bin/sh\n"),
            ],
        );
        let t = text(&motd(&ctx, "default").unwrap());
        assert!(
            t.contains(&format!("rm -f {MOTD}"))
                && t.contains("/etc/motd.yuju-bak /etc/motd")
                && t.contains("chmod +x"),
            "{t}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 自定义文字：占位符换成变量，其余字符在双引号中安全转义；生成的脚本语法正确并能显示。
    #[test]
    fn custom_text_is_safe() {
        let s = custom_script(r#"Hi {user} $(rm -rf /) `id` "q" \n{host}"#);
        assert!(s.contains("${_y_user}") && s.contains("${_y_host}"), "{s}");
        assert!(s.contains(r#"\$(rm -rf /) \`id\` \"q\""#), "{s}");
        let dir = std::env::temp_dir().join(format!("yuju-motd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, script) in [("custom", s), ("yuju", yuju_script()), ("simple", simple_script())] {
            let f = dir.join(name);
            std::fs::write(&f, &script).unwrap();
            let out = std::process::Command::new("sh")
                .arg("-ic")
                .arg(format!(". {}", f.display()))
                .env_remove("YUJU_MOTD_SHOWN")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
            assert!(!text.trim().is_empty(), "{name} 没有输出");
            if name == "custom" {
                assert!(text.contains("$(rm -rf /)") && text.contains("\"q\""), "{text}");
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
