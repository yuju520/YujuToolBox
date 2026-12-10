//! 工具下载：常用工具多选安装、zsh + Starship 终端美化。

use super::report::{self, fail, info, ok, warn};
use super::{Category, Ctx, Family, Input, Item, Plan, Risk, Seg};
use crate::exec::{CommandSpec, shell_quote};
use crate::pkg::CATALOG;

pub fn items() -> Vec<Item> {
    vec![
        Item {
            id: "tools.common",
            title: "常用工具下载",
            category: Category::Tools,
            summary: "从发行版官方软件源多选安装常用工具（curl、htop、btop、tmux、mtr、jq…），已安装的会标出。",
            input: Input::Tools,
            status: |_| {
                let n = CATALOG.iter().filter(|t| t.installed()).count();
                Some(format!("已装 {n}/{}", CATALOG.len()))
            },
            plan: common,
        },
        Item {
            id: "tools.zsh",
            title: "zsh + Starship 终端美化",
            category: Category::Beautify,
            summary: "安装 zsh、自动建议与语法高亮插件和 Starship 提示符，设为默认 shell。提示符有 9 种官方预设风格，选择时可预览效果；已有的 starship.toml 会先备份。.zshrc 中的配置可重复执行而不重复写入。",
            input: Input::Choice {
                prompt: "Starship 提示符风格（切换时下方预览效果）",
                options: STARSHIP_STYLES,
                custom: None,
                pick: None,
            },
            status: |c| {
                let shell = c
                    .read("/etc/passwd")
                    .lines()
                    .find(|l| l.split(':').next() == Some(c.user.name.as_str()))
                    .and_then(|l| l.rsplit(':').next())
                    .map(|s| s.rsplit('/').next().unwrap_or(s).to_string());
                let star = if c.has("starship") { " + starship" } else { "" };
                shell.map(|s| format!("{s}{star}"))
            },
            plan: zsh,
        },
    ]
}

fn common(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let wanted: Vec<&str> = input.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if wanted.is_empty() {
        return Err("请至少选择一个工具（空格勾选）".into());
    }
    let mut pkgs = Vec::new();
    let mut missing = Vec::new();
    for id in &wanted {
        let tool = CATALOG
            .iter()
            .find(|t| t.id == *id)
            .ok_or_else(|| format!("未知工具 {id}"))?;
        match tool.package(pm) {
            Some(pkg) => pkgs.push(pkg),
            None => missing.push(tool.id),
        }
    }
    if pkgs.is_empty() {
        return Err(format!("{} 的软件源中没有所选工具", pm.name()));
    }
    let mut p = Plan::new(Risk::Change);
    p.runs(pm.install(&pkgs));
    if !missing.is_empty() {
        p.note(format!("{} 的软件源中没有：{}，已跳过", pm.name(), missing.join("、")));
    }
    let chosen: Vec<&'static str> = wanted
        .iter()
        .filter_map(|id| CATALOG.iter().find(|t| t.id == *id).map(|t| t.id))
        .collect();
    let skipped: Vec<&'static str> = missing.clone();
    p.report(move |out| {
        let tools: Vec<_> = CATALOG
            .iter()
            .filter(|t| chosen.contains(&t.id) && !skipped.contains(&t.id))
            .collect();
        let (have, lack): (Vec<&crate::pkg::Tool>, Vec<&crate::pkg::Tool>) =
            tools.into_iter().partition(|t| t.installed());
        if !have.is_empty() {
            ok(
                out,
                format!(
                    "已安装 {} 个工具：{}",
                    have.len(),
                    have.iter().map(|t| t.id).collect::<Vec<_>>().join("、")
                ),
            );
        }
        if !lack.is_empty() {
            fail(
                out,
                format!(
                    "以下工具安装后仍找不到命令：{}",
                    lack.iter().map(|t| t.id).collect::<Vec<_>>().join("、")
                ),
            );
        }
        if !skipped.is_empty() {
            warn(out, format!("软件源中没有，已跳过：{}", skipped.join("、")));
        }
        Ok(())
    });
    Ok(p)
}

/// Starship 提示符风格：(选项, 说明)。
pub const STARSHIP_STYLES: &[(&str, &str)] = &[
    ("nerd", "默认布局 + Nerd Font 图标（需 Nerd Font）"),
    ("plain", "纯文本符号（任何字体都能显示）"),
    ("pure", "Pure 极简（任何字体都能显示）"),
    ("bracketed", "方括号分段"),
    ("pastel", "粉彩色块 Powerline（需 Nerd Font）"),
    ("tokyo", "Tokyo Night 色块（需 Nerd Font）"),
    ("gruvbox", "Gruvbox 彩虹色块（需 Nerd Font）"),
    ("catppuccin", "Catppuccin 柔和色块（需 Nerd Font）"),
    ("jetpack", "Jetpack 几何符号（任何字体都能显示）"),
];

/// 选项对应的官方预设名（`starship preset <名称>`）与是否需要 Nerd Font。
pub fn starship_preset(style: &str) -> Option<(&'static str, bool)> {
    Some(match style {
        "nerd" => ("nerd-font-symbols", true),
        "plain" => ("plain-text-symbols", false),
        "pure" => ("pure-preset", false),
        "bracketed" => ("bracketed-segments", false),
        "pastel" => ("pastel-powerline", true),
        "tokyo" => ("tokyo-night", true),
        "gruvbox" => ("gruvbox-rainbow", true),
        "catppuccin" => ("catppuccin-powerline", true),
        "jetpack" => ("jetpack", false),
        _ => return None,
    })
}

/// 提示符效果预览（示例：root 用户在 ~/project，git 分支 main 有改动，Rust 项目）。
pub fn starship_preview(style: &str) -> Option<Vec<Vec<Seg>>> {
    const CYAN: u32 = 0x56b6c2;
    const PURPLE: u32 = 0xc678dd;
    const RED: u32 = 0xe06c75;
    const GREEN: u32 = 0x98c379;
    const FG: u32 = 0xc8ccd4;
    let t = |text: &'static str, fg: u32| Seg::new(text, Some(fg), None, false);
    let b = |text: &'static str, fg: u32| Seg::new(text, Some(fg), None, true);
    let blk = |text: &'static str, fg: u32, bg: u32| Seg::new(text, Some(fg), Some(bg), false);
    // Powerline 分隔符：前一段的背景色作前景，后一段的背景色作背景
    let sep = |from: u32, to: Option<u32>| Seg::new("\u{e0b0}", Some(from), to, false);
    let lines = match style {
        "nerd" => vec![
            vec![
                b("~/project", CYAN),
                t(" on ", FG),
                b("\u{f418} main", PURPLE),
                b(" [!]", RED),
                t(" via ", FG),
                b("\u{e7a8} v1.88.0", RED),
            ],
            vec![b("❯", GREEN)],
        ],
        "plain" => vec![
            vec![
                b("~/project", CYAN),
                t(" on ", FG),
                b("git main", PURPLE),
                b(" [!]", RED),
                t(" via ", FG),
                b("rs v1.88.0", RED),
            ],
            vec![b(">", GREEN)],
        ],
        "pure" => vec![
            vec![t("~/project", 0x61afef), t(" main", 0x7f848e), t("*", 0xffafd7)],
            vec![t("❯", PURPLE)],
        ],
        "bracketed" => vec![
            vec![
                b("~/project", CYAN),
                t(" [", FG),
                b("\u{f418} main", PURPLE),
                t("] [", FG),
                b("!", RED),
                t("] [", FG),
                b("🦀 v1.88.0", RED),
                t("]", FG),
            ],
            vec![b("❯", GREEN)],
        ],
        "pastel" => {
            let (a, c, d, e, g) = (0x9a348e, 0xda627d, 0xfca17d, 0x86bbd8, 0x33658a);
            vec![vec![
                t("░▒▓", a),
                blk(" root ", 0xffffff, a),
                sep(a, Some(c)),
                blk(" ~/project ", 0xffffff, c),
                sep(c, Some(d)),
                blk(" \u{f418} main ! ", 0x1d1d1d, d),
                sep(d, Some(e)),
                blk(" \u{e7a8} v1.88 ", 0x1d1d1d, e),
                sep(e, Some(g)),
                blk(" ♥ 14:30 ", 0xffffff, g),
                sep(g, None),
            ]]
        }
        "tokyo" => {
            let (a, c, d, e, g) = (0xa3aed2, 0x769ff0, 0x394260, 0x212736, 0x1d2230);
            vec![
                vec![
                    t("░▒▓", a),
                    blk(" \u{f31b} ", 0x090c0c, a),
                    sep(a, Some(c)),
                    blk(" ~/project ", 0xe3e5e5, c),
                    sep(c, Some(d)),
                    blk(" \u{f418} main ", c, d),
                    sep(d, Some(e)),
                    blk(" \u{e7a8} v1.88 ", c, e),
                    sep(e, Some(g)),
                    blk(" \u{f43a} 14:30 ", 0xa0a9cb, g),
                    sep(g, None),
                ],
                vec![b("❯", GREEN)],
            ]
        }
        "gruvbox" => {
            let (a, c, d, e, g, w) = (0xd65d0e, 0xd79921, 0x689d6a, 0x458588, 0x3c3836, 0xfbf1c7);
            vec![
                vec![
                    t("\u{e0b6}", a),
                    blk(" \u{f31b} root ", w, a),
                    sep(a, Some(c)),
                    blk(" ~/project ", w, c),
                    sep(c, Some(d)),
                    blk(" \u{f418} main ! ", w, d),
                    sep(d, Some(e)),
                    blk(" \u{e7a8} v1.88 ", w, e),
                    sep(e, Some(g)),
                    blk(" \u{f43a} 14:30 ", w, g),
                    sep(g, None),
                ],
                vec![b("❯", 0x98971a)],
            ]
        }
        "catppuccin" => {
            // Catppuccin Mocha：red / peach / yellow / green / sapphire / lavender，文字为 crust
            let (a, c, d, e, g, k) = (0xf38ba8, 0xfab387, 0xf9e2af, 0xa6e3a1, 0x74c7ec, 0xb4befe);
            let crust = 0x11111b;
            vec![
                vec![
                    t("\u{e0b6}", a),
                    blk("\u{f31b} root ", crust, a),
                    sep(a, Some(c)),
                    blk(" ~/project ", crust, c),
                    sep(c, Some(d)),
                    blk(" \u{f418} main ", crust, d),
                    sep(d, Some(e)),
                    blk(" \u{e7a8} v1.88 ", crust, e),
                    sep(e, Some(g)),
                    blk(" ", crust, g),
                    sep(g, Some(k)),
                    blk(" \u{f43a} 14:30 ", crust, k),
                    t("\u{e0b4}", k),
                ],
                vec![b("❯", e)],
            ]
        }
        "jetpack" => {
            // 左边是用户与提示符，目录、分支与语言版本显示在最右侧（预览中用空白隔开）
            const YELLOW: u32 = 0xe5c07b;
            const BLUE: u32 = 0x61afef;
            vec![vec![
                b("⭘ root", PURPLE),
                t(" ", FG),
                b("◎", YELLOW),
                t("            ", FG),
                t("⌂/project", CYAN),
                t(" main", BLUE),
                b("⎪!⎥", BLUE),
                t(" rs", FG),
                b(" ⊃ 1.88.0", RED),
            ]]
        }
        _ => return None,
    };
    Some(lines)
}

/// 应用风格时写在 starship.toml 末尾的标记（TOML 注释），用来显示当前风格。
pub const STYLE_MARK: &str = "# yuju-style: ";

pub const ZSHRC_BEGIN: &str = "# >>> yuju zsh >>>";
pub const ZSHRC_END: &str = "# <<< yuju zsh <<<";

/// yuju 管理的 .zshrc 片段：插件路径兼容 Debian/Fedora/Arch/Alpine。
pub fn zshrc_block() -> String {
    format!(
        r#"{ZSHRC_BEGIN}
HISTFILE=~/.zsh_history
HISTSIZE=10000
SAVEHIST=10000
setopt share_history hist_ignore_all_dups autocd
autoload -Uz compinit && compinit
zstyle ':completion:*' menu select
for f in /usr/share/zsh-autosuggestions/zsh-autosuggestions.zsh \
         /usr/share/zsh/plugins/zsh-autosuggestions/zsh-autosuggestions.zsh; do
  [ -r "$f" ] && source "$f" && break
done
command -v starship >/dev/null && eval "$(starship init zsh)"
# 语法高亮需要最后加载
for f in /usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh \
         /usr/share/zsh/plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh; do
  [ -r "$f" ] && source "$f" && break
done
{ZSHRC_END}
"#
    )
}

/// 用新的片段替换 .zshrc 中旧的 yuju 片段（没有则追加），保留用户其他内容。
pub fn merge_zshrc(existing: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in existing.lines() {
        if line.trim() == ZSHRC_BEGIN {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == ZSHRC_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&zshrc_block());
    out
}

fn zsh(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let mut p = Plan::new(Risk::Change);
    let mut pkgs = vec!["zsh", "git", "curl"];
    // RHEL/CentOS 官方源没有插件包；其余主流发行版包名一致
    let plugins = match ctx.family() {
        Family::Debian | Family::Arch | Family::Alpine => true,
        Family::Rhel => ctx.os_id == "fedora",
        _ => false,
    };
    if plugins {
        pkgs.extend(["zsh-autosuggestions", "zsh-syntax-highlighting"]);
    }
    if ctx.family() == Family::Alpine {
        // chsh 位于 shadow 包
        pkgs.push("shadow");
    }
    p.runs(pm.install(&pkgs));
    if !ctx.has("starship") {
        // Starship 官方安装脚本：下载对应架构的预编译程序到 /usr/local/bin
        p.run(
            CommandSpec::shell(&super::external_script(
                true,
                "https://starship.rs/install.sh",
                "sh",
                "-y -b /usr/local/bin",
            ))
            .root()
            .label("安装 Starship（官方脚本 starship.rs/install.sh → /usr/local/bin）"),
        );
    }
    let home = ctx.user.home.trim_end_matches('/');
    let zshrc = format!("{home}/.zshrc");
    let existing = ctx.read_priv(&zshrc).unwrap_or_default();
    let mut writes = ctx.user_write(&zshrc, merge_zshrc(&existing));
    if !existing.is_empty() {
        let diff = crate::exec::line_diff(&existing, &merge_zshrc(&existing));
        writes[0].preview = Some(diff);
        writes[0].label = Some(format!("更新 {zshrc} 中 yuju 的配置块"));
    }
    p.runs(writes);
    let (preset, nerd) = starship_preset(input).ok_or_else(|| format!("未知的提示符风格 {input}"))?;
    let cfg_dir = format!("{home}/.config");
    let cfg = format!("{cfg_dir}/starship.toml");
    let mark = format!(
        "printf '\\n{STYLE_MARK}%s\\n' {} >> {}",
        shell_quote(input),
        shell_quote(&cfg)
    );
    // 已有的配置先备份一次（不覆盖更早的备份）再删除，然后写入所选预设：
    // 新版 starship（1.2x）的 `preset -o` 不覆盖已有文件（要加 --force，旧版又没有这个参数）
    let backup = format!(
        "{{ [ ! -f {c} ] || [ -f {c}.yuju.bak ] || cp -p {c} {c}.yuju.bak; }} && rm -f {c}",
        c = shell_quote(&cfg)
    );
    if ctx.user_is_self() {
        p.run(CommandSpec::new("mkdir", ["-p", &cfg_dir]));
        p.run(CommandSpec::shell(&backup).label(format!("备份已有的 {cfg}（如有）后移除，以便写入新预设")));
        p.run(CommandSpec::new("starship", ["preset", preset, "-o", &cfg]));
        p.run(CommandSpec::shell(&mark).label(format!("记录当前风格（{cfg} 末尾的注释）")));
    } else {
        let owner = format!("{}:{}", ctx.user.uid, ctx.user.gid);
        p.run(
            CommandSpec::new(
                "install",
                [
                    "-d",
                    "-o",
                    &ctx.user.uid.to_string(),
                    "-g",
                    &ctx.user.gid.to_string(),
                    &cfg_dir,
                ],
            )
            .root(),
        );
        p.run(
            CommandSpec::shell(&backup)
                .root()
                .label(format!("备份已有的 {cfg}（如有）后移除，以便写入新预设")),
        );
        p.run(CommandSpec::new("starship", ["preset", preset, "-o", &cfg]).root());
        p.run(
            CommandSpec::shell(&mark)
                .root()
                .label(format!("记录当前风格（{cfg} 末尾的注释）")),
        );
        p.run(CommandSpec::new("chown", [owner.as_str(), cfg.as_str()]).root());
    }
    // 已设置登录信息时，zsh 也要加载它（zsh 不读 /etc/profile.d）
    if ctx.exists(super::beautify::MOTD) {
        p.runs(super::beautify::zsh_hook_installing(ctx));
    }
    let user = shell_quote(&ctx.user.name);
    p.run(
        CommandSpec::shell(&format!("chsh -s \"$(command -v zsh)\" {user}"))
            .root()
            .label(format!("把 {} 的默认 shell 设为 zsh", ctx.user.name)),
    );
    p.note(format!(
        "用户 {} 重新登录后进入 zsh；.zshrc 中 yuju 的配置位于标记块内",
        ctx.user.name
    ));
    if nerd {
        p.note("此风格需要在你自己电脑的终端里安装 Nerd Font（如 FiraCode Nerd Font），否则图标会显示为方框");
    }
    p.note(format!(
        "提示符配置写入 {cfg}（starship preset {preset}），原有配置备份为 starship.toml.yuju.bak"
    ));
    let name = ctx.user.name.clone();
    let label = STARSHIP_STYLES
        .iter()
        .find(|o| o.0 == input)
        .map(|o| o.1)
        .unwrap_or(preset);
    p.report(move |out| {
        let shell = report::read("/etc/passwd")
            .lines()
            .find(|l| l.split(':').next() == Some(name.as_str()))
            .and_then(|l| l.rsplit(':').next().map(str::to_string))
            .unwrap_or_default();
        if shell.ends_with("/zsh") {
            ok(out, format!("用户 {name} 的默认 shell 已改为 zsh（{shell}）"));
        } else {
            fail(out, format!("用户 {name} 的默认 shell 仍是 {shell}"));
        }
        match report::cmd("starship", &["--version"]).or_else(|| report::cmd("/usr/local/bin/starship", &["--version"]))
        {
            Some(v) => ok(out, format!("{} 已安装", v.lines().next().unwrap_or("starship"))),
            None => fail(out, "没有找到 starship 命令"),
        }
        info(out, "已启用：命令自动建议、语法高亮、历史记录共享");
        info(out, format!("提示符风格：{label}（{preset}）"));
        info(out, "可以直接进入 zsh 查看效果（会询问；也可以在提示符风格页按 z）");
        Ok(())
    });
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn common_tools_plan() {
        let ctx = Ctx::fake("/nonexistent");
        let t = text(&common(&ctx, "curl,htop").unwrap());
        assert!(t.contains("apt-get install -y curl htop"));
        assert!(common(&ctx, "").is_err());
        assert!(common(&ctx, "nope").is_err());
    }

    #[test]
    fn zshrc_merge_is_idempotent() {
        let user = "export EDITOR=vim\n";
        let once = merge_zshrc(user);
        assert!(once.starts_with(user));
        assert!(once.contains("starship init zsh"));
        assert_eq!(merge_zshrc(&once), once);
        assert_eq!(once.matches(ZSHRC_BEGIN).count(), 1);
    }

    #[test]
    fn zsh_plan() {
        let (dir, mut ctx) = fake_root("zsh", &[("/root/.zshrc", "alias ll='ls -l'\n")]);
        let t = text(&zsh(&ctx, "plain").unwrap());
        assert!(t.contains("apt-get install -y zsh git curl zsh-autosuggestions zsh-syntax-highlighting"));
        assert!(t.contains("starship.rs/install.sh"));
        assert!(t.contains("alias ll='ls -l'"));
        assert!(t.contains("preset plain-text-symbols"));
        // 新版 starship 的 preset -o 不覆盖已有文件：备份后先删除
        assert!(t.contains("&& rm -f /root/.config/starship.toml"), "{t}");
        assert!(t.contains("chsh -s"));
        // 记录当前风格；没有设置登录信息时不改 zlogin
        assert!(
            t.contains("# yuju-style: %s") && t.contains(" plain >> /root/.config/starship.toml"),
            "{t}"
        );
        assert!(!t.contains("zlogin"), "{t}");
        ctx.cmds.insert("starship".into());
        assert!(!text(&zsh(&ctx, "nerd").unwrap()).contains("install.sh"));
        let _ = std::fs::remove_dir_all(dir);
        // 已设置登录信息：安装 zsh 时让 zsh 也加载它
        let (dir, ctx) = fake_root("zsh-motd", &[(super::super::beautify::MOTD, "# yuju-style: yuju\n")]);
        let t = text(&zsh(&ctx, "plain").unwrap());
        assert!(t.contains("/etc/zsh/zlogin") && t.contains("yuju-motd.sh"), "{t}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
