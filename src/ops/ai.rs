//! AI 管理：Claude Code、Codex、Gemini CLI、Grok 等 AI 命令行工具的安装、更新与卸载。
//!
//! 统一用 npm 全局安装（系统级，所有用户可用）；Node.js 版本不足时先安装 Node.js 24 LTS。
//! 用官方安装脚本装在 `~/.local/bin` 的 Claude Code（原生安装）也能识别、更新与卸载。

use super::report::{info, ok, warn};
use super::{Category, Ctx, Family, Input, Item, PickItem, PickSpec, Plan, Risk};
use crate::exec::{CommandSpec, shell_quote};

/// Node.js 的最低主版本（Claude Code、Qwen Code 需要 22+）：低于它时先安装 Node.js 24 LTS。
const NODE_MIN: u32 = 22;
const NODE_LTS: u32 = 24;
/// npm 全局包所在目录（官方二进制包装在 /usr/local，发行版的包在 /usr）。
const NPM_ROOTS: [&str; 2] = ["/usr/local/lib/node_modules", "/usr/lib/node_modules"];

pub struct AiTool {
    pub id: &'static str,
    pub name: &'static str,
    /// npm 包名。
    pub pkg: &'static str,
    /// 命令名。
    pub bin: &'static str,
    pub desc: &'static str,
    /// 配置与登录信息所在目录（相对家目录，卸载时保留）。
    pub config: &'static str,
}

pub const AI_TOOLS: &[AiTool] = &[
    AiTool {
        id: "claude",
        name: "Claude Code",
        pkg: "@anthropic-ai/claude-code",
        bin: "claude",
        desc: "Anthropic 的命令行编程助手",
        config: "~/.claude",
    },
    AiTool {
        id: "codex",
        name: "Codex CLI",
        pkg: "@openai/codex",
        bin: "codex",
        desc: "OpenAI 的命令行编程助手",
        config: "~/.codex",
    },
    AiTool {
        id: "gemini",
        name: "Gemini CLI",
        pkg: "@google/gemini-cli",
        bin: "gemini",
        desc: "Google 的命令行 AI 助手",
        config: "~/.gemini",
    },
    AiTool {
        id: "grok",
        name: "Grok",
        pkg: "@xai-official/grok",
        bin: "grok",
        desc: "xAI 官方的命令行 AI 助手（Grok Build）",
        config: "~/.grok",
    },
    AiTool {
        id: "copilot",
        name: "Copilot CLI",
        pkg: "@github/copilot",
        bin: "copilot",
        desc: "GitHub 的命令行编程助手（需要 Copilot 订阅）",
        config: "~/.copilot",
    },
    AiTool {
        id: "qwen",
        name: "Qwen Code",
        pkg: "@qwen-code/qwen-code",
        bin: "qwen",
        desc: "阿里通义千问的命令行编程助手",
        config: "~/.qwen",
    },
    AiTool {
        id: "opencode",
        name: "OpenCode",
        pkg: "opencode-ai",
        bin: "opencode",
        desc: "开源的命令行编程助手，可接入多家模型",
        config: "~/.config/opencode",
    },
];

/// 工具的安装方式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    /// npm 全局安装：版本号。
    Npm(String),
    /// 官方安装脚本装在用户目录（Claude Code 原生安装）：(命令路径, 版本号)。
    Native(String, String),
    /// 命令存在，但不是本工具箱能管理的方式（nvm、其他 npm 目录、手动安装等）。
    Other,
}

impl Installed {
    pub fn version(&self) -> &str {
        match self {
            Installed::Npm(v) | Installed::Native(_, v) => v,
            Installed::Other => "已安装",
        }
    }

    /// 安装方式的说明（npm 全局安装时为空）。
    pub fn how(&self) -> &'static str {
        match self {
            Installed::Npm(_) => "",
            Installed::Native(..) => "（官方脚本安装）",
            Installed::Other => "（其他方式安装，如 nvm）",
        }
    }
}

const OTHER_HINT: &str = "不是通过 npm 全局安装的（可能用了 nvm 或其他目录），请用原来的安装方式更新或卸载";

fn find_tool(id: &str) -> Option<&'static AiTool> {
    AI_TOOLS.iter().find(|t| t.id == id)
}

/// 读取 package.json 中的版本号。
fn package_version(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    v["version"].as_str().map(String::from)
}

/// 工具是否已安装、以什么方式安装（只读文件，不运行命令）。
pub fn installed(ctx: &Ctx, t: &AiTool) -> Option<Installed> {
    for root in NPM_ROOTS {
        let pj = ctx.read(&format!("{root}/{}/package.json", t.pkg));
        if let Some(v) = package_version(&pj) {
            return Some(Installed::Npm(v));
        }
    }
    if t.id == "claude" {
        // 原生安装：~/.local/bin/claude → ~/.local/share/claude/versions/<版本>
        let bin = format!("{}/.local/bin/claude", ctx.user.home.trim_end_matches('/'));
        if let Ok(target) = std::fs::read_link(ctx.path(&bin)) {
            let v = target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| n.starts_with(|c: char| c.is_ascii_digit()))
                .unwrap_or_else(|| "未知版本".into());
            return Some(Installed::Native(bin, v));
        }
        if ctx.exists(&bin) {
            return Some(Installed::Native(bin, "未知版本".into()));
        }
    }
    // 命令在 PATH 中，但不在上面两种位置
    ctx.has(t.bin).then_some(Installed::Other)
}

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "ai.cli",
        title: "AI 管理",
        category: Category::Ai,
        summary: "安装、更新、卸载 AI 命令行工具：Claude Code、Codex CLI、Gemini CLI、Grok、Copilot CLI、Qwen Code、OpenCode。使用 npm 全局安装，Node.js 低于 22 时自动安装 Node.js 24 LTS；出口 IP 在中国大陆时使用 npmmirror 镜像。",
        input: Input::Choice {
            prompt: "AI 管理",
            options: &[
                ("list", "查看已安装的工具与版本"),
                ("install", "安装…"),
                ("update", "更新到最新版…"),
                ("uninstall", "卸载…"),
            ],
            custom: None,
            pick: Some(PickSpec {
                options: &["install", "update", "uninstall"],
                prompt: "勾选要操作的 AI 工具",
                items: picks,
                danger: &["uninstall"],
            }),
        },
        status: |c| {
            let list: Vec<String> = AI_TOOLS
                .iter()
                .filter_map(|t| installed(c, t).map(|i| format!("{} {}", t.name, i.version())))
                .collect();
            Some(if list.is_empty() {
                "未安装".into()
            } else {
                list.join("、")
            })
        },
        plan,
    }]
}

fn picks(ctx: &Ctx, option: &str) -> Result<Vec<PickItem>, String> {
    let w = AI_TOOLS.iter().map(|t| super::display_width(t.name)).max().unwrap_or(0);
    let list: Vec<PickItem> = AI_TOOLS
        .iter()
        .filter_map(|t| {
            let inst = installed(ctx, t);
            let label = match (&inst, option) {
                (None, "install") => format!("{}  {}", super::pad_display(t.name, w), t.desc),
                (Some(Installed::Other), "update" | "uninstall") => {
                    format!("{}  {}", super::pad_display(t.name, w), Installed::Other.how())
                }
                (Some(i), "update" | "uninstall") => {
                    format!("{}  当前 {}{}", super::pad_display(t.name, w), i.version(), i.how())
                }
                _ => return None,
            };
            Some((t.id.to_string(), label))
        })
        .collect();
    if list.is_empty() {
        return Err(match option {
            "install" => "所有 AI 工具都已安装".into(),
            _ => "还没有安装任何 AI 工具，请先选择「安装…」".into(),
        });
    }
    Ok(list)
}

/// 是否使用国内镜像（出口 IP 在中国大陆）。
fn use_cn_mirror(ctx: &Ctx) -> bool {
    ctx.public
        .as_ref()
        .and_then(|p| p.country.as_deref())
        .is_some_and(|c| c.eq_ignore_ascii_case("CN"))
}

/// 检查 Node.js，版本不足时安装 Node.js 24 LTS。
fn ensure_node(ctx: &Ctx) -> Result<CommandSpec, String> {
    let install = match ctx.family() {
        // Alpine 使用 musl，官方二进制包无法运行，改用发行版的包
        Family::Alpine => "apk add --no-cache nodejs npm".to_string(),
        _ => {
            let base = if use_cn_mirror(ctx) {
                "https://npmmirror.com/mirrors/node"
            } else {
                "https://nodejs.org/dist"
            };
            format!(
                r#"case "$(uname -m)" in
  x86_64) a=x64 ;;
  aarch64|arm64) a=arm64 ;;
  *) echo "不支持的 CPU 架构：$(uname -m)"; exit 1 ;;
esac
base={base}/latest-v{NODE_LTS}.x
sums=$(curl -fsSL "$base/SHASUMS256.txt") || {{ echo "无法下载 Node.js 版本列表"; exit 1; }}
file=$(printf '%s\n' "$sums" | grep -o "node-v{NODE_LTS}[0-9.]*-linux-$a.tar.gz" | head -n1)
[ -n "$file" ] || {{ echo "没有找到适合本机的 Node.js 安装包"; exit 1; }}
tmp=$(mktemp -d)
echo "下载 $file …"
curl -fSL --progress-bar -o "$tmp/$file" "$base/$file" || {{ rm -rf "$tmp"; exit 1; }}
(cd "$tmp" && printf '%s\n' "$sums" | grep " $file\$" | sha256sum -c -) || {{ echo "校验失败"; rm -rf "$tmp"; exit 1; }}
tar -xzf "$tmp/$file" -C /usr/local --strip-components=1 --no-same-owner \
  --exclude='*/CHANGELOG.md' --exclude='*/LICENSE' --exclude='*/README.md'
rm -rf "$tmp"
hash -r"#
            )
        }
    };
    if ctx.family() != Family::Alpine && !ctx.has("curl") {
        return Err("需要 curl 下载 Node.js，请先在「常用工具下载」中安装 curl".into());
    }
    let script = format!(
        r#"cur=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
if [ "$cur" -ge {NODE_MIN} ] 2>/dev/null && command -v npm >/dev/null 2>&1; then
  echo "✔ Node.js $(node -v) 可用"
  exit 0
fi
if [ "$cur" = 0 ]; then echo "未安装 Node.js，开始安装 Node.js {NODE_LTS} LTS"; else echo "Node.js $cur 版本过低（需要 {NODE_MIN}+），安装 Node.js {NODE_LTS} LTS"; fi
{install}
echo "✔ Node.js $(node -v)，npm $(npm -v)""#
    );
    Ok(CommandSpec::shell(&script)
        .root()
        .label(format!("检查 Node.js（低于 {NODE_MIN} 时安装 Node.js {NODE_LTS} LTS）")))
}

fn npm(ctx: &Ctx, args: Vec<String>) -> CommandSpec {
    let mut args = args;
    if use_cn_mirror(ctx) {
        args.push("--registry=https://registry.npmmirror.com".into());
    }
    args.push("--no-fund".into());
    args.push("--no-audit".into());
    CommandSpec::new("npm", args).root()
}

/// 以目标用户身份运行（原生安装的 Claude Code 属于该用户）。
fn as_user(ctx: &Ctx, script: &str, label: String) -> CommandSpec {
    if ctx.user_is_self() {
        CommandSpec::shell(script).label(label)
    } else {
        CommandSpec::new("su", ["-s", "/bin/sh", &ctx.user.name, "-c", script])
            .root()
            .label(label)
    }
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let (action, list) = input.split_once(':').unwrap_or((input, ""));
    if matches!(action, "list" | "") {
        return Ok(list_plan(ctx));
    }
    let mut tools = Vec::new();
    for id in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        tools.push(find_tool(id).ok_or_else(|| format!("未知的 AI 工具 {id}"))?);
    }
    if tools.is_empty() {
        return Err("请勾选要操作的 AI 工具（空格勾选）".into());
    }
    let names = || tools.iter().map(|t| t.name).collect::<Vec<_>>().join("、");
    if matches!(action, "update" | "uninstall")
        && let Some(t) = tools.iter().find(|t| installed(ctx, t) == Some(Installed::Other))
    {
        return Err(format!("{} {OTHER_HINT}", t.name));
    }
    let mut p = Plan::new(Risk::Change);
    match action {
        "install" | "update" => {
            let (native, npm_tools): (Vec<&'static AiTool>, Vec<&'static AiTool>) = tools
                .iter()
                .partition(|t| matches!(installed(ctx, t), Some(Installed::Native(..))));
            if action == "install"
                && let Some(t) = tools.iter().find(|t| installed(ctx, t).is_some())
            {
                return Err(match installed(ctx, t) {
                    Some(Installed::Other) => {
                        format!("{} 已经用其他方式安装（命令 {} 已存在），无需重复安装", t.name, t.bin)
                    }
                    _ => format!("{} 已经安装，请选择「更新到最新版…」", t.name),
                });
            }
            if action == "update"
                && let Some(t) = tools.iter().find(|t| installed(ctx, t).is_none())
            {
                return Err(format!("{} 还没有安装，请选择「安装…」", t.name));
            }
            if !npm_tools.is_empty() {
                ctx.require_pm()?;
                p.run(ensure_node(ctx)?);
                let mut args = vec!["install".to_string(), "-g".to_string()];
                args.extend(npm_tools.iter().map(|t| format!("{}@latest", t.pkg)));
                let verb = if action == "install" { "安装" } else { "更新" };
                p.run(npm(ctx, args).label(format!(
                    "{verb} {}",
                    npm_tools.iter().map(|t| t.name).collect::<Vec<_>>().join("、")
                )));
            }
            for t in &native {
                if let Some(Installed::Native(bin, _)) = installed(ctx, t) {
                    p.run(as_user(
                        ctx,
                        &format!("{} update", shell_quote(&bin)),
                        format!("更新 {}（官方脚本安装，使用自带的更新命令）", t.name),
                    ));
                }
            }
            if use_cn_mirror(ctx) {
                p.note("出口 IP 在中国大陆：Node.js 与 npm 包从 npmmirror 镜像下载；这些工具连接各自的 AI 服务时可能仍需要代理");
            }
            if action == "install" {
                let cmds = tools.iter().map(|t| t.bin).collect::<Vec<_>>().join(" / ");
                p.note(format!("首次使用：运行 {cmds}，按提示登录或填写 API Key"));
            }
            let ids: Vec<&'static AiTool> = tools.clone();
            let verb = if action == "install" { "已安装" } else { "已更新" };
            p.report(move |out| {
                for t in &ids {
                    match tool_version(t) {
                        Some(v) => ok(out, format!("{verb} {}：{v}", t.name)),
                        None => warn(out, format!("{} 的命令 {} 不可用，请检查上面的输出", t.name, t.bin)),
                    }
                }
                Ok(())
            });
        }
        "uninstall" => {
            if let Some(t) = tools.iter().find(|t| installed(ctx, t).is_none()) {
                return Err(format!("{} 没有安装", t.name));
            }
            let mut npm_pkgs = Vec::new();
            for t in &tools {
                match installed(ctx, t) {
                    Some(Installed::Npm(_)) => npm_pkgs.push(t.pkg.to_string()),
                    Some(Installed::Native(bin, _)) => {
                        let home = ctx.user.home.trim_end_matches('/');
                        let script = format!(
                            "rm -f {} && rm -rf {}",
                            shell_quote(&bin),
                            shell_quote(&format!("{home}/.local/share/claude"))
                        );
                        p.run(as_user(ctx, &script, format!("删除 {}（官方脚本安装）", t.name)));
                    }
                    Some(Installed::Other) | None => {}
                }
            }
            if !npm_pkgs.is_empty() {
                let mut args = vec!["uninstall".to_string(), "-g".to_string()];
                args.extend(npm_pkgs);
                p.run(npm(ctx, args).label(format!("卸载 {}", names())));
            }
            let configs = tools.iter().map(|t| t.config).collect::<Vec<_>>().join("、");
            p.note(format!(
                "登录信息与配置（{configs}）已保留，重新安装后可直接使用；不再需要可手动删除"
            ));
            p.note("Node.js 保留不动，其他程序可能也在使用");
            let ids: Vec<&'static AiTool> = tools.clone();
            p.report(move |out| {
                for t in &ids {
                    match crate::exec::which(t.bin) {
                        None => ok(out, format!("已卸载 {}", t.name)),
                        Some(path) => warn(out, format!("{} 仍然存在：{}", t.name, path.display())),
                    }
                }
                Ok(())
            });
        }
        other => return Err(format!("未知操作 {other}")),
    }
    Ok(p)
}

/// 运行 `<命令> --version` 取版本（第一行）。
fn tool_version(t: &AiTool) -> Option<String> {
    let path = crate::exec::which(t.bin)?;
    let spec = CommandSpec::new(&path.to_string_lossy(), ["--version"]);
    let out = crate::exec::capture(&spec, std::time::Duration::from_secs(20)).ok()?;
    let line = out.lines().map(str::trim).find(|l| !l.is_empty())?.to_string();
    Some(line)
}

fn list_plan(ctx: &Ctx) -> Plan {
    let mut p = Plan::new(Risk::Safe);
    let rows: Vec<(String, Option<Installed>)> = AI_TOOLS
        .iter()
        .map(|t| (t.name.to_string(), installed(ctx, t)))
        .collect();
    p.steps.push(crate::exec::Step::Report(
        "AI 工具".into(),
        crate::exec::native(move |out| {
            let node = crate::exec::which("node").and_then(|n| {
                crate::exec::capture(
                    &CommandSpec::new(&n.to_string_lossy(), ["--version"]),
                    std::time::Duration::from_secs(5),
                )
                .ok()
            });
            match node {
                Some(v) => info(out, format!("Node.js：{}", v.trim())),
                None => info(out, "Node.js：未安装（安装 AI 工具时会自动安装）"),
            }
            let w = rows.iter().map(|r| super::display_width(&r.0)).max().unwrap_or(0);
            for (name, inst) in &rows {
                let name = super::pad_display(name, w);
                match inst {
                    Some(i) => ok(out, format!("{name}  {}{}", i.version(), i.how())),
                    None => info(out, format!("{name}  未安装")),
                }
            }
            Ok(())
        }),
    ));
    p.note("更新会安装 npm 上的最新版本；卸载保留登录信息与配置");
    p
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn detects_installed_and_plans() {
        let (dir, mut ctx) = fake_root(
            "aicli",
            &[(
                "/usr/local/lib/node_modules/@openai/codex/package.json",
                r#"{"name":"@openai/codex","version":"0.50.0"}"#,
            )],
        );
        ctx.pm = Some(crate::pkg::PackageManager::Apt);
        ctx.cmds.insert("curl".into());
        let codex = find_tool("codex").unwrap();
        assert_eq!(installed(&ctx, codex), Some(Installed::Npm("0.50.0".into())));
        let item = items().remove(0);
        assert_eq!((item.status)(&ctx).unwrap(), "Codex CLI 0.50.0");
        // 勾选列表：安装只列未装的，更新只列已装的
        let ins = picks(&ctx, "install").unwrap();
        assert!(ins.iter().all(|(id, _)| id != "codex") && ins.len() == AI_TOOLS.len() - 1);
        assert_eq!(picks(&ctx, "update").unwrap()[0].0, "codex");
        // 安装：先检查 Node.js，再 npm 安装
        let t = text(&plan(&ctx, "install:claude,gemini").unwrap());
        assert!(t.contains("latest-v24.x") && t.contains("nodejs.org"), "{t}");
        assert!(
            t.contains("npm install -g @anthropic-ai/claude-code@latest @google/gemini-cli@latest"),
            "{t}"
        );
        assert!(plan(&ctx, "install:codex").unwrap_err().contains("已经安装"));
        assert!(plan(&ctx, "update:claude").unwrap_err().contains("还没有安装"));
        assert!(text(&plan(&ctx, "update:codex").unwrap()).contains("npm install -g @openai/codex@latest"));
        let t = text(&plan(&ctx, "uninstall:codex").unwrap());
        assert!(
            t.contains("npm uninstall -g @openai/codex") && !t.contains("nodejs.org"),
            "{t}"
        );
        assert!(plan(&ctx, "install:").unwrap_err().contains("勾选"));
        // 中国大陆使用镜像
        ctx.public = Some(crate::net::PublicInfo {
            country: Some("CN".into()),
            ..Default::default()
        });
        let t = text(&plan(&ctx, "install:qwen").unwrap());
        assert!(
            t.contains("npmmirror.com/mirrors/node") && t.contains("registry.npmmirror.com"),
            "{t}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_tool_command_is_probed() {
        for t in AI_TOOLS {
            assert!(super::super::PROBE_CMDS.contains(&t.bin), "PROBE_CMDS 缺少 {}", t.bin);
        }
    }

    #[test]
    fn other_installs_are_not_duplicated() {
        let (dir, mut ctx) = fake_root("aicli-other", &[]);
        ctx.cmds.insert("gemini".into());
        let gemini = find_tool("gemini").unwrap();
        assert_eq!(installed(&ctx, gemini), Some(Installed::Other));
        assert!(plan(&ctx, "install:gemini").unwrap_err().contains("其他方式安装"));
        assert!(plan(&ctx, "update:gemini").unwrap_err().contains("nvm"));
        assert!(plan(&ctx, "uninstall:gemini").unwrap_err().contains("nvm"));
        assert!(picks(&ctx, "install").unwrap().iter().all(|(id, _)| id != "gemini"));
        assert!(picks(&ctx, "update").unwrap()[0].1.contains("其他方式"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn native_claude_is_recognized() {
        let (dir, mut ctx) = fake_root("aicli-native", &[]);
        ctx.user.home = "/home/u".into();
        let ver = dir.join("home/u/.local/share/claude/versions/2.1.3");
        std::fs::create_dir_all(ver.parent().unwrap()).unwrap();
        std::fs::write(&ver, "").unwrap();
        std::fs::create_dir_all(dir.join("home/u/.local/bin")).unwrap();
        std::os::unix::fs::symlink(&ver, dir.join("home/u/.local/bin/claude")).unwrap();
        let claude = find_tool("claude").unwrap();
        assert_eq!(
            installed(&ctx, claude),
            Some(Installed::Native("/home/u/.local/bin/claude".into(), "2.1.3".into()))
        );
        let t = text(&plan(&ctx, "update:claude").unwrap());
        assert!(
            t.contains("/home/u/.local/bin/claude update") && !t.contains("npm"),
            "{t}"
        );
        let t = text(&plan(&ctx, "uninstall:claude").unwrap());
        assert!(t.contains("rm -f /home/u/.local/bin/claude"), "{t}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
