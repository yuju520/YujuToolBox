//! 本工具箱的检测更新、安装与卸载快捷命令（`/usr/local/bin/yuju`）。
//!
//! 更新来源为 GitHub Releases：从 `releases/latest` 的跳转得到最新版本号（不调用 API，
//! 没有频率限制），下载对应架构的程序与 `.sha256` 校验文件，校验通过并确认新程序能运行后，
//! 在同一目录内原子替换。网络不通时可设置环境变量 `YUJU_GH_PROXY`（如
//! `https://gh-proxy.com/`）为下载地址加前缀。

use std::path::{Path, PathBuf};
use std::process::Command;

use super::report::{fail, ok};
use super::{Category, Ctx, Input, Item, Plan, Risk};
use crate::exec::CommandSpec;

/// 快捷命令的安装位置。
pub const SHORTCUT: &str = "/usr/local/bin/yuju";
const REPO: &str = env!("CARGO_PKG_REPOSITORY");
/// 显示用的版本号（日期格式，如 2026.12.07），由 build.rs 生成。
pub const VERSION: &str = env!("YUJU_VERSION");

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "tools.yuju",
        title: "工具箱更新与快捷命令",
        category: Category::Toolbox,
        summary: "检测并更新本工具箱（GitHub Releases，校验 SHA256 后原子替换）；安装快捷命令后在任意目录输入 yuju 即可打开，卸载快捷命令只删除 /usr/local/bin/yuju，保留配置与执行记录。",
        input: Input::Choice {
            prompt: "选择操作",
            options: &[
                ("check", "检测更新（只查询，不修改）"),
                ("update", "更新到最新版"),
                ("install", "安装快捷命令 yuju（/usr/local/bin/yuju）"),
                ("uninstall", "卸载快捷命令 yuju"),
            ],
            custom: None,
            pick: None,
        },
        status: |c| {
            let shortcut = if c.path(SHORTCUT).exists() {
                "快捷命令已安装"
            } else {
                "未安装快捷命令"
            };
            Some(format!("v{VERSION} · {shortcut}"))
        },
        plan,
    }]
}

fn exe() -> String {
    super::self_exe()
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    plan_with(ctx, input, &exe())
}

fn plan_with(ctx: &Ctx, input: &str, exe: &str) -> Result<Plan, String> {
    let installed = ctx.path(SHORTCUT).exists();
    let is_shortcut = exe == SHORTCUT;
    match input {
        "check" => {
            let mut p = Plan::new(Risk::Safe);
            p.run(CommandSpec::new(exe, ["update", "--check"]).label("查询 GitHub 上的最新版本"));
            Ok(p)
        }
        "update" => {
            let mut p = Plan::new(Risk::Change);
            p.run(
                CommandSpec::new(exe, ["update"])
                    .root()
                    .label(format!("下载最新版并替换 {exe}（校验 SHA256）")),
            );
            if installed && !is_shortcut {
                p.note(format!(
                    "当前运行的是 {exe}，快捷命令 {SHORTCUT} 是另一份文件，更新后可再执行「安装快捷命令」同步"
                ));
            }
            p.note("更新完成后退出并重新打开 yuju 即使用新版本");
            Ok(p)
        }
        "install" => {
            if is_shortcut {
                return Err(format!("当前运行的就是 {SHORTCUT}，快捷命令已安装"));
            }
            let mut p = Plan::new(Risk::Change);
            p.run(
                CommandSpec::new("install", ["-m", "755", exe, SHORTCUT])
                    .root()
                    .label(format!("复制 {exe} 到 {SHORTCUT}")),
            );
            if installed {
                p.note(format!("{SHORTCUT} 已存在，会被当前版本 v{VERSION} 覆盖"));
            }
            p.note("之后在任意目录输入 yuju 即可打开（sudo yuju 以 root 运行）");
            p.report(|out| {
                match Command::new(SHORTCUT).arg("--version").output() {
                    Ok(o) if o.status.success() => ok(
                        out,
                        format!(
                            "快捷命令已安装：{SHORTCUT}（{}）",
                            String::from_utf8_lossy(&o.stdout).trim()
                        ),
                    ),
                    _ => fail(out, format!("{SHORTCUT} 无法运行")),
                }
                Ok(())
            });
            Ok(p)
        }
        "uninstall" => {
            if !installed {
                return Err(format!("{SHORTCUT} 不存在，快捷命令未安装"));
            }
            let mut p = Plan::new(Risk::Danger);
            p.run(
                CommandSpec::new("rm", ["-f", SHORTCUT])
                    .root()
                    .label(format!("删除 {SHORTCUT}")),
            );
            p.note("保留配置文件 ~/.config/yuju 与执行记录 ~/yuju-logs；正在运行的 yuju 不受影响");
            if is_shortcut {
                p.note(format!("当前运行的就是 {SHORTCUT}：删除后需要重新下载程序才能再次打开"));
            }
            p.report(|out| {
                if Path::new(SHORTCUT).exists() {
                    fail(out, format!("{SHORTCUT} 仍然存在"));
                } else {
                    ok(out, "快捷命令已卸载");
                }
                Ok(())
            });
            Ok(p)
        }
        other => Err(format!("未知操作 {other}")),
    }
}

// ─── 更新 ───────────────────────────────────────────────────────

/// 本机对应的发布文件名，如 `yuju-x86_64-unknown-linux-musl`。
fn asset() -> Option<String> {
    let arch = match std::env::consts::ARCH {
        a @ ("x86_64" | "aarch64") => a,
        _ => return None,
    };
    Some(format!("yuju-{arch}-unknown-linux-musl"))
}

/// 版本号拆成数字比较（忽略前缀 v 与非数字部分），如 v2026.12.07 → [2026, 12, 7]。
pub fn version_key(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '+'])
        .map_while(|p| p.parse().ok())
        .collect()
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    version_key(latest) > version_key(current)
}

fn proxy() -> String {
    std::env::var("YUJU_GH_PROXY")
        .ok()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(|p| if p.ends_with('/') { p } else { format!("{p}/") })
        .unwrap_or_default()
}

fn curl(args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--retry",
            "2",
            "--connect-timeout",
            "10",
        ])
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("无法运行 curl：{e}（请先安装 curl）"))?;
    if !out.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 最新版本的标签：读取 `releases/latest` 跳转后的地址 `…/releases/tag/<标签>`。
pub fn latest_tag() -> anyhow::Result<String> {
    let url = format!("{}{REPO}/releases/latest", proxy());
    let effective = curl(&["-o", "/dev/null", "-w", "%{url_effective}", "--max-time", "20", &url])
        .map_err(|e| anyhow::anyhow!("查询最新版本失败：{e}"))?;
    effective
        .rsplit_once("/releases/tag/")
        .map(|(_, t)| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow::anyhow!("还没有发布版本（{REPO}/releases）"))
}

fn sha256_of(path: &Path) -> anyhow::Result<String> {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| anyhow::anyhow!("无法运行 sha256sum：{e}"))?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace()
        .next()
        .map(str::to_lowercase)
        .ok_or_else(|| anyhow::anyhow!("sha256sum 没有输出"))
}

/// `yuju update [--check]` 子命令。
pub fn update_cmd(check: bool) -> anyhow::Result<()> {
    println!("当前版本：v{VERSION}");
    let tag = latest_tag()?;
    println!("最新版本：{tag}");
    if !is_newer(&tag, VERSION) {
        println!("✔ 已是最新版本");
        return Ok(());
    }
    if check {
        println!("ℹ 有新版本可用：在「工具 → 工具箱更新与快捷命令」中选择「更新到最新版」，或执行 sudo yuju update");
        return Ok(());
    }
    let asset = asset().ok_or_else(|| anyhow::anyhow!("没有 {} 架构的发布文件", std::env::consts::ARCH))?;
    let target = super::self_path()
        .ok_or_else(|| anyhow::anyhow!("找不到当前程序的路径"))?
        .canonicalize()?;
    let dir = target.parent().unwrap_or(Path::new("/")).to_path_buf();
    let tmp: PathBuf = dir.join(format!(".yuju.update.{}", std::process::id()));
    let result = download_and_replace(&tag, &asset, &tmp, &target);
    let _ = std::fs::remove_file(&tmp);
    result?;
    println!("✔ 已更新到 {tag}：{}", target.display());
    println!("ℹ 退出并重新打开 yuju 即使用新版本");
    Ok(())
}

fn download_and_replace(tag: &str, asset: &str, tmp: &Path, target: &Path) -> anyhow::Result<()> {
    let base = format!("{}{REPO}/releases/download/{tag}", proxy());
    println!("下载 {base}/{asset}");
    let tmp_s = tmp.to_string_lossy();
    curl(&["--max-time", "300", "-o", &tmp_s, &format!("{base}/{asset}")])
        .map_err(|e| anyhow::anyhow!("下载失败：{e}"))?;
    let sums = curl(&["--max-time", "30", &format!("{base}/{asset}.sha256")])
        .map_err(|e| anyhow::anyhow!("下载校验文件失败（为安全起见不更新）：{e}"))?;
    let want = sums
        .split_whitespace()
        .next()
        .map(str::to_lowercase)
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow::anyhow!("校验文件格式不正确"))?;
    let got = sha256_of(tmp)?;
    if got != want {
        anyhow::bail!("SHA256 不一致（期望 {want}，实际 {got}），已放弃更新");
    }
    println!("✔ SHA256 校验通过");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755))?;
    let out = Command::new(tmp).arg("--version").output()?;
    let v = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !v.starts_with("yuju ") {
        anyhow::bail!("新程序无法运行，已放弃更新");
    }
    std::fs::rename(tmp, target).map_err(|e| anyhow::anyhow!("替换 {} 失败：{e}（需要 root）", target.display()))?;
    Ok(())
}

/// `yuju install`：把当前程序安装为快捷命令。
pub fn install_cmd(dry_run: bool) -> anyhow::Result<()> {
    let exe = super::self_path()
        .ok_or_else(|| anyhow::anyhow!("找不到当前程序的路径"))?
        .canonicalize()?;
    if exe == Path::new(SHORTCUT) {
        println!("✔ 当前运行的就是 {SHORTCUT}，快捷命令已安装");
        return Ok(());
    }
    if dry_run {
        println!("[演练模式] 将把 {} 复制到 {SHORTCUT}，未实际执行", exe.display());
        return Ok(());
    }
    let tmp = format!("{SHORTCUT}.new.{}", std::process::id());
    std::fs::copy(&exe, &tmp).map_err(|e| anyhow::anyhow!("写入 {SHORTCUT} 失败：{e}（请用 sudo 运行）"))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, SHORTCUT)?;
    println!("✔ 快捷命令已安装：{SHORTCUT}，在任意目录输入 yuju 即可打开");
    Ok(())
}

/// `yuju uninstall`：删除快捷命令，保留配置与执行记录。
pub fn uninstall_cmd(dry_run: bool) -> anyhow::Result<()> {
    if !Path::new(SHORTCUT).exists() {
        println!("ℹ {SHORTCUT} 不存在，快捷命令未安装");
        return Ok(());
    }
    if dry_run {
        println!("[演练模式] 将删除 {SHORTCUT}（保留配置与执行记录），未实际执行");
        return Ok(());
    }
    std::fs::remove_file(SHORTCUT).map_err(|e| anyhow::anyhow!("删除 {SHORTCUT} 失败：{e}（请用 sudo 运行）"))?;
    println!("✔ 快捷命令已卸载；配置 ~/.config/yuju 与执行记录 ~/yuju-logs 已保留");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    #[test]
    fn version_compare() {
        assert!(is_newer("v2026.12.07", "0.1.0"));
        assert!(is_newer("v0.1.1", "0.1.0"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(is_newer("v2026.12.07.2", "2026.12.7"));
        assert!(!is_newer("v2026.12.07", "2026.12.7"));
        assert!(!is_newer("garbage", "0.1.0"));
    }

    #[test]
    fn plans() {
        let (dir, ctx) = fake_root("selfmgmt", &[]);
        let t = text(&plan_with(&ctx, "check", "/tmp/yuju").unwrap());
        assert!(t.contains("/tmp/yuju update --check"), "{t}");
        let t = text(&plan_with(&ctx, "update", "/tmp/yuju").unwrap());
        assert!(t.contains("/tmp/yuju update"), "{t}");
        let t = text(&plan_with(&ctx, "install", "/tmp/yuju").unwrap());
        assert!(t.contains("install -m 755 /tmp/yuju /usr/local/bin/yuju"), "{t}");
        assert!(plan_with(&ctx, "install", SHORTCUT).is_err());
        // 没有安装时不能卸载
        assert!(plan_with(&ctx, "uninstall", "/tmp/yuju").is_err());
        let _ = std::fs::remove_dir_all(dir);
        let (dir, ctx) = fake_root("selfmgmt2", &[(SHORTCUT, "bin")]);
        let p = plan_with(&ctx, "uninstall", "/tmp/yuju").unwrap();
        assert!(text(&p).contains("rm -f /usr/local/bin/yuju"));
        assert_eq!(p.risk, Risk::Danger);
        let _ = std::fs::remove_dir_all(dir);
    }
}
