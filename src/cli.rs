//! 命令行入口：无参数启动界面，子命令用于脚本与快速查询。

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::config::Config;
use crate::exec::{ExecMode, JobStatus, Privilege, plan_mode, run_foreground};
use crate::ops::{self, Category, Ctx, Input, Risk};
use crate::system::{Collector, hints, human_bytes, human_duration};

#[derive(Debug, Parser)]
#[command(
    name = "yuju",
    version = env!("YUJU_VERSION"),
    about = "Linux 运维工具箱：系统设置、测试脚本、常用工具、Docker 管理、AI 环境"
)]
pub struct Cli {
    /// 演练模式：展示将要执行的命令，但不真正执行
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// 界面主题：auto（默认，自动探测终端深浅色）| dark | light；也可用环境变量 YUJU_THEME
    #[arg(long, global = true, value_name = "THEME", value_parser = ["auto", "dark", "light"])]
    pub theme: Option<String>,

    /// 指定配置文件（默认 ~/.config/yuju/config.toml）
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// 打开交互界面（默认）
    Ui,
    /// 输出系统状态与体检结论
    Status {
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 列出全部功能及当前状态
    List,
    /// 显示某个功能将要执行的命令（不执行）
    Plan {
        /// 功能 id，见 yuju list
        id: String,
        /// 功能需要的输入（不填则使用默认值）
        input: Option<String>,
    },
    /// 执行某个功能
    Run {
        /// 功能 id，见 yuju list
        id: String,
        /// 功能需要的输入（不填则使用默认值）
        input: Option<String>,
        /// 跳过确认（包括危险操作）
        #[arg(short, long)]
        yes: bool,
    },
    /// 扫描目录中的大文件（「大文件扫描」功能使用）
    #[command(hide = true)]
    ScanBig {
        dir: String,
        /// 只列出不小于这个大小的文件，如 100M
        min: Option<String>,
    },
    /// 检测并更新到最新版（GitHub Releases，校验 SHA256；替换程序需要 root）
    Update {
        /// 只检测是否有新版本，不下载
        #[arg(long)]
        check: bool,
    },
    /// 安装快捷命令：把当前程序复制到 /usr/local/bin/yuju（需要 root）
    Install,
    /// 卸载快捷命令：删除 /usr/local/bin/yuju，保留配置与执行记录（需要 root）
    Uninstall,
    /// AI 服务检测（「AI 服务检测」功能使用）
    #[command(hide = true)]
    AiCheck {
        /// auto | 4 | 6
        #[arg(default_value = "auto")]
        mode: String,
    },
    /// 显示配置文件路径与当前生效配置
    Config {
        /// 若配置文件不存在，写入默认配置
        #[arg(long)]
        init: bool,
    },
}

pub fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let config = Config::load(cli.config.as_deref())?;
    match cli.command.unwrap_or(Cmd::Ui) {
        Cmd::Ui => {
            if !std::io::stdout().is_terminal() {
                anyhow::bail!("交互界面需要在终端中运行；脚本中请使用子命令，见 yuju --help");
            }
            // 优先级：命令行 > 环境变量 > 配置文件
            let theme = cli
                .theme
                .or_else(|| std::env::var("YUJU_THEME").ok().filter(|v| !v.is_empty()))
                .unwrap_or_else(|| config.theme.clone());
            let app = crate::ui::app::App::new(config, Privilege::detect(), cli.dry_run);
            crate::ui::run(app, &theme)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Status { json } => status(json),
        Cmd::List => list(),
        Cmd::Plan { id, input } => plan_cmd(&config, &id, input, None, cli.dry_run),
        Cmd::Run { id, input, yes } => plan_cmd(&config, &id, input, Some(yes), cli.dry_run),
        Cmd::ScanBig { dir, min } => {
            ops::files::scan_cmd(&dir, min.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AiCheck { mode } => {
            ops::aicheck::check_cmd(&mode)?;
            Ok(ExitCode::SUCCESS)
        }
        // 这几个子命令不经过执行计划：演练模式下只说明将要做什么
        Cmd::Update { check } => {
            ops::selfmgmt::update_cmd(check || cli.dry_run)?;
            if cli.dry_run && !check {
                println!("[演练模式] 只检测了版本；正常执行时有新版本会下载、校验并替换当前程序");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Install => {
            ops::selfmgmt::install_cmd(cli.dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Uninstall => {
            ops::selfmgmt::uninstall_cmd(cli.dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Config { init } => config_cmd(cli.config, &config, init, cli.dry_run),
    }
}

fn list() -> anyhow::Result<ExitCode> {
    let ctx = Ctx::detect(Privilege::detect(), None);
    for cat in Category::ALL {
        println!("── {} {} ──", cat.icon(), cat.title());
        for item in ops::items_in(cat) {
            let status = (item.status)(&ctx).unwrap_or_default();
            println!("  {:<20} {:<24} {status}", item.id, pad_cjk(item.title, 24));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// 按显示宽度补空格（format! 的宽度按字符数计算，中文会错位）。
fn pad_cjk(s: &str, width: usize) -> String {
    let w = unicode_width::UnicodeWidthStr::width(s);
    format!("{s}{}", " ".repeat(width.saturating_sub(w)))
}

/// 需要出口 IP 信息（时区、国家）的功能。
const NEEDS_PUBLIC: &[&str] = &[
    "sys.timezone",
    "sys.ssh_key",
    "oneclick",
    "docker.install",
    "ai.cli",
    "ai.locale",
    "ai.all",
    "bench.speedtest",
];

/// `plan`（confirm 为 None）与 `run` 的公共流程。
fn plan_cmd(
    config: &Config,
    id: &str,
    input: Option<String>,
    confirm: Option<bool>,
    dry_run: bool,
) -> anyhow::Result<ExitCode> {
    let item = ops::find(id).ok_or_else(|| anyhow::anyhow!("未知功能 {id}，可用 yuju list 查看"))?;
    let privilege = Privilege::detect();
    let public = (config.network.lookup_public_ip && NEEDS_PUBLIC.contains(&id)).then(crate::net::lookup_public);
    let ctx = Ctx::detect(privilege, public);
    let input = match (&item.input, input) {
        (Input::None, _) => String::new(),
        (_, Some(v)) => v,
        (Input::Tools, None) => anyhow::bail!("请指定要安装的工具，用逗号分隔，例如：yuju run tools.common curl,htop"),
        (_, None) => item.default_input(&ctx),
    };
    let plan = item
        .make_plan(&ctx, &input)
        .map_err(|e| anyhow::anyhow!("{}：{e}", item.title))?;
    println!("▶ {}", item.title);
    for step in &plan.steps {
        match step {
            crate::exec::Step::Run(c) => {
                for line in c.describe(privilege) {
                    println!("  {line}");
                }
            }
            crate::exec::Step::Say(t) => println!("  # {t}"),
            crate::exec::Step::Native(t, _) if t.is_empty() => {}
            crate::exec::Step::Native(t, _) => println!("  [内置检查] {t}"),
            crate::exec::Step::Report(..) => println!("  [完成后] 汇总执行结果"),
        }
    }
    for n in &plan.notes {
        println!("! {n}");
    }
    let Some(yes) = confirm else {
        return Ok(ExitCode::SUCCESS);
    };
    if !dry_run && plan_mode(&plan.steps, privilege, false) == ExecMode::Blocked {
        anyhow::bail!("需要 root 权限：请使用 root 或 sudo 运行");
    }
    if !yes && !dry_run && plan.risk > Risk::Safe {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("该操作会修改系统，非交互环境请加 --yes 确认");
        }
        let prompt = if plan.risk == Risk::Danger {
            "危险操作，输入 yes 确认执行: "
        } else {
            "确认执行？[y/N] "
        };
        print!("{prompt}");
        std::io::Write::flush(&mut std::io::stdout())?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let ok = match plan.risk {
            Risk::Danger => answer.trim() == "yes",
            _ => matches!(answer.trim(), "y" | "Y" | "yes"),
        };
        if !ok {
            println!("已取消");
            return Ok(ExitCode::FAILURE);
        }
    }
    println!();
    let status = run_foreground(&plan.steps, privilege, dry_run);
    println!("{}", status.label());
    // 生成的私钥放在全部输出的最后显示（不进入执行记录）
    if let Some(r) = &plan.reveal {
        r.show();
    }
    Ok(if status == JobStatus::Succeeded {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn status(json: bool) -> anyhow::Result<ExitCode> {
    let mut c = Collector::new();
    c.collect();
    std::thread::sleep(Duration::from_millis(500));
    let s = c.collect();
    let h = hints::analyze(&s);
    // 便于监控脚本使用：存在严重问题时返回 2（文本与 JSON 输出相同）
    let code = if h.iter().any(|x| x.level == hints::Level::Crit) {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    };
    if json {
        let v = serde_json::json!({ "snapshot": s, "hints": h });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(code);
    }
    println!("主机   {}  ({})", s.hostname, s.os);
    println!("内核   {} {}", s.kernel, s.arch);
    println!("CPU    {} × {}  使用率 {:.0}%", s.cpu_model, s.cpu_cores, s.cpu_percent);
    println!(
        "负载   {:.2} {:.2} {:.2}   运行 {}",
        s.load.0,
        s.load.1,
        s.load.2,
        human_duration(s.uptime_secs)
    );
    println!(
        "内存   {} / {} ({:.0}%)   SWAP {} / {}",
        human_bytes(s.mem.used()),
        human_bytes(s.mem.total),
        s.mem_percent(),
        human_bytes(s.mem.swap_used()),
        human_bytes(s.mem.swap_total)
    );
    for d in &s.disks {
        println!(
            "磁盘   {:<20} {} / {} ({:.0}%)",
            d.mountpoint,
            human_bytes(d.used),
            human_bytes(d.total),
            d.percent()
        );
    }
    for n in &s.net {
        println!("网卡   {:<10} {}", n.name, n.addrs.join(", "));
    }
    println!("TCP    拥塞控制 {}   队列 {}", s.tcp_congestion, s.qdisc);
    println!("区域   时区 {} ({})   语言 {}", s.timezone, s.utc_offset, s.locale);
    println!();
    for x in &h {
        let icon = match x.level {
            hints::Level::Ok => "✔",
            hints::Level::Info => "ℹ",
            hints::Level::Warn => "!",
            hints::Level::Crit => "✘",
        };
        println!("{icon} {}", x.text);
        if let Some(a) = &x.advice {
            println!("  → {a}");
        }
    }
    Ok(code)
}

fn config_cmd(explicit: Option<PathBuf>, config: &Config, init: bool, dry_run: bool) -> anyhow::Result<ExitCode> {
    let path = explicit.or_else(Config::default_path);
    match &path {
        Some(p) => println!(
            "# 配置文件: {}{}",
            p.display(),
            if p.exists() {
                ""
            } else {
                "（不存在，使用默认值）"
            }
        ),
        None => println!("# 无法确定配置文件路径（未设置 HOME）"),
    }
    if init {
        let p = path.ok_or_else(|| anyhow::anyhow!("无法确定配置文件路径"))?;
        if p.exists() {
            println!("# 已存在，未覆盖");
        } else if dry_run {
            println!("# [演练模式] 将写入默认配置，未实际执行");
        } else {
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&p, Config::default().to_toml())?;
            println!("# 已写入默认配置");
        }
    }
    print!("{}", config.to_toml());
    Ok(ExitCode::SUCCESS)
}
