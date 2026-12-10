//! 功能目录：每个功能项声明输入、当前状态与执行计划。
//!
//! 设计要点：
//! - 计划（[`Plan`]）在执行前完整生成：读取当前配置、在 Rust 中计算新内容，
//!   再以 `tee` 写入，因此确认框里看到的就是将要执行的全部命令；
//! - 修改关键配置（sshd、fstab、daemon.json）前先备份，校验失败自动回滚；
//! - 环境探测集中在 [`Ctx`]，所有文件读取都相对于 `root`，便于用假根目录测试。

pub mod ai;
pub mod aicheck;
pub mod beautify;
pub mod bench;
pub mod docker;
pub mod files;
pub mod firewall;
pub mod keys;
pub mod oneclick;
pub mod privacy;
pub mod report;
pub mod selfmgmt;
pub mod sshd;
pub mod system;
pub mod tools;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::exec::{CommandSpec, Privilege, Step, capture, read_or_empty, which_in};
use crate::net::PublicInfo;
use crate::pkg::PackageManager;

// ─── 目录结构 ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    System,
    Network,
    Security,
    Bench,
    Tools,
    Beautify,
    Docker,
    Ai,
    OneClick,
    Toolbox,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::System,
        Category::Network,
        Category::Security,
        Category::Bench,
        Category::Tools,
        Category::Beautify,
        Category::Docker,
        Category::Ai,
        Category::OneClick,
        Category::Toolbox,
    ];

    pub fn title(self) -> &'static str {
        crate::i18n::tr(self.title_zh())
    }

    /// 中文名称（源文字）。
    pub fn title_zh(self) -> &'static str {
        match self {
            Category::OneClick => "一键优化",
            Category::System => "系统",
            Category::Network => "网络",
            Category::Security => "SSH 安全",
            Category::Bench => "测试",
            Category::Tools => "工具",
            Category::Beautify => "终端美化",
            Category::Docker => "Docker",
            Category::Ai => "AI",
            Category::Toolbox => "工具箱",
        }
    }

    pub fn subtitle(self) -> &'static str {
        crate::i18n::tr(match self {
            Category::OneClick => "按推荐顺序批量优化",
            Category::System => "主机·网络·SSH 安全·更新·日志",
            Category::Network => "TCP·BBR·IPv4/IPv6",
            Category::Security => "端口·密钥·密码·fail2ban·防火墙",
            Category::Bench => "带宽·IP·网络·硬件",
            Category::Tools => "常用工具下载",
            Category::Beautify => "zsh·Starship 提示符·登录信息",
            Category::Docker => "安装·容器·镜像·设置",
            Category::Ai => "AI 工具·服务检测·环境",
            Category::Toolbox => "版本·更新·快捷命令",
        })
    }

    pub fn icon(self) -> &'static str {
        match self {
            Category::OneClick => "↯",
            Category::System => "⚙",
            Category::Network => "⇅",
            Category::Security => "⚷",
            Category::Bench => "⏱",
            Category::Tools => "⚒",
            Category::Beautify => "❖",
            Category::Docker => "▣",
            Category::Ai => "✦",
            Category::Toolbox => "◈",
        }
    }
}

/// 风险等级：决定确认方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// 只读或测试类，Enter 即可确认。
    Safe,
    /// 修改系统配置，Enter 确认。
    Change,
    /// 可能断开连接或丢失数据，必须按 y。
    Danger,
}

/// dpkg 上次被中断（/var/lib/dpkg/updates 中有未处理的记录）：此时 apt 会拒绝
/// 安装或卸载任何软件包（"dpkg was interrupted"），需要先 `dpkg --configure -a`。
/// 运行第三方（外部）脚本的 shell 脚本：先下载到临时文件并检查，再用 `runner`（bash / sh）
/// 执行。下载失败、返回的不是脚本（如网页）或脚本执行失败时，明确提示这是外部脚本的问题、
/// 不影响工具箱的其他功能。`has_curl` 为假时用 wget 下载。
pub fn external_script(has_curl: bool, url: &str, runner: &str, args: &str) -> String {
    let q = crate::exec::shell_quote(url);
    let fetch = if has_curl {
        format!("curl -fsSL --retry 2 --connect-timeout 15 -o \"$tmp\" {q}")
    } else {
        format!("wget -q -T 15 -O \"$tmp\" {q}")
    };
    let run = if args.is_empty() {
        format!("{runner} \"$tmp\"")
    } else {
        format!("{runner} \"$tmp\" {args}")
    };
    format!(
        r#"tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT
echo "↓ 下载外部脚本：{url}"
if ! {fetch}; then
  echo "✘ 外部脚本下载失败：{url}"
  echo "  这是第三方脚本或网络的问题（地址失效、无法访问或服务暂时不可用），不影响工具箱的其他功能，可稍后重试"
  exit 97
fi
if [ ! -s "$tmp" ] || head -c 512 "$tmp" | grep -qi '<html\|<!doctype'; then
  echo "✘ 外部脚本内容无效：{url} 返回的不是脚本（可能已失效）"
  echo "  这是第三方脚本的问题，不影响工具箱的其他功能"
  exit 97
fi
{run}
rc=$?
if [ $rc -ne 0 ]; then
  echo "✘ 外部脚本执行失败（退出码 $rc）：{url}"
  echo "  这是第三方脚本的问题（可能已过期或与本机环境不兼容），工具箱自身的功能不受影响"
fi
exit $rc"#
    )
}

/// 功能使用的外部脚本地址（显示在功能说明中）。
/// 依赖的外部（第三方）程序：(说明, 地址)。与外部脚本一样，失效时只影响这一项。
pub fn external_program(id: &str) -> Option<&'static str> {
    match id {
        "bench.speedtest" => Some("https://install.speedtest.net（Ookla Speedtest 官方命令行，未安装时临时下载）"),
        _ => None,
    }
}

pub fn external_source(id: &str) -> Option<&'static str> {
    match id {
        "docker.install" => Some("https://get.docker.com"),
        "tools.zsh" => Some("https://starship.rs/install.sh（未安装 Starship 时）"),
        _ => bench::remote_url(id),
    }
}

/// 当前程序的路径。程序运行期间被新版本替换（如重新安装、更新）后，`current_exe`
/// 会返回「/usr/local/bin/yuju (deleted)」这样的路径：去掉后缀后若文件存在就用新版本，
/// 否则退回 PATH 中的 yuju。
pub fn self_path() -> Option<std::path::PathBuf> {
    let p = std::env::current_exe().ok()?;
    let s = p.to_str()?;
    match s.strip_suffix(" (deleted)") {
        Some(orig) => {
            let orig = std::path::PathBuf::from(orig);
            orig.is_file().then_some(orig)
        }
        None => Some(p),
    }
}

/// 子命令（scan-big、ai-check 等）使用的程序路径，见 [`self_path`]。
pub fn self_exe() -> String {
    self_path()
        .and_then(|p| p.to_str().map(String::from))
        .unwrap_or_else(|| "yuju".into())
}

pub fn dpkg_interrupted(ctx: &Ctx) -> bool {
    ctx.pm == Some(PackageManager::Apt)
        && std::fs::read_dir(ctx.path("/var/lib/dpkg/updates"))
            .map(|mut d| d.next().is_some())
            .unwrap_or(false)
}

/// 修复被中断的 dpkg：非交互方式完成未配置的软件包。
pub fn dpkg_repair() -> CommandSpec {
    CommandSpec::new("dpkg", ["--configure", "-a"])
        .root()
        .env("DEBIAN_FRONTEND", "noninteractive")
        .label("修复上次被中断的软件包安装（dpkg --configure -a）")
}

/// 计划中会用到 apt / dpkg 的命令：包管理命令本身，以及以 root 运行的脚本
/// （官方安装脚本、第三方检测脚本会自行安装依赖）。
fn uses_dpkg(c: &CommandSpec) -> bool {
    matches!(c.program.as_str(), "apt-get" | "apt" | "dpkg" | "aptitude")
        || (c.root && matches!(c.program.as_str(), "sh" | "bash"))
}

/// 见 [`Item::make_plan`]。
pub fn repair_dpkg(ctx: &Ctx, plan: &mut Plan) {
    if !dpkg_interrupted(ctx) {
        return;
    }
    let repair = dpkg_repair();
    if plan.commands().any(|c| c.program == "dpkg" && c.args == repair.args) {
        return;
    }
    let Some(pos) = plan
        .steps
        .iter()
        .position(|s| matches!(s, Step::Run(c) if uses_dpkg(c)))
    else {
        return;
    };
    plan.steps.insert(pos, Step::Run(repair));
    plan.risk = plan.risk.max(Risk::Change);
    plan.note(
        "上次的软件包安装被中断（例如安装过程中被取消），会先运行 dpkg --configure -a 完成修复，否则 apt 会拒绝执行",
    );
}

/// 文本的显示宽度（中文占两列）。
pub fn display_width(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

/// 按显示宽度在右侧补空格。
pub fn pad_display(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(display_width(s))))
}

/// 超过显示宽度时截断并以 … 结尾。
pub fn truncate_display(s: &str, width: usize) -> String {
    if display_width(s) <= width {
        return s.to_string();
    }
    let mut out = String::new();
    for c in s.chars() {
        if display_width(&out) + unicode_width::UnicodeWidthChar::width(c).unwrap_or(0) + 1 > width {
            break;
        }
        out.push(c);
    }
    out.push('…');
    out
}

/// 计划生成函数。
pub type PlanFn = fn(&Ctx, &str) -> Result<Plan, String>;

pub type Choices = &'static [(&'static str, &'static str)];

/// 执行前需要的输入。
pub enum Input {
    None,
    /// 单行文本；`default` 生成预填内容。`example` 存在时，预览改用这个示例值
    /// （预填内容等于当前值时，用它生成预览没有意义，例如主机名）。
    Text {
        prompt: &'static str,
        hint: &'static str,
        default: fn(&Ctx) -> String,
        example: Option<fn(&Ctx) -> String>,
    },
    /// 单选：(值, 说明)；`custom` 存在时列表末尾多一项「手动输入…」，选中后打开输入框。
    /// `pick` 存在时，选中对应选项会打开按当前状态生成的勾选列表（如删除公钥）。
    Choice {
        prompt: &'static str,
        options: Choices,
        custom: Option<TextSpec>,
        pick: Option<PickSpec>,
    },
    /// 多选常用工具目录。
    Tools,
    /// 多选：(值, 说明)，默认全部勾选；输入为逗号分隔的值。
    Multi {
        prompt: &'static str,
        options: Choices,
    },
}

/// 输入框的（提示、说明、预填内容）。
pub type TextParts = (&'static str, &'static str, fn(&Ctx) -> String);

/// 单选中某些项的二级勾选列表，列表内容打开时才生成。
/// 生成计划时的输入为 `选项值:勾选值1,勾选值2`。
pub struct PickSpec {
    /// 打开勾选列表的选项值。
    pub options: &'static [&'static str],
    pub prompt: &'static str,
    /// 按选项值生成 (值, 说明)；无法生成时返回原因（例如还没有任何公钥）。
    pub items: fn(&Ctx, &str) -> Result<Vec<PickItem>, String>,
    /// 勾选表示删除等不可恢复操作的选项值（勾选项标红）。
    pub danger: &'static [&'static str],
}

/// 勾选列表中的一项：(值, 说明)。
pub type PickItem = (String, String);

/// 输入框的提示与预填内容。
pub struct TextSpec {
    pub prompt: &'static str,
    pub hint: &'static str,
    pub default: fn(&Ctx) -> String,
}

impl Input {
    /// 输入框使用的提示：文本输入本身，或单选的「手动输入」项。
    pub fn text_spec(&self) -> Option<TextParts> {
        match self {
            Input::Text {
                prompt, hint, default, ..
            } => Some((prompt, hint, *default)),
            Input::Choice { custom: Some(c), .. } => Some((c.prompt, c.hint, c.default)),
            _ => None,
        }
    }

    /// 单选弹窗的行数（含「手动输入…」）。
    pub fn choice_rows(&self) -> usize {
        match self {
            Input::Choice { options, custom, .. } => options.len() + usize::from(custom.is_some()),
            _ => 0,
        }
    }
}

/// 详情区中状态的标签，按功能定制，默认为「当前状态」。
pub fn status_label(id: &str) -> &'static str {
    match id {
        "sys.hostname" => "当前主机名",
        "sys.update" => "软件源刷新",
        "sys.tcp" => "当前配置",
        "sys.bbr" => "当前算法",
        "sys.timezone" => "当前时区",
        "sys.swap" => "当前 SWAP",
        "sys.ssh_port" => "当前端口",
        "sys.fail2ban" => "运行状态",
        "sys.ssh_key" => "已有公钥",
        "sys.ssh_password" => "密码登录",
        "sys.auto_update" => "自动更新",
        "sys.journald" => "当前情况",
        "docker.logs" => "当前限制",
        "ai.cli" => "已安装",
        "sys.bigfiles" => "根分区",
        "tools.yuju" => "版本",
        "tools.common" => "已安装",
        "tools.zsh" => "当前 shell",
        _ => "当前状态",
    }
}

pub struct Item {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    /// 一句话说明，显示在详情区。
    pub summary: &'static str,
    pub input: Input,
    /// 当前状态（列表右侧的徽标），无意义时返回 None。
    pub status: fn(&Ctx) -> Option<String>,
    /// 根据输入生成执行计划；Err 为无法执行的原因或输入错误。
    pub plan: fn(&Ctx, &str) -> Result<Plan, String>,
}

impl Item {
    /// 当前语言的名称。
    pub fn name(&self) -> &'static str {
        crate::i18n::tr(self.title)
    }

    /// 当前语言的说明。
    pub fn desc(&self) -> &'static str {
        crate::i18n::tr(self.summary)
    }

    /// 无需用户输入时直接使用的值（单选取第一项）。
    pub fn default_input(&self, ctx: &Ctx) -> String {
        match &self.input {
            Input::None | Input::Tools => String::new(),
            Input::Multi { options, .. } => options
                .iter()
                .filter(|o| multi_default(self.id, o.0))
                .map(|o| o.0)
                .collect::<Vec<_>>()
                .join(","),
            Input::Text { default, .. } => default(ctx),
            Input::Choice { options, .. } => options.first().map(|o| o.0.to_string()).unwrap_or_default(),
        }
    }

    /// 生成执行计划（所有调用方都应使用这个函数，而不是直接调用 `plan`）：
    /// 上次的软件包安装被中断时，在第一个会用到 apt / dpkg 的命令前先修复。
    pub fn make_plan(&self, ctx: &Ctx, input: &str) -> Result<Plan, String> {
        let mut plan = (self.plan)(ctx, input)?;
        repair_dpkg(ctx, &mut plan);
        Ok(plan)
    }

    /// 生成预览用的输入：文本输入有示例值时用示例值。
    pub fn preview_input(&self, ctx: &Ctx) -> String {
        match &self.input {
            Input::Text {
                example: Some(example), ..
            } => example(ctx),
            _ => self.default_input(ctx),
        }
    }
}

/// 一次执行的完整计划。
#[derive(Debug, Clone)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub risk: Risk,
    /// 交互式（第三方脚本等）需在终端前台运行。
    pub foreground: bool,
    /// 执行前需要用户知道的事项。
    pub notes: Vec<String>,
}

impl Plan {
    pub fn new(risk: Risk) -> Self {
        Self {
            steps: Vec::new(),
            risk,
            foreground: false,
            notes: Vec::new(),
        }
    }

    pub fn run(&mut self, spec: CommandSpec) -> &mut Self {
        self.steps.push(Step::Run(spec));
        self
    }

    pub fn runs(&mut self, specs: impl IntoIterator<Item = CommandSpec>) -> &mut Self {
        self.steps.extend(specs.into_iter().map(Step::Run));
        self
    }

    pub fn say(&mut self, text: impl Into<String>) -> &mut Self {
        self.steps.push(Step::Say(text.into()));
        self
    }

    pub fn note(&mut self, text: impl Into<String>) -> &mut Self {
        self.notes.push(text.into());
        self
    }

    /// 全部命令成功后汇总执行结果（读取系统当前状态，以中文说明改动与后续事项）。
    pub fn report(&mut self, f: impl Fn(&dyn Fn(String)) -> anyhow::Result<()> + Send + Sync + 'static) -> &mut Self {
        self.steps.push(Step::Report(
            crate::exec::RESULT_TITLE.to_string(),
            crate::exec::native(f),
        ));
        self
    }

    /// 不输出内容的内部步骤，用于在执行时记录改动前的状态，供结果汇总对比。
    pub fn snapshot(&mut self, f: impl Fn() + Send + Sync + 'static) -> &mut Self {
        self.steps.push(Step::Native(
            String::new(),
            crate::exec::native(move |_| {
                f();
                Ok(())
            }),
        ));
        self
    }

    /// 在计划中途执行的内部步骤。
    pub fn native(
        &mut self,
        title: &str,
        f: impl Fn(&dyn Fn(String)) -> anyhow::Result<()> + Send + Sync + 'static,
    ) -> &mut Self {
        self.steps.push(Step::Native(title.to_string(), crate::exec::native(f)));
        self
    }

    pub fn foreground(mut self) -> Self {
        self.foreground = true;
        self
    }

    /// 给结果汇总加上功能名（合并多个功能时区分各自的结果）。
    pub fn name_reports(&mut self, name: &str) {
        for s in &mut self.steps {
            if let Step::Report(t, _) = s {
                *t = format!("{} · {name}", crate::exec::RESULT_TITLE);
            }
        }
    }

    /// 合并另一个计划（用于“一键执行全部”）。
    pub fn extend(&mut self, other: Plan) {
        self.steps.extend(other.steps);
        self.risk = self.risk.max(other.risk);
        self.foreground |= other.foreground;
        self.notes.extend(other.notes);
    }

    pub fn commands(&self) -> impl Iterator<Item = &CommandSpec> {
        self.steps.iter().filter_map(Step::command)
    }
}

/// 多选项目默认是否勾选（一键优化中会影响登录或属于个人选择的项目默认不勾选）。
pub fn multi_default(id: &str, option: &str) -> bool {
    !(id == "oneclick" && oneclick::DEFAULT_OFF.contains(&option))
}

/// 全部功能项，按分类与显示顺序排列。
/// 选项效果预览中的一段文字（颜色为 0xRRGGBB），由界面在单选弹窗下方绘制。
#[derive(Debug, Clone, PartialEq)]
pub struct Seg {
    pub text: &'static str,
    pub fg: Option<u32>,
    pub bg: Option<u32>,
    pub bold: bool,
}

impl Seg {
    pub fn new(text: &'static str, fg: Option<u32>, bg: Option<u32>, bold: bool) -> Self {
        Self { text, fg, bg, bold }
    }
}

/// 单选弹窗中某个选项的效果预览（Starship 提示符风格、登录信息）。
pub fn preview(id: &str, option: &str) -> Option<Vec<Vec<Seg>>> {
    match id {
        "tools.zsh" => tools::starship_preview(option),
        "beauty.motd" => beautify::preview(option),
        _ => None,
    }
}

pub fn catalog() -> &'static [Item] {
    use std::sync::OnceLock;
    static ITEMS: OnceLock<Vec<Item>> = OnceLock::new();
    ITEMS.get_or_init(|| {
        let mut v = Vec::new();
        v.extend(system::items());
        v.extend(files::items());
        v.extend(firewall::items());
        v.extend(bench::items());
        v.extend(tools::items());
        v.extend(beautify::items());
        v.extend(selfmgmt::items());
        v.extend(docker::items());
        v.extend(ai::items());
        v.extend(aicheck::items());
        v.extend(privacy::items());
        v.push(oneclick::item());
        v
    })
}

pub fn items_in(cat: Category) -> Vec<&'static Item> {
    catalog().iter().filter(|i| i.category == cat).collect()
}

pub fn find(id: &str) -> Option<&'static Item> {
    catalog().iter().find(|i| i.id == id)
}

// ─── 环境探测 ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Debian,
    Rhel,
    Alpine,
    Arch,
    Suse,
    Other,
}

/// 操作的目标用户（`sudo yuju` 时为调用 sudo 的用户）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub home: String,
    pub uid: u32,
    pub gid: u32,
}

/// 生成计划所需的环境信息。
#[derive(Debug, Clone)]
pub struct Ctx {
    /// 读取文件时的根目录（测试时为临时目录）。
    pub root: PathBuf,
    pub privilege: Privilege,
    pub pm: Option<PackageManager>,
    pub os_id: String,
    pub os_like: Vec<String>,
    pub os_version: String,
    pub systemd: bool,
    pub container: Option<String>,
    pub mem_total: u64,
    pub kernel: String,
    pub arch: String,
    pub user: User,
    /// yuju 自身是否以 root 运行。
    pub is_root: bool,
    pub public: Option<PublicInfo>,
    /// 当前 SSH 会话的客户端地址。
    pub ssh_client: Option<IpAddr>,
    /// 当前 SSH 会话的客户端端口（用于在 sshd 日志中找到本次登录）。
    pub ssh_client_port: Option<u16>,
    /// 可用命令（含 sbin 目录）。
    pub cmds: HashSet<String>,
    /// 处于 active 状态的 systemd 单元。
    pub active_units: HashSet<String>,
    pub docker_version: Option<(u32, u32)>,
    /// 容器、Compose 项目与镜像（已安装 Docker 时读取）。
    pub docker: Option<docker::DockerState>,
    pub listening: Vec<u16>,
    /// 根分区文件系统类型与可用空间。
    pub root_fs: (String, u64),
}

/// 探测时关心的命令。
const PROBE_CMDS: &[&str] = &[
    "apt-get",
    "dnf",
    "yum",
    "apk",
    "pacman",
    "zypper",
    "systemctl",
    "timedatectl",
    "hostnamectl",
    "sshd",
    "ufw",
    "firewall-cmd",
    "semanage",
    "iptables",
    "nft",
    "fail2ban-client",
    "docker",
    "dockerd",
    "docker-compose",
    "curl",
    "wget",
    "tar",
    "fio",
    "speedtest",
    "zsh",
    "starship",
    "chattr",
    "fallocate",
    "locale-gen",
    "update-locale",
    "localectl",
    "resolvectl",
    "tc",
    "journalctl",
    "modprobe",
    "chsh",
    "usermod",
    "git",
    "bash",
    "rc-service",
    // AI 管理：识别用其他方式安装的工具
    "claude",
    "codex",
    "gemini",
    "grok",
    "copilot",
    "qwen",
    "opencode",
];

const PROBE_UNITS: &[&str] = &[
    "firewalld",
    "fail2ban",
    "docker",
    "systemd-resolved",
    "unattended-upgrades",
    "ssh.socket",
    "systemd-timesyncd",
    "chronyd",
    "chrony",
    "ntp",
    "ntpsec",
    "NetworkManager",
    "dnf-automatic.timer",
];

impl Ctx {
    /// 探测真实系统。
    pub fn detect(privilege: Privilege, public: Option<PublicInfo>) -> Self {
        let root = PathBuf::from("/");
        let os = read_or_empty("/etc/os-release");
        let (os_id, os_like, os_version) = parse_os_release(&os);
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut search = std::env::split_paths(&path).collect::<Vec<_>>();
        for extra in ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin"] {
            search.push(PathBuf::from(extra));
        }
        let search = std::env::join_paths(search).unwrap_or_default();
        let cmds: HashSet<String> = PROBE_CMDS
            .iter()
            .filter(|c| which_in(c, &search).is_some())
            .map(|c| c.to_string())
            .collect();
        let systemd = Path::new("/run/systemd/system").exists();
        let active_units = if systemd { probe_active_units() } else { HashSet::new() };
        let docker_version = cmds
            .contains("docker")
            .then(|| capture(&CommandSpec::new("docker", ["--version"]), Duration::from_secs(3)).ok())
            .flatten()
            .and_then(|v| parse_docker_version(&v));
        let docker = cmds
            .contains("docker")
            .then(|| docker::detect(privilege, cmds.contains("docker-compose")));
        let snapshot_mem = crate::system::proc::parse_meminfo(&read_or_empty("/proc/meminfo")).total;
        let is_root = nix::unistd::geteuid().is_root();
        let ssh_conn = ssh_connection();
        Self {
            pm: PackageManager::detect_with(|b| cmds.contains(b)),
            os_id,
            os_like,
            os_version,
            systemd,
            container: crate::system::Collector::new().detect_container(),
            mem_total: snapshot_mem,
            kernel: read_or_empty("/proc/sys/kernel/osrelease").trim().to_string(),
            arch: std::env::consts::ARCH.to_string(),
            user: target_user(is_root),
            is_root,
            public,
            ssh_client: ssh_conn.map(|c| c.0),
            ssh_client_port: ssh_conn.and_then(|c| c.1),
            cmds,
            active_units,
            docker_version,
            docker,
            listening: crate::net::listening_tcp_ports(),
            root_fs: root_fs_info(),
            privilege,
            root,
        }
    }

    /// 测试用：以 `root` 为根目录、Debian + apt + systemd 的最小环境。
    pub fn fake(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            privilege: Privilege::Root,
            pm: Some(PackageManager::Apt),
            os_id: "debian".into(),
            os_like: vec![],
            os_version: "13".into(),
            systemd: true,
            container: None,
            mem_total: 2 << 30,
            kernel: "6.12.0-amd64".into(),
            arch: "x86_64".into(),
            user: User {
                name: "root".into(),
                home: "/root".into(),
                uid: 0,
                gid: 0,
            },
            is_root: true,
            public: None,
            ssh_client: None,
            ssh_client_port: None,
            cmds: [
                "apt-get",
                "systemctl",
                "timedatectl",
                "hostnamectl",
                "sshd",
                "curl",
                "tar",
                "journalctl",
                "modprobe",
                "fallocate",
                "locale-gen",
                "update-locale",
                "chsh",
                "bash",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            active_units: HashSet::new(),
            docker_version: None,
            docker: None,
            listening: vec![22],
            root_fs: ("ext4".into(), 20 << 30),
        }
    }

    pub fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    pub fn read(&self, abs: &str) -> String {
        read_or_empty(self.path(abs))
    }

    pub fn exists(&self, abs: &str) -> bool {
        self.path(abs).exists()
    }

    /// 读取可能需要 root 权限的文件；sudo 免密时借助 `sudo -n cat`。
    pub fn read_priv(&self, abs: &str) -> Option<String> {
        match std::fs::read_to_string(self.path(abs)) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) if self.root == Path::new("/") && self.privilege == Privilege::SudoNoPassword => {
                capture(&CommandSpec::new("sudo", ["-n", "cat", abs]), Duration::from_secs(3)).ok()
            }
            Err(_) => None,
        }
    }

    /// 列出目录下符合后缀的文件（绝对路径，已排序）。
    pub fn list_dir(&self, abs: &str, suffix: &str) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(self.path(abs))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(suffix))
            .map(|n| format!("{}/{n}", abs.trim_end_matches('/')))
            .collect();
        out.sort();
        out
    }

    pub fn has(&self, cmd: &str) -> bool {
        self.cmds.contains(cmd)
    }

    pub fn active(&self, unit: &str) -> bool {
        self.active_units.contains(unit)
    }

    pub fn family(&self) -> Family {
        let ids: Vec<&str> = std::iter::once(self.os_id.as_str())
            .chain(self.os_like.iter().map(String::as_str))
            .collect();
        let any = |names: &[&str]| ids.iter().any(|i| names.contains(i));
        if any(&["debian", "ubuntu"]) {
            Family::Debian
        } else if any(&["rhel", "centos", "fedora", "rocky", "almalinux"]) {
            Family::Rhel
        } else if any(&["alpine"]) {
            Family::Alpine
        } else if any(&["arch"]) {
            Family::Arch
        } else if any(&["suse", "opensuse"]) {
            Family::Suse
        } else {
            Family::Other
        }
    }

    /// systemd 单元文件是否存在（任一标准目录）。
    pub fn unit_exists(&self, unit: &str) -> bool {
        ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]
            .iter()
            .any(|d| self.exists(&format!("{d}/{unit}")))
    }

    pub fn kernel_at_least(&self, major: u32, minor: u32) -> bool {
        let mut it = self
            .kernel
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|p| p.parse::<u32>().ok());
        let (a, b) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
        (a, b) >= (major, minor)
    }

    pub fn hostname(&self) -> String {
        self.read("/proc/sys/kernel/hostname").trim().to_string()
    }

    pub fn sysctl(&self, key: &str) -> String {
        self.read(&format!("/proc/sys/{}", key.replace('.', "/")))
            .trim()
            .to_string()
    }

    /// 需要包管理器的操作统一用这个取得，没有时给出原因。
    pub fn require_pm(&self) -> Result<PackageManager, String> {
        self.pm
            .ok_or_else(|| "未识别到支持的包管理器（apt/dnf/yum/apk/pacman/zypper）".to_string())
    }

    /// 修改内核或系统服务的操作在容器内通常无效。
    pub fn require_host(&self, what: &str) -> Result<(), String> {
        match &self.container {
            Some(c) => Err(format!("当前运行在 {c} 容器中，{what}需要在宿主机上操作")),
            None => Ok(()),
        }
    }

    pub fn require_systemd(&self) -> Result<(), String> {
        if self.systemd {
            Ok(())
        } else {
            Err("此功能需要 systemd".into())
        }
    }

    /// 以目标用户身份写文件：目标用户就是 yuju 自身时无需提权，否则以 root 写入后改属主。
    pub fn user_write(&self, path: &str, content: String) -> Vec<CommandSpec> {
        if self.user_is_self() {
            vec![
                CommandSpec::new("tee", [path])
                    .input(content)
                    .label(format!("写入 {path}")),
            ]
        } else {
            vec![
                CommandSpec::write_file(path, content),
                CommandSpec::new(
                    "chown",
                    [format!("{}:{}", self.user.uid, self.user.gid), path.to_string()],
                )
                .root(),
            ]
        }
    }

    pub fn user_is_self(&self) -> bool {
        nix::unistd::geteuid().as_raw() == self.user.uid
    }
}

fn parse_os_release(text: &str) -> (String, Vec<String>, String) {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
            .unwrap_or_default()
    };
    let like = get("ID_LIKE").split_whitespace().map(String::from).collect();
    (get("ID"), like, get("VERSION_ID"))
}

fn probe_active_units() -> HashSet<String> {
    let mut args = vec!["is-active".to_string()];
    args.extend(PROBE_UNITS.iter().map(|s| s.to_string()));
    // is-active 对未激活的单元返回非零，但仍逐行输出状态
    let out = std::process::Command::new("systemctl")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    PROBE_UNITS
        .iter()
        .zip(out.lines())
        .filter(|(_, state)| state.trim() == "active")
        .map(|(u, _)| u.to_string())
        .collect()
}

pub fn parse_docker_version(v: &str) -> Option<(u32, u32)> {
    let rest = v.split("version").nth(1)?.trim();
    let mut it = rest.split(['.', ',', ' ', '-']).filter_map(|p| p.parse::<u32>().ok());
    Some((it.next()?, it.next()?))
}

fn target_user(is_root: bool) -> User {
    use nix::unistd::{Uid, User as NixUser};
    let sudo_user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty() && u != "root");
    let found = if is_root {
        sudo_user.and_then(|n| NixUser::from_name(&n).ok().flatten())
    } else {
        None
    }
    .or_else(|| NixUser::from_uid(Uid::effective()).ok().flatten());
    match found {
        Some(u) => User {
            name: u.name,
            home: u.dir.to_string_lossy().into_owned(),
            uid: u.uid.as_raw(),
            gid: u.gid.as_raw(),
        },
        None => User {
            name: "root".into(),
            home: "/root".into(),
            uid: 0,
            gid: 0,
        },
    }
}

/// 当前 SSH 会话的客户端 (IP, 端口)。sudo 默认会清除 SSH_CONNECTION，
/// 因此沿父进程链读取 /proc/<pid>/environ 查找。
fn ssh_connection() -> Option<(IpAddr, Option<u16>)> {
    let parse = |v: &str| {
        let mut it = v.split_whitespace();
        let ip = it.next()?.parse::<IpAddr>().ok()?;
        Some((ip, it.next().and_then(|p| p.parse().ok())))
    };
    if let Some(ip) = std::env::var("SSH_CONNECTION").ok().as_deref().and_then(parse) {
        return Some(ip);
    }
    let mut pid = std::process::id();
    for _ in 0..16 {
        let stat = read_or_empty(format!("/proc/{pid}/stat"));
        let ppid: u32 = stat.rsplit(')').next()?.split_whitespace().nth(1)?.parse().ok()?;
        if ppid <= 1 {
            return None;
        }
        let env = std::fs::read(format!("/proc/{ppid}/environ")).unwrap_or_default();
        for kv in env.split(|b| *b == 0) {
            if let Some(v) = kv.strip_prefix(b"SSH_CONNECTION=")
                && let Some(ip) = parse(&String::from_utf8_lossy(v))
            {
                return Some(ip);
            }
        }
        pid = ppid;
    }
    None
}

fn root_fs_info() -> (String, u64) {
    let fstype = crate::system::proc::parse_mounts(&read_or_empty("/proc/mounts"))
        .into_iter()
        .find(|m| m.mountpoint == "/")
        .map(|m| m.fstype)
        .unwrap_or_default();
    let avail = nix::sys::statvfs::statvfs("/")
        .map(|s| s.blocks_available() * s.fragment_size())
        .unwrap_or(0);
    (fstype, avail)
}

// ─── 公共校验与工具 ─────────────────────────────────────────────

/// IANA 时区名：字母数字与 `/_+-`，不得包含 `..` 或以 `/` 开头。
pub fn valid_tz_name(tz: &str) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('/')
        && !tz.contains("..")
        && tz.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
}

/// 解析容量：`512M`、`2G`、`1.5g`，纯数字按 MB。返回字节数。
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_uppercase();
    let s = s.strip_suffix('B').unwrap_or(&s);
    let (num, mul) = match s.chars().last()? {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1 << 20),
        'G' => (&s[..s.len() - 1], 1 << 30),
        'T' => (&s[..s.len() - 1], 1 << 40),
        c if c.is_ascii_digit() => (s, 1 << 20),
        _ => return None,
    };
    let v: f64 = num.trim().parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some((v * mul as f64) as u64)
}

/// 备份文件的固定命名。
pub fn backup_path(path: &str) -> String {
    format!("{path}.yuju-bak")
}

/// 备份已存在的文件：`cp -p path path.yuju-bak`。
pub fn backup(path: &str) -> CommandSpec {
    CommandSpec::new("cp", ["-p", path, &backup_path(path)])
        .root()
        .label(format!("备份 {path}"))
}

pub fn restore(path: &str) -> CommandSpec {
    CommandSpec::new("cp", ["-p", &backup_path(path), path])
        .root()
        .label(format!("还原 {path}"))
}

/// 写入 sysctl 配置并立即加载（-e 忽略当前内核不存在的键）。
pub fn sysctl_file(plan: &mut Plan, path: &str, content: String) {
    plan.run(CommandSpec::write_file(path, content));
    plan.run(CommandSpec::new("sysctl", ["-e", "-p", path]).root());
}

/// 当前配置项的值：`key = value` 或 `key=value`，忽略注释，取最后一次出现。
pub fn conf_value(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') || l.starts_with(';') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
        })
        .next_back()
}

/// 服务重启命令（systemd 或 OpenRC / SysV）。
pub fn service(ctx: &Ctx, action: &str, unit: &str) -> CommandSpec {
    if ctx.systemd {
        CommandSpec::new("systemctl", [action, unit]).root()
    } else if ctx.has("rc-service") {
        CommandSpec::new("rc-service", [unit, action]).root()
    } else {
        CommandSpec::new("service", [unit, action]).root()
    }
}

pub fn enable_now(ctx: &Ctx, unit: &str) -> Vec<CommandSpec> {
    if ctx.systemd {
        vec![CommandSpec::new("systemctl", ["enable", "--now", unit]).root()]
    } else if ctx.has("rc-service") {
        vec![
            CommandSpec::new("rc-update", ["add", unit, "default"]).root(),
            CommandSpec::new("rc-service", [unit, "start"]).root(),
        ]
    } else {
        vec![CommandSpec::new("service", [unit, "start"]).root()]
    }
}

/// 无输入时的占位状态。
pub fn no_status(_: &Ctx) -> Option<String> {
    None
}

/// 简单的随机数（不引入额外依赖）：标准库 RandomState 每次以随机种子初始化。
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

#[cfg(test)]
pub mod testutil {
    use super::*;

    /// 在临时目录中构造假根目录，返回 (目录, Ctx)。
    pub fn fake_root(name: &str, files: &[(&str, &str)]) -> (PathBuf, Ctx) {
        // 每次调用使用独立目录：并行测试共用同名目录会互相删除文件
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("yuju-ops-{name}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, body) in files {
            let p = dir.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = Ctx::fake(&dir);
        (dir, ctx)
    }

    /// 计划中所有命令的完整文本（含 here-document 内容）。
    pub fn text(plan: &Plan) -> String {
        plan.steps
            .iter()
            .flat_map(|s| match s {
                Step::Run(c) => {
                    let mut lines = c.describe(Privilege::Root);
                    // 只展示差异的写入，测试中同时附上完整内容
                    if c.preview.is_some()
                        && let Some(full) = &c.stdin
                    {
                        lines.extend(full.lines().map(|l| format!("  {l}")));
                    }
                    lines
                }
                Step::Say(t) => vec![format!("# {t}")],
                Step::Native(t, _) => vec![format!("native {t}")],
                Step::Report(..) => vec!["report".to_string()],
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_unique_and_complete() {
        let mut seen = HashSet::new();
        for item in catalog() {
            assert!(seen.insert(item.id), "duplicate id {}", item.id);
        }
        for cat in Category::ALL {
            assert!(!items_in(cat).is_empty(), "{cat:?} empty");
        }
        assert!(find("sys.bbr").is_some());
    }

    #[test]
    fn every_item_plans_or_explains_in_fake_env() {
        let (dir, ctx) = testutil::fake_root("all", &[("/etc/ssh/sshd_config", "Port 22\n")]);
        for item in catalog() {
            let input = item.default_input(&ctx);
            match (item.plan)(&ctx, &input) {
                Ok(plan) => assert!(!plan.steps.is_empty(), "{} has empty plan", item.id),
                Err(reason) => assert!(!reason.is_empty(), "{} gave empty reason", item.id),
            }
            let _ = (item.status)(&ctx);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn helpers() {
        assert!(valid_tz_name("Asia/Shanghai"));
        assert!(valid_tz_name("Etc/GMT+8"));
        assert!(!valid_tz_name("../etc/passwd"));
        assert!(!valid_tz_name("/etc/passwd"));
        assert!(!valid_tz_name("Asia/Shang hai"));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("2g"), Some(2 << 30));
        assert_eq!(parse_size("1.5G"), Some(3 << 29));
        assert_eq!(parse_size("1024"), Some(1 << 30));
        assert_eq!(parse_size("abc"), None);
        assert_eq!(
            conf_value("# SystemMaxUse=1G\nSystemMaxUse = 500M\n", "SystemMaxUse").as_deref(),
            Some("500M")
        );
        assert_eq!(
            parse_docker_version("Docker version 27.3.1, build ce12230"),
            Some((27, 3))
        );
        assert_eq!(
            parse_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n").2,
            "24.04"
        );
        let mut ctx = Ctx::fake("/nonexistent");
        assert_eq!(ctx.family(), Family::Debian);
        ctx.os_id = "rocky".into();
        assert_eq!(ctx.family(), Family::Rhel);
        assert!(ctx.kernel_at_least(4, 9));
        ctx.kernel = "4.4.0-generic".into();
        assert!(!ctx.kernel_at_least(4, 9));
    }
}
