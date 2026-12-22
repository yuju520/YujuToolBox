//! 界面状态与输入处理（键盘与鼠标）。
//!
//! 流程：选择功能 → （按需）输入 / 单选 / 多选 → 生成计划 → 确认框展示全部步骤 → 执行。
//! 后台执行的输出显示在当前功能右侧；需要直接使用终端的功能（如显示私钥）临时切回终端前台运行。

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;

use crate::config::Config;
use crate::exec::{ExecMode, Job, JobManager, JobStatus, Privilege, Reveal, Step, plan_mode};
use crate::i18n::Lang;
use crate::ops::{self, Category, Ctx, Input, Item, Plan, Risk};
use crate::pkg::{CATALOG, Category as ToolKind};
use crate::system::{Collector, Snapshot, hints};

/// 左侧功能栏中的页面：五个功能分类 + 执行记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Cat(Category),
    Jobs,
}

pub const PAGES: [Page; 9] = [
    Page::Cat(Category::System),
    Page::Cat(Category::Bench),
    Page::Cat(Category::Tools),
    Page::Cat(Category::Beautify),
    Page::Cat(Category::Docker),
    Page::Cat(Category::Ai),
    Page::Cat(Category::OneClick),
    Page::Cat(Category::Toolbox),
    Page::Jobs,
];

/// 各页的快捷键：1–9。
pub const PAGE_KEYS: [char; PAGES.len()] = ['1', '2', '3', '4', '5', '6', '7', '8', '9'];

/// 分类所在的页面序号（网络与 SSH 安全在系统页中）。
pub fn page_of(cat: Category) -> Option<usize> {
    PAGES
        .iter()
        .position(|p| matches!(p, Page::Cat(c) if page_groups(*c).contains(&cat)))
}

/// 一个页面包含的分类：系统页同时包含网络与 SSH 安全（终端界面中分组显示）。
pub fn page_groups(cat: Category) -> &'static [Category] {
    match cat {
        Category::System => &[Category::System, Category::Network, Category::Security],
        Category::Network => &[Category::Network],
        Category::Security => &[Category::Security],
        Category::Bench => &[Category::Bench],
        Category::Tools => &[Category::Tools],
        Category::Beautify => &[Category::Beautify],
        Category::Docker => &[Category::Docker],
        Category::Ai => &[Category::Ai],
        Category::OneClick => &[Category::OneClick],
        Category::Toolbox => &[Category::Toolbox],
    }
}

/// 「记录」页的序号（最后一页）。
pub const JOBS_PAGE: usize = PAGES.len() - 1;

impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Page::Cat(c) => c.title(),
            Page::Jobs => crate::i18n::tr("执行记录"),
        }
    }
    pub fn subtitle(self) -> &'static str {
        match self {
            Page::Cat(c) => c.subtitle(),
            Page::Jobs => crate::i18n::tr("执行历史与输出"),
        }
    }
    pub fn icon(self) -> &'static str {
        match self {
            Page::Cat(c) => c.icon(),
            Page::Jobs => "≡",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Sidebar,
    Content,
}

/// 可点击的列表。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Items,
    Jobs,
    Choice,
    Tools,
    Multi,
    /// 控制台中专门标签页的行。
    Console,
    /// 搜索结果。
    Search,
}

/// 搜索结果中的一项：功能、控制台标签页或常用工具。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub title: String,
    /// 所在位置，如「系统 › 系统设置」。
    pub path: String,
    pub desc: String,
    pub page: usize,
    pub tab: usize,
    /// 标签页中的行（功能列表或控制台列表）；None 表示只打开标签页。
    pub row: Option<usize>,
}

/// 全部可搜索的条目，按左侧分类与标签页的顺序排列。
fn search_index() -> Vec<SearchHit> {
    let mut v = Vec::new();
    for (page, p) in PAGES.iter().enumerate() {
        let Page::Cat(cat) = *p else { continue };
        for (tab, (kind, label)) in console_tabs(cat).iter().enumerate() {
            let path = format!("{} › {}", p.title(), crate::i18n::tr(label));
            let hit = |title: &str, desc: &str, row: Option<usize>| SearchHit {
                title: title.to_string(),
                path: path.clone(),
                desc: desc.to_string(),
                page,
                tab,
                row,
            };
            let items: Vec<&'static Item> = match kind {
                Tab::Group(ids) => ids.iter().filter_map(|id| ops::find(id)).collect(),
                Tab::Items => page_groups(cat)
                    .iter()
                    .flat_map(|g| ops::items_in(*g))
                    .filter(|i| !console_hidden(i.id))
                    .collect(),
                _ => Vec::new(),
            };
            if kind.is_items() {
                // 说明末尾附上功能 id，可以按 id 搜索
                v.extend(
                    items
                        .iter()
                        .enumerate()
                        .map(|(row, i)| hit(i.name(), &format!("{} {}", i.desc(), i.id), Some(row))),
                );
                continue;
            }
            // 专门的标签页：标签页本身可搜索，常用工具还列出每个工具
            v.push(hit(label, p.subtitle(), None));
            if let Tab::CommonTools(k) = kind {
                v.extend(tool_rows(*k).into_iter().enumerate().map(|(row, idx)| {
                    let tool = &CATALOG[idx];
                    hit(tool.id, tool.description, Some(row))
                }));
            }
        }
    }
    v
}

/// 按关键词搜索（不区分大小写，空格分隔的每个词都要出现）；标题命中的排在前面。
pub fn search(query: &str) -> Vec<SearchHit> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut hits: Vec<(bool, SearchHit)> = search_index()
        .into_iter()
        .filter_map(|h| {
            let all = format!("{} {} {}", h.title, h.path, h.desc).to_lowercase();
            if !words.iter().all(|w| all.contains(w.as_str())) {
                return None;
            }
            let title = h.title.to_lowercase();
            Some((!words.iter().all(|w| title.contains(w.as_str())), h))
        })
        .collect();
    hits.sort_by_key(|(rank, _)| *rank);
    hits.into_iter().map(|(_, h)| h).collect()
}

/// 控制台的标签页种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// 分类中的全部功能（选中后 Enter 执行）。
    Items,
    /// 分类中的一组功能（标签页再分类）。
    Group(&'static [&'static str]),
    Containers,
    Compose,
    Images,
    /// AI 检测：环境检测（左）与服务检测（右）。
    AiCheck,
    /// 常用工具中的一类。
    CommonTools(ToolKind),
    Styles,
    /// 登录信息：选项列表 + 当前状态 + 模拟终端中的效果预览。
    Login,
    Toolbox,
}

impl Tab {
    /// 功能列表类的标签页（沿用功能列表的选中、预览与执行逻辑）。
    pub fn is_items(self) -> bool {
        matches!(self, Tab::Items | Tab::Group(_))
    }
}

/// 系统页「系统设置」中的功能。
/// AI 检测页涉及的功能：处理项（ai.fix）由这些环境设置与 AI 工具管理组成。
pub const AI_ENV: &[&str] = &[
    "ai.locale",
    "ai.ipv6",
    "ai.dns",
    "ai.quiet",
    "ai.ping",
    "ai.all",
    "ai.fix",
    "ai.cli",
];

/// AI 检测完成后可以勾选处理的一项。
#[derive(Debug, Clone, PartialEq)]
pub struct AiRow {
    /// ai.fix 的输入，如 `locale`、`ping:block`、`install:claude`。
    pub id: String,
    pub name: String,
    /// 列表中名称后面的简短说明。
    pub note: String,
    /// Some(false) 需要处理（默认勾选），None 可选，Some(true) 当前正常。
    pub level: Option<bool>,
}

pub const SYS_SETTINGS: &[&str] = &[
    "sys.hostname",
    "sys.timezone",
    "sys.ntp",
    "sys.update",
    "sys.clean",
    "sys.journald",
    "sys.bigfiles",
];
pub const SYS_SECURITY: &[&str] = &[
    "sys.ssh_key",
    "sys.ssh_password",
    "sys.ssh_port",
    "sys.fail2ban",
    "sys.firewall",
    "sys.auto_update",
];
pub const SYS_TUNING: &[&str] = &["sys.checkup", "sys.tcp", "sys.bbr", "sys.swap", "bench.ipprio"];
pub const BENCH_NET: &[&str] = &[
    "bench.speedtest",
    "bench.netquality",
    "bench.latency",
    "bench.tcpquality",
    "bench.ipquality",
];
pub const BENCH_HW: &[&str] = &["bench.hardware", "bench.disk"];
pub const BENCH_ALL: &[&str] = &["bench.nodequality"];

/// 各分类控制台的标签页：(种类, 标题)。
pub fn console_tabs(cat: Category) -> &'static [(Tab, &'static str)] {
    match cat {
        Category::System => &[
            (Tab::Group(SYS_SETTINGS), "系统设置"),
            (Tab::Group(SYS_SECURITY), "系统安全"),
            (Tab::Group(SYS_TUNING), "系统优化"),
        ],
        Category::Bench => &[
            (Tab::Group(BENCH_NET), "网络测试"),
            (Tab::Group(BENCH_HW), "硬件测试"),
            (Tab::Group(BENCH_ALL), "综合测试"),
        ],
        Category::Docker => &[
            (Tab::Containers, "容器"),
            (Tab::Compose, "Compose"),
            (Tab::Images, "镜像"),
            (Tab::Items, "设置"),
        ],
        Category::Ai => &[(Tab::AiCheck, "AI 检测")],
        Category::Tools => &[
            (Tab::CommonTools(ToolKind::Basic), "基础工具"),
            (Tab::CommonTools(ToolKind::Terminal), "终端工具"),
            (Tab::CommonTools(ToolKind::Monitor), "系统监控"),
            (Tab::CommonTools(ToolKind::Network), "网络工具"),
            (Tab::CommonTools(ToolKind::Security), "安全工具"),
        ],
        Category::Beautify => &[(Tab::Styles, "提示符风格"), (Tab::Login, "登录信息")],
        Category::Toolbox => &[(Tab::Toolbox, "工具箱")],
        Category::OneClick => &[(Tab::Items, "勾选项目")],
        _ => &[(Tab::Items, "功能")],
    }
}

/// 常用工具中某一类在目录（CATALOG）中的序号。
pub fn tool_rows(kind: ToolKind) -> Vec<usize> {
    CATALOG
        .iter()
        .enumerate()
        .filter(|(_, t)| t.category == kind)
        .map(|(i, _)| i)
        .collect()
}

/// 由控制台专门的标签页呈现、不在「功能 / 设置」列表中重复出现的功能。
pub fn console_hidden(id: &str) -> bool {
    matches!(
        id,
        "docker.containers" | "docker.compose" | "docker.images" | "ai.cli" | "ai.check"
    )
}

/// 工具箱控制台中的操作：(tools.yuju 的选项, 说明)。
pub const TOOLBOX_ACTIONS: [(&str, &str); 5] = [
    ("check", "检测更新"),
    ("update", "更新到最新版"),
    ("install", "安装快捷命令 yuju"),
    ("uninstall", "卸载快捷命令 yuju"),
    // 不是 tools.yuju 的选项：打开语言选择
    ("language", "界面语言…"),
];

/// 一种出口的 AI 服务检测结果：(协议, 出口 IP, 各服务)。
pub type AiStackResult = (char, Option<String>, Vec<ops::aicheck::Service>);

/// AI 服务检测的状态（后台线程写入）。
#[derive(Debug, Default)]
pub struct AiChecks {
    pub running: bool,
    pub results: Vec<AiStackResult>,
    pub at: Option<std::time::SystemTime>,
}

/// 最新版本查询的状态（后台线程写入）。
#[derive(Debug, Default)]
pub struct LatestState {
    pub running: bool,
    pub result: Option<Result<String, String>>,
}

/// Docker 页中按键对应的标签页与选中行。

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DockerPanel {
    pub tab: usize,
    pub cursor: usize,
}

/// 鼠标命中的目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit {
    Sidebar,
    Page(usize),
    List(ListKind),
    Row(ListKind, usize),
    Output,
    Button(bool),
    /// 窄屏功能页上的「返回」按钮。
    Back,
    /// 面板中的标签页。
    Tab(usize),
    /// 可点击的按钮（点击等同于在右侧按下该键；Esc 记为 '\x1b'，Enter 记为 '\r'）。
    Key(char),
    /// 底部提示行中可点击的按键（点击等同于按下该键）。
    Press(KeyCode),
    /// 功能栏底部的当前语言（点击切换）。
    Lang,
}

pub enum Modal {
    Help,
    /// 搜索功能（按 / 打开）。
    Search {
        query: String,
        selected: usize,
    },
    /// 退出确认；`ok` 为当前选中的按钮（true =「退出」）。
    Quit {
        ok: bool,
    },
    /// 需要重启才能完成配置：现在重启，或稍后手动重启。
    Reboot {
        reason: String,
        ok: bool,
    },
    /// 以下四种弹窗的 `ok` 同样是当前选中的底部按钮（true =「确定」）。
    Input {
        id: &'static str,
        value: String,
        error: Option<String>,
        ok: bool,
    },
    Choice {
        id: &'static str,
        selected: usize,
        ok: bool,
    },
    Tools {
        id: &'static str,
        marked: Vec<bool>,
        cursor: usize,
        error: Option<String>,
        ok: bool,
    },
    /// 通用多选（一键优化），默认全部勾选。
    Multi {
        id: &'static str,
        marked: Vec<bool>,
        cursor: usize,
        error: Option<String>,
        ok: bool,
    },
    /// 单选某项的二级勾选列表（如删除公钥），内容在打开时生成，默认都不勾选。
    Pick {
        id: &'static str,
        /// 打开勾选列表的选项值。
        option: &'static str,
        items: Vec<(String, String)>,
        marked: Vec<bool>,
        cursor: usize,
        error: Option<String>,
        ok: bool,
    },
    /// 选择界面语言。`first_run` 为首次使用（不能取消，底部按钮为「确定 / 退出」）；
    /// `touched` 为假时选中项跟随按服务器位置推荐的语言（出口 IP 查询结果可能稍后才到）。
    Language {
        selected: usize,
        touched: bool,
        first_run: bool,
        ok: bool,
    },
    /// Nerd Font 的安装方法（提示符风格页按 f）；`scroll` 为正文滚动行数。
    FontHelp {
        scroll: u16,
    },
    /// 退出 yuju 并进入 zsh（提示符应用成功后，或在提示符风格页按 z）。
    ExecShell {
        ok: bool,
    },
    /// 首次使用的使用须知与免责声明：同意后才能使用，不同意则退出。`scroll` 为正文滚动行数。
    Terms {
        ok: bool,
        scroll: u16,
    },
    Confirm {
        id: &'static str,
        plan: Plan,
        mode: ExecMode,
        /// 当前选中的按钮（true =「确认」）；危险操作默认选中「取消」。
        ok: bool,
    },
}

/// 按钮弹窗中的按键：方向键 / Tab 切换按钮，Enter 执行选中的按钮，y / n 直接选择。
enum ButtonKey {
    Toggle,
    Activate,
    Yes,
    No,
    Other,
}

fn button_key(key: KeyEvent) -> ButtonKey {
    match key.code {
        KeyCode::Left
        | KeyCode::Right
        | KeyCode::Up
        | KeyCode::Down
        | KeyCode::Tab
        | KeyCode::BackTab
        | KeyCode::Char('h' | 'l' | 'j' | 'k') => ButtonKey::Toggle,
        KeyCode::Enter | KeyCode::Char(' ') => ButtonKey::Activate,
        KeyCode::Char('y' | 'Y') => ButtonKey::Yes,
        KeyCode::Char('n' | 'N') | KeyCode::Esc => ButtonKey::No,
        _ => ButtonKey::Other,
    }
}

/// 每个页面各自记住选中项与输出滚动位置。
#[derive(Debug, Clone, Copy, Default)]
pub struct PageState {
    pub selected: usize,
    pub scroll: usize,
    /// 控制台的当前标签页，以及非「功能」标签页中的选中行。
    pub tab: usize,
    pub cursor: usize,
}

/// 前台执行请求。
pub struct Foreground {
    pub id: &'static str,
    pub title: String,
    pub steps: Vec<Step>,
    /// 生成的私钥：前台执行时也不打印，回到界面后显示在本页的模拟终端中。
    pub reveal: Option<Reveal>,
}

/// 显示在模拟终端中的私钥：只在生成它的功能页的终端里、该次输出的最后显示，
/// 不写入执行记录（复制、保存记录时也没有）；按两次 Del 清除、再次执行同一功能
/// 或退出 yuju 后从内存中删除，之后无法再显示。
pub struct ShownKey {
    pub job: crate::exec::JobId,
    pub origin: &'static str,
    /// 私钥上方的说明（保存为哪个文件、怎样登录）。
    pub lines: Vec<String>,
    pub key: String,
}

pub struct App {
    pub page: usize,
    pub focus: Focus,
    pub pages: [PageState; PAGES.len()],
    pub config: Config,
    pub jobs: JobManager,
    pub ctx: Ctx,
    /// 各功能的状态徽标（在环境刷新时重算）。
    pub statuses: HashMap<&'static str, Option<String>>,
    /// 当前选中功能的预览计划（用默认输入生成）。
    pub preview: Option<(&'static str, Result<Plan, String>)>,
    collector: Collector,
    /// 待写入终端的剪贴板内容（OSC 52），由事件循环在绘制之间写出。
    pub clipboard: Option<String>,
    pub snapshot: Option<Snapshot>,
    pub hints: Vec<hints::Hint>,
    pub theme: super::theme::Theme,
    /// 流量图画法：启动时按配置与终端决定。
    pub chart: super::widgets::ChartStyle,
    pub rx_history: VecDeque<u64>,
    pub tx_history: VecDeque<u64>,
    last_sample: Option<Instant>,
    pub modal: Option<Modal>,
    /// AI 环境检测结果（刷新环境时重算）。
    pub env_checks: Vec<ops::privacy::EnvCheck>,
    /// AI 检测页：用户已开始检测（进入页面时不自动检测）。
    pub ai_started: bool,
    /// 上次重新读取系统状态的时间（Docker 页定时刷新用）。
    pub ctx_at: Instant,
    /// AI 检测页：用户改过的勾选（没改过的按推荐默认）。
    pub ai_marks: std::collections::HashMap<String, bool>,
    /// AI 服务检测与最新版本查询（后台线程写入）。
    pub ai_checks: std::sync::Arc<std::sync::Mutex<AiChecks>>,
    pub latest: std::sync::Arc<std::sync::Mutex<LatestState>>,
    /// 常用工具页的勾选。
    pub tool_marks: Vec<bool>,
    /// 鼠标当前位置（终端上报移动事件时更新），用于悬停高亮。
    pub hover: Option<(u16, u16)>,
    /// 底栏提示：(文字, 何时消失)。任意按键或点击都会关闭它。
    pub status: Option<(String, Instant)>,
    foreground: Option<Foreground>,
    /// 正在执行、会生成私钥的后台任务：结束后私钥转入 `keys`，见 [`Reveal`]。
    reveals: Vec<(crate::exec::JobId, Reveal)>,
    /// 等待用户保存的私钥（显示在模拟终端中）。
    pub keys: Vec<ShownKey>,
    /// 第一次按 Del 的时间：再按一次才清除私钥。
    key_clear_armed: Option<Instant>,
    pub should_quit: bool,
    /// 本帧可点击区域，绘制时填充；后登记的优先命中。
    pub hits: RefCell<Vec<(Rect, Hit)>>,
    /// 功能列表的滚动起点（绘制时更新，保证选中项可见且滚动平稳）
    pub list_offset: Cell<usize>,
    /// 上次绘制时是否为窄屏（主菜单与功能页分开显示），供鼠标点击判断。
    pub narrow: Cell<bool>,
    /// 内嵌勾选列表（一键优化页）的勾选状态，默认全选。
    pub inline_marked: Vec<bool>,
    last_click: Option<(Instant, Hit)>,
    /// 最近一次按下鼠标（触屏点按）的时间：只发送抬起事件的终端据此补发点击。
    last_down: Option<Instant>,
    /// 触屏拖动时上一次的行号：拖动换算为滚动。
    drag_row: Option<u16>,
    /// 出口 IP 与运营商；`public_rx` 存在表示仍在查询。
    pub public: Option<crate::net::PublicInfo>,
    /// 首次使用：选完语言后还要同意条款。
    pub terms_pending: bool,
    /// 退出界面后用 zsh 替换当前进程（相当于 exec zsh），让新提示符立即生效。
    pub exec_shell: bool,
    /// 登录信息页最近一次应用的是哪一行：选中它时终端显示执行输出，选中其他行时照常预览。
    pub login_applied: Option<usize>,
    /// 条款、字体帮助等长文弹窗最多能滚动的行数（绘制时按弹窗大小算出，按键滚动时用来限制）。
    pub popup_max_scroll: Cell<u16>,
    public_rx: Option<mpsc::Receiver<crate::net::PublicInfo>>,
}

const HISTORY: usize = 120;

impl App {
    pub fn new(config: Config, privilege: Privilege, dry_run: bool) -> Self {
        Self::with_ctx(config, Ctx::detect(privilege, None), dry_run)
    }

    /// 使用给定环境创建（测试用假环境）。
    pub fn with_ctx(config: Config, ctx: Ctx, dry_run: bool) -> Self {
        let mut app = Self {
            page: 0,
            focus: Focus::Sidebar,
            pages: [PageState::default(); PAGES.len()],
            config,
            jobs: JobManager::new(ctx.privilege, dry_run),
            ctx,
            statuses: HashMap::new(),
            preview: None,
            collector: Collector::new(),
            clipboard: None,
            snapshot: None,
            hints: Vec::new(),
            theme: super::theme::Theme::dark(),
            chart: Default::default(),
            rx_history: VecDeque::new(),
            tx_history: VecDeque::new(),
            last_sample: None,
            modal: None,
            status: None,
            hover: None,
            env_checks: Vec::new(),
            ai_started: false,
            ctx_at: Instant::now(),
            ai_marks: std::collections::HashMap::new(),
            ai_checks: Default::default(),
            latest: Default::default(),
            tool_marks: vec![false; CATALOG.len()],
            foreground: None,
            reveals: Vec::new(),
            keys: Vec::new(),
            key_clear_armed: None,
            should_quit: false,
            hits: RefCell::new(Vec::new()),
            list_offset: Cell::new(0),
            narrow: Cell::new(false),
            inline_marked: match ops::find("oneclick").map(|i| &i.input) {
                Some(Input::Multi { options, .. }) => {
                    options.iter().map(|o| ops::multi_default("oneclick", o.0)).collect()
                }
                _ => Vec::new(),
            },
            last_click: None,
            last_down: None,
            drag_row: None,
            public: None,
            terms_pending: false,
            exec_shell: false,
            login_applied: None,
            popup_max_scroll: Cell::new(0),
            public_rx: None,
        };
        app.refresh_statuses();
        app.sample();
        app
    }

    pub fn privilege(&self) -> Privilege {
        self.jobs.privilege
    }

    /// 底栏提示，6 秒后消失（任务结果等需要看清的消息）。
    pub fn notify(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now() + Duration::from_secs(6)));
    }

    /// 简短的操作反馈（如「没有正在运行的任务」），2 秒后消失。
    pub fn notify_brief(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now() + Duration::from_secs(2)));
    }

    pub fn current_page(&self) -> Page {
        PAGES[self.page]
    }

    pub fn page_state(&self) -> &PageState {
        &self.pages[self.page]
    }

    pub fn page_state_mut(&mut self) -> &mut PageState {
        &mut self.pages[self.page]
    }

    /// 当前分类的功能项（记录页为空）。
    pub fn items(&self) -> Vec<&'static Item> {
        match self.current_page() {
            Page::Cat(_) if matches!(self.tab(), Tab::Group(_)) => {
                let Tab::Group(ids) = self.tab() else { unreachable!() };
                ids.iter().filter_map(|id| ops::find(id)).collect()
            }
            Page::Cat(c) => page_groups(c)
                .iter()
                .flat_map(|g| ops::items_in(*g))
                .filter(|i| !console_hidden(i.id))
                .collect(),
            Page::Jobs => Vec::new(),
        }
    }

    /// 右侧显示执行输出（而不是命令预览）。
    pub fn showing_output(&self) -> bool {
        // 确认框打开时，下方终端显示即将执行的计划（而不是上一次的输出）
        if let Some(Modal::Confirm { id, .. }) = &self.modal
            && self.selected_item().is_some_and(|i| i.id == *id)
        {
            return false;
        }
        match self.current_page() {
            Page::Jobs => true,
            Page::Cat(_) => self.selected_item().is_some_and(|i| self.job_for(i.id).is_some()),
        }
    }

    /// 分类页只有一个多选功能时（一键优化），页面中间直接显示勾选列表。
    pub fn inline_multi(&self) -> Option<(&'static Item, ops::Choices)> {
        let items = self.items();
        match items.as_slice() {
            [item] => match &item.input {
                Input::Multi { options, .. } if options.len() == self.inline_marked.len() => Some((item, options)),
                _ => None,
            },
            _ => None,
        }
    }

    /// 内嵌勾选列表当前勾选的值，逗号分隔。
    pub fn inline_ids(&self) -> String {
        self.inline_multi()
            .map(|(_, options)| {
                options
                    .iter()
                    .zip(&self.inline_marked)
                    .filter(|(_, m)| **m)
                    .map(|(o, _)| o.0)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    }

    fn toggle_inline(&mut self, idx: Option<usize>) {
        match idx {
            Some(i) => {
                if let Some(m) = self.inline_marked.get_mut(i) {
                    *m = !*m;
                }
            }
            None => {
                let all = self.inline_marked.iter().all(|m| *m);
                self.inline_marked.iter_mut().for_each(|m| *m = !all);
            }
        }
        self.preview = None;
        self.update_preview();
    }

    pub fn selected_item(&self) -> Option<&'static Item> {
        if let Some((item, _)) = self.inline_multi() {
            return Some(item);
        }
        self.items().get(self.page_state().selected).copied()
    }

    // ─── 环境与状态 ─────────────────────────────────────────────

    /// 重新探测环境（任务完成后调用），并刷新状态徽标与预览。
    pub fn refresh_ctx(&mut self) {
        let mut ctx = Ctx::detect(self.privilege(), self.public.clone());
        // 测试中使用的假根目录保持不变
        if self.ctx.root != std::path::Path::new("/") {
            ctx = Ctx {
                public: self.public.clone(),
                ..self.ctx.clone()
            };
        }
        self.ctx = ctx;
        self.ctx_at = Instant::now();
        self.refresh_statuses();
    }

    /// 重新环境检测；还没得到出口 IP 时，时区一项写明原因（正在查询 / 配置已关闭 / 查询失败）。
    fn refresh_env_checks(&mut self) {
        self.env_checks = ops::privacy::env_checks(&self.ctx);
        if self.ctx.public.as_ref().is_some_and(|p| p.timezone.is_some()) {
            return;
        }
        let (why, hint) = if !self.config.network.lookup_public_ip {
            ("未查询出口 IP", "配置中已关闭出口 IP 查询（network.lookup_public_ip）")
        } else if self.public_rx.is_some() {
            ("正在查询出口 IP…", "")
        } else {
            ("出口 IP 查询失败", "无法访问 ipinfo.io，按 t 重新检测")
        };
        let tz = ops::system::current_timezone(&self.ctx);
        if let Some(c) = self.env_checks.iter_mut().find(|c| c.label == "时区") {
            c.value = format!("{tz}（{}）", crate::i18n::tr(why));
            c.hint = hint;
        }
    }

    fn refresh_statuses(&mut self) {
        self.statuses = ops::catalog().iter().map(|i| (i.id, (i.status)(&self.ctx))).collect();
        self.refresh_env_checks();
        self.checkup_status();
        self.preview = None;
        self.update_preview();
    }

    /// 「系统体检」的状态取自最近一次采样的体检结论。
    fn checkup_status(&mut self) {
        let issues = self.hints.iter().filter(|h| h.level != hints::Level::Ok).count();
        let text = if self.snapshot.is_none() {
            None
        } else if issues == 0 {
            Some(crate::i18n::tr("体检正常").to_string())
        } else {
            Some(crate::i18n::pick(
                format!("{issues} 条建议"),
                format!("{issues} suggestion(s)"),
            ))
        };
        self.statuses.insert("sys.checkup", text);
    }

    /// 选中项变化时用默认输入生成预览。
    pub fn update_preview(&mut self) {
        let Some(item) = self.selected_item() else {
            self.preview = None;
            return;
        };
        if self.preview.as_ref().is_some_and(|(id, _)| *id == item.id) {
            return;
        }
        let inline = self.inline_multi().is_some();
        let input = match item.input {
            // 内嵌勾选列表按当前勾选生成
            Input::Multi { .. } if inline => self.inline_ids(),
            // 多选工具的预览以全部未安装工具为例
            Input::Tools => CATALOG
                .iter()
                .filter(|t| !t.installed())
                .map(|t| t.id)
                .collect::<Vec<_>>()
                .join(","),
            _ => item.preview_input(&self.ctx),
        };
        self.preview = Some((item.id, item.make_plan(&self.ctx, &input)));
    }

    /// 在后台线程查询出口 IP 与运营商（配置关闭时不查询）。
    pub fn start_public_lookup(&mut self) {
        if !self.config.network.lookup_public_ip || self.public_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::net::lookup_public());
        });
        self.public_rx = Some(rx);
    }

    #[cfg(test)]
    pub fn prepare_for_test(&mut self, item: &'static Item, input: &str) -> Option<String> {
        self.prepare(item, input)
    }

    #[cfg(test)]
    pub fn public_rx_for_test(&mut self) {
        let (tx, rx) = mpsc::channel();
        std::mem::forget(tx);
        self.public_rx = Some(rx);
    }

    pub fn public_pending(&self) -> bool {
        self.public_rx.is_some()
    }

    /// 周期性调用：采样系统状态、处理后台事件。
    pub fn tick(&mut self) {
        if let Some(rx) = &self.public_rx {
            match rx.try_recv() {
                Ok(info) => {
                    self.public = Some(info.clone());
                    self.public_rx = None;
                    self.ctx.public = Some(info);
                    // 时区检测要与出口 IP 所在地比较，查到后重新检测
                    self.refresh_env_checks();
                    // 依赖出口 IP 的预览（时区、Docker 源）需要重新生成
                    self.preview = None;
                    self.update_preview();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.public_rx = None;
                    self.refresh_env_checks();
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let interval = Duration::from_millis(self.config.refresh_ms);
        if self.last_sample.is_none_or(|t| t.elapsed() >= interval) {
            self.sample();
        }
        let done = self.jobs.poll();
        if !done.is_empty() {
            for id in done {
                self.on_job_done(id);
            }
            self.refresh_ctx();
            // 任务可能改了主机名、时区、SWAP 等，立即刷新信息栏
            self.sample();
        }
        // Docker 页：容器状态会自己变化，每 10 秒重新读取一次（约 0.2 秒）
        if matches!(self.current_page(), Page::Cat(ops::Category::Docker))
            && self.jobs.running() == 0
            && self.modal.is_none()
            && self.ctx_at.elapsed() >= Duration::from_secs(10)
        {
            self.refresh_ctx();
        }
        // 任务结束后列表可能变短
        let last = self.console_rows().saturating_sub(1);
        if self.page_state().cursor > last {
            self.page_state_mut().cursor = last;
        }
        // 打开工具箱页时自动查询一次最新版本（不允许联网查询时只在按键后查询）；AI 服务检测只在按键或点击后开始
        if self.config.network.lookup_public_ip {
            match self.tab() {
                Tab::Toolbox if self.latest.lock().is_ok_and(|s| !s.running && s.result.is_none()) => {
                    self.start_latest_check()
                }
                _ => {}
            }
        }
        if self.status.as_ref().is_some_and(|(_, until)| Instant::now() >= *until) {
            self.status = None;
        }
    }

    fn sample(&mut self) {
        let snap = self.collector.collect();
        let (rx, tx) = snap
            .net
            .iter()
            .fold((0.0, 0.0), |(r, t), n| (r + n.rx_rate, t + n.tx_rate));
        push_history(&mut self.rx_history, rx as u64);
        push_history(&mut self.tx_history, tx as u64);
        self.hints = hints::analyze(&snap);
        self.snapshot = Some(snap);
        self.checkup_status();
        self.last_sample = Some(Instant::now());
    }

    /// 启动时再采样一次，让 CPU 使用率、网速等差分指标在第一帧就有数值。
    pub fn prime(&mut self) {
        std::thread::sleep(Duration::from_millis(250));
        self.sample();
    }

    fn on_job_done(&mut self, id: crate::exec::JobId) {
        // 任务生成了私钥（无论成功、失败还是取消）：显示在本页模拟终端的最后
        let key_ready = match self.reveals.iter().position(|(j, _)| *j == id) {
            Some(i) => {
                let (_, r) = self.reveals.remove(i);
                self.keep_key(id, r)
            }
            None => false,
        };
        let Some(job) = self.jobs.get(id) else { return };
        // AI 处理完成后按新的状态重新给出默认勾选
        if job.origin == "ai.fix" || job.origin == "ai.cli" {
            self.ai_marks.clear();
        }
        let Some(job) = self.jobs.get(id) else { return };
        // 提示符应用成功：询问是否现在进入 zsh 查看效果
        if job.origin == "tools.zsh" && job.status == JobStatus::Succeeded && self.modal.is_none() {
            self.refresh_ctx();
            self.offer_zsh();
        }
        let Some(job) = self.jobs.get(id) else { return };
        // 需要重启才能完成配置：询问现在重启还是稍后手动重启（取最后一条原因）
        let reboot = job
            .lines
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix(ops::report::REBOOT_MARK))
            .map(str::to_string);
        if let Some(reason) = reboot.filter(|_| job.status.all_steps_ran() && self.modal.is_none()) {
            self.modal = Some(Modal::Reboot { reason, ok: false });
        }
        let Some(job) = self.jobs.get(id) else { return };
        // 状态栏显示结果汇总的第一条，失败时显示失败的步骤
        let headline = |prefix: &str| {
            let start = job
                .lines
                .iter()
                .rposition(|l| l.starts_with("── "))
                .map_or(0, |i| i + 1);
            job.lines
                .iter()
                .skip(start)
                .find(|l| l.starts_with(prefix))
                // 汇总标题以冒号结尾（如「已完成 3 项：」），状态栏中去掉
                .map(|l| {
                    l.trim_start_matches(prefix)
                        .trim()
                        .trim_end_matches(['：', ':'])
                        .to_string()
                })
        };
        let msg = match &job.status {
            JobStatus::Succeeded => match headline("✔") {
                Some(h) => format!("✔ {}：{h}", job.title),
                None => format!("✔ {} {}", job.title, crate::i18n::tr("完成")),
            },
            JobStatus::Failed(e) => match job.lines.iter().rev().find(|l| l.starts_with("── ✘")) {
                Some(l) => format!("✘ {}：{}", job.title, l.trim_start_matches("── ✘").trim()),
                None => format!("✘ {} {}{e}", job.title, crate::i18n::tr("失败：")),
            },
            JobStatus::Cancelled => format!("■ {} {}", job.title, crate::i18n::tr("已取消")),
            JobStatus::Running => return,
        };
        if key_ready {
            let name = job.title.clone();
            return self.notify(crate::i18n::pick(
                format!("{msg} · 私钥显示在「{name}」的模拟终端中（只显示一次）"),
                format!(
                    "{msg} · the private key is shown in the {} terminal (only once)",
                    crate::i18n::tr_str(&name)
                ),
            ));
        }
        self.notify(msg);
    }

    /// 取出任务生成的私钥，交给界面显示；没有生成时返回 false。
    fn keep_key(&mut self, job: crate::exec::JobId, r: Reveal) -> bool {
        let Some(key) = crate::exec::take_secret(r.slot) else {
            return false;
        };
        let Some(origin) = self.jobs.get(job).map(|j| j.origin) else {
            return false;
        };
        self.keys.push(ShownKey {
            job,
            origin,
            lines: r.lines,
            key,
        });
        // 让生成私钥的页面从输出末尾（私钥所在处）开始显示
        if let Some(idx) = ops::find(origin).and_then(|i| page_of(i.category)) {
            self.pages[idx].scroll = 0;
        }
        true
    }

    /// 当前页模拟终端中要显示的私钥：只在生成它的功能页显示（执行记录页不显示）。
    pub fn shown_key(&self) -> Option<&ShownKey> {
        if !matches!(self.current_page(), Page::Cat(_)) {
            return None;
        }
        let job = self.shown_job()?;
        if job.status.is_running() {
            return None;
        }
        self.keys.iter().find(|k| k.job == job.id)
    }

    /// 正在模拟终端中查看私钥（焦点在功能页）：终端最大化，按键只用于复制、清除与滚动。
    pub fn key_view(&self) -> bool {
        self.focus == Focus::Content && self.shown_key().is_some()
    }

    /// 复制当前显示的私钥到本地剪贴板（OSC 52），末尾带换行，保存后可直接使用。
    fn copy_key(&mut self) {
        let Some(key) = self.shown_key().map(|k| format!("{}\n", k.key)) else {
            return;
        };
        self.clipboard = Some(key);
        self.notify(crate::i18n::tr(
            "已把私钥复制到本机剪贴板（终端需支持 OSC 52）；没有复制上时用鼠标选中复制",
        ));
    }

    /// 清除当前显示的私钥：要连按两次 Del，防止误删。
    fn clear_key(&mut self) {
        let Some(job) = self.shown_key().map(|k| k.job) else {
            return;
        };
        let armed = self
            .key_clear_armed
            .take()
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
        if !armed {
            self.key_clear_armed = Some(Instant::now());
            return self.notify(crate::i18n::tr(
                "再按一次 Del 清除私钥：清除后无法再次显示，请先确认已保存",
            ));
        }
        self.keys.retain(|k| k.job != job);
        self.page_state_mut().scroll = 0;
        self.notify(crate::i18n::tr("已清除私钥"));
    }

    /// 模拟终端显示私钥时的按键：c 复制、Del 清除、↑↓ PgUp PgDn 滚动；
    /// 其余操作先提示保存并清除私钥（列表这时被终端遮住）。
    fn key_view_key(&mut self, key: KeyEvent) {
        let scroll = &mut self.page_state_mut().scroll;
        match key.code {
            KeyCode::Char('c') => self.copy_key(),
            KeyCode::Delete | KeyCode::Char('d') => self.clear_key(),
            KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_add(1),
            KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_sub(1),
            KeyCode::Left | KeyCode::Esc => self.focus = Focus::Sidebar,
            _ => self.notify_brief(crate::i18n::tr("私钥只显示这一次：保存后按两次 Del 清除，再继续操作")),
        }
    }

    /// 某功能最近一次执行记录。
    pub fn job_for(&self, id: &str) -> Option<&Job> {
        self.jobs.jobs.iter().rev().find(|j| j.origin == id)
    }

    /// 记录页选中的任务（按时间倒序显示）。
    pub fn selected_job(&self) -> Option<&Job> {
        self.jobs.jobs.iter().rev().nth(self.pages[JOBS_PAGE].selected)
    }

    // ─── 执行流程 ───────────────────────────────────────────────

    /// 用户选择执行某功能：按输入类型打开对应弹窗，或直接生成计划。
    pub fn activate(&mut self, item: &'static Item) {
        self.modal = match &item.input {
            Input::None => {
                self.prepare(item, "");
                return;
            }
            Input::Text { default, .. } => Some(Modal::Input {
                id: item.id,
                value: default(&self.ctx),
                error: None,
                ok: true,
            }),
            Input::Choice { .. } => Some(Modal::Choice {
                id: item.id,
                selected: 0,
                ok: true,
            }),
            Input::Tools => Some(Modal::Tools {
                id: item.id,
                marked: vec![false; CATALOG.len()],
                cursor: 0,
                error: None,
                ok: true,
            }),
            Input::Multi { options, .. } => Some(Modal::Multi {
                id: item.id,
                marked: options.iter().map(|o| ops::multi_default(item.id, o.0)).collect(),
                cursor: 0,
                error: None,
                ok: true,
            }),
        };
    }

    /// 生成计划并打开确认框；失败时返回原因（由调用方决定显示位置）。
    fn prepare(&mut self, item: &'static Item, input: &str) -> Option<String> {
        match item.make_plan(&self.ctx, input) {
            Ok(plan) => {
                let mut mode = plan_mode(&plan.steps, self.privilege(), plan.foreground);
                // 演练模式不真正执行，无需提权
                if mode == ExecMode::Blocked && self.jobs.dry_run {
                    mode = ExecMode::Background;
                }
                let ok = plan.risk != Risk::Danger;
                self.modal = Some(Modal::Confirm {
                    id: item.id,
                    plan,
                    mode,
                    ok,
                });
                // 计划从第一行开始显示（之前的滚动位置可能属于上一次的输出）
                self.page_state_mut().scroll = 0;
                None
            }
            Err(e) => {
                if matches!(item.input, Input::None) {
                    self.modal = None;
                    self.notify(format!("{}：{e}", item.name()));
                }
                Some(e)
            }
        }
    }

    fn execute(&mut self, id: &'static str, plan: Plan, mode: ExecMode) {
        let Some(item) = ops::find(id) else { return };
        match mode {
            ExecMode::Blocked => {}
            ExecMode::Background => {
                // 再次执行同一功能：上一次的私钥不会再显示，从内存中删除
                self.keys.retain(|k| k.origin != id);
                let job = self.jobs.spawn_steps(item.name(), id, plan.steps);
                if let Some(r) = plan.reveal {
                    self.reveals.push((job, r));
                }
                self.reset_output(id);
            }
            ExecMode::Foreground => {
                self.foreground = Some(Foreground {
                    id,
                    title: item.name().to_string(),
                    steps: plan.steps,
                    reveal: plan.reveal,
                });
            }
        }
    }

    /// 还没保存、或正在生成的私钥（退出时提醒）。
    pub fn unsaved_keys(&self) -> usize {
        self.keys.len() + self.reveals.len()
    }

    /// 让对应页面显示最新输出。
    fn reset_output(&mut self, id: &str) {
        if let Some(item) = ops::find(id)
            && let Some(idx) = page_of(item.category)
        {
            self.pages[idx].scroll = 0;
        }
        self.pages[JOBS_PAGE].selected = 0;
        self.pages[JOBS_PAGE].scroll = 0;
    }

    pub fn take_foreground(&mut self) -> Option<Foreground> {
        self.foreground.take()
    }

    pub fn finish_foreground(&mut self, fg: &Foreground, status: JobStatus, log: Vec<String>) {
        self.keys.retain(|k| k.origin != fg.id);
        let id = self.jobs.record_foreground(&fg.title, fg.id, &fg.steps, status, log);
        if let Some(r) = fg.reveal.clone() {
            self.keep_key(id, r);
        }
        self.reset_output(fg.id);
        self.on_job_done(id);
        self.refresh_ctx();
        self.sample();
    }

    // ─── 键盘 ───────────────────────────────────────────────────

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            // 首次使用的语言选择与条款不能跳过：Ctrl-C 直接退出
            if self.in_welcome() {
                return self.quit_now();
            }
            if self.modal.is_some() {
                self.modal = None;
            } else {
                self.try_quit();
            }
            return;
        }
        if let Some(modal) = self.modal.take() {
            self.handle_modal_key(modal, key);
            return;
        }
        // 任意按键都会关闭底栏提示；Esc 只关闭提示，不再执行返回
        if self.status.take().is_some() && key.code == KeyCode::Esc {
            return;
        }
        match key.code {
            KeyCode::Char('q') => return self.try_quit(),
            KeyCode::Char('?') => return self.modal = Some(Modal::Help),
            KeyCode::Char('/') => {
                return self.modal = Some(Modal::Search {
                    query: String::new(),
                    selected: 0,
                });
            }
            KeyCode::Char('h') => {
                self.focus_item("sys.checkup");
                return;
            }
            KeyCode::Char('L') => {
                self.toggle_lang();
                return;
            }
            KeyCode::Char('T') => {
                let truecolor = self.theme.truecolor;
                self.theme = super::theme::Theme::new(self.theme.mode.toggle());
                self.theme.truecolor = truecolor;
                return;
            }
            KeyCode::Tab => return self.switch_page((self.page + 1) % PAGES.len()),
            KeyCode::BackTab => return self.switch_page((self.page + PAGES.len() - 1) % PAGES.len()),
            KeyCode::Char(c) if PAGE_KEYS.contains(&c) => {
                return self.switch_page(PAGE_KEYS.iter().position(|k| *k == c).unwrap_or(0));
            }
            _ => {}
        }
        match self.focus {
            Focus::Sidebar => match key.code {
                KeyCode::Up | KeyCode::Char('k') => self.switch_page((self.page + PAGES.len() - 1) % PAGES.len()),
                KeyCode::Down | KeyCode::Char('j') => self.switch_page((self.page + 1) % PAGES.len()),
                KeyCode::Right | KeyCode::Enter | KeyCode::Char('l') => self.focus = Focus::Content,
                // AI 页：在菜单上按 t 直接进入并开始检测
                KeyCode::Char('t') if self.tab() == Tab::AiCheck => {
                    self.focus = Focus::Content;
                    self.start_ai_scan();
                }
                // 主菜单中 Esc 退出（先确认）；功能列表中 Esc 返回主菜单
                KeyCode::Esc => self.try_quit(),
                _ => {}
            },
            Focus::Content => self.content_key(key),
        }
    }

    fn content_key(&mut self, key: KeyEvent) {
        // 控制台标签页：← → 切换（第一页按 ← 返回主菜单）
        let (tab_i, tabs) = (self.page_state().tab, self.tabs().len());
        match key.code {
            KeyCode::Left if tab_i > 0 => return self.set_tab(tab_i - 1),
            KeyCode::Right if tab_i + 1 < tabs => return self.set_tab(tab_i + 1),
            _ => {}
        }
        if !self.tab().is_items() {
            // 专门的标签页：PgUp / PgDn 滚动下方的输出，其余按键操作列表
            if Self::scroll_key(&mut self.page_state_mut().scroll, key, true) {
                return;
            }
            if matches!(key.code, KeyCode::Left | KeyCode::Esc) {
                return self.focus = Focus::Sidebar;
            }
            return self.console_key(key);
        }
        // 输出从底部向上滚动，预览从顶部向下滚动
        let output = self.showing_output();
        if Self::scroll_key(&mut self.page_state_mut().scroll, key, output) {
            return;
        }
        if self.shown_key().is_some() {
            return self.key_view_key(key);
        }
        if let Some((item, options)) = self.inline_multi() {
            match key.code {
                KeyCode::Char(' ') => return self.toggle_inline(Some(self.page_state().selected)),
                KeyCode::Char('a') => return self.toggle_inline(None),
                KeyCode::Enter => {
                    let ids = self.inline_ids();
                    if let Some(e) = self.prepare(item, &ids) {
                        self.notify(format!("{}：{e}", item.name()));
                    }
                    return;
                }
                KeyCode::Up | KeyCode::Char('k') => return self.move_selection(-1, options.len()),
                KeyCode::Down | KeyCode::Char('j') => return self.move_selection(1, options.len()),
                _ => {}
            }
        }
        let len = match self.current_page() {
            Page::Jobs => self.jobs.jobs.len(),
            Page::Cat(_) => self.items().len(),
        };
        match key.code {
            KeyCode::Left | KeyCode::Esc => self.focus = Focus::Sidebar,
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1, len),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1, len),
            KeyCode::Enter => {
                if let Some(item) = self.selected_item() {
                    self.activate(item);
                }
            }
            KeyCode::Char('x') => self.cancel_current(),
            KeyCode::Char('c') => self.copy_job(),
            KeyCode::Char('s') => self.save_job(false),
            KeyCode::Char('S') => self.save_job(true),
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: i32, len: usize) {
        if len == 0 {
            return;
        }
        let st = self.page_state_mut();
        st.selected = (st.selected as i32 + delta).clamp(0, len as i32 - 1) as usize;
        st.scroll = 0;
        self.update_preview();
    }

    fn select_row(&mut self, idx: usize) {
        let st = self.page_state_mut();
        if st.selected != idx {
            st.selected = idx;
            st.scroll = 0;
        }
        self.update_preview();
    }

    /// 当前页显示的执行记录：记录页为选中项，功能页为该功能最近一次执行。
    fn shown_job(&self) -> Option<&Job> {
        match self.current_page() {
            Page::Jobs => self.selected_job(),
            Page::Cat(_) if !self.tab().is_items() => self.tab_job(),
            Page::Cat(_) => self.selected_item().and_then(|i| self.job_for(i.id)),
        }
    }

    /// 复制当前记录到本地剪贴板（OSC 52，经 SSH 也能复制到你自己的电脑）。
    fn copy_job(&mut self) {
        let Some(job) = self.shown_job() else {
            return self.notify_brief(crate::i18n::tr("没有可复制的执行记录"));
        };
        let text = super::export::job_text(job, self.snapshot.as_ref());
        let (text, cut) = super::export::fit_clipboard(&text);
        let id = job.id;
        self.clipboard = Some(text);
        self.notify(if cut {
            format!("已复制记录 #{id}（内容过长，只复制了开头与末尾）；终端不支持复制时按 s 保存为文件")
        } else {
            format!("已复制记录 #{id} 到剪贴板；终端不支持复制时按 s 保存为文件")
        });
    }

    /// 保存当前记录（或全部记录）到 ~/yuju-logs/。
    fn save_job(&mut self, all: bool) {
        let snap = self.snapshot.as_ref();
        let (name, text) = if all {
            if self.jobs.jobs.is_empty() {
                return self.notify_brief(crate::i18n::tr("还没有执行记录"));
            }
            (
                format!("yuju-all-{}.log", super::export::stamp()),
                super::export::all_text(&self.jobs.jobs, snap),
            )
        } else {
            let Some(job) = self.shown_job() else {
                return self.notify_brief(crate::i18n::tr("没有可保存的执行记录"));
            };
            (
                format!("yuju-{}-{}.log", job.id, super::export::stamp()),
                super::export::job_text(job, snap),
            )
        };
        let home = std::env::var("HOME").unwrap_or_else(|_| self.ctx.user.home.clone());
        match super::export::save(&home, &name, &text) {
            Ok(path) => self.notify(format!("{} {path}", crate::i18n::tr("已保存到"))),
            Err(e) => self.notify(format!("{}{e}", crate::i18n::tr("保存失败："))),
        }
    }

    fn cancel_current(&mut self) {
        let id = match self.current_page() {
            Page::Jobs => self.selected_job().map(|j| j.id),
            Page::Cat(_) => self.selected_item().and_then(|i| self.job_for(i.id)).map(|j| j.id),
        };
        match id {
            Some(id) if self.jobs.cancel(id) => self.notify_brief(crate::i18n::tr("已发送取消信号")),
            _ => self.notify_brief(crate::i18n::tr("没有正在运行的任务")),
        }
    }

    /// 滚动：输出按“距底部的行数”计数，预览按“距顶部的行数”计数。
    fn scroll_key(scroll: &mut usize, key: KeyEvent, from_bottom: bool) -> bool {
        const FAR: usize = usize::MAX / 2;
        let grow = |s: &mut usize| *s = s.saturating_add(10).min(FAR);
        let shrink = |s: &mut usize| *s = s.saturating_sub(10);
        match (key.code, from_bottom) {
            (KeyCode::PageUp, true) | (KeyCode::PageDown, false) => grow(scroll),
            (KeyCode::PageUp, false) | (KeyCode::PageDown, true) => shrink(scroll),
            (KeyCode::Home, true) | (KeyCode::End, false) => *scroll = FAR,
            (KeyCode::Home, false) | (KeyCode::End, true) => *scroll = 0,
            _ => return false,
        }
        true
    }

    /// 切到功能所在的页面与标签页并选中它。
    pub fn focus_item(&mut self, id: &str) -> bool {
        let Some(page) = ops::find(id).and_then(|i| page_of(i.category)) else {
            return false;
        };
        self.switch_page(page);
        let tab = self
            .tabs()
            .iter()
            .position(|(t, _)| matches!(t, Tab::Group(ids) if ids.contains(&id)))
            .or_else(|| self.tabs().iter().position(|(t, _)| *t == Tab::Items));
        let Some(tab) = tab else { return false };
        self.set_tab(tab);
        let Some(idx) = self.items().iter().position(|i| i.id == id) else {
            return false;
        };
        self.focus = Focus::Content;
        self.select_row(idx);
        true
    }

    pub fn switch_page(&mut self, idx: usize) {
        if idx < PAGES.len() {
            let changed = idx != self.page;
            self.page = idx;
            // 进入分类时重新读取系统状态（取代原来的 R 刷新），在别处做的修改也能反映出来
            if changed && matches!(PAGES[idx], Page::Cat(_)) {
                self.refresh_ctx();
            }
            self.update_preview();
        }
    }

    /// 打开退出确认：没有运行中的任务时默认选中「退出」，按 Enter 即退出。
    fn try_quit(&mut self) {
        self.modal = Some(Modal::Quit {
            ok: self.jobs.running() == 0 && self.unsaved_keys() == 0,
        });
    }

    /// 跳到搜索结果所在的分类、标签页与行。
    pub fn open_hit(&mut self, hit: &SearchHit) {
        self.switch_page(hit.page);
        self.focus = Focus::Content;
        self.set_tab(hit.tab);
        if let Some(row) = hit.row {
            if self.tab().is_items() {
                self.select_row(row);
            } else {
                self.page_state_mut().cursor = row;
            }
        }
    }

    fn search_key(&mut self, mut query: String, selected: usize, key: KeyEvent) {
        let hits = search(&query);
        let last = hits.len().saturating_sub(1);
        let mut selected = selected.min(last);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => return,
            KeyCode::Enter => {
                if let Some(h) = hits.get(selected) {
                    self.open_hit(h);
                }
                return;
            }
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(last),
            KeyCode::PageUp => selected = selected.saturating_sub(8),
            KeyCode::PageDown => selected = (selected + 8).min(last),
            KeyCode::Home => selected = 0,
            KeyCode::End => selected = last,
            KeyCode::Char('u') if ctrl => {
                query.clear();
                selected = 0;
            }
            KeyCode::Backspace => {
                query.pop();
                selected = 0;
            }
            KeyCode::Char(c) if !ctrl => {
                query.push(c);
                selected = 0;
            }
            _ => {}
        }
        self.modal = Some(Modal::Search { query, selected });
    }

    fn handle_modal_key(&mut self, modal: Modal, key: KeyEvent) {
        match modal {
            Modal::Language {
                selected,
                touched,
                first_run,
                ok,
            } => self.language_key(selected, touched, first_run, ok, key),
            Modal::Terms { ok, scroll } => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.modal = Some(Modal::Terms {
                        ok,
                        scroll: scroll.saturating_sub(1),
                    })
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let scroll = (scroll + 1).min(self.popup_max_scroll.get());
                    self.modal = Some(Modal::Terms { ok, scroll });
                }
                KeyCode::PageUp => {
                    self.modal = Some(Modal::Terms {
                        ok,
                        scroll: scroll.saturating_sub(5),
                    })
                }
                KeyCode::PageDown => {
                    let scroll = (scroll + 5).min(self.popup_max_scroll.get());
                    self.modal = Some(Modal::Terms { ok, scroll });
                }
                KeyCode::Home => self.modal = Some(Modal::Terms { ok, scroll: 0 }),
                // Esc 不退出（避免误触），只把焦点移到「不同意」
                KeyCode::Esc => self.modal = Some(Modal::Terms { ok: false, scroll }),
                _ => match button_key(key) {
                    ButtonKey::Toggle => self.modal = Some(Modal::Terms { ok: !ok, scroll }),
                    ButtonKey::Yes => self.accept_terms(),
                    ButtonKey::Activate if ok => self.accept_terms(),
                    ButtonKey::Activate | ButtonKey::No => self.quit_now(),
                    ButtonKey::Other => self.modal = Some(Modal::Terms { ok, scroll }),
                },
            },
            Modal::Help => {}
            // ↑↓ / PgUp / PgDn 滚动，其他键关闭
            Modal::FontHelp { scroll } => {
                let max = self.popup_max_scroll.get();
                let scroll = match key.code {
                    KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => (scroll + 1).min(max),
                    KeyCode::PageUp => scroll.saturating_sub(5),
                    KeyCode::PageDown => (scroll + 5).min(max),
                    _ => return,
                };
                self.modal = Some(Modal::FontHelp { scroll });
            }
            Modal::ExecShell { ok } => match button_key(key) {
                ButtonKey::Toggle => self.modal = Some(Modal::ExecShell { ok: !ok }),
                ButtonKey::Yes => self.exec_zsh(),
                ButtonKey::Activate if ok => self.exec_zsh(),
                ButtonKey::Activate | ButtonKey::No => {
                    self.notify(crate::i18n::tr("之后执行 exec zsh 或重新登录 SSH 即可进入 zsh"));
                }
                ButtonKey::Other => self.modal = Some(Modal::ExecShell { ok }),
            },
            Modal::Search { query, selected } => self.search_key(query, selected, key),
            Modal::Quit { ok } => match button_key(key) {
                ButtonKey::Toggle => self.modal = Some(Modal::Quit { ok: !ok }),
                ButtonKey::Yes => self.quit_now(),
                ButtonKey::Activate if ok => self.quit_now(),
                ButtonKey::Activate | ButtonKey::No => {}
                ButtonKey::Other => self.modal = Some(Modal::Quit { ok }),
            },
            Modal::Reboot { reason, ok } => match button_key(key) {
                ButtonKey::Toggle => self.modal = Some(Modal::Reboot { reason, ok: !ok }),
                ButtonKey::Yes => self.reboot_now(),
                ButtonKey::Activate if ok => self.reboot_now(),
                ButtonKey::Activate | ButtonKey::No => {
                    self.notify(crate::i18n::tr("请在方便时执行 reboot 重启，以完成配置"));
                }
                ButtonKey::Other => self.modal = Some(Modal::Reboot { reason, ok }),
            },
            Modal::Input {
                id,
                mut value,
                mut error,
                mut ok,
            } => {
                let item = ops::find(id).expect("known item");
                let cancel = |app: &mut Self| {
                    // 从单选的「手动输入…」进入的，返回单选列表
                    if let Input::Choice { options, .. } = &item.input {
                        app.modal = Some(Modal::Choice {
                            id,
                            selected: options.len(),
                            ok: true,
                        });
                    }
                };
                match key.code {
                    KeyCode::Esc => return cancel(self),
                    KeyCode::Enter if !ok => return cancel(self),
                    KeyCode::Enter => {
                        let v = value.trim().to_string();
                        match self.prepare(item, &v) {
                            None => return,
                            Some(e) => error = Some(e),
                        }
                    }
                    KeyCode::Left | KeyCode::Right | KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab => {
                        ok = !ok
                    }
                    KeyCode::Backspace => {
                        value.pop();
                        (error, ok) = (None, true);
                    }
                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        value.clear();
                        (error, ok) = (None, true);
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        value.push(c);
                        (error, ok) = (None, true);
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Input { id, value, error, ok });
            }
            Modal::Choice {
                id,
                mut selected,
                mut ok,
            } => {
                let item = ops::find(id).expect("known item");
                let n = item.input.choice_rows();
                if n == 0 {
                    return;
                }
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Up | KeyCode::Char('k') => selected = (selected + n - 1) % n,
                    KeyCode::Down | KeyCode::Char('j') => selected = (selected + 1) % n,
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('h' | 'l') => {
                        ok = !ok
                    }
                    KeyCode::Enter | KeyCode::Char(' ') if ok => return self.choose(item, selected),
                    KeyCode::Enter | KeyCode::Char(' ') => return,
                    KeyCode::Char(c @ '1'..='9') if (c as usize - '1' as usize) < n => {
                        return self.choose(item, c as usize - '1' as usize);
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Choice { id, selected, ok });
            }
            Modal::Tools {
                id,
                mut marked,
                mut cursor,
                mut error,
                mut ok,
            } => {
                let n = CATALOG.len();
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Up | KeyCode::Char('k') => cursor = (cursor + n - 1) % n,
                    KeyCode::Down | KeyCode::Char('j') => cursor = (cursor + 1) % n,
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('h' | 'l') => {
                        ok = !ok
                    }
                    KeyCode::Char(' ') => {
                        Self::toggle_tool(&mut marked, cursor);
                        error = None;
                    }
                    KeyCode::Char('a') => {
                        let missing: Vec<usize> = (0..n).filter(|i| !CATALOG[*i].installed()).collect();
                        let all = missing.iter().all(|i| marked[*i]);
                        for i in missing {
                            marked[i] = !all;
                        }
                        error = None;
                    }
                    KeyCode::Enter if !ok => return,
                    KeyCode::Enter => {
                        let item = ops::find(id).expect("known item");
                        let ids = Self::marked_ids(&marked);
                        match self.prepare(item, &ids) {
                            None => return,
                            Some(e) => error = Some(e),
                        }
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Tools {
                    id,
                    marked,
                    cursor,
                    error,
                    ok,
                });
            }
            Modal::Multi {
                id,
                mut marked,
                mut cursor,
                mut error,
                mut ok,
            } => {
                let item = ops::find(id).expect("known item");
                let Input::Multi { options, .. } = &item.input else {
                    return;
                };
                let n = options.len();
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Up | KeyCode::Char('k') => cursor = (cursor + n - 1) % n,
                    KeyCode::Down | KeyCode::Char('j') => cursor = (cursor + 1) % n,
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('h' | 'l') => {
                        ok = !ok
                    }
                    KeyCode::Char(' ') => {
                        marked[cursor] = !marked[cursor];
                        error = None;
                    }
                    KeyCode::Char('a') => {
                        let all = marked.iter().all(|m| *m);
                        marked.iter_mut().for_each(|m| *m = !all);
                        error = None;
                    }
                    KeyCode::Enter if !ok => return,
                    KeyCode::Enter => {
                        let ids = options
                            .iter()
                            .zip(&marked)
                            .filter(|(_, m)| **m)
                            .map(|(o, _)| o.0)
                            .collect::<Vec<_>>()
                            .join(",");
                        match self.prepare(item, &ids) {
                            None => return,
                            Some(e) => error = Some(e),
                        }
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Multi {
                    id,
                    marked,
                    cursor,
                    error,
                    ok,
                });
            }
            Modal::Pick {
                id,
                option,
                items,
                mut marked,
                mut cursor,
                mut error,
                mut ok,
            } => {
                let item = ops::find(id).expect("known item");
                let Input::Choice { options, .. } = &item.input else {
                    return;
                };
                let back = options.iter().position(|o| o.0 == option).unwrap_or(0);
                let n = items.len().max(1);
                match key.code {
                    // 返回单选列表，停在打开勾选列表的那一项
                    KeyCode::Esc => {
                        return self.modal = Some(Modal::Choice {
                            id,
                            selected: back,
                            ok: true,
                        });
                    }
                    KeyCode::Up | KeyCode::Char('k') => cursor = (cursor + n - 1) % n,
                    KeyCode::Down | KeyCode::Char('j') => cursor = (cursor + 1) % n,
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('h' | 'l') => {
                        ok = !ok
                    }
                    KeyCode::Char(' ') => {
                        if let Some(m) = marked.get_mut(cursor) {
                            *m = !*m;
                        }
                        error = None;
                    }
                    KeyCode::Char('a') => {
                        let all = marked.iter().all(|m| *m);
                        marked.iter_mut().for_each(|m| *m = !all);
                        error = None;
                    }
                    KeyCode::Enter if !ok => {
                        return self.modal = Some(Modal::Choice {
                            id,
                            selected: back,
                            ok: true,
                        });
                    }
                    KeyCode::Enter => {
                        let vals: Vec<&str> = items
                            .iter()
                            .zip(&marked)
                            .filter(|(_, m)| **m)
                            .map(|(v, _)| v.0.as_str())
                            .collect();
                        if vals.is_empty() {
                            error = Some(crate::i18n::tr("请先用空格勾选至少一项").into());
                        } else {
                            match self.prepare(item, &format!("{option}:{}", vals.join(","))) {
                                None => return,
                                Some(e) => error = Some(e),
                            }
                        }
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Pick {
                    id,
                    option,
                    items,
                    marked,
                    cursor,
                    error,
                    ok,
                });
            }
            // PgUp / PgDn / Home / End 翻看下方将执行的命令与注意事项
            Modal::Confirm { id, plan, mode, ok }
                if matches!(
                    key.code,
                    KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home | KeyCode::End
                ) =>
            {
                Self::scroll_key(&mut self.page_state_mut().scroll, key, false);
                self.modal = Some(Modal::Confirm { id, plan, mode, ok });
            }
            Modal::Confirm { id, plan, mode, ok } => match (button_key(key), mode) {
                // 无法执行时只有「关闭」按钮
                (ButtonKey::Other | ButtonKey::Toggle, ExecMode::Blocked) => {
                    self.modal = Some(Modal::Confirm { id, plan, mode, ok })
                }
                (_, ExecMode::Blocked) => {}
                (ButtonKey::Toggle, _) => {
                    self.modal = Some(Modal::Confirm {
                        id,
                        plan,
                        mode,
                        ok: !ok,
                    })
                }
                (ButtonKey::Yes, _) => self.execute(id, plan, mode),
                (ButtonKey::Activate, _) if ok => self.execute(id, plan, mode),
                (ButtonKey::Activate | ButtonKey::No, _) => {}
                (ButtonKey::Other, _) => self.modal = Some(Modal::Confirm { id, plan, mode, ok }),
            },
        }
    }

    // ─── 控制台 ─────────────────────────────────────────────────

    /// 当前分类控制台的标签页。
    pub fn tabs(&self) -> &'static [(Tab, &'static str)] {
        match self.current_page() {
            Page::Cat(c) => console_tabs(c),
            Page::Jobs => &[],
        }
    }

    /// 当前标签页。
    pub fn tab(&self) -> Tab {
        self.tabs().get(self.page_state().tab).map_or(Tab::Items, |t| t.0)
    }

    pub fn set_tab(&mut self, i: usize) {
        if i < self.tabs().len() {
            let st = self.page_state_mut();
            if st.tab != i {
                st.selected = 0;
            }
            st.tab = i;
            st.cursor = 0;
            st.scroll = 0;
            self.update_preview();
        }
    }

    /// 是否已安装 Docker（未安装时容器、Compose、镜像页显示安装提示）。
    pub fn docker_installed(&self) -> bool {
        self.ctx.has("docker")
    }

    /// 当前标签页的行数（「功能」页由原有的功能列表逻辑处理）。
    pub fn console_rows(&self) -> usize {
        let d = self.ctx.docker.as_ref();
        match self.tab() {
            Tab::Items | Tab::Group(_) => self.items().len(),
            Tab::Containers => d.map_or(0, |d| d.containers.len()),
            Tab::Compose => d.map_or(0, |d| d.projects.len()),
            Tab::Images => d.map_or(0, |d| d.images.len()),
            // 环境设置之后接着 AI 工具
            Tab::AiCheck if self.ai_ready() => self.ai_rows().len() + ops::ai::AI_TOOLS.len(),
            Tab::AiCheck => 1,
            Tab::CommonTools(k) => tool_rows(k).len(),
            Tab::Styles => ops::tools::STARSHIP_STYLES.len(),
            // 末尾一项是「自定义文字」
            Tab::Login => ops::beautify::STYLES.len() + 1,
            Tab::Toolbox => TOOLBOX_ACTIONS.len(),
        }
    }

    /// 当前标签页相关的最近一次任务（控制台下方显示它的输出）。
    pub fn tab_job(&self) -> Option<&Job> {
        let tab = self.tab();
        let matches = |origin: &str| match tab {
            Tab::Items | Tab::Group(_) => self.selected_item().is_some_and(|i| i.id == origin),
            Tab::Containers | Tab::Compose | Tab::Images => origin.starts_with("docker."),
            Tab::AiCheck => AI_ENV.contains(&origin),
            Tab::CommonTools(_) => origin == "tools.common",
            Tab::Styles => origin == "tools.zsh",
            Tab::Login => origin == "beauty.motd",
            Tab::Toolbox => origin == "tools.yuju",
        };
        self.jobs
            .jobs
            .iter()
            .filter(|j| matches(j.origin))
            .max_by_key(|j| j.started)
    }

    /// 开始 AI 服务检测（后台线程，结果显示在「服务检测」页）。
    pub fn start_ai_check(&self) {
        {
            let mut st = self.ai_checks.lock().expect("lock");
            if st.running {
                return;
            }
            st.running = true;
        }
        let state = self.ai_checks.clone();
        std::thread::spawn(move || {
            let mut stacks = vec!['4'];
            if ops::aicheck::has_ipv6() {
                stacks.push('6');
            }
            let results: Vec<AiStackResult> = stacks
                .into_iter()
                .map(|ip| {
                    let (egress, services) = ops::aicheck::check_all(ip);
                    (ip, egress, services)
                })
                .collect();
            let mut st = state.lock().expect("lock");
            st.results = results;
            st.running = false;
            st.at = Some(std::time::SystemTime::now());
        });
    }

    /// 开始 AI 检测：同时检测环境（本地）、AI 工具（本地）与各 AI 服务（联网），全部完成后统一显示结果。
    pub fn start_ai_scan(&mut self) {
        if self.ai_scanning() {
            return;
        }
        self.refresh_ctx();
        if self.public.is_none() {
            self.start_public_lookup();
            self.refresh_env_checks();
        }
        self.ai_started = true;
        self.ai_marks.clear();
        self.page_state_mut().cursor = 0;
        self.page_state_mut().scroll = 0;
        self.start_ai_check();
    }

    /// AI 检测是否还在进行（服务检测或出口 IP 查询未完成）。
    pub fn ai_scanning(&self) -> bool {
        self.ai_started && (self.public_pending() || self.ai_checks.lock().is_ok_and(|s| s.running))
    }

    /// AI 检测已完成，可以勾选处理。
    pub fn ai_ready(&self) -> bool {
        self.ai_started && !self.ai_scanning()
    }

    /// 根据检测结果生成可处理的项目：需要处理的环境设置默认勾选，其余（可选项、AI 工具）默认不勾选。
    pub fn ai_rows(&self) -> Vec<AiRow> {
        if !self.ai_ready() {
            return Vec::new();
        }
        use crate::i18n::{pick, tr};
        let checks =
            |fix: &str| -> Vec<&ops::privacy::EnvCheck> { self.env_checks.iter().filter(|c| c.fix == fix).collect() };
        // 状态都写成简短的当前情况：✔ 已处理 / ! 需要处理 / 可选
        let summary = |fix: &str, ok: &'static str| -> (Option<bool>, String) {
            let list = checks(fix);
            let bad: Vec<&str> = list
                .iter()
                .filter(|c| c.ok == Some(false))
                .map(|c| tr(c.label))
                .collect();
            if !bad.is_empty() {
                (Some(false), format!("{} {}", bad.join("、"), tr("待处理")))
            } else if list.iter().all(|c| c.ok == Some(true)) {
                (Some(true), tr(ok).to_string())
            } else {
                (None, tr("部分项未能比较").to_string())
            }
        };
        let row = |id: &str, name: &'static str, note: String, level: Option<bool>| AiRow {
            id: id.into(),
            name: tr(name).into(),
            note,
            level,
        };
        let mut v = Vec::new();
        let (level, note) = summary("ai.locale", "已对齐");
        v.push(row("locale", "对齐时区语言与时钟", note, level));
        // IPv6：部分 AI 服务在 IPv6 出口不可用、IPv4 正常时，建议关闭
        if self.ctx.sysctl("net.ipv6.conf.all.disable_ipv6") == "1" {
            v.push(row("ipv6:on", "恢复 IPv6", tr("已关闭").into(), Some(true)));
        } else if let Some(names) = self.ai_v6_blocked() {
            let note = pick(format!("{names} 的 IPv6 不可用"), format!("{names} blocked over IPv6"));
            v.push(row("ipv6:off", "关闭系统 IPv6", note, Some(false)));
        } else {
            v.push(row("ipv6:off", "关闭系统 IPv6", tr("当前开启，可选").into(), None));
        }
        if checks("ai.dns").iter().any(|c| c.ok == Some(true)) {
            v.push(row(
                "dns:restore",
                "恢复系统默认 DNS",
                tr("已锁定公共 DNS").into(),
                Some(true),
            ));
        } else {
            v.push(row("dns:lock", "锁定海外公共 DNS", tr("机房 DNS，可选").into(), None));
        }
        let quiet = checks("ai.quiet");
        let running = quiet.iter().filter(|c| c.ok == Some(false)).count();
        if running > 0 {
            let note = pick(format!("{running} 类服务运行中"), format!("{running} kinds running"));
            v.push(row("quiet", "关闭遥测与广播", note, Some(false)));
        } else {
            v.push(row("quiet", "关闭遥测与广播", tr("未运行").into(), Some(true)));
        }
        if self.ctx.sysctl("net.ipv4.icmp_echo_ignore_all") == "1" {
            v.push(row("ping:restore", "恢复 Ping 响应", tr("已屏蔽").into(), Some(true)));
        } else {
            v.push(row("ping:block", "屏蔽 Ping", tr("当前响应，可选").into(), None));
        }
        v
    }

    /// 某项是否勾选：用户改过的按用户的，否则需要处理的项默认勾选。
    pub fn ai_marked(&self, row: &AiRow) -> bool {
        self.ai_marks.get(&row.id).copied().unwrap_or(row.level == Some(false))
    }

    /// IPv6 出口无法使用、IPv4 正常的 AI 服务（逗号分隔）；没有则为 None。
    fn ai_v6_blocked(&self) -> Option<String> {
        let st = self.ai_checks.lock().ok()?;
        let bad = |ip: char, name: &str| {
            st.results
                .iter()
                .find(|r| r.0 == ip)
                .and_then(|r| r.2.iter().find(|s| s.name == name))
                .map(|s| s.rows.iter().any(|(_, (v, _))| *v == ops::aicheck::Verdict::Bad))
        };
        let v6 = st.results.iter().find(|r| r.0 == '6' && r.1.is_some())?;
        let names: Vec<&str> =
            v6.2.iter()
                .map(|s| s.name)
                .filter(|n| bad('6', n) == Some(true) && bad('4', n) == Some(false))
                .collect();
        (!names.is_empty()).then(|| names.join("、"))
    }

    /// AI 检测页的按键：t 重新检测。检测完成后，光标在环境设置上时 Space 勾选、a 全选 / 全不选、
    /// Enter 处理勾选的项目；在 AI 工具上时 Enter 安装或更新、i 安装、u 更新、d 卸载。
    fn ai_key(&mut self, c: char, cursor: usize) {
        if c == 't' || (c == '\r' && !self.ai_started) {
            return self.start_ai_scan();
        }
        if !self.ai_ready() {
            return;
        }
        let rows = self.ai_rows();
        if let Some(tool) = cursor.checked_sub(rows.len()).and_then(|i| ops::ai::AI_TOOLS.get(i)) {
            let installed = ops::ai::installed(&self.ctx, tool).is_some();
            let act = match c {
                '\r' if installed => "update",
                '\r' | 'i' if !installed => "install",
                'i' => return self.notify_brief(format!("{} 已安装，按 u 更新", tool.name)),
                'u' | 'd' if !installed => {
                    return self.notify_brief(format!("{} 还没有安装，按 i 安装", tool.name));
                }
                'u' => "update",
                'd' => "uninstall",
                _ => return,
            };
            return self.run_with("ai.cli", &format!("{act}:{}", tool.id));
        }
        match c {
            ' ' => {
                if let Some(r) = rows.get(cursor) {
                    let m = !self.ai_marked(r);
                    self.ai_marks.insert(r.id.clone(), m);
                }
            }
            'a' => {
                let all = rows.iter().all(|r| self.ai_marked(r));
                for r in &rows {
                    self.ai_marks.insert(r.id.clone(), !all);
                }
            }
            '\r' => {
                let ids: Vec<&str> = rows
                    .iter()
                    .filter(|r| self.ai_marked(r))
                    .map(|r| r.id.as_str())
                    .collect();
                if ids.is_empty() {
                    return self.notify_brief(crate::i18n::tr("请先勾选要处理的项目（Space）"));
                }
                let ids = ids.join(",");
                self.run_with("ai.fix", &ids);
            }
            _ => {}
        }
    }

    /// 查询 GitHub 上的最新版本（后台线程，结果显示在工具箱控制台）。
    pub fn start_latest_check(&self) {
        {
            let mut st = self.latest.lock().expect("lock");
            if st.running {
                return;
            }
            st.running = true;
        }
        let state = self.latest.clone();
        std::thread::spawn(move || {
            let r = ops::selfmgmt::latest_tag().map_err(|e| e.to_string());
            let mut st = state.lock().expect("lock");
            st.result = Some(r);
            st.running = false;
        });
    }

    /// 打开某个功能并直接使用给定输入生成计划（控制台中的操作）。
    fn run_with(&mut self, id: &str, input: &str) {
        let Some(item) = ops::find(id) else { return };
        if let Some(e) = self.prepare(item, input) {
            self.notify(format!("{}：{e}", item.name()));
        }
    }

    /// 非「功能」标签页的按键。
    fn console_key(&mut self, key: KeyEvent) {
        let tab = self.tab();
        let cursor = self.page_state().cursor;
        let last = self.console_rows().saturating_sub(1);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => return self.page_state_mut().cursor = cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => return self.page_state_mut().cursor = (cursor + 1).min(last),
            KeyCode::Char('x') => {
                return match self.tab_job().filter(|j| j.status.is_running()).map(|j| j.id) {
                    Some(id) if self.jobs.cancel(id) => self.notify_brief(crate::i18n::tr("已发送取消信号")),
                    _ => self.notify_brief(crate::i18n::tr("没有正在运行的任务")),
                };
            }
            KeyCode::Char('c') => return self.copy_job(),
            _ => {}
        }
        let docker_tab = matches!(tab, Tab::Containers | Tab::Compose | Tab::Images);
        if docker_tab && !self.docker_installed() {
            if matches!(key.code, KeyCode::Enter | KeyCode::Char('i')) {
                self.activate(ops::find("docker.install").expect("docker.install"));
            }
            return;
        }
        let KeyCode::Char(c) = key.code else {
            if key.code != KeyCode::Enter {
                return;
            }
            return self.console_enter(tab, cursor);
        };
        match tab {
            Tab::Containers | Tab::Compose | Tab::Images => {
                if c == 'U' {
                    return self.run_with("docker.update", "upgrade");
                }
                let p = DockerPanel {
                    tab: match tab {
                        Tab::Containers => 0,
                        Tab::Compose => 1,
                        _ => 2,
                    },
                    cursor,
                };
                match docker_target(self.ctx.docker.as_ref(), p, c) {
                    Ok(Some((id, input))) => self.run_with(id, &input),
                    Ok(None) => {}
                    Err(e) => self.notify_brief(e),
                }
            }
            Tab::AiCheck => self.ai_key(c, cursor),
            Tab::Styles if c == 'f' => self.modal = Some(Modal::FontHelp { scroll: 0 }),
            Tab::Styles if c == 'z' => self.offer_zsh(),
            Tab::CommonTools(k) => {
                let rows = tool_rows(k);
                match c {
                    ' ' => {
                        if let Some(m) = rows.get(cursor).and_then(|i| self.tool_marks.get_mut(*i)) {
                            *m = !*m;
                        }
                    }
                    // 本类中：有勾选时全部取消，否则勾选全部未安装的
                    'a' => {
                        let any = rows.iter().any(|i| self.tool_marks[*i]);
                        for i in rows {
                            self.tool_marks[i] = !any && !CATALOG[i].installed();
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// 非「功能」标签页的 Enter。
    fn console_enter(&mut self, tab: Tab, cursor: usize) {
        match tab {
            // Enter：还没检测时开始检测，检测完成后处理勾选的项目
            Tab::AiCheck => self.ai_key('\r', cursor),
            Tab::CommonTools(k) => {
                let mut ids: Vec<&str> = CATALOG
                    .iter()
                    .zip(&self.tool_marks)
                    .filter(|(_, m)| **m)
                    .map(|(t, _)| t.id)
                    .collect();
                if ids.is_empty()
                    && let Some(t) = tool_rows(k).get(cursor).map(|i| &CATALOG[*i])
                {
                    ids.push(t.id);
                }
                self.run_with("tools.common", &ids.join(","));
            }
            Tab::Styles => {
                if let Some((style, _)) = ops::tools::STARSHIP_STYLES.get(cursor) {
                    self.run_with("tools.zsh", style);
                }
            }
            Tab::Login => {
                self.login_applied = Some(cursor);
                match ops::beautify::STYLES.get(cursor) {
                    Some((style, _)) => self.run_with("beauty.motd", style),
                    // 自定义文字：打开输入框（预填已保存的文字）
                    None => {
                        let text = ops::beautify::custom_text(&self.ctx)
                            .unwrap_or_else(|| ops::beautify::CUSTOM_EXAMPLE.into());
                        self.modal = Some(Modal::Input {
                            id: "beauty.motd",
                            value: text,
                            error: None,
                            ok: true,
                        });
                    }
                }
            }
            Tab::Toolbox => match TOOLBOX_ACTIONS.get(cursor) {
                Some(("language", _)) => self.open_language(false),
                Some((action, _)) => self.run_with("tools.yuju", action),
                None => {}
            },
            _ => {}
        }
    }

    /// 询问是否退出 yuju 并进入 zsh。只有以目标用户本人运行时才能直接切换
    /// （sudo 运行时进入的会是 root 的 zsh），否则提示手动执行。
    pub fn offer_zsh(&mut self) {
        if !self.ctx.has("zsh") {
            return self.notify_brief(crate::i18n::tr("还没有安装 zsh，先选择一种风格按 Enter 应用"));
        }
        if !self.ctx.user_is_self() {
            return self.notify(crate::i18n::tr("退出 yuju 后执行 exec zsh 即可进入 zsh"));
        }
        self.modal = Some(Modal::ExecShell { ok: true });
    }

    fn exec_zsh(&mut self) {
        self.exec_shell = true;
        self.quit_now();
    }

    fn quit_now(&mut self) {
        self.jobs.cancel_all();
        self.should_quit = true;
    }

    /// 立即重启：3 秒后执行，让界面先显示提示。
    fn reboot_now(&mut self) {
        use crate::exec::{CommandSpec, Step};
        let steps = vec![
            Step::Say("系统将在 3 秒后重启，SSH 连接会断开，请等待 1-2 分钟后重新连接".into()),
            Step::Run(
                CommandSpec::shell("sleep 3; systemctl reboot 2>/dev/null || reboot")
                    .root()
                    .label("重启系统"),
            ),
        ];
        let mode = plan_mode(&steps, self.privilege(), false);
        match mode {
            ExecMode::Blocked => self.notify(crate::i18n::tr("需要 root 权限才能重启，请手动执行 reboot")),
            _ if self.jobs.dry_run => self.notify(crate::i18n::tr("演练模式：不会真正重启")),
            ExecMode::Background => {
                self.jobs.spawn_steps("重启系统", "reboot", steps);
                self.notify(crate::i18n::tr("系统将在 3 秒后重启，SSH 连接会断开，请稍后重新连接"));
            }
            ExecMode::Foreground => {
                self.foreground = Some(Foreground {
                    id: "reboot",
                    title: "重启系统".into(),
                    steps,
                    reveal: None,
                });
            }
        }
    }

    fn toggle_tool(marked: &mut [bool], i: usize) {
        if !CATALOG[i].installed() {
            marked[i] = !marked[i];
        }
    }

    fn marked_ids(marked: &[bool]) -> String {
        CATALOG
            .iter()
            .zip(marked)
            .filter(|(_, m)| **m)
            .map(|(t, _)| t.id)
            .collect::<Vec<_>>()
            .join(",")
    }

    fn choose(&mut self, item: &'static Item, idx: usize) {
        let Input::Choice {
            options, custom, pick, ..
        } = &item.input
        else {
            return;
        };
        if let (Some(pk), Some(opt)) = (pick, options.get(idx))
            && pk.options.contains(&opt.0)
        {
            match (pk.items)(&self.ctx, opt.0) {
                Ok(items) => {
                    self.modal = Some(Modal::Pick {
                        id: item.id,
                        option: opt.0,
                        marked: vec![false; items.len()],
                        items,
                        cursor: 0,
                        error: None,
                        ok: true,
                    });
                }
                Err(e) => {
                    self.modal = Some(Modal::Choice {
                        id: item.id,
                        selected: idx,
                        ok: true,
                    });
                    self.notify(format!("{}：{e}", item.name()));
                }
            }
            return;
        }
        if idx >= options.len() {
            // 「手动输入…」：打开输入框
            if let Some(c) = custom {
                self.modal = Some(Modal::Input {
                    id: item.id,
                    value: (c.default)(&self.ctx),
                    error: None,
                    ok: true,
                });
            }
            return;
        }
        if let Some(e) = self.prepare(item, options[idx].0) {
            self.modal = Some(Modal::Choice {
                id: item.id,
                selected: idx,
                ok: true,
            });
            self.notify(format!("{}：{e}", item.name()));
        }
    }

    /// 括号粘贴：追加到输入框（多行合并为空格）。
    pub fn handle_paste(&mut self, text: &str) {
        if let Some(Modal::Input { value, error, .. }) = &mut self.modal {
            value.push_str(text.replace(['\r', '\n'], " ").trim_end());
            *error = None;
        }
    }

    // ─── 鼠标 ───────────────────────────────────────────────────

    pub fn register(&self, rect: Rect, hit: Hit) {
        self.hits.borrow_mut().push((rect, hit));
    }

    fn hit_at(&self, x: u16, y: u16) -> Option<Hit> {
        self.hits
            .borrow()
            .iter()
            .rev()
            .find(|(r, _)| x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height)
            .map(|(_, h)| *h)
    }

    pub fn handle_mouse(&mut self, m: MouseEvent) {
        let hit = self.hit_at(m.column, m.row);
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                self.status = None;
                self.last_down = Some(Instant::now());
                self.drag_row = Some(m.row);
                self.click(hit);
            }
            // 部分手机 SSH 客户端点按时只发送抬起事件：没有对应的按下时当作一次点击
            MouseEventKind::Up(MouseButton::Left) => {
                let pressed = self
                    .last_down
                    .take()
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
                self.drag_row = None;
                if !pressed {
                    self.click(hit);
                }
            }
            // 触屏上下拖动：手指上移相当于向下滚动
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some(prev) = self.drag_row
                    && prev != m.row
                {
                    let steps = (prev as i32 - m.row as i32).clamp(-3, 3);
                    let start = self.hit_at(m.column, prev);
                    for _ in 0..steps.abs() {
                        self.wheel(start.or(hit), steps.signum());
                    }
                }
                self.drag_row = Some(m.row);
            }
            MouseEventKind::Moved => self.hover = Some((m.column, m.row)),
            MouseEventKind::ScrollUp => self.wheel(hit, -1),
            MouseEventKind::ScrollDown => self.wheel(hit, 1),
            _ => {}
        }
    }

    /// 切换界面语言并保存选择。
    /// 首次使用：需要时先选语言，再同意条款。
    pub fn start_welcome(&mut self, need_lang: bool, need_terms: bool) {
        self.terms_pending = need_terms;
        if need_lang {
            self.open_language(true);
        } else if need_terms {
            self.modal = Some(Modal::Terms { ok: true, scroll: 0 });
        }
    }

    /// 正在显示首次使用的语言选择或条款（不能关闭）。
    pub fn in_welcome(&self) -> bool {
        matches!(
            self.modal,
            Some(Modal::Terms { .. } | Modal::Language { first_run: true, .. })
        )
    }

    /// 按服务器位置推荐的语言。
    pub fn recommended_lang(&self) -> Lang {
        super::welcome::recommended(self.public.as_ref().and_then(|p| p.country.as_deref()))
    }

    /// 语言弹窗中实际选中的语言序号：用户还没动过时跟随推荐。
    pub fn lang_choice(&self, selected: usize, touched: bool) -> usize {
        if touched {
            selected
        } else {
            let rec = self.recommended_lang();
            Lang::ALL.iter().position(|l| *l == rec).unwrap_or(0)
        }
    }

    /// 打开语言选择（首次使用，或从工具箱页修改）。
    pub fn open_language(&mut self, first_run: bool) {
        let current = Lang::ALL.iter().position(|l| *l == crate::i18n::lang()).unwrap_or(0);
        self.modal = Some(Modal::Language {
            selected: current,
            touched: !first_run,
            first_run,
            ok: true,
        });
    }

    fn language_key(&mut self, selected: usize, touched: bool, first_run: bool, ok: bool, key: KeyEvent) {
        let sel = self.lang_choice(selected, touched);
        let n = Lang::ALL.len();
        let moved = |selected: usize| Modal::Language {
            selected,
            touched: true,
            first_run,
            ok,
        };
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.modal = Some(moved((sel + n - 1) % n)),
            KeyCode::Down | KeyCode::Char('j') => self.modal = Some(moved((sel + 1) % n)),
            KeyCode::Char(c @ '1'..='9') if ((c as u8 - b'1') as usize) < n => {
                self.apply_language((c as u8 - b'1') as usize, first_run);
            }
            // 首次使用时 Esc 不关闭（必须选择）
            KeyCode::Esc if first_run => {
                self.modal = Some(Modal::Language {
                    selected,
                    touched,
                    first_run,
                    ok: false,
                })
            }
            KeyCode::Esc => {}
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                self.modal = Some(Modal::Language {
                    selected,
                    touched,
                    first_run,
                    ok: !ok,
                });
            }
            KeyCode::Enter | KeyCode::Char(' ') if ok => self.apply_language(sel, first_run),
            KeyCode::Enter | KeyCode::Char(' ') if first_run => self.quit_now(),
            KeyCode::Enter | KeyCode::Char(' ') => {}
            _ => {
                self.modal = Some(Modal::Language {
                    selected,
                    touched,
                    first_run,
                    ok,
                })
            }
        }
    }

    fn apply_language(&mut self, idx: usize, first_run: bool) {
        let l = Lang::ALL[idx.min(Lang::ALL.len() - 1)];
        crate::i18n::set_lang(l);
        if !cfg!(test) {
            crate::i18n::save(l);
        }
        self.update_preview();
        if first_run && self.terms_pending {
            self.modal = Some(Modal::Terms { ok: true, scroll: 0 });
        } else if !first_run {
            self.notify(crate::i18n::pick("界面语言：中文", "Language: English"));
        }
    }

    fn accept_terms(&mut self) {
        super::welcome::accept();
        self.terms_pending = false;
        self.modal = None;
    }

    pub fn toggle_lang(&mut self) {
        let l = crate::i18n::lang().next();
        crate::i18n::set_lang(l);
        if !cfg!(test) {
            crate::i18n::save(l);
        }
        self.update_preview();
        self.notify(crate::i18n::pick("界面语言：中文", "Language: English"));
    }

    pub(crate) fn click(&mut self, hit: Option<Hit>) {
        let now = Instant::now();
        let double = hit.is_some()
            && self
                .last_click
                .is_some_and(|(t, h)| Some(h) == hit && now.duration_since(t) < Duration::from_millis(400));
        self.last_click = hit.map(|h| (now, h));
        // 底部提示行的按键在弹窗中同样有效（如「y 确认」「Esc 取消」）
        if let Some(Hit::Press(code)) = hit {
            return self.handle_key(KeyEvent::from(code));
        }
        if let Some(modal) = self.modal.take() {
            self.click_modal(modal, hit);
            return;
        }
        match hit {
            Some(Hit::Page(i)) => {
                self.switch_page(i);
                // 窄屏只能显示一侧：点击分类直接进入功能页
                self.focus = if self.narrow.get() {
                    Focus::Content
                } else {
                    Focus::Sidebar
                };
            }
            Some(Hit::Back) => self.focus = Focus::Sidebar,
            Some(Hit::Lang) => self.toggle_lang(),
            Some(Hit::Row(ListKind::Items, i)) if self.inline_multi().is_some() => {
                // 内嵌勾选列表：单击即勾选 / 取消
                self.focus = Focus::Content;
                self.select_row(i);
                self.toggle_inline(Some(i));
            }
            Some(Hit::Row(ListKind::Items, i)) => {
                // 再次点击已选中的功能即打开（手机上双击常被终端拦截用于缩放或选择文字）
                let again = self.focus == Focus::Content && self.page_state().selected == i;
                self.focus = Focus::Content;
                self.select_row(i);
                if (double || again)
                    && let Some(item) = self.selected_item()
                {
                    self.activate(item);
                }
            }
            Some(Hit::Row(ListKind::Jobs, i)) => {
                self.focus = Focus::Content;
                self.select_row(i);
            }
            Some(Hit::Tab(i)) => {
                self.focus = Focus::Content;
                self.set_tab(i);
            }
            Some(Hit::Row(ListKind::Console, i)) => {
                // 再次点击已选中的行即执行（等同 Enter）
                let again = self.focus == Focus::Content && self.page_state().cursor == i;
                self.focus = Focus::Content;
                self.page_state_mut().cursor = i;
                if double || again {
                    // AI 环境设置：再次点击切换勾选，不直接执行（AI 工具仍为 Enter：安装或更新，会先确认）
                    let toggle = self.tab() == Tab::AiCheck && i < self.ai_rows().len();
                    let key = if toggle { KeyCode::Char(' ') } else { KeyCode::Enter };
                    self.content_key(KeyEvent::from(key));
                }
            }
            Some(Hit::Key(c)) => {
                self.focus = Focus::Content;
                let code = match c {
                    '\x1b' => KeyCode::Esc,
                    '\r' => KeyCode::Enter,
                    c => KeyCode::Char(c),
                };
                self.content_key(KeyEvent::from(code));
            }
            Some(Hit::Output | Hit::List(_)) => self.focus = Focus::Content,
            _ => {}
        }
    }

    fn click_modal(&mut self, modal: Modal, hit: Option<Hit>) {
        let key = |c: KeyCode| KeyEvent::from(c);
        match (modal, hit) {
            (Modal::Help, _) => {}
            (Modal::Search { query, .. }, Some(Hit::Row(ListKind::Search, i))) => {
                if let Some(h) = search(&query).get(i) {
                    self.open_hit(h);
                }
            }
            // 点击搜索框其他位置不关闭
            (m @ Modal::Search { .. }, _) => self.modal = Some(m),
            (Modal::Choice { id, .. }, Some(Hit::Row(ListKind::Choice, i))) => {
                self.choose(ops::find(id).expect("known item"), i);
            }
            (
                Modal::Tools {
                    id,
                    mut marked,
                    error,
                    ok,
                    ..
                },
                Some(Hit::Row(ListKind::Tools, i)),
            ) => {
                Self::toggle_tool(&mut marked, i);
                self.modal = Some(Modal::Tools {
                    id,
                    marked,
                    cursor: i,
                    error,
                    ok,
                });
            }
            (
                Modal::Multi {
                    id,
                    mut marked,
                    error,
                    ok,
                    ..
                },
                Some(Hit::Row(ListKind::Multi, i)),
            ) => {
                if let Some(m) = marked.get_mut(i) {
                    *m = !*m;
                }
                self.modal = Some(Modal::Multi {
                    id,
                    marked,
                    cursor: i,
                    error,
                    ok,
                });
            }
            // 点击按钮：先选中该按钮，再按 Enter 执行（输入框里不能用 y，否则会被当成输入）
            (
                Modal::Pick {
                    id,
                    option,
                    items,
                    mut marked,
                    error,
                    ok,
                    ..
                },
                Some(Hit::Row(ListKind::Multi, i)),
            ) => {
                if let Some(m) = marked.get_mut(i) {
                    *m = !*m;
                }
                self.modal = Some(Modal::Pick {
                    id,
                    option,
                    items,
                    marked,
                    cursor: i,
                    error,
                    ok,
                });
            }
            (Modal::Language { first_run, ok, .. }, Some(Hit::Row(ListKind::Choice, i))) => {
                self.modal = Some(Modal::Language {
                    selected: i.min(Lang::ALL.len() - 1),
                    touched: true,
                    first_run,
                    ok,
                });
            }
            (
                Modal::Language {
                    selected,
                    touched,
                    first_run,
                    ..
                },
                Some(Hit::Button(clicked)),
            ) => {
                let sel = self.lang_choice(selected, touched);
                if clicked {
                    self.apply_language(sel, first_run);
                } else if first_run {
                    self.quit_now();
                }
            }
            (Modal::Terms { .. }, Some(Hit::Button(clicked))) => {
                if clicked {
                    self.accept_terms();
                } else {
                    self.quit_now();
                }
            }
            (m, Some(Hit::Button(clicked))) => {
                let m = match m {
                    Modal::Input { id, value, error, .. } => Modal::Input {
                        id,
                        value,
                        error,
                        ok: clicked,
                    },
                    Modal::Choice { id, selected, .. } => Modal::Choice {
                        id,
                        selected,
                        ok: clicked,
                    },
                    Modal::Tools {
                        id,
                        marked,
                        cursor,
                        error,
                        ..
                    } => Modal::Tools {
                        id,
                        marked,
                        cursor,
                        error,
                        ok: clicked,
                    },
                    Modal::Multi {
                        id,
                        marked,
                        cursor,
                        error,
                        ..
                    } => Modal::Multi {
                        id,
                        marked,
                        cursor,
                        error,
                        ok: clicked,
                    },
                    Modal::Pick {
                        id,
                        option,
                        items,
                        marked,
                        cursor,
                        error,
                        ..
                    } => Modal::Pick {
                        id,
                        option,
                        items,
                        marked,
                        cursor,
                        error,
                        ok: clicked,
                    },
                    other => {
                        let k = if clicked { KeyCode::Char('y') } else { KeyCode::Esc };
                        return self.handle_modal_key(other, key(k));
                    }
                };
                self.handle_modal_key(m, key(KeyCode::Enter));
            }
            // 点击弹窗外部不关闭，避免误操作丢失输入
            (m, _) => self.modal = Some(m),
        }
    }

    fn wheel(&mut self, hit: Option<Hit>, dir: i32) {
        // 确认框打开时滚轮翻看下方将执行的命令
        if matches!(self.modal, Some(Modal::Confirm { .. })) {
            let st = self.page_state_mut();
            st.scroll = if dir > 0 {
                st.scroll.saturating_add(3).min(usize::MAX / 2)
            } else {
                st.scroll.saturating_sub(3)
            };
            return;
        }
        if self.modal.is_none() && matches!(hit, Some(Hit::Row(ListKind::Console, _) | Hit::List(ListKind::Console))) {
            let last = self.console_rows().saturating_sub(1) as i32;
            let st = self.page_state_mut();
            st.cursor = (st.cursor as i32 + dir).clamp(0, last) as usize;
            return;
        }
        match &mut self.modal {
            Some(Modal::Choice { id, selected, .. }) => {
                let n = ops::find(id).map_or(0, |i| i.input.choice_rows()) as i32;
                if n > 0 {
                    *selected = ((*selected as i32 + dir).rem_euclid(n)) as usize;
                }
                return;
            }
            Some(Modal::Tools { cursor, .. }) => {
                let n = CATALOG.len() as i32;
                *cursor = ((*cursor as i32 + dir).rem_euclid(n)) as usize;
                return;
            }
            Some(Modal::Multi { cursor, marked, .. } | Modal::Pick { cursor, marked, .. }) => {
                let n = marked.len() as i32;
                *cursor = ((*cursor as i32 + dir).rem_euclid(n.max(1))) as usize;
                return;
            }
            Some(_) => return,
            None => {}
        }
        match hit {
            Some(Hit::Sidebar | Hit::Page(_)) => {
                let n = PAGES.len() as i32;
                self.switch_page(((self.page as i32 + dir).rem_euclid(n)) as usize);
            }
            Some(Hit::List(_) | Hit::Row(..)) => {
                let len = match self.current_page() {
                    Page::Jobs => self.jobs.jobs.len(),
                    Page::Cat(_) => self.items().len(),
                };
                self.move_selection(dir, len);
            }
            Some(Hit::Output) => {
                // 输出从底部计数（向上滚动增加），预览从顶部计数（向下滚动增加）
                let grow = (dir < 0) == self.showing_output();
                let st = self.page_state_mut();
                st.scroll = if grow {
                    st.scroll.saturating_add(3).min(usize::MAX / 2)
                } else {
                    st.scroll.saturating_sub(3)
                };
            }
            _ => {}
        }
    }
}

fn push_history(h: &mut VecDeque<u64>, v: u64) {
    if h.len() >= HISTORY {
        h.pop_front();
    }
    h.push_back(v);
}

/// 面板中按键对应的（功能 id, 输入）。`Ok(None)` 表示这个键在当前标签页没有操作。
pub fn docker_target(
    d: Option<&ops::docker::DockerState>,
    p: DockerPanel,
    key: char,
) -> Result<Option<(&'static str, String)>, String> {
    let d = d.ok_or("没有检测到 Docker，请先在「安装 Docker」中安装")?;
    if let Some(e) = &d.error {
        return Err(format!("无法读取 Docker：{e}"));
    }
    Ok(Some(match p.tab {
        0 => {
            let c = d.containers.get(p.cursor).ok_or("还没有任何容器")?;
            let act = match key {
                's' if c.running() => "stop",
                's' => "start",
                'r' if !c.running() => return Err(format!("{} 没有在运行，按 s 启动", c.name)),
                'r' => "restart",
                'l' => "logs",
                'd' => "remove",
                _ => return Ok(None),
            };
            ("docker.containers", format!("{act}:{}", c.name))
        }
        1 => {
            let pr = d.projects.get(p.cursor).ok_or("没有 Compose 项目")?;
            let running = d.containers.iter().any(|c| c.project == pr.name && c.running());
            let act = match key {
                'u' => "update",
                's' if running => "stop",
                's' => "up",
                'r' => "restart",
                'l' => "logs",
                _ => return Ok(None),
            };
            ("docker.compose", format!("{act}:{}", pr.name))
        }
        _ => {
            let img = d.images.get(p.cursor).ok_or("没有镜像")?;
            match key {
                'd' if img.used => return Err(format!("{} 有容器在使用，请先删除对应的容器", img.name)),
                'd' => ("docker.images", format!("remove:{}", img.id)),
                _ => return Ok(None),
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::testutil::fake_root;

    /// 每个功能都要在某个分类的标签页中出现（专门标签页代替的除外），
    /// 避免新增功能后忘了加入固定列表（如「系统安全」）而在界面上找不到。
    #[test]
    fn every_item_is_reachable() {
        let mut reachable: Vec<&str> = Vec::new();
        for page in PAGES {
            let Page::Cat(cat) = page else { continue };
            for (tab, _) in console_tabs(cat) {
                match tab {
                    Tab::Group(ids) => reachable.extend(ids.iter()),
                    Tab::Items => {
                        reachable.extend(page_groups(cat).iter().flat_map(|g| ops::items_in(*g)).map(|i| i.id))
                    }
                    // 专门的标签页对应的功能
                    Tab::CommonTools(_) => reachable.push("tools.common"),
                    Tab::Styles => reachable.push("tools.zsh"),
                    Tab::Login => reachable.push("beauty.motd"),
                    Tab::AiCheck => reachable.extend(AI_ENV.iter()),
                    Tab::Toolbox => reachable.push("tools.yuju"),
                    _ => {}
                }
            }
        }
        let missing: Vec<&str> = ops::Category::ALL
            .into_iter()
            .flat_map(ops::items_in)
            .map(|i| i.id)
            .filter(|id| !reachable.contains(id) && !console_hidden(id))
            .collect();
        assert!(missing.is_empty(), "界面上找不到这些功能：{missing:?}");
        for id in &reachable {
            assert!(ops::find(id).is_some(), "标签页中的功能不存在：{id}");
        }
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::from(c)
    }

    fn app_with(name: &str, files: &[(&str, &str)]) -> (std::path::PathBuf, App) {
        let (dir, ctx) = fake_root(name, files);
        let mut cfg = Config::default();
        cfg.network.lookup_public_ip = false;
        (dir, App::with_ctx(cfg, ctx, true))
    }

    /// 首次使用：先选语言（默认按服务器位置推荐），再同意条款；不同意则退出。
    #[test]
    fn first_run_language_then_terms() {
        let (_d, mut app) = app_with("welcome", &[]);
        app.public = Some(crate::net::PublicInfo {
            country: Some("JP".into()),
            ..Default::default()
        });
        app.start_welcome(true, true);
        assert!(app.in_welcome());
        // 日本推荐英文；Esc 不能跳过
        let Some(Modal::Language { selected, touched, .. }) = app.modal else {
            panic!()
        };
        assert_eq!(Lang::ALL[app.lang_choice(selected, touched)], Lang::En);
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Language { ok: false, .. })));
        app.handle_key(key(KeyCode::Left));
        // ↑ 改选中文后确定：切换语言并进入条款
        app.handle_key(key(KeyCode::Up));
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(crate::i18n::lang(), Lang::Zh);
        assert!(matches!(app.modal, Some(Modal::Terms { ok: true, .. })));
        // Esc 只把焦点移到「不同意」，不退出
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Terms { ok: false, .. })) && !app.should_quit);
        app.handle_key(key(KeyCode::Char('y')));
        assert!(app.modal.is_none() && !app.should_quit && !app.terms_pending);

        // 不同意：退出
        let (_d, mut app) = app_with("welcome2", &[]);
        app.start_welcome(false, true);
        assert!(matches!(app.modal, Some(Modal::Terms { .. })));
        app.handle_key(key(KeyCode::Char('n')));
        assert!(app.should_quit);

        // Ctrl-C 在首次使用的弹窗中直接退出，而不是关闭弹窗
        let (_d, mut app) = app_with("welcome3", &[]);
        app.start_welcome(true, true);
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);

        // 已选过语言、已同意：不弹出
        let (_d, mut app) = app_with("welcome4", &[]);
        app.start_welcome(false, false);
        assert!(app.modal.is_none());
        crate::i18n::set_lang(Lang::Zh);
    }

    /// 提示符应用后进入 zsh：确认后退出界面并标记 exec；「留在 yuju」不退出。
    #[test]
    fn exec_zsh_after_prompt() {
        let (_d, mut app) = app_with("exec-zsh", &[]);
        // 以目标用户本人运行时才能直接进入 zsh
        app.ctx.user.uid = nix::unistd::geteuid().as_raw();
        app.ctx.cmds.remove("zsh");
        app.offer_zsh();
        assert!(app.modal.is_none(), "没装 zsh 时只提示");
        app.ctx.cmds.insert("zsh".into());
        app.offer_zsh();
        assert!(matches!(app.modal, Some(Modal::ExecShell { ok: true })));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.should_quit && !app.exec_shell);
        app.offer_zsh();
        app.handle_key(key(KeyCode::Enter));
        assert!(app.should_quit && app.exec_shell);
        // 字体帮助：↓ 滚动不关闭，其他键关闭
        let (_d, mut app) = app_with("font-help", &[]);
        app.modal = Some(Modal::FontHelp { scroll: 0 });
        app.popup_max_scroll.set(3);
        app.handle_key(key(KeyCode::Down));
        assert!(matches!(app.modal, Some(Modal::FontHelp { scroll: 1 })));
        app.handle_key(key(KeyCode::Esc));
        assert!(app.modal.is_none());
    }

    /// 工具箱页可以修改语言：可取消，确定后切换。
    #[test]
    fn toolbox_language_setting() {
        let (_d, mut app) = app_with("toolbox-lang", &[]);
        app.open_language(false);
        assert!(!app.in_welcome());
        app.handle_key(key(KeyCode::Esc));
        assert!(app.modal.is_none());
        app.open_language(false);
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(crate::i18n::lang(), Lang::En);
        assert!(app.modal.is_none());
        crate::i18n::set_lang(Lang::Zh);
        assert!(TOOLBOX_ACTIONS.iter().any(|(a, _)| *a == "language"));
    }

    fn wait_jobs(app: &mut App) {
        let start = Instant::now();
        while app.jobs.running() > 0 && start.elapsed() < Duration::from_secs(10) {
            app.tick();
            std::thread::sleep(Duration::from_millis(20));
        }
        app.tick();
    }

    /// 后台任务输出的私钥不进入执行记录（复制、保存的记录里也没有）；任务结束后（失败也一样）
    /// 只显示在本页模拟终端的最后：c 复制、连按两次 Del 清除，执行记录页不显示。
    #[test]
    fn private_key_is_shown_once_in_terminal() {
        use crate::exec::{CommandSpec, OutputFormat};
        let (_d, mut app) = app_with("reveal", &[]);
        app.jobs.dry_run = false;
        let secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----";
        // 脚本里拆开写私钥文字：命令行本身（$ 开头的一行）也会写进执行记录
        let run = |app: &mut App, fail: bool| {
            select(app, 0, "sys.ssh_key");
            let slot = crate::exec::secret_slot();
            let script = format!(
                "echo before; printf '%s %s\\n' '-----BEGIN OPENSSH PRIVATE' 'KEY-----'; \
                 printf '%s%s\\n' b3BlbnNz aC1rZXk; printf '%s %s\\n' '-----END OPENSSH PRIVATE' 'KEY-----'; \
                 echo after; {}",
                if fail { "exit 3" } else { "true" }
            );
            let mut plan = ops::Plan::new(Risk::Change);
            plan.run(
                CommandSpec::shell(&script)
                    .format(OutputFormat::PrivateKey(slot))
                    .label("生成密钥对"),
            );
            plan.reveal = Some(Reveal {
                slot,
                lines: vec!["说明".into()],
            });
            app.execute("sys.ssh_key", plan, ExecMode::Background);
            assert_eq!(app.unsaved_keys(), 1, "正在生成的私钥退出时也要提醒");
            wait_jobs(app);
            assert!(!crate::exec::has_secret(slot), "交给界面后不再暂存");
            let job = app.job_for("sys.ssh_key").expect("job");
            assert_eq!(matches!(job.status, JobStatus::Failed(_)), fail);
            let log = job.lines.iter().cloned().collect::<Vec<_>>().join("\n");
            assert!(log.contains("before") && log.contains("after"), "{log}");
            assert!(
                !log.contains("PRIVATE KEY") && !log.contains("b3BlbnNzaC1rZXk"),
                "{log}"
            );
        };
        run(&mut app, false);
        // 状态栏写明私钥显示在哪里
        let status = app.status.as_ref().map(|s| s.0.clone()).unwrap_or_default();
        assert!(status.contains("私钥显示在「"), "{status}");
        let shown = app.shown_key().expect("私钥显示在本页模拟终端中");
        assert_eq!(shown.key, secret);
        assert_eq!(shown.lines, ["说明"]);
        let first = shown.job;
        // 显示私钥时功能列表被终端遮住：其他按键不执行功能，只提示先保存
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        // c 复制私钥（末尾带换行，保存后 ssh 可直接读取）
        app.handle_key(key(KeyCode::Char('c')));
        assert_eq!(app.clipboard.take(), Some(format!("{secret}\n")));
        // 退出时提醒私钥还没保存
        app.try_quit();
        assert!(matches!(app.modal, Some(Modal::Quit { ok: false })));
        app.modal = None;
        // 执行记录页不显示私钥，c 复制的记录里也没有
        app.switch_page(JOBS_PAGE);
        app.focus = Focus::Content;
        assert!(app.shown_key().is_none());
        app.handle_key(key(KeyCode::Char('c')));
        let copied = app.clipboard.take().expect("复制执行记录");
        assert!(copied.contains("before"), "{copied}");
        assert!(
            !copied.contains("PRIVATE KEY") && !copied.contains("b3BlbnNzaC1rZXk"),
            "{copied}"
        );
        // 再次执行同一功能：上一次的私钥从内存中删除；失败时生成的私钥同样显示
        run(&mut app, true);
        assert_eq!(app.keys.len(), 1);
        let shown = app.shown_key().expect("失败时也显示");
        assert_ne!(shown.job, first);
        // 连按两次 Del 才清除，清除后无法再显示
        app.handle_key(key(KeyCode::Delete));
        assert!(app.shown_key().is_some(), "按一次 Del 不清除");
        app.handle_key(key(KeyCode::Delete));
        assert!(app.shown_key().is_none());
        assert_eq!(app.unsaved_keys(), 0);
        app.try_quit();
        assert!(matches!(app.modal, Some(Modal::Quit { ok: true })));
        app.modal = None;
        // 清除后恢复功能列表的按键：Enter 再次打开该功能
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_some());
    }

    /// 切到功能所在的分类页并选中它（`_page` 保留以兼容旧调用，按功能分类自动定位）。
    fn select(app: &mut App, _page: usize, id: &str) {
        if !app.focus_item(id) {
            // 没有功能列表的页面（如常用工具）：只切到所在页面
            let cat = ops::find(id).expect("known item").category;
            app.switch_page(page_of(cat).unwrap());
            app.focus = Focus::Content;
        }
        app.update_preview();
    }

    #[test]
    fn sidebar_navigation_wraps() {
        let (dir, mut app) = app_with("nav", &[]);
        assert_eq!(app.focus, Focus::Sidebar);
        assert_eq!(app.current_page(), Page::Cat(Category::System), "启动时在第一页");
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.current_page(),
            Page::Cat(Category::Bench),
            "网络与 SSH 安全已并入系统页"
        );
        app.handle_key(key(KeyCode::Up));
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.current_page(), Page::Jobs);
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.current_page(), Page::Cat(Category::Toolbox), "工具箱在执行记录之前");
        app.handle_key(key(KeyCode::Char('3')));
        assert_eq!(app.current_page(), Page::Cat(Category::Tools));
        app.handle_key(key(KeyCode::Char('7')));
        assert_eq!(app.current_page(), Page::Cat(Category::OneClick));
        app.handle_key(key(KeyCode::Char('8')));
        assert_eq!(app.current_page(), Page::Cat(Category::Toolbox));
        app.handle_key(key(KeyCode::Char('9')));
        assert_eq!(app.current_page(), Page::Jobs);
        app.handle_key(key(KeyCode::Char('1')));
        assert_eq!(app.current_page(), Page::Cat(Category::System));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.focus, Focus::Content);
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.page_state().selected, 1);
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Sidebar);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn text_input_validates_before_confirm() {
        let (dir, mut app) = app_with("input", &[("/proc/sys/kernel/hostname", "old\n"), ("/etc/hosts", "")]);
        select(&mut app, 0, "sys.hostname");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Input { value, .. }) if value == "old"));
        // 原主机名不变：报错并保留输入框
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Input { error: Some(_), .. })));
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in "web-01".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        let Some(Modal::Confirm { plan, mode, .. }) = &app.modal else {
            panic!("expected confirm");
        };
        assert_eq!(*mode, ExecMode::Background);
        assert!(plan.commands().any(|c| c.args.contains(&"web-01".to_string())));
        // 演练模式执行
        app.handle_key(key(KeyCode::Enter));
        wait_jobs(&mut app);
        let job = app.job_for("sys.hostname").unwrap();
        assert_eq!(job.status, JobStatus::Succeeded);
        assert!(job.lines.iter().any(|l| l.contains("演练模式")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn danger_requires_y_and_choice_flow() {
        let (dir, mut app) = app_with(
            "danger",
            &[
                ("/etc/ssh/sshd_config", "PasswordAuthentication yes\n"),
                (
                    "/root/.ssh/authorized_keys",
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a\n",
                ),
            ],
        );
        select(&mut app, 0, "sys.ssh_password");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.modal, Some(Modal::Choice { selected: 0, .. })));
        app.handle_key(key(KeyCode::Enter));
        // 危险操作默认选中「取消」：直接按 Enter 只会关闭确认框
        assert!(matches!(&app.modal, Some(Modal::Confirm { plan, ok: false, .. }) if plan.risk == Risk::Danger));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert!(app.job_for("sys.ssh_password").is_none());
        // 方向键在「确认」与「取消」之间切换
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Left));
        assert!(matches!(app.modal, Some(Modal::Confirm { ok: true, .. })));
        app.handle_key(key(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::Confirm { ok: false, .. })));
        app.handle_key(key(KeyCode::Tab));
        assert!(matches!(app.modal, Some(Modal::Confirm { ok: true, .. })));
        app.handle_key(key(KeyCode::Char('n')));
        assert!(app.modal.is_none());
        assert!(app.job_for("sys.ssh_password").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_dialog_switches_buttons_with_arrows() {
        let (dir, mut app) = app_with("buttons", &[("/proc/sys/kernel/hostname", "old\n"), ("/etc/hosts", "")]);
        // 输入框：→ 切到「取消」后 Enter 关闭；输入字符会回到「确定」
        select(&mut app, 0, "sys.hostname");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::Input { ok: false, .. })));
        app.handle_key(key(KeyCode::Char('x')));
        assert!(matches!(app.modal, Some(Modal::Input { ok: true, .. })));
        app.handle_key(key(KeyCode::Tab));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        // 单选：↑↓ 选项，←→ 按钮
        select(&mut app, 0, "sys.swap");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Left));
        assert!(matches!(
            app.modal,
            Some(Modal::Choice {
                selected: 1,
                ok: false,
                ..
            })
        ));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        // 多选（工具）：取消按钮
        select(&mut app, 2, "tools.common");
        app.activate(ops::find("tools.common").unwrap());
        app.handle_key(key(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::Tools { ok: false, .. })));
        app.handle_key(key(KeyCode::Right));
        assert!(matches!(app.modal, Some(Modal::Tools { ok: true, .. })));
        app.handle_key(key(KeyCode::Left));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn blocked_plan_reports_reason() {
        let (dir, mut app) = app_with("blocked", &[]);
        app.ctx.container = Some("lxc".into());
        select(&mut app, 0, "sys.swap");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Enter));
        // 单选项无法执行：保留弹窗并提示原因
        assert!(matches!(app.modal, Some(Modal::Choice { .. })));
        assert!(app.status.as_ref().is_some_and(|(m, _)| m.contains("容器")));
        // 「手动输入…」进入输入框，错误显示在输入框内
        app.handle_key(key(KeyCode::Char('6')));
        for c in "1G".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Input { error: Some(e), .. }) if e.contains("容器")));
        // Esc 返回单选列表，并停在「手动输入…」
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Choice { selected: 5, .. })));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tools_checklist() {
        let (dir, mut app) = app_with("tools", &[]);
        select(&mut app, 2, "tools.common");
        app.activate(ops::find("tools.common").unwrap());
        // 什么都没选：提示错误
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Tools { error: Some(_), .. })));
        app.handle_key(key(KeyCode::Char('a')));
        let Some(Modal::Tools { marked, .. }) = &app.modal else {
            panic!()
        };
        let any_missing = CATALOG.iter().any(|t| !t.installed());
        assert_eq!(marked.iter().any(|m| *m), any_missing);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn foreground_scripts_and_privilege() {
        let (dir, mut app) = app_with("fg", &[]);
        // 测试脚本在右侧输出区运行
        select(&mut app, 1, "bench.ipquality");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            app.modal,
            Some(Modal::Confirm {
                mode: ExecMode::Background,
                ..
            })
        ));
        app.handle_key(key(KeyCode::Esc));
        // 生成密钥对也在模拟终端中执行：私钥不进入执行记录，任务结束后显示在本页模拟终端的最后
        select(&mut app, 0, "sys.ssh_key");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('2')));
        assert!(matches!(
            app.modal,
            Some(Modal::Confirm {
                mode: ExecMode::Background,
                ..
            })
        ));
        app.handle_key(key(KeyCode::Char('y')));
        assert!(app.take_foreground().is_none());
        wait_jobs(&mut app);
        assert!(app.job_for("sys.ssh_key").is_some());
        // 演练模式没有真正生成私钥：不显示，退出时也不提醒
        assert!(app.shown_key().is_none());
        assert_eq!(app.unsaved_keys(), 0);
        // 需要输入 sudo 密码时整个任务在前台（真实终端）执行：那里不打印私钥，
        // 回到界面后显示在本页模拟终端的最后
        let slot = crate::exec::secret_slot();
        let mut plan = ops::Plan::new(Risk::Change);
        plan.run(crate::exec::CommandSpec::new("true", ["x"]).root());
        plan.reveal = Some(Reveal {
            slot,
            lines: Vec::new(),
        });
        app.execute("sys.ssh_key", plan.clone(), ExecMode::Foreground);
        let fg = app.take_foreground().expect("foreground request");
        assert!(fg.reveal.is_some());
        // 没有生成私钥（例如前台执行失败）：不显示
        app.finish_foreground(&fg, JobStatus::Failed("退出码 1".into()), Vec::new());
        assert!(app.shown_key().is_none());
        // 前台输出经同一个格式化器：私钥被截下，日志里只有占位说明
        app.execute("sys.ssh_key", plan, ExecMode::Foreground);
        let fg = app.take_foreground().expect("foreground request");
        let mut fmt = crate::exec::OutputFormat::PrivateKey(slot).formatter();
        let mut log: Vec<String> = [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "QUJD",
            "-----END OPENSSH PRIVATE KEY-----",
        ]
        .into_iter()
        .flat_map(|l| fmt.line(l))
        .collect();
        log.extend(fmt.finish());
        assert!(!log.join("\n").contains("QUJD"), "{log:?}");
        app.finish_foreground(&fg, JobStatus::Succeeded, log);
        select(&mut app, 0, "sys.ssh_key");
        let shown = app.shown_key().expect("回到界面后显示");
        assert!(shown.key.contains("QUJD"));
        assert!(
            !app.job_for("sys.ssh_key")
                .unwrap()
                .lines
                .iter()
                .any(|l| l.contains("QUJD"))
        );
        app.keys.clear();
        // 没有提权方式时阻止需要 root 的操作（演练模式除外）
        app.jobs.privilege = Privilege::Unavailable;
        app.jobs.dry_run = false;
        select(&mut app, 0, "sys.update");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            app.modal,
            Some(Modal::Confirm {
                mode: ExecMode::Blocked,
                ..
            })
        ));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn theme_toggle_and_quit() {
        let (dir, mut app) = app_with("misc", &[]);
        let before = app.theme.mode;
        app.handle_key(key(KeyCode::Char('T')));
        assert_ne!(app.theme.mode, before);
        app.handle_key(key(KeyCode::Char('?')));
        assert!(matches!(app.modal, Some(Modal::Help)));
        app.handle_key(key(KeyCode::Char('x')));
        assert!(app.modal.is_none());
        // q 与主菜单的 Esc 都先确认；默认选中「退出」，Esc 取消
        app.handle_key(key(KeyCode::Char('q')));
        assert!(matches!(app.modal, Some(Modal::Quit { ok: true })));
        app.handle_key(key(KeyCode::Esc));
        assert!(app.modal.is_none() && !app.should_quit);
        app.focus = Focus::Content;
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Sidebar, "功能列表中 Esc 返回主菜单");
        assert!(app.modal.is_none());
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Quit { .. })));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.should_quit, "选中「返回」时 Enter 不退出");
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.should_quit);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }

    #[test]
    fn docker_panel_actions_confirm_and_return() {
        use crate::ops::docker::{Container, DockerState};
        let (_d, mut app) = app_with("dpanel", &[]);
        app.ctx.docker = Some(DockerState {
            containers: vec![
                Container {
                    name: "web".into(),
                    state: "running".into(),
                    status: "Up 1 hour".into(),
                    ..Default::default()
                },
                Container {
                    name: "db".into(),
                    state: "exited".into(),
                    status: "Exited (0) 1 hour ago".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        app.ctx.cmds.insert("docker".into());
        let d = app.ctx.docker.clone();
        let p = |cursor| DockerPanel { tab: 0, cursor };
        assert_eq!(
            docker_target(d.as_ref(), p(0), 's').unwrap(),
            Some(("docker.containers", "stop:web".into()))
        );
        assert_eq!(
            docker_target(d.as_ref(), p(1), 's').unwrap(),
            Some(("docker.containers", "start:db".into()))
        );
        assert!(docker_target(d.as_ref(), p(1), 'r').is_err());
        assert_eq!(docker_target(d.as_ref(), p(0), 'x').unwrap(), None);
        assert!(docker_target(None, p(0), 's').is_err());
        // 进入 Docker 页 → 下移 → s → 确认框（启动 db）→ 取消 → 仍在控制台，位置不变
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::Docker))
            .unwrap();
        app.switch_page(page);
        app.focus = Focus::Content;
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char('s')));
        let Some(Modal::Confirm { id, plan, .. }) = &app.modal else {
            panic!("expected confirm: {:?}", app.status);
        };
        assert_eq!(*id, "docker.containers");
        assert!(crate::ops::testutil::text(plan).contains("docker start db"));
        app.handle_key(key(KeyCode::Esc));
        app.tick();
        assert!(app.modal.is_none());
        assert_eq!(app.page_state().cursor, 1);
        assert_eq!(app.focus, Focus::Content);
        // ←→ 切换标签页；第一页按 ← 返回主菜单
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.page_state().tab, 1);
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.page_state().tab, 3);
        // 设置页 Enter 打开对应功能
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_some());
        app.modal = None;
        app.click(Some(Hit::Tab(0)));
        assert_eq!(app.page_state().tab, 0);
        app.handle_key(key(KeyCode::Left));
        assert_eq!(app.focus, Focus::Sidebar);
        // 未安装时 Enter 打开安装
        app.ctx.cmds.remove("docker");
        app.focus = Focus::Content;
        app.handle_key(key(KeyCode::Enter));
        assert!(
            matches!(
                &app.modal,
                Some(Modal::Choice {
                    id: "docker.install",
                    ..
                }) | Some(Modal::Confirm {
                    id: "docker.install",
                    ..
                })
            ),
            "{:?}",
            app.status
        );
    }

    #[test]
    fn hint_is_brief_and_any_key_closes_it() {
        let (_d, mut app) = app_with("hint", &[]);
        assert!(app.focus_item("sys.hostname"));
        app.handle_key(key(KeyCode::Char('x')));
        let (msg, until) = app.status.clone().expect("hint");
        assert_eq!(msg, "没有正在运行的任务");
        assert!(until <= Instant::now() + Duration::from_secs(2));
        // Esc 只关闭提示，焦点仍在功能列表
        app.handle_key(key(KeyCode::Esc));
        assert!(app.status.is_none());
        assert_eq!(app.focus, Focus::Content);
        // 其他按键关闭提示的同时照常生效
        app.handle_key(key(KeyCode::Char('x')));
        app.handle_key(key(KeyCode::Down));
        assert!(app.status.is_none());
        assert_eq!(app.page_state().selected, 1);
        // 到时自动消失
        app.notify_brief("x");
        app.status.as_mut().unwrap().1 = Instant::now();
        app.tick();
        assert!(app.status.is_none());
    }

    #[test]
    fn touch_tap_again_release_only_and_drag() {
        let (dir, mut app) = app_with("touch", &[]);
        app.register(Rect::new(0, 0, 10, 2), Hit::Page(4));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 1, 1));
        app.handle_mouse(mouse(MouseEventKind::Up(MouseButton::Left), 1, 1));
        assert_eq!(app.current_page(), Page::Cat(Category::Docker));
        // Docker 的其余功能在控制台的「设置」页
        app.page_state_mut().tab = 3;
        // 只发送抬起事件的客户端：抬起即点击
        let inst = app.items().iter().position(|i| i.id == "docker.install").unwrap();
        app.register(Rect::new(20, 5, 30, 1), Hit::Row(ListKind::Items, inst));
        app.handle_mouse(mouse(MouseEventKind::Up(MouseButton::Left), 25, 5));
        assert_eq!(app.page_state().selected, inst);
        assert!(app.modal.is_none());
        // 隔一段时间再点一次已选中的功能：打开
        app.last_click = None;
        app.handle_mouse(mouse(MouseEventKind::Up(MouseButton::Left), 25, 5));
        assert!(
            matches!(app.modal, Some(Modal::Choice { .. })),
            "{:?}",
            app.modal.is_some()
        );
        app.modal = None;
        // 拖动：手指上移两行 = 向下滚动两次
        for i in 0..4 {
            app.register(Rect::new(20, 5 + i, 30, 1), Hit::Row(ListKind::Items, i as usize));
        }
        app.select_row(0);
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 25, 8));
        app.modal = None;
        let before = app.page_state().selected;
        app.handle_mouse(mouse(MouseEventKind::Drag(MouseButton::Left), 25, 6));
        assert_eq!(app.page_state().selected, before + 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mouse_click_double_click_and_wheel() {
        let (dir, mut app) = app_with("mouse", &[]);
        app.register(Rect::new(0, 0, 10, 2), Hit::Page(4));
        app.register(Rect::new(20, 5, 30, 1), Hit::Row(ListKind::Items, 0));
        app.register(Rect::new(20, 6, 30, 1), Hit::Row(ListKind::Items, 1));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 1, 1));
        assert_eq!(app.current_page(), Page::Cat(Category::Docker));
        // Docker 的其余功能在控制台的「设置」页
        app.page_state_mut().tab = 3;
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 25, 6));
        assert_eq!(app.page_state().selected, 1);
        assert_eq!(app.focus, Focus::Content);
        app.handle_mouse(mouse(MouseEventKind::ScrollUp, 25, 6));
        assert_eq!(app.page_state().selected, 0);
        // 双击打开该功能（安装 Docker 为单选）
        let inst = app.items().iter().position(|i| i.id == "docker.install").unwrap();
        app.register(Rect::new(20, 5, 30, 1), Hit::Row(ListKind::Items, inst));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 25, 5));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 25, 5));
        assert!(matches!(app.modal, Some(Modal::Choice { .. })));
        // 点击单选项直接选择
        app.register(Rect::new(30, 10, 20, 1), Hit::Row(ListKind::Choice, 1));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 31, 10));
        assert!(matches!(app.modal, Some(Modal::Confirm { .. })));
        app.register(Rect::new(30, 12, 8, 1), Hit::Button(false));
        app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 31, 12));
        assert!(app.modal.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn oneclick_checklist() {
        let (dir, mut app) = app_with("oneclick", &[]);
        // 一键优化页中间直接是勾选列表：默认勾选安全的项目，SSH、zsh、Docker 不勾选
        app.handle_key(key(KeyCode::Char('7')));
        assert_eq!(app.current_page(), Page::Cat(Category::OneClick));
        assert!(app.inline_multi().is_some());
        let ids = app.inline_ids();
        assert!(
            ids.contains("update") && ids.contains("ntp") && ids.contains("fail2ban"),
            "{ids}"
        );
        for off in ops::oneclick::DEFAULT_OFF {
            assert!(!ids.split(',').any(|i| i == *off), "{off} 默认不勾选：{ids}");
        }
        app.handle_key(key(KeyCode::Right));
        // 取消第一项，预览随之更新
        app.handle_key(key(KeyCode::Char(' ')));
        assert!(!app.inline_marked[0] && app.inline_marked[1]);
        assert!(!app.inline_ids().split(',').any(|i| i == "update"));
        // a：全选 / 全不选；全不选时 Enter 提示原因
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.inline_marked.iter().all(|m| !*m));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert!(app.status.as_ref().is_some_and(|(m, _)| m.contains("至少勾选")));
        // 只勾选 TCP 调优（第 4 项），Enter 直接打开确认框
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(app.inline_ids(), "tcp");
        app.handle_key(key(KeyCode::Enter));
        let Some(Modal::Confirm { plan, .. }) = &app.modal else {
            panic!("expected confirm")
        };
        assert!(
            plan.steps
                .iter()
                .any(|s| matches!(s, Step::Say(t) if t.contains("TCP 调优")))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn paste_into_input() {
        let (dir, mut app) = app_with("paste", &[]);
        select(&mut app, 0, "sys.ssh_key");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_paste("ssh-ed25519 AAAA test\n");
        assert!(matches!(&app.modal, Some(Modal::Input { value, .. }) if value == "ssh-ed25519 AAAA test"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 容器管理：「停止容器」只列出运行中的容器，确认后生成 docker stop。
    #[test]
    fn docker_container_picker() {
        let (dir, mut app) = app_with("dockerpick", &[]);
        app.ctx.cmds.insert("docker".into());
        let containers = ops::docker::parse_ps(
            r#"{"ID":"a","Names":"web","Image":"nginx","State":"running","Status":"Up 2 hours","Ports":"","Labels":""}
{"ID":"b","Names":"db","Image":"postgres","State":"exited","Status":"Exited (0) 1 day ago","Ports":"","Labels":""}"#,
        );
        app.ctx.docker = Some(ops::docker::DockerState {
            containers,
            ..Default::default()
        });
        app.refresh_statuses();
        assert_eq!(app.statuses["docker.containers"].as_deref(), Some("运行 1 / 共 2"));
        // 界面中这些操作由 Docker 控制台发起；这里直接打开功能验证勾选列表
        app.activate(ops::find("docker.containers").unwrap());
        // 第 3 项「停止容器…」
        app.handle_key(key(KeyCode::Char('3')));
        let Some(Modal::Pick { items, option, .. }) = &app.modal else {
            panic!("expected picker");
        };
        assert_eq!(*option, "stop");
        assert_eq!(items.len(), 1);
        assert!(
            items[0].1.contains("web") && items[0].1.contains("运行 2 小时"),
            "{}",
            items[0].1
        );
        if std::env::var_os("YUJU_PRINT").is_some() {
            let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
            term.draw(|f| crate::ui::view::draw(f, &app)).unwrap();
            println!("{}", term.backend());
        }
        app.handle_key(key(KeyCode::Char(' ')));
        app.handle_key(key(KeyCode::Enter));
        let Some(Modal::Confirm { plan, .. }) = &app.modal else {
            panic!("expected confirm");
        };
        assert!(plan.commands().any(|c| c.args == ["stop", "web"]));
        // Esc 返回单选列表时停在「停止容器」
        app.modal = None;
        app.activate(ops::find("docker.containers").unwrap());
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Choice { selected: 1, .. })));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn key_removal_picker() {
        const A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a";
        const B: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDSLyXX5zxgCGl/Wem6uBiWPJqU6OGmHRYWO+QEz9RoY b";
        let keys = format!("# 备注行\n{A}\n{B}\n");
        let (dir, mut app) = app_with(
            "pick",
            &[
                ("/root/.ssh/authorized_keys", keys.as_str()),
                ("/etc/ssh/sshd_config", "PasswordAuthentication no\n"),
            ],
        );
        select(&mut app, 0, "sys.ssh_key");
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('3')));
        let Some(Modal::Pick { items, .. }) = &app.modal else {
            panic!("expected picker: {:?}", app.modal.is_some());
        };
        assert_eq!(items.len(), 2);
        assert!(items[1].1.starts_with("b  ED25519 SHA256:gCXl/mBs"), "{}", items[1].1);
        // 没勾选就确定：提示错误
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Pick { error: Some(_), .. })));
        // 两个都勾选：密码登录已关闭，不允许删光
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(&app.modal, Some(Modal::Pick { error: Some(e), .. }) if e.contains("无法登录")));
        // 只删第二个
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char(' ')));
        app.handle_key(key(KeyCode::Enter));
        let Some(Modal::Confirm { plan, .. }) = &app.modal else {
            panic!("expected confirm");
        };
        let written = plan
            .commands()
            .find_map(|c| c.stdin.clone())
            .expect("new authorized_keys");
        assert_eq!(written, format!("# 备注行\n{A}\n"));
        // Esc 从确认框关闭；从勾选列表 Esc 回到单选并停在「删除公钥…」
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.modal, Some(Modal::Choice { selected: 2, .. })));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn job_records_can_be_copied_and_saved() {
        let mut app = App::with_ctx(Config::default(), crate::ops::Ctx::fake("/nonexistent"), true);
        app.prime();
        app.switch_page(JOBS_PAGE);
        app.focus = Focus::Content;
        app.handle_key(key(KeyCode::Char('c')));
        assert!(app.clipboard.is_none(), "没有记录时不复制");
        let id = app
            .jobs
            .spawn_steps("测试任务", "sys.clean", vec![crate::exec::Step::Say("✘ 出错了".into())]);
        app.jobs.wait(id, Duration::from_secs(5));
        app.handle_key(key(KeyCode::Char('c')));
        let text = app.clipboard.take().expect("copied");
        assert!(text.starts_with("YujuToolBox "), "{text}");
        assert!(text.contains("任务：#1 测试任务") && text.contains("✘ 出错了") && text.contains("结果：成功"));
        let dir = std::env::temp_dir().join(format!("yuju-export-{}", std::process::id()));
        let path = crate::ui::export::save(dir.to_str().unwrap(), "a.log", &text).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn job_done_message_shows_result() {
        let mut app = App::with_ctx(Config::default(), crate::ops::Ctx::fake("/nonexistent"), true);
        let ok = app.jobs.spawn_steps(
            "SWAP",
            "sys.swap",
            vec![
                crate::exec::Step::Say("── 执行结果 ──".into()),
                crate::exec::Step::Say("✔ SWAP 已启用：/swapfile 2G".into()),
            ],
        );
        app.jobs.wait(ok, Duration::from_secs(5));
        app.on_job_done(ok);
        assert_eq!(app.status.as_ref().unwrap().0, "✔ SWAP：SWAP 已启用：/swapfile 2G");
    }

    #[test]
    fn reboot_prompt_after_job() {
        let mut app = App::with_ctx(Config::default(), crate::ops::Ctx::fake("/nonexistent"), true);
        let id = app.jobs.spawn_steps(
            "更新系统软件包",
            "sys.update",
            vec![crate::exec::Step::Say(format!(
                "{}内核已更新",
                ops::report::REBOOT_MARK
            ))],
        );
        app.jobs.wait(id, Duration::from_secs(5));
        app.on_job_done(id);
        // 默认选中「稍后手动重启」
        assert!(matches!(&app.modal, Some(Modal::Reboot { reason, ok: false }) if reason == "内核已更新"));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert!(app.status.as_ref().unwrap().0.contains("reboot"));
        // 选择立即重启（演练模式不会真正重启）
        app.on_job_done(id);
        app.handle_key(key(KeyCode::Left));
        assert!(matches!(app.modal, Some(Modal::Reboot { ok: true, .. })));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.modal.is_none());
        assert!(app.status.as_ref().unwrap().0.contains("演练模式"));
    }
}
