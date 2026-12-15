//! 命令执行层：命令描述、权限解析、后台任务与输出采集。
//!
//! 所有会改动系统的操作都表示为 [`Step`] 序列（外部命令、说明文字或 Rust 内部检查），
//! 在执行前可以完整展示给用户确认；后台与前台执行共用同一套步骤语义：
//! 命令失败即停止（可声明“允许失败”），失败时先执行该步声明的回滚命令。

use std::collections::VecDeque;
use std::fmt;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// 每个任务最多保留的输出行数。
pub const MAX_JOB_LINES: usize = 5000;

/// 一条待执行的外部命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// 是否需要 root 权限。
    pub root: bool,
    /// 写入子进程标准输入的内容（用于 `tee` 写配置文件）。
    pub stdin: Option<String>,
    /// 简短说明，确认框中代替完整命令显示。
    pub label: Option<String>,
    /// 失败后继续执行后续步骤。
    pub allow_fail: bool,
    /// 失败时依次执行的回滚命令（执行后整个任务仍然失败）。
    pub rollback: Vec<CommandSpec>,
    /// 展示时代替完整标准输入的内容（例如修改前后的差异）。
    pub preview: Option<Vec<String>>,
    /// 输出的显示方式：原样转发，或由 yuju 解析后转换为易读的中文结果。
    pub format: OutputFormat,
}

/// 命令输出的显示方式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutputFormat {
    /// 原样逐行转发。
    #[default]
    Raw,
    /// Ookla Speedtest（`--format=jsonl`）或 Python speedtest-cli（`--json`）的
    /// JSON 输出，转换为进度与结果表，见 [`crate::ops::bench::SpeedtestView`]。
    Speedtest,
    /// fio 的 `--output-format=json` 输出，转换为 IOPS / 速度 / 延迟表，
    /// 见 [`crate::ops::bench::FioView`]。
    Fio,
    /// 容器列表（`docker ps` 与 `docker stats` 的 JSON），转换为中文表格，
    /// 见 [`crate::ops::docker::ContainerTable`]。
    DockerList,
    /// 输出中的私钥（`-----BEGIN … PRIVATE KEY-----` 到 `-----END … PRIVATE KEY-----`）
    /// 不显示、不进入执行记录，按编号暂存在内存中，全部步骤结束后由 [`Reveal`] 取出显示一次
    /// （界面中显示在该功能页模拟终端的最后，命令行中打印在全部输出之后）；其余行原样转发。
    PrivateKey(u64),
}

/// 命令输出的转换器：逐行处理，输出结束后可以再补充内容（如汇总表）。
pub trait LineFormat: Send {
    fn line(&mut self, raw: &str) -> Vec<String>;
    fn finish(&mut self) -> Vec<String> {
        Vec::new()
    }
}

struct RawFormat;

impl LineFormat for RawFormat {
    fn line(&mut self, raw: &str) -> Vec<String> {
        vec![raw.to_string()]
    }
}

impl OutputFormat {
    /// 一个输出流的转换器（每次执行单独创建，可以保存进度等状态）。
    pub fn formatter(self) -> Box<dyn LineFormat> {
        match self {
            OutputFormat::Raw => Box::new(RawFormat),
            OutputFormat::Speedtest => Box::<crate::ops::bench::SpeedtestView>::default(),
            OutputFormat::Fio => Box::<crate::ops::bench::FioView>::default(),
            OutputFormat::DockerList => Box::<crate::ops::docker::ContainerTable>::default(),
            OutputFormat::PrivateKey(slot) => Box::new(KeyCapture { slot, key: None }),
        }
    }
}

// ─── 私钥暂存 ───────────────────────────────────────────────────

/// 截留私钥的转换器，见 [`OutputFormat::PrivateKey`]。
struct KeyCapture {
    slot: u64,
    /// 正在读取的私钥（已读到 BEGIN 行）。
    key: Option<Vec<String>>,
}

fn key_marker(line: &str, edge: &str) -> bool {
    line.starts_with(edge) && line.ends_with(" PRIVATE KEY-----")
}

impl LineFormat for KeyCapture {
    fn line(&mut self, raw: &str) -> Vec<String> {
        let t = plain(raw).trim().to_string();
        let Some(key) = self.key.as_mut() else {
            if key_marker(&t, "-----BEGIN ") {
                self.key = Some(vec![t]);
                return Vec::new();
            }
            return vec![raw.to_string()];
        };
        let end = key_marker(&t, "-----END ");
        key.push(t);
        if !end {
            return Vec::new();
        }
        let key = self.key.take().unwrap_or_default().join("\n");
        put_secret(self.slot, key);
        vec![
            crate::i18n::pick(
                "  （私钥不写入执行记录：全部步骤结束后显示在输出的最后，只显示一次）",
                "  (The private key is not saved in the job log: it is shown once, at the end of the output, after all steps)",
            )
            .to_string(),
        ]
    }

    fn finish(&mut self) -> Vec<String> {
        match self.key.take() {
            Some(_) => vec![
                crate::i18n::pick(
                    "! 私钥输出不完整，已丢弃",
                    "! The private key output was incomplete and was discarded",
                )
                .to_string(),
            ],
            None => Vec::new(),
        }
    }
}

/// 暂存的私钥：(编号, 内容)。只在内存中，取出即删除。
static SECRETS: Mutex<Vec<(u64, String)>> = Mutex::new(Vec::new());
static NEXT_SECRET: AtomicU64 = AtomicU64::new(1);

fn secrets() -> MutexGuard<'static, Vec<(u64, String)>> {
    SECRETS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 新的暂存编号（生成计划时分配，供 [`OutputFormat::PrivateKey`] 与 [`Reveal`] 使用）。
pub fn secret_slot() -> u64 {
    NEXT_SECRET.fetch_add(1, Ordering::Relaxed)
}

fn put_secret(slot: u64, text: String) {
    let mut s = secrets();
    s.retain(|(n, _)| *n != slot);
    s.push((slot, text));
}

/// 是否已暂存了该编号的私钥。
pub fn has_secret(slot: u64) -> bool {
    secrets().iter().any(|(n, _)| *n == slot)
}

/// 取出（并删除）暂存的私钥。
pub fn take_secret(slot: u64) -> Option<String> {
    let mut s = secrets();
    let i = s.iter().position(|(n, _)| *n == slot)?;
    Some(s.remove(i).1)
}

/// 执行结束后显示一次的私钥：界面中由 [`crate::ui::app::ShownKey`] 显示在模拟终端里，
/// 命令行中由 [`Reveal::show`] 打印在全部输出之后。私钥都放在最后，窗口较矮时也能直接看到；
/// 任务日志与执行记录中只有占位说明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reveal {
    /// 暂存编号，与生成私钥的命令的 [`OutputFormat::PrivateKey`] 相同。
    pub slot: u64,
    /// 显示在私钥上方的说明（保存为哪个文件、怎样登录）。
    pub lines: Vec<String>,
}

impl Reveal {
    /// 私钥是否已经生成、等待显示。
    pub fn ready(&self) -> bool {
        has_secret(self.slot)
    }

    /// 命令行：打印说明与私钥（私钥在最后），并从内存中删除；没有暂存的私钥时不输出。
    pub fn show(&self) -> bool {
        use crate::i18n::pick;
        use std::io::Write;
        let Some(key) = take_secret(self.slot) else {
            return false;
        };
        println!();
        println!(
            "\x1b[1;33m━━ {} ━━\x1b[0m",
            pick("保存私钥（只显示这一次）", "Save the private key (shown only once)")
        );
        for l in &self.lines {
            println!("{l}");
        }
        println!();
        println!(
            "\x1b[1;31m{}\x1b[0m",
            pick(
                "私钥：从 BEGIN 到 END 完整复制，保存到你自己的电脑",
                "Private key: copy everything from BEGIN to END and save it on your own computer",
            )
        );
        println!("{key}");
        let _ = std::io::stdout().flush();
        true
    }
}

impl CommandSpec {
    pub fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.to_string(),
            args: args.into_iter().map(Into::into).collect(),
            env: Vec::new(),
            root: false,
            stdin: None,
            label: None,
            allow_fail: false,
            rollback: Vec::new(),
            preview: None,
            format: OutputFormat::Raw,
        }
    }

    pub fn root(mut self) -> Self {
        self.root = true;
        self
    }

    /// 以 root 身份把 `content` 写入 `path`（覆盖），所在目录不存在时先创建。
    pub fn write_file(path: &str, content: impl Into<String>) -> Self {
        Self::shell(&write_script(path, ">"))
            .root()
            .input(content)
            .label(format!("写入 {path}"))
    }

    /// 以 root 身份把 `content` 追加到 `path`，所在目录不存在时先创建。
    pub fn append_file(path: &str, content: impl Into<String>) -> Self {
        Self::shell(&write_script(path, ">>"))
            .root()
            .input(content)
            .label(format!("追加到 {path}"))
    }

    /// 写入文件的命令所写的目标路径。
    pub fn written_path(&self) -> Option<&str> {
        let script = self.args.get(1).filter(|_| self.program == "sh")?;
        let target = script.rsplit_once(" > ").or_else(|| script.rsplit_once(" >> "))?.1;
        Some(target.trim_matches('\''))
    }

    /// 通过 `sh -c` 执行一小段固定脚本（用于管道、进程替换等）。
    pub fn shell(script: &str) -> Self {
        Self::new("sh", ["-c", script])
    }

    /// 修改已有文件：展示时只显示差异，摘要中给出增删行数。
    pub fn edit_file(path: &str, old: &str, new: impl Into<String>) -> Self {
        let new = new.into();
        let diff = line_diff(old, &new);
        let added = diff.iter().filter(|l| l.starts_with('+')).count();
        let removed = diff.iter().filter(|l| l.starts_with('-')).count();
        let mut spec = Self::write_file(path, new).label(format!("修改 {path}（+{added} −{removed}）"));
        spec.preview = Some(diff);
        spec
    }

    pub fn input(mut self, content: impl Into<String>) -> Self {
        self.stdin = Some(content.into());
        self
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// 设置输出的显示方式。
    pub fn format(mut self, format: OutputFormat) -> Self {
        self.format = format;
        self
    }

    pub fn allow_fail(mut self) -> Self {
        self.allow_fail = true;
        self
    }

    pub fn rollback(mut self, cmds: Vec<CommandSpec>) -> Self {
        self.rollback = cmds;
        self
    }

    /// 单行摘要：有说明时显示说明，否则显示命令。
    pub fn summary(&self, privilege: Privilege) -> String {
        self.label.clone().unwrap_or_else(|| self.display_with(privilege))
    }

    /// 完整展示：命令本身，若带标准输入则以 here-document 形式附上内容。
    pub fn describe(&self, privilege: Privilege) -> Vec<String> {
        let mut out = Vec::new();
        let cmd = self.display_with(privilege);
        match (&self.stdin, &self.preview) {
            (Some(_), Some(diff)) => {
                out.push(format!("{cmd}   # 变更如下（- 删除 / + 新增）"));
                out.extend(diff.iter().map(|l| format!("  {}", l.replace('\t', "    "))));
            }
            (Some(text), None) => {
                out.push(format!("{cmd} <<'EOF'"));
                out.extend(text.lines().map(|l| format!("  {}", l.replace('\t', "    "))));
                out.push("EOF".into());
            }
            (None, _) => out.push(cmd),
        }
        if self.allow_fail
            && let Some(last) = out.last_mut()
        {
            last.push_str("   # 失败也继续");
        }
        for r in &self.rollback {
            out.push(format!("  ↳ 失败时: {}", r.display_with(privilege)));
        }
        out
    }

    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.to_string(), value.to_string()));
        self
    }

    /// 按给定权限方式生成实际执行的 argv。
    pub fn argv(&self, privilege: Privilege) -> Vec<String> {
        let mut argv = Vec::new();
        let elevate = self.root && privilege.needs_sudo();
        if elevate {
            argv.push("sudo".to_string());
            if privilege == Privilege::SudoNoPassword {
                argv.push("-n".to_string());
            }
        }
        if !self.env.is_empty() {
            // sudo 默认清理环境变量，因此统一使用 env 传递。
            argv.push("env".to_string());
            argv.extend(self.env.iter().map(|(k, v)| format!("{k}={v}")));
        }
        argv.push(self.program.clone());
        argv.extend(self.args.iter().cloned());
        argv
    }

    /// 用户可读、可直接复制到 shell 的命令文本。
    pub fn display_with(&self, privilege: Privilege) -> String {
        self.argv(privilege)
            .iter()
            .map(|a| shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = if self.root { "# " } else { "$ " };
        write!(f, "{prefix}{}", self.display_with(Privilege::Root))
    }
}

/// 按行比较两段文本，输出带 1 行上下文的差异（`-` 删除、`+` 新增、`  ` 上下文、`…` 省略）。
pub fn line_diff(old: &str, new: &str) -> Vec<String> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // 最长公共子序列（配置文件通常只有几百行）
    let mut lcs = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            // 同一位置先列出删除，再列出新增
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    let changed: Vec<bool> = ops.iter().map(|(k, _)| *k != ' ').collect();
    let near = |idx: usize| {
        changed[idx.saturating_sub(1)..(idx + 2).min(changed.len())]
            .iter()
            .any(|c| *c)
    };
    let mut out = Vec::new();
    let mut skipped = false;
    for (idx, (kind, line)) in ops.iter().enumerate() {
        if near(idx) {
            if skipped && !out.is_empty() {
                out.push("…".to_string());
            }
            skipped = false;
            out.push(format!("{kind} {line}"));
        } else {
            skipped = true;
        }
    }
    out
}

/// 启动一条命令（argv 与可选的标准输入），返回退出码。
type ExecFn<'a> = &'a dyn Fn(&[String], Option<&str>, OutputFormat) -> std::io::Result<i32>;

/// Rust 内部实现的步骤，通过回调输出文本；可以捕获执行前记录的状态。
pub type NativeFn = Arc<dyn Fn(&dyn Fn(String)) -> anyhow::Result<()> + Send + Sync>;

/// 把函数或闭包包装成 [`NativeFn`]。
pub fn native(f: impl Fn(&dyn Fn(String)) -> anyhow::Result<()> + Send + Sync + 'static) -> NativeFn {
    Arc::new(f)
}

/// 「执行结果」小节的默认标题。
pub const RESULT_TITLE: &str = "执行结果";

/// 任务中的一步。
#[derive(Clone)]
pub enum Step {
    /// 执行外部命令。
    Run(CommandSpec),
    /// 输出一行说明（例如当前配置、提示）。
    Say(String),
    /// 执行内部检查。
    Native(String, NativeFn),
    /// 前面的命令都成功后汇总执行结果（读取系统当前状态）；出错不影响任务结果。
    /// 字符串为小节标题。
    Report(String, NativeFn),
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Run(c) => write!(f, "Run({c})"),
            Step::Say(s) => write!(f, "Say({s:?})"),
            Step::Native(t, _) => write!(f, "Native({t:?})"),
            Step::Report(t, _) => write!(f, "Report({t:?})"),
        }
    }
}

impl Step {
    pub fn needs_root(&self) -> bool {
        matches!(self, Step::Run(c) if c.root)
    }

    pub fn command(&self) -> Option<&CommandSpec> {
        match self {
            Step::Run(c) => Some(c),
            _ => None,
        }
    }
}

impl From<CommandSpec> for Step {
    fn from(c: CommandSpec) -> Self {
        Step::Run(c)
    }
}

/// `mkdir -p 目录 && cat > 文件`：目录已存在时 mkdir 不做任何事。
fn write_script(path: &str, op: &str) -> String {
    let dir = match path.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((d, _)) => d,
    };
    format!("mkdir -p {} && cat {op} {}", shell_quote(dir), shell_quote(path))
}

/// 对 shell 参数做最小必要的引用。
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let safe = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%^".contains(c));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// 当前进程获得 root 权限的方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    /// 已是 root。
    Root,
    /// sudo 可免密使用，可在后台执行。
    SudoNoPassword,
    /// sudo 需要密码，必须临时切回终端前台执行。
    SudoPassword,
    /// 没有任何提权方式。
    Unavailable,
}

impl Privilege {
    pub fn detect() -> Self {
        if nix::unistd::geteuid().is_root() {
            return Privilege::Root;
        }
        if which("sudo").is_none() {
            return Privilege::Unavailable;
        }
        let ok = Command::new("sudo")
            .args(["-n", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            Privilege::SudoNoPassword
        } else {
            Privilege::SudoPassword
        }
    }

    pub fn needs_sudo(self) -> bool {
        matches!(self, Privilege::SudoNoPassword | Privilege::SudoPassword)
    }

    pub fn label(self) -> &'static str {
        match self {
            Privilege::Root => "root",
            Privilege::SudoNoPassword => "sudo(免密)",
            Privilege::SudoPassword => "sudo(需密码)",
            Privilege::Unavailable => "普通用户",
        }
    }
}

/// 一组命令应当如何执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    /// 后台执行，输出进入任务日志。
    Background,
    /// 临时退出界面，在终端前台执行（交互式命令或需要输入 sudo 密码）。
    Foreground,
    /// 无法执行（需要 root 但没有提权方式）。
    Blocked,
}

pub fn plan_mode(steps: &[Step], privilege: Privilege, interactive: bool) -> ExecMode {
    let needs_root = steps.iter().any(Step::needs_root);
    if needs_root && privilege == Privilege::Unavailable {
        return ExecMode::Blocked;
    }
    if interactive || (needs_root && privilege == Privilege::SudoPassword) {
        ExecMode::Foreground
    } else {
        ExecMode::Background
    }
}

/// 在 PATH 中查找可执行文件。
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    which_in(name, &path)
}

pub fn which_in(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if name.contains('/') {
        return Some(PathBuf::from(name)).filter(|p| p.is_file());
    }
    std::env::split_paths(path).map(|dir| dir.join(name)).find(|p| {
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// 同步执行一条命令并收集输出（用于快速查询，如 `docker ps`）。
pub fn capture(spec: &CommandSpec, timeout: Duration) -> anyhow::Result<String> {
    capture_as(spec, Privilege::Root, timeout)
}

/// 同 [`capture`]，但按给定权限方式提权（只应在免密 sudo 或 root 下使用）。
pub fn capture_as(spec: &CommandSpec, privilege: Privilege, timeout: Duration) -> anyhow::Result<String> {
    let privilege = if privilege == Privilege::SudoPassword {
        Privilege::SudoNoPassword
    } else {
        privilege
    };
    let argv = spec.argv(privilege);
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("无法执行 {}: {e}", spec.program))?;
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let out_t = thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err_t = thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("{} 执行超时（{}s）", spec.program, timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let out = out_t.join().unwrap_or_default();
    let err = err_t.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        let msg = err.trim();
        let msg = if msg.is_empty() { out.trim() } else { msg };
        anyhow::bail!("{} 失败（{}）：{}", spec.program, status, msg)
    }
}

/// 去掉 ANSI 转义序列，并处理回车覆盖（进度条）。
pub fn clean_line(raw: &str) -> String {
    clean(raw, false)
}

/// 命令输出的一行：同 [`clean_line`]，但保留颜色等 SGR 序列（`ESC[…m`），
/// 由界面转换为对应颜色；导出与匹配文字时用 [`plain`] 去掉。
pub fn clean_output_line(raw: &str) -> String {
    let s = clean(raw, true);
    // 只剩颜色序列与空白时视为空行
    if plain(&s).trim().is_empty() { String::new() } else { s }
}

/// 去掉行内保留的 SGR 序列。
pub fn plain(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\u{1b}') {
        std::borrow::Cow::Owned(clean(s, false))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn clean(raw: &str, keep_sgr: bool) -> String {
    let segment = raw.rsplit('\r').find(|s| !s.is_empty()).unwrap_or("");
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    // CSI：直到 0x40..=0x7e 结束；颜色（参数只含数字与分号的 m）按需保留
                    let mut seq = String::new();
                    for n in chars.by_ref() {
                        if ('@'..='~').contains(&n) {
                            if keep_sgr && n == 'm' && seq.chars().all(|c| c.is_ascii_digit() || c == ';') {
                                out.push_str("\u{1b}[");
                                out.push_str(&seq);
                                out.push('m');
                            }
                            break;
                        }
                        seq.push(n);
                    }
                }
                Some(']') => {
                    chars.next();
                    // OSC：直到 BEL 或 ST
                    while let Some(n) = chars.next() {
                        if n == '\u{7}' {
                            break;
                        }
                        if n == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {
                    chars.next();
                }
            }
        } else if c == '\t' {
            out.push_str("    ");
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

// ─── 任务 ────────────────────────────────────────────────────────

pub type JobId = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Succeeded,
    Failed(String),
    Cancelled,
}

impl JobStatus {
    pub fn is_running(&self) -> bool {
        matches!(self, JobStatus::Running)
    }

    /// 所有步骤都已执行（成功，或只是结果检查未通过）。
    pub fn all_steps_ran(&self) -> bool {
        match self {
            JobStatus::Succeeded => true,
            JobStatus::Failed(e) => e.starts_with(CHECK_FAILED),
            _ => false,
        }
    }
    pub fn label(&self) -> String {
        match self {
            JobStatus::Running => "运行中".into(),
            JobStatus::Succeeded => "成功".into(),
            JobStatus::Failed(e) => format!("失败: {e}"),
            JobStatus::Cancelled => "已取消".into(),
        }
    }
}

/// 任务来源（功能项 id），便于各功能只显示自己的任务输出。
pub type Origin = &'static str;

#[derive(Debug)]
pub struct Job {
    pub id: JobId,
    pub title: String,
    pub origin: Origin,
    pub commands: Vec<String>,
    pub status: JobStatus,
    pub lines: VecDeque<String>,
    /// 超过 [`MAX_JOB_LINES`] 后丢弃的最早输出行数。
    pub dropped: usize,
    pub started: Instant,
    /// 开始执行的时间（用于导出记录）。
    pub started_at: std::time::SystemTime,
    pub finished: Option<Instant>,
    /// 最近一次输出的时间：运行中长时间没有输出时，界面提示「仍在执行」。
    pub last_output: Instant,
    /// 正在原地刷新的进度行（以 `\r` 覆盖、还没换行的内容，如 `⠙ 87%`），
    /// 只在运行时显示在输出末尾；有新的完整行或任务结束后清除。
    pub progress: Option<String>,
    cancel: Arc<CancelToken>,
}

impl Job {
    pub fn elapsed(&self) -> Duration {
        self.finished.unwrap_or_else(Instant::now) - self.started
    }

    fn push(&mut self, line: String) {
        if self.lines.len() >= MAX_JOB_LINES {
            self.lines.pop_front();
            self.dropped += 1;
        }
        self.lines.push_back(line);
        self.last_output = Instant::now();
        self.progress = None;
    }

    /// 运行中且已有 `after` 没有新输出时，返回正在执行的命令与安静的时长。
    pub fn quiet_for(&self, after: Duration) -> Option<(String, Duration)> {
        if !self.status.is_running() {
            return None;
        }
        let quiet = self.last_output.elapsed();
        if quiet < after {
            return None;
        }
        let cmd = self
            .lines
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix("$ "))
            .unwrap_or(&self.title)
            .to_string();
        Some((cmd, quiet))
    }
}

/// 取消令牌：记录标志位与当前子进程组。
#[derive(Debug, Default)]
pub struct CancelToken {
    cancelled: AtomicBool,
    pgid: AtomicI32,
}

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let pgid = self.pgid.load(Ordering::SeqCst);
        if pgid > 0 {
            use nix::sys::signal::{Signal, killpg};
            let _ = killpg(nix::unistd::Pid::from_raw(pgid), Signal::SIGTERM);
        }
    }
}

/// 后台线程向界面线程发送的事件。
#[derive(Debug)]
pub enum JobEvent {
    Line(JobId, String),
    /// 原地刷新的进度（见 [`Job::progress`]）。
    Progress(JobId, String),
    Done(JobId, JobStatus),
}

/// 内部任务写输出用的句柄。
#[derive(Clone)]
pub struct Sink {
    id: JobId,
    tx: Sender<JobEvent>,
    cancel: Arc<CancelToken>,
}

impl Sink {
    pub fn line(&self, s: impl Into<String>) {
        let _ = self.tx.send(JobEvent::Line(self.id, s.into()));
    }
    fn progress(&self, s: String) {
        let _ = self.tx.send(JobEvent::Progress(self.id, s));
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

/// 管理所有任务的生命周期。
pub struct JobManager {
    pub jobs: Vec<Job>,
    next_id: JobId,
    tx: Sender<JobEvent>,
    rx: Receiver<JobEvent>,
    pub dry_run: bool,
    pub privilege: Privilege,
}

impl JobManager {
    pub fn new(privilege: Privilege, dry_run: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            jobs: Vec::new(),
            next_id: 1,
            tx,
            rx,
            dry_run,
            privilege,
        }
    }

    fn register(&mut self, title: &str, origin: Origin, commands: Vec<String>) -> (JobId, Sink) {
        let id = self.next_id;
        self.next_id += 1;
        let cancel = Arc::new(CancelToken::default());
        self.jobs.push(Job {
            id,
            title: title.to_string(),
            origin,
            commands,
            status: JobStatus::Running,
            lines: VecDeque::new(),
            dropped: 0,
            started: Instant::now(),
            last_output: Instant::now(),
            started_at: std::time::SystemTime::now(),
            finished: None,
            progress: None,
            cancel: cancel.clone(),
        });
        let sink = Sink {
            id,
            tx: self.tx.clone(),
            cancel,
        };
        (id, sink)
    }

    /// 后台依次执行一组步骤。
    pub fn spawn_steps(&mut self, title: &str, origin: Origin, steps: Vec<Step>) -> JobId {
        let privilege = self.privilege;
        let shown = steps
            .iter()
            .filter_map(|s| s.command().map(|c| c.summary(privilege)))
            .collect();
        let (id, sink) = self.register(title, origin, shown);
        let dry_run = self.dry_run;
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_steps(
                    &steps,
                    privilege,
                    dry_run,
                    &|l| sink.line(l),
                    &|| sink.cancelled(),
                    &|argv, input, format| run_streaming(argv, input, format, &sink),
                )
            }));
            let status = result.unwrap_or_else(|_| JobStatus::Failed("内部错误".into()));
            let status = if sink.cancelled() { JobStatus::Cancelled } else { status };
            let _ = sink.tx.send(JobEvent::Done(id, status));
        });
        id
    }

    /// 记录一个已在前台完成的任务。`log` 为 yuju 自己输出的行；
    /// 子命令直接写到终端的内容没有被记录。
    pub fn record_foreground(
        &mut self,
        title: &str,
        origin: Origin,
        steps: &[Step],
        status: JobStatus,
        log: Vec<String>,
    ) -> JobId {
        let shown: Vec<String> = steps
            .iter()
            .filter_map(|s| s.command().map(|c| c.summary(self.privilege)))
            .collect();
        let (id, _sink) = self.register(title, origin, shown.clone());
        let job = self.get_mut(id).expect("just registered");
        job.push("（在终端前台执行：以下只记录了执行的命令与结果，命令自身的输出未被记录）".into());
        if log.is_empty() {
            for c in &shown {
                job.push(format!("$ {c}"));
            }
        }
        for l in log {
            job.push(l);
        }
        job.status = status;
        job.finished = Some(Instant::now());
        id
    }

    /// 处理后台事件，返回本轮结束的任务。
    pub fn poll(&mut self) -> Vec<JobId> {
        let mut done = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            done.extend(self.apply(ev));
        }
        done
    }

    fn apply(&mut self, ev: JobEvent) -> Option<JobId> {
        match ev {
            JobEvent::Line(id, line) => {
                if let Some(job) = self.get_mut(id) {
                    job.push(line);
                }
                None
            }
            JobEvent::Progress(id, p) => {
                if let Some(job) = self.get_mut(id) {
                    job.progress = (!p.trim().is_empty()).then_some(p);
                    job.last_output = Instant::now();
                }
                None
            }
            JobEvent::Done(id, status) => {
                let job = self.get_mut(id)?;
                job.progress = None;
                job.status = status;
                job.finished = Some(Instant::now());
                Some(id)
            }
        }
    }

    /// 阻塞等待某个任务结束（用于命令行模式与测试）。
    pub fn wait(&mut self, id: JobId, timeout: Duration) -> Option<&Job> {
        let deadline = Instant::now() + timeout;
        while self.get(id)?.status.is_running() {
            let left = deadline.checked_duration_since(Instant::now())?;
            match self.rx.recv_timeout(left.min(Duration::from_millis(50))) {
                Ok(ev) => {
                    self.apply(ev);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
        self.get(id)
    }

    pub fn cancel(&mut self, id: JobId) -> bool {
        match self.get(id) {
            Some(job) if job.status.is_running() => {
                job.cancel.cancel();
                true
            }
            _ => false,
        }
    }

    pub fn get(&self, id: JobId) -> Option<&Job> {
        self.jobs.iter().find(|j| j.id == id)
    }

    pub fn get_mut(&mut self, id: JobId) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|j| j.id == id)
    }

    pub fn running(&self) -> usize {
        self.jobs.iter().filter(|j| j.status.is_running()).count()
    }

    pub fn latest(&self, origin: Origin) -> Option<&Job> {
        self.jobs.iter().rev().find(|j| j.origin == origin)
    }

    /// 取消所有运行中的任务（退出时调用）。
    pub fn cancel_all(&mut self) {
        for job in &self.jobs {
            if job.status.is_running() {
                job.cancel.cancel();
            }
        }
    }
}

/// 结果检查未通过时任务失败原因的前缀（界面据此判断步骤其实都已执行完）。
pub const CHECK_FAILED: &str = "结果检查未通过";

thread_local! {
    /// 当前结果汇总（[`Step::Report`]）中检查未通过的说明，见 [`report_failed`]。
    static REPORT_FAILURES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// 结果汇总中发现修改没有生效时调用（由 `report::fail` 调用）：任务的步骤照常执行完，
/// 最终状态标记为失败，命令行的退出码也随之非零。
pub fn report_failed(reason: &str) {
    REPORT_FAILURES.with(|f| f.borrow_mut().push(reason.to_string()));
}

fn take_report_failures() -> Vec<String> {
    REPORT_FAILURES.with(|f| std::mem::take(&mut *f.borrow_mut()))
}

/// 依次执行步骤的公共逻辑；`exec` 负责真正启动进程（后台捕获输出或前台直连终端）。
fn run_steps(
    steps: &[Step],
    privilege: Privilege,
    dry_run: bool,
    out: &dyn Fn(String),
    cancelled: &dyn Fn() -> bool,
    exec: ExecFn,
) -> JobStatus {
    use crate::i18n::pick;
    let run_one = |spec: &CommandSpec| -> Result<(), String> {
        // 只有命令行本身加 $ 前缀，写入的文件内容 / 差异原样缩进显示
        for (i, line) in spec
            .describe(privilege)
            .into_iter()
            .filter(|l| !l.starts_with("  ↳"))
            .enumerate()
        {
            out(if i == 0 { format!("$ {line}") } else { line });
        }
        if dry_run {
            out(pick("[演练模式] 未实际执行", "[dry run] not executed").to_string());
            return Ok(());
        }
        if spec.root && privilege == Privilege::Unavailable {
            return Err("需要 root 权限".into());
        }
        match exec(&spec.argv(privilege), spec.stdin.as_deref(), spec.format) {
            Ok(0) => Ok(()),
            Ok(code) => Err(format!("退出码 {code}")),
            Err(e) => Err(format!("无法启动: {e}")),
        }
    };
    let total = steps.iter().filter(|s| matches!(s, Step::Run(_))).count();
    let mut n = 0;
    let mut check_failures: Vec<String> = Vec::new();
    for step in steps {
        if cancelled() {
            return JobStatus::Cancelled;
        }
        match step {
            Step::Say(text) => out(text.clone()),
            // 标题为空的内部步骤只在后台记录状态，不输出
            Step::Native(title, f) if title.is_empty() => {
                if !dry_run && let Err(e) = f(&|_| {}) {
                    out(pick(
                        format!("! 无法记录执行前的状态：{e:#}"),
                        format!("! Cannot record the state before running: {e:#}"),
                    ));
                }
            }
            Step::Native(title, f) => {
                out(format!("▶ {}", crate::i18n::tr_str(title)));
                if dry_run {
                    out(pick("[演练模式] 未实际执行", "[dry run] not executed").to_string());
                    continue;
                }
                if let Err(e) = f(out) {
                    out(pick(format!("错误: {e:#}"), format!("Error: {e:#}")));
                    out(pick(
                        format!("── ✘ 失败：{title}（{e}）"),
                        format!("── ✘ Failed: {} ({e})", crate::i18n::tr_str(title)),
                    ));
                    return JobStatus::Failed(e.to_string());
                }
            }
            Step::Report(title, f) => {
                out(String::new());
                out(format!("── {} ──", crate::i18n::tr_str(title)));
                if dry_run {
                    out(pick("[演练模式] 未实际执行，没有结果", "[dry run] not executed, no result").to_string());
                    continue;
                }
                take_report_failures();
                if let Err(e) = f(out) {
                    out(pick(
                        format!("! 无法读取执行结果：{e:#}"),
                        format!("! Cannot read the result: {e:#}"),
                    ));
                }
                check_failures.extend(take_report_failures());
            }
            Step::Run(spec) => {
                n += 1;
                if let Err(e) = run_one(spec) {
                    if cancelled() {
                        return JobStatus::Cancelled;
                    }
                    out(pick(format!("✘ 失败（{e}）"), format!("✘ Failed ({})", error_en(&e))));
                    if spec.allow_fail {
                        out(pick(
                            "  这一步允许失败，已忽略并继续",
                            "  This step may fail; ignored, continuing",
                        )
                        .into());
                        continue;
                    }
                    if !spec.rollback.is_empty() {
                        out(pick("↺ 正在回滚…", "↺ Rolling back…").into());
                        for r in &spec.rollback {
                            let _ = run_one(r);
                        }
                    }
                    out(String::new());
                    out(pick(
                        format!("── ✘ 第 {n}/{total} 步失败：{}", spec.summary(privilege)),
                        format!("── ✘ Step {n}/{total} failed: {}", spec.summary(privilege)),
                    ));
                    out(pick(format!("   原因：{e}"), format!("   Reason: {}", error_en(&e))));
                    if let Some(hint) = explain_failure(spec, &e) {
                        out(pick(format!("   说明：{hint}"), format!("   Note: {hint}")));
                    }
                    if !spec.rollback.is_empty() {
                        out(pick("   已回滚这一步的修改", "   This step's changes were rolled back").into());
                    }
                    if n > 1 {
                        out(pick(
                            format!("   前 {} 步已经执行，未自动撤销", n - 1),
                            format!("   The previous {} step(s) already ran and were not undone", n - 1),
                        ));
                    }
                    out(pick(
                        "   可在「执行记录」页按 c 复制或 s 保存完整日志",
                        "   On the Jobs page press c to copy or s to save the full log",
                    )
                    .into());
                    return JobStatus::Failed(e);
                }
            }
        }
    }
    if cancelled() {
        JobStatus::Cancelled
    } else if let Some(first) = check_failures.first() {
        // 步骤都执行完了，但结果汇总发现修改没有生效（如服务没有运行）
        let more = match check_failures.len() {
            1 => String::new(),
            k => format!("（共 {k} 项）"),
        };
        out(String::new());
        out(pick(
            format!("── ✘ 执行完成，但{CHECK_FAILED}：{first}{more}"),
            format!(
                "── ✘ Finished, but the result check failed: {first}{}",
                match check_failures.len() {
                    1 => String::new(),
                    k => format!(" ({k} items)"),
                }
            ),
        ));
        JobStatus::Failed(format!("{CHECK_FAILED}：{first}{more}"))
    } else {
        JobStatus::Succeeded
    }
}

/// 失败原因的英文写法（原因本身保持中文，供 [`explain_failure`] 解析）。
fn error_en(e: &str) -> String {
    if let Some(code) = e.strip_prefix("退出码 ") {
        format!("exit code {code}")
    } else if let Some(rest) = e.strip_prefix("无法启动: ") {
        format!("cannot start: {rest}")
    } else if e == "需要 root 权限" {
        "root privileges required".into()
    } else {
        e.to_string()
    }
}

/// 常见失败原因的说明（按命令与退出码）。
pub fn explain_failure(spec: &CommandSpec, err: &str) -> Option<String> {
    let code: Option<i32> = err.strip_prefix("退出码 ").and_then(|c| c.trim().parse().ok());
    let prog = spec.program.rsplit('/').next().unwrap_or(&spec.program);
    // 外部（第三方）脚本：下载失败、内容无效或脚本自身出错
    if code.is_some_and(|c| c != 130 && c != 143) && spec.args.iter().any(|a| a.contains("下载外部脚本")) {
        return Some(
            "这是外部（第三方）脚本的问题：地址失效、无法访问或脚本自身出错，工具箱的其他功能不受影响，可稍后重试"
                .into(),
        );
    }
    // 外部（第三方）程序：Speedtest 下载失败或测速出错
    let speedtest = spec
        .args
        .iter()
        .any(|a| a.contains("speedtest.net") || a.contains("--accept-license"));
    if code.is_some_and(|c| c != 130 && c != 143) && speedtest {
        return Some(
            "这是外部程序（Ookla Speedtest）的问题：下载地址无法访问、测速节点断开或程序自身出错，工具箱的其他功能不受影响，可稍后重试"
                .into(),
        );
    }
    let text = match (prog, code) {
        (_, None) if err.starts_with("无法启动") => "命令不存在或无法执行，请确认相关软件已安装",
        (_, None) if err.contains("root") => "需要 root 权限：请用 root 用户运行 yuju，或确保 sudo 可用",
        ("apt-get" | "apt", Some(100)) => {
            "apt 出错：常见原因是软件源无法访问、另一个 apt/dpkg 进程正在运行（可稍后重试），或 dpkg 中断需要运行 dpkg --configure -a"
        }
        ("dnf" | "yum", Some(1)) => "软件包管理器出错：常见原因是软件源无法访问或软件包不存在",
        ("fail2ban-client", Some(255)) => {
            "fail2ban 服务没有运行（无法连接到 fail2ban.sock）：服务启动失败或尚未就绪，查看上面的服务日志"
        }
        ("systemctl", Some(1 | 5)) => {
            "服务启动失败或不存在，可运行 systemctl status <服务名> 与 journalctl -xeu <服务名> 查看原因"
        }
        ("sshd", Some(255)) => "sshd 配置检查未通过，修改未生效",
        ("curl", Some(6 | 7 | 28 | 35 | 56)) => "网络连接失败或超时：请检查网络、DNS，或目标站点是否可访问",
        ("curl", Some(22)) => "下载地址返回错误（HTTP 4xx/5xx）",
        (_, Some(126)) => "没有执行权限",
        (_, Some(127)) => "找不到命令，请确认相关软件已安装",
        (_, Some(130 | 143)) => "被中断或取消",
        (_, Some(137)) => "进程被强制结束（可能是内存不足被 OOM 终止）",
        ("sh" | "bash", Some(_)) => return None,
        _ => return None,
    };
    Some(text.to_string())
}

/// 后台任务的进程放进新的会话（setsid）：脱离控制终端，第三方脚本读取 /dev/tty
/// 时直接失败并使用默认答案，不会抢走界面的键盘输入；同时成为新进程组的组长，
/// 取消时可以结束整组进程。
trait SpawnDetached {
    fn spawn_detached(&mut self) -> std::io::Result<std::process::Child>;
}

impl SpawnDetached for Command {
    fn spawn_detached(&mut self) -> std::io::Result<std::process::Child> {
        // SAFETY: pre_exec 中只调用异步信号安全的 setsid(2)。
        unsafe {
            self.pre_exec(|| {
                nix::unistd::setsid().map_err(std::io::Error::from)?;
                Ok(())
            });
        }
        self.spawn()
    }
}

/// 启动进程并逐行转发 stdout/stderr，返回退出码。
///
/// 标准输出与标准错误写入同一个管道（与终端中一样按写入顺序交错）：许多脚本把
/// 进度动画写到标准错误、结果写到标准输出，分开读取时顺序会错乱。
fn run_streaming(argv: &[String], input: Option<&str>, format: OutputFormat, sink: &Sink) -> std::io::Result<i32> {
    let (reader, writer) = std::io::pipe()?;
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn_detached()?;
    // 上面的 Command 已释放，父进程不再持有写端：子进程退出后读取会结束
    sink.cancel.pgid.store(child.id() as i32, Ordering::SeqCst);
    write_stdin(&mut child, input);
    let reader_sink = sink.clone();
    let reader_t = thread::spawn(move || {
        let mut fmt = format.formatter();
        read_output(
            Box::new(reader),
            |l| {
                for line in fmt.line(&l) {
                    reader_sink.line(line);
                }
            },
            |p| reader_sink.progress(p),
        );
        for line in fmt.finish() {
            reader_sink.line(line);
        }
    });
    let status = child.wait()?;
    sink.cancel.pgid.store(0, Ordering::SeqCst);
    // 子进程留在后台的进程可能仍持有管道：最多再等 2 秒读取剩余输出
    let deadline = Instant::now() + Duration::from_secs(2);
    while !reader_t.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    if reader_t.is_finished() {
        let _ = reader_t.join();
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

/// 在独立线程写入标准输入，避免与输出管道互相阻塞。
fn write_stdin(child: &mut std::process::Child, input: Option<&str>) {
    if let (Some(mut stdin), Some(text)) = (child.stdin.take(), input) {
        let text = text.to_string();
        thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(text.as_bytes());
        });
    }
}

/// 逐行读取输出（已去掉控制序列），交给 `f` 处理。
fn read_lines(stream: Box<dyn Read + Send>, f: impl FnMut(String)) {
    read_output(stream, f, |_| {});
}

/// 读取输出：完整的行交给 `line`；以 `\r` 原地刷新、尚未换行的内容（进度条、
/// 转圈动画）交给 `progress`（最多每 100ms 一次）。
///
/// 结束时没有换行、并且最后以 `\r` 结尾的内容是已经被"擦掉"的进度，不再输出，
/// 避免任务完成后末尾残留一行过时的进度（如 `正在连接… 87%`）。
fn read_output(mut stream: Box<dyn Read + Send>, mut line: impl FnMut(String), mut progress: impl FnMut(String)) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut last_progress = Instant::now() - Duration::from_secs(1);
    let mut shown = String::new();
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &chunk[..n] {
            if b == b'\n' {
                let raw = String::from_utf8_lossy(&pending);
                line(clean_output_line(raw.trim_end_matches('\r')));
                pending.clear();
                shown.clear();
            } else {
                pending.push(b);
            }
        }
        // 还没换行但已有 \r 刷新：把当前可见的一段作为进度显示
        if pending.contains(&b'\r') && last_progress.elapsed() >= Duration::from_millis(100) {
            let p = clean_output_line(&String::from_utf8_lossy(&pending));
            if p != shown {
                last_progress = Instant::now();
                shown.clone_from(&p);
                progress(p);
            }
        }
        // 防止长时间不换行的进度占用过多内存：只保留最后一段
        if pending.len() > 64 * 1024
            && let Some(i) = pending.iter().rposition(|b| *b == b'\r')
        {
            pending.drain(..i);
        }
    }
    if !pending.is_empty() && !pending.ends_with(b"\r") {
        let raw = String::from_utf8_lossy(&pending);
        let l = clean_output_line(&raw);
        if !l.is_empty() {
            line(l);
        }
    }
    progress(String::new());
}

/// 在终端前台执行命令（调用方负责暂停/恢复界面）。
///
/// 执行期间 yuju 自身忽略 SIGINT/SIGQUIT，这样用户按 Ctrl-C 只会结束子命令
/// （例如 `docker logs -f`），然后回到界面。
pub fn run_foreground(steps: &[Step], privilege: Privilege, dry_run: bool) -> JobStatus {
    run_foreground_logged(steps, privilege, dry_run).0
}

/// 同 [`run_foreground`]，并返回 yuju 自己输出的行（命令、结果汇总、失败说明），
/// 用于执行记录；子命令直接写到终端的内容（例如私钥）不会被记录。
pub fn run_foreground_logged(steps: &[Step], privilege: Privilege, dry_run: bool) -> (JobStatus, Vec<String>) {
    use nix::sys::signal::{SigHandler, Signal, signal};
    // SAFETY: 只切换为 SIG_IGN / 恢复原处理函数，不涉及自定义信号处理代码。
    let old_int = unsafe { signal(Signal::SIGINT, SigHandler::SigIgn) }.ok();
    let old_quit = unsafe { signal(Signal::SIGQUIT, SigHandler::SigIgn) }.ok();
    let log = std::cell::RefCell::new(Vec::new());
    let out = |l: String| {
        if l.starts_with("$ ") {
            println!("\x1b[1;36m{l}\x1b[0m");
        } else if l.starts_with("── ") {
            println!("\x1b[1;33m{l}\x1b[0m");
        } else if l.starts_with('✔') {
            println!("\x1b[32m{l}\x1b[0m");
        } else if l.starts_with('✘') {
            println!("\x1b[31m{l}\x1b[0m");
        } else if l.starts_with("! ") {
            println!("\x1b[33m{l}\x1b[0m");
        } else {
            println!("{l}");
        }
        log.borrow_mut().push(l);
    };
    let exec = |argv: &[String], input: Option<&str>, format: OutputFormat| -> std::io::Result<i32> {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        // 需要转换的输出经同一个管道读取（标准输出与标准错误按顺序合并），
        // 转换后照常显示并记录
        let piped = format != OutputFormat::Raw;
        let mut reader = None;
        if piped {
            let (r, w) = std::io::pipe()?;
            cmd.stdout(w.try_clone()?).stderr(w);
            reader = Some(r);
        }
        // SAFETY: pre_exec 中只调用异步信号安全的 signal(2)，恢复子进程默认信号处理。
        unsafe {
            cmd.pre_exec(|| {
                let _ = signal(Signal::SIGINT, SigHandler::SigDfl);
                let _ = signal(Signal::SIGQUIT, SigHandler::SigDfl);
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        // 释放 Command 中的管道写端，子进程退出后读取才会结束
        drop(cmd);
        write_stdin(&mut child, input);
        if let Some(r) = reader {
            let (tx, rx) = mpsc::channel();
            let t = thread::spawn(move || {
                let mut fmt = format.formatter();
                read_lines(Box::new(r), |l| {
                    for line in fmt.line(&l) {
                        let _ = tx.send(line);
                    }
                });
                for line in fmt.finish() {
                    let _ = tx.send(line);
                }
            });
            for line in rx {
                out(line);
            }
            let _ = t.join();
        }
        let s = child.wait()?;
        use std::os::unix::process::ExitStatusExt;
        // 用户 Ctrl-C 结束交互式脚本属于正常退出
        if s.signal() == Some(Signal::SIGINT as i32) || s.code() == Some(130) {
            return Ok(0);
        }
        Ok(s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)))
    };
    let result = run_steps(steps, privilege, dry_run, &out, &|| false, &exec);
    let log = log.take();
    // SAFETY: 恢复进入函数前的处理函数。
    unsafe {
        if let Some(h) = old_int {
            let _ = signal(Signal::SIGINT, h);
        }
        if let Some(h) = old_quit {
            let _ = signal(Signal::SIGQUIT, h);
        }
    }
    (result, log)
}

/// 读取文本文件，失败返回空串（/proc 下文件常因权限或内核差异缺失）。
pub fn read_or_empty(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_rules() {
        assert_eq!(shell_quote("apt-get"), "apt-get");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("{{.ID}}"), "'{{.ID}}'");
    }

    #[test]
    fn argv_with_privileges() {
        let spec = CommandSpec::new("apt-get", ["install", "-y", "curl"])
            .env("DEBIAN_FRONTEND", "noninteractive")
            .root();
        assert_eq!(
            spec.argv(Privilege::Root),
            [
                "env",
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "install",
                "-y",
                "curl"
            ]
        );
        assert_eq!(spec.argv(Privilege::SudoNoPassword)[..3], ["sudo", "-n", "env"]);
        assert_eq!(spec.argv(Privilege::SudoPassword)[..2], ["sudo", "env"]);
        let plain = CommandSpec::new("ping", ["-c", "1", "x"]);
        assert_eq!(plain.argv(Privilege::SudoPassword)[0], "ping");
    }

    #[test]
    fn exec_mode_planning() {
        let root = vec![Step::Run(CommandSpec::new("x", Vec::<String>::new()).root())];
        let user = vec![
            Step::Run(CommandSpec::new("x", Vec::<String>::new())),
            Step::Say("hi".into()),
        ];
        assert_eq!(plan_mode(&root, Privilege::Root, false), ExecMode::Background);
        assert_eq!(plan_mode(&root, Privilege::SudoNoPassword, false), ExecMode::Background);
        assert_eq!(plan_mode(&root, Privilege::SudoPassword, false), ExecMode::Foreground);
        assert_eq!(plan_mode(&root, Privilege::Unavailable, false), ExecMode::Blocked);
        assert_eq!(plan_mode(&user, Privilege::Unavailable, false), ExecMode::Background);
        assert_eq!(plan_mode(&user, Privilege::Unavailable, true), ExecMode::Foreground);
    }

    #[test]
    fn diff_shows_changes_with_context() {
        let old = "a\nb\nc\nd\ne\nf\n";
        let new = "a\nb\nC\nd\ne\nf\ng\n";
        assert_eq!(line_diff(old, new), ["  b", "- c", "+ C", "  d", "…", "  f", "+ g"]);
        assert!(line_diff("x\n", "x\n").is_empty());
        let spec = CommandSpec::edit_file("/etc/x", old, new);
        assert_eq!(spec.summary(Privilege::Root), "修改 /etc/x（+2 −1）");
        let d = spec.describe(Privilege::Root);
        assert!(d[0].contains("变更如下") && d.iter().any(|l| l == "  + C"));
    }

    #[test]
    fn describe_shows_heredoc_and_rollback() {
        let spec = CommandSpec::write_file("/etc/x.conf", "a = 1\nb = 2\n")
            .rollback(vec![CommandSpec::new("rm", ["-f", "/etc/x.conf"]).root()]);
        let d = spec.describe(Privilege::Root);
        assert_eq!(d[0], "sh -c 'mkdir -p /etc && cat > /etc/x.conf' <<'EOF'");
        assert_eq!(spec.written_path(), Some("/etc/x.conf"));
        assert_eq!(d[1], "  a = 1");
        assert_eq!(d[3], "EOF");
        assert!(d[4].contains("失败时: rm -f /etc/x.conf"));
        assert_eq!(spec.summary(Privilege::Root), "写入 /etc/x.conf");
        assert!(CommandSpec::new("x", ["y"]).allow_fail().describe(Privilege::Root)[0].contains("失败也继续"));
    }

    #[test]
    fn clean_line_strips_ansi_and_progress() {
        assert_eq!(clean_line("\x1b[1;32mOK\x1b[0m done"), "OK done");
        assert_eq!(clean_line("10%\r50%\r100%"), "100%");
        assert_eq!(clean_line("\x1b]0;title\x07text"), "text");
        assert_eq!(clean_line("a\tb"), "a    b");
    }

    #[test]
    fn background_jobs_have_no_terminal_and_keep_colors() {
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps(
            "t",
            "t",
            vec![sh(r#"printf '\033[31mred\033[0m ok\n'; if (exec </dev/tty) 2>/dev/null; then echo hastty; else echo notty; fi; read a; echo "got:$a""#)
                .map_run(|c| c.input("y\n"))],
        );
        let job = jm.wait(id, Duration::from_secs(10)).expect("finished");
        let text: Vec<&str> = job.lines.iter().map(String::as_str).collect();
        assert!(text.contains(&"\u{1b}[31mred\u{1b}[0m ok"), "{text:?}");
        assert_eq!(plain(text[text.len() - 3]), "red ok");
        assert!(text.contains(&"notty"), "{text:?}");
        assert!(text.contains(&"got:y"), "{text:?}");
    }

    #[test]
    fn which_finds_sh() {
        assert!(which("sh").is_some());
        assert!(which("definitely-not-a-real-binary-yuju").is_none());
    }

    fn sh(script: &str) -> Step {
        Step::Run(CommandSpec::shell(script))
    }

    trait MapRun {
        fn map_run(self, f: impl FnOnce(CommandSpec) -> CommandSpec) -> Step;
    }

    impl MapRun for Step {
        fn map_run(self, f: impl FnOnce(CommandSpec) -> CommandSpec) -> Step {
            match self {
                Step::Run(c) => Step::Run(f(c)),
                other => other,
            }
        }
    }

    #[test]
    fn job_streams_output_and_reports_failure() {
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps(
            "test",
            "t",
            vec![
                Step::Say("说明".into()),
                sh("echo hello; echo oops >&2"),
                sh("exit 3"),
                sh("echo never"),
            ],
        );
        let job = jm.wait(id, Duration::from_secs(10)).expect("job finished");
        assert_eq!(job.status, JobStatus::Failed("退出码 3".into()));
        let text: Vec<&str> = job.lines.iter().map(String::as_str).collect();
        assert!(text.contains(&"说明"));
        assert!(text.contains(&"hello"));
        assert!(text.contains(&"oops"));
        assert!(!text.contains(&"never"));
    }

    #[test]
    fn failure_summary_and_reports() {
        let report = || {
            Step::Report(
                RESULT_TITLE.into(),
                native(|out| {
                    out("✔ 已完成".into());
                    Ok(())
                }),
            )
        };
        let mut jm = JobManager::new(Privilege::Root, false);
        // 成功：执行结果汇总在最后输出
        let id = jm.spawn_steps("ok", "t", vec![sh("echo hi"), report()]);
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert_eq!(job.status, JobStatus::Succeeded);
        let lines: Vec<&String> = job.lines.iter().collect();
        assert!(lines.iter().any(|l| *l == "── 执行结果 ──"));
        assert_eq!(lines.last().unwrap().as_str(), "✔ 已完成");
        // 失败：说明哪一步、原因与常见解释，不输出结果汇总
        let id = jm.spawn_steps(
            "bad",
            "t",
            vec![
                sh("true"),
                Step::Run(CommandSpec::new("yuju-no-such-cmd", ["x"])),
                report(),
            ],
        );
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert!(matches!(job.status, JobStatus::Failed(_)));
        let text: Vec<&str> = job.lines.iter().map(String::as_str).collect();
        assert!(
            text.iter()
                .any(|l| l.starts_with("── ✘ 第 2/2 步失败：yuju-no-such-cmd x")),
            "{text:?}"
        );
        assert!(text.iter().any(|l| l.contains("说明：命令不存在")), "{text:?}");
        assert!(text.iter().any(|l| l.contains("前 1 步已经执行")));
        assert!(!text.contains(&"✔ 已完成"));
        // 演练模式不读取结果
        let mut dry = JobManager::new(Privilege::Root, true);
        let id = dry.spawn_steps("dry", "t", vec![sh("echo hi"), report()]);
        let job = dry.wait(id, Duration::from_secs(5)).unwrap();
        assert!(!job.lines.iter().any(|l| l == "✔ 已完成"));
    }

    #[test]
    fn write_file_creates_parent_dir() {
        let dir = std::env::temp_dir().join(format!("yuju-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("conf.d/99-yuju.conf");
        let path = path.to_str().unwrap();
        let mut jm = JobManager::new(Privilege::Root, false);
        let mut spec = CommandSpec::write_file(path, "[Journal]\nSystemMaxUse=500M\n");
        spec.root = false;
        let mut append = CommandSpec::append_file(path, "MaxRetentionSec=30day\n");
        append.root = false;
        let id = jm.spawn_steps("w", "t", vec![Step::Run(spec), Step::Run(append)]);
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert_eq!(job.status, JobStatus::Succeeded, "{:?}", job.lines);
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "[Journal]\nSystemMaxUse=500M\nMaxRetentionSec=30day\n"
        );
        // 只有命令行带 $ 前缀，文件内容不带；写入时不再回显内容
        assert!(job.lines.iter().any(|l| l == "  SystemMaxUse=500M"));
        assert!(!job.lines.iter().any(|l| l.starts_with("$   ")));
        assert_eq!(job.lines.iter().filter(|l| l.contains("SystemMaxUse=500M")).count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 进度动画写到标准错误（\r 刷新、不换行），结果写到标准输出：
    /// 输出按写入顺序排列，结束后不残留过时的进度行。
    #[test]
    fn spinner_on_stderr_does_not_linger() {
        let script = r#"printf 'report line 1\n'
for p in 10 50 87; do printf '\r检测中 %s%%' $p >&2; sleep 0.15; done
printf '\r          \r' >&2
printf 'report line 2\n'
printf '\r[ip]# 正在连接 Sina ⠙ 87%% \r' >&2"#;
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps("t", "test", vec![Step::Run(CommandSpec::new("sh", ["-c", script]))]);
        // 运行中能看到进度
        let mut saw_progress = false;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            jm.poll();
            let job = jm.get(id).unwrap();
            if job.progress.as_deref().is_some_and(|p| p.contains("检测中")) {
                saw_progress = true;
            }
            if !job.status.is_running() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert_eq!(job.status, JobStatus::Succeeded);
        assert!(saw_progress, "{:?}", job.lines);
        assert!(job.progress.is_none());
        let out: Vec<&str> = job.lines.iter().skip(1).map(String::as_str).collect();
        assert_eq!(out, ["report line 1", "report line 2"], "{:?}", job.lines);
    }

    /// 命令行（前台）模式下转换输出：标准输出与标准错误合并后只汇总一次。
    #[test]
    fn foreground_formatted_output_once() {
        let spec = CommandSpec::shell("echo '--- stats ---'; echo warn >&2").format(OutputFormat::DockerList);
        let (status, log) = run_foreground_logged(&[Step::Run(spec)], Privilege::Unavailable, false);
        assert_eq!(status, JobStatus::Succeeded);
        assert_eq!(log.iter().filter(|l| l.starts_with("── 容器")).count(), 1, "{log:?}");
        assert!(log.iter().any(|l| l == "warn"), "{log:?}");
    }

    /// 前台执行时私钥同样被截留：不打印、不进入执行记录，暂存后由 Reveal 显示一次。
    #[test]
    fn private_key_is_held_back() {
        let slot = secret_slot();
        let spec = CommandSpec::shell(
            "echo fp; printf '%s\\n' '-----BEGIN OPENSSH PRIVATE KEY-----' AAAA '-----END OPENSSH PRIVATE KEY-----'",
        )
        .format(OutputFormat::PrivateKey(slot))
        .label("keygen");
        let (status, log) = run_foreground_logged(&[Step::Run(spec)], Privilege::Unavailable, false);
        assert_eq!(status, JobStatus::Succeeded);
        let output: Vec<_> = log.iter().filter(|l| !l.starts_with("$ ")).collect();
        assert!(output.iter().any(|l| *l == "fp"), "{log:?}");
        assert!(
            !output.iter().any(|l| l.contains("PRIVATE KEY") || l.contains("AAAA")),
            "{log:?}"
        );
        let reveal = Reveal { slot, lines: vec![] };
        assert!(reveal.ready());
        assert_eq!(
            take_secret(slot).as_deref(),
            Some("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----")
        );
        assert!(!reveal.ready() && !reveal.show(), "只显示一次");
        // 输出不完整（没有 END 行）：丢弃并提示，不暂存
        let mut f = OutputFormat::PrivateKey(slot).formatter();
        assert_eq!(f.line("a"), vec!["a".to_string()]);
        assert!(f.line("-----BEGIN RSA PRIVATE KEY-----").is_empty());
        assert!(f.line("MIIE").is_empty());
        assert!(f.finish()[0].contains("不完整"));
        assert!(!has_secret(slot));
    }

    #[test]
    fn failure_explanations() {
        let apt = CommandSpec::new("apt-get", ["install", "-y", "x"]);
        assert!(explain_failure(&apt, "退出码 100").unwrap().contains("dpkg"));
        let f2b = CommandSpec::new("fail2ban-client", ["status"]);
        assert!(explain_failure(&f2b, "退出码 255").unwrap().contains("没有运行"));
        assert!(explain_failure(&apt, "退出码 137").unwrap().contains("OOM"));
        assert!(explain_failure(&CommandSpec::shell("exit 3"), "退出码 3").is_none());
    }

    #[test]
    fn stdin_allow_fail_and_rollback() {
        let dir = std::env::temp_dir().join(format!("yuju-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.txt");
        let path = file.to_str().unwrap().to_string();
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let write = CommandSpec::new("tee", [path.as_str()]).input("line1\n");
        let id = jm.spawn_steps(
            "io",
            "t",
            vec![
                Step::Run(write),
                Step::Run(CommandSpec::shell("exit 1").allow_fail()),
                Step::Run(
                    CommandSpec::shell("exit 2").rollback(vec![CommandSpec::shell(&format!("echo restored > {path}"))]),
                ),
                sh("echo unreachable"),
            ],
        );
        let job = jm.wait(id, Duration::from_secs(10)).unwrap();
        assert_eq!(job.status, JobStatus::Failed("退出码 2".into()));
        assert!(job.lines.iter().any(|l| l.contains("已忽略")));
        assert!(job.lines.iter().any(|l| l.contains("回滚")));
        assert!(!job.lines.iter().any(|l| l == "unreachable"));
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), "restored");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_result_checks_fail_the_job() {
        use crate::ops::report;
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let check = |ok: bool| {
            Step::Report(
                RESULT_TITLE.to_string(),
                native(move |out| {
                    if ok {
                        report::ok(out, "服务已运行");
                    } else {
                        report::fail(out, "服务没有运行");
                    }
                    Ok(())
                }),
            )
        };
        // 结果检查未通过：后面的步骤照常执行，任务最终失败
        let id = jm.spawn_steps(
            "check",
            "t",
            vec![check(false), Step::Run(CommandSpec::shell("echo after")), check(true)],
        );
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert!(
            matches!(&job.status, JobStatus::Failed(e) if e == "结果检查未通过：服务没有运行"),
            "{:?}",
            job.status
        );
        assert!(job.status.all_steps_ran());
        assert!(job.lines.iter().any(|l| l == "after"));
        assert!(
            job.lines
                .iter()
                .any(|l| l == "── ✘ 执行完成，但结果检查未通过：服务没有运行"),
            "{:?}",
            job.lines
        );
        // 检查都通过；体检发现的严重问题（crit）不算执行失败
        let id = jm.spawn_steps(
            "ok",
            "t",
            vec![
                check(true),
                Step::Report(
                    RESULT_TITLE.to_string(),
                    native(|out| {
                        report::crit(out, "磁盘快满了");
                        Ok(())
                    }),
                ),
            ],
        );
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert_eq!(job.status, JobStatus::Succeeded);
        // 命令失败仍是普通失败
        assert!(!JobStatus::Failed("退出码 1".into()).all_steps_ran());
    }

    #[test]
    fn dry_run_does_not_execute() {
        let mut jm = JobManager::new(Privilege::Unavailable, true);
        let id = jm.spawn_steps(
            "dry",
            "t",
            vec![Step::Run(CommandSpec::shell("echo should-not-run").root())],
        );
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert_eq!(job.status, JobStatus::Succeeded);
        assert!(job.lines.iter().any(|l| l.contains("演练模式")));
        assert!(!job.lines.iter().any(|l| l == "should-not-run"));
    }

    #[test]
    fn root_command_blocked_without_privilege() {
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps(
            "r",
            "t",
            vec![Step::Run(CommandSpec::new("true", Vec::<String>::new()).root())],
        );
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert!(matches!(job.status, JobStatus::Failed(_)));
    }

    #[test]
    fn cancel_kills_process_group() {
        let mut jm = JobManager::new(Privilege::Unavailable, false);
        let id = jm.spawn_steps("sleep", "t", vec![sh("sleep 30")]);
        // 等待进程启动
        let start = Instant::now();
        while jm.get(id).unwrap().lines.is_empty() && start.elapsed() < Duration::from_secs(5) {
            jm.poll();
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(100));
        assert!(jm.cancel(id));
        let job = jm.wait(id, Duration::from_secs(5)).expect("cancel finished quickly");
        assert_eq!(job.status, JobStatus::Cancelled);
    }

    #[test]
    fn native_step_errors_are_reported() {
        fn boom(out: &dyn Fn(String)) -> anyhow::Result<()> {
            out("step 1".into());
            anyhow::bail!("boom")
        }
        let mut jm = JobManager::new(Privilege::Root, false);
        let id = jm.spawn_steps("n", "native", vec![Step::Native("检查".into(), native(boom))]);
        let job = jm.wait(id, Duration::from_secs(5)).unwrap();
        assert!(matches!(job.status, JobStatus::Failed(_)));
        assert!(job.lines.iter().any(|l| l == "step 1"));
        assert!(job.lines.iter().any(|l| l.contains("boom")));
        assert_eq!(jm.latest("native").unwrap().id, id);
    }

    #[test]
    fn capture_reports_errors() {
        let ok = capture(&CommandSpec::new("sh", ["-c", "echo hi"]), Duration::from_secs(5)).unwrap();
        assert_eq!(ok.trim(), "hi");
        let err = capture(
            &CommandSpec::new("sh", ["-c", "echo bad >&2; exit 1"]),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.to_string().contains("bad"));
    }
}
