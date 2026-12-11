//! 测试脚本：带宽、第三方检测脚本、IPv4/IPv6 优先级、硬盘 I/O。

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::{Category, Ctx, Family, Input, Item, Plan, Risk, backup, no_status};
use crate::exec::{CommandSpec, OutputFormat, Step, read_or_empty};

/// 第三方一键脚本：(id, 标题, 说明, 拉取命令, 预计耗时)。
///
/// 这些脚本在右侧输出区运行（不再切换到终端前台），因此不能等待键盘输入：
/// 通过参数（见 [`script_args`]）或标准输入给出提问的答案，读取 /dev/tty 的
/// 提问会因没有控制终端而使用默认答案。
const REMOTE: &[(&str, &str, &str, &str, &str)] = &[
    (
        "bench.nodequality",
        "NodeQuality 测试",
        "综合测试：硬件、IP 质量与网络质量，生成可分享的报告。耗时较长，约 10–20 分钟。",
        "curl -sL https://run.NodeQuality.com",
        "10–20 分钟",
    ),
    (
        "bench.ipquality",
        "IP 质量检测",
        "检测 IP 类型、风险评分、流媒体与 AI 服务解锁情况、邮局端口等。约需 2–5 分钟。",
        "curl -sL https://IP.Check.Place",
        "2–5 分钟",
    ),
    (
        "bench.netquality",
        "网络质量测试",
        "BGP 信息、三网回程路由与延迟、国内外测速等网络质量检测。耗时较长，约 5–15 分钟。",
        "curl -sL https://Net.Check.Place",
        "5–15 分钟",
    ),
    (
        "bench.latency",
        "网络 PING/DNS 测试",
        "测试到全球常用站点的 PING 延迟与各 DNS 服务器的解析速度。",
        "wget -qO- https://raw.githubusercontent.com/Cd1s/network-latency-tester/main/latency.sh",
        "1–3 分钟",
    ),
    (
        "bench.hardware",
        "硬件标准测试",
        "CPU、内存、硬盘的标准化跑分与硬件信息。耗时较长，约 5–10 分钟。",
        "curl -Ls https://Hardware.Check.Place",
        "5–10 分钟",
    ),
    (
        "bench.tcpquality",
        "TCP 质量检测",
        "检测 TCP 连接质量：重传、丢包与拥塞表现。",
        "curl -fsSL https://raw.githubusercontent.com/ibsgss/TcpQuality/main/runTcpQuality.sh",
        "1–5 分钟",
    ),
];

pub fn items() -> Vec<Item> {
    let mut v = vec![Item {
        id: "bench.speedtest",
        title: "带宽测试",
        category: Category::Bench,
        summary: "使用 Ookla Speedtest 官方命令行测试上下行带宽与延迟。未安装时临时下载到 /tmp，不修改系统。",
        input: Input::None,
        status: no_status,
        plan: speedtest,
    }];
    for (id, title, summary, ..) in REMOTE {
        // fn 指针不能捕获变量，因此为每个脚本写一个不捕获的闭包
        let plan: fn(&Ctx, &str) -> Result<Plan, String> = match *id {
            "bench.nodequality" => |c, _| remote_plan(c, "bench.nodequality"),
            "bench.ipquality" => |c, _| remote_plan(c, "bench.ipquality"),
            "bench.netquality" => |c, _| remote_plan(c, "bench.netquality"),
            "bench.latency" => |c, i| remote_plan_with(c, "bench.latency", i),
            "bench.hardware" => |c, _| remote_plan(c, "bench.hardware"),
            _ => |c, _| remote_plan(c, "bench.tcpquality"),
        };
        // PING/DNS 测试的脚本是菜单式的，在 yuju 中先选好测试项
        let input = if *id == "bench.latency" {
            Input::Choice {
                prompt: "测试项目",
                options: LATENCY_MODES,
                custom: None,
                pick: None,
            }
        } else {
            Input::None
        };
        v.push(Item {
            id,
            title,
            category: Category::Bench,
            summary,
            input,
            status: no_status,
            plan,
        });
    }
    v.push(Item {
        id: "bench.ipprio",
        title: "IPv4/IPv6 优先级测试",
        category: Category::Network,
        summary: "检测 IPv4/IPv6 连通性，以及访问双栈站点时系统实际优先使用哪一种；也可以设置优先级。",
        input: Input::Choice {
            prompt: "IPv4/IPv6 优先级",
            options: &[
                ("test", "测试当前优先级"),
                ("v4", "设为 IPv4 优先"),
                ("v6", "恢复默认（IPv6 优先）"),
            ],
            custom: None,
            pick: None,
        },
        status: |c| {
            (c.family() != Family::Alpine).then(|| {
                if gai_prefers_v4(&c.read(GAI)) {
                    "IPv4 优先"
                } else {
                    "默认"
                }
                .into()
            })
        },
        plan: ipprio,
    });
    v.push(Item {
        id: "bench.disk",
        title: "硬盘 I/O 测试",
        category: Category::Bench,
        summary: "dd 顺序写入 1G × 3 次取平均；或使用 fio 测 4K 随机与 1M 顺序读写（更接近真实负载）。",
        input: Input::Choice {
            prompt: "硬盘 I/O 测试",
            options: &[
                ("dd", "dd 顺序写入（快速）"),
                ("fio", "fio 随机/顺序读写（需安装 fio）"),
            ],
            custom: None,
            pick: None,
        },
        status: no_status,
        plan: disk,
    });
    v
}

// ─── 第三方脚本 ─────────────────────────────────────────────────

/// PING/DNS 测试菜单中的选项：(菜单编号, 说明)。
const LATENCY_MODES: &[(&str, &str)] = &[
    ("1", "PING/真实连接延迟（全球常用网站）"),
    ("2", "DNS 服务器延迟与解析速度"),
    ("3", "综合测试（PING + DNS）"),
];

/// 各脚本的参数与标准输入，用来回答脚本的提问（都选择默认 / 推荐的答案）。
fn script_args(id: &str, input: &str) -> (&'static str, Option<String>) {
    match id {
        // -y：自动安装缺少的依赖，不再询问
        "bench.ipquality" | "bench.netquality" | "bench.hardware" => ("-y", None),
        // 依次询问是否运行硬件 / IP / 网络 / 回程测试，全部回答 y
        "bench.nodequality" => ("", Some("y\ny\ny\ny\n".into())),
        // 菜单：选择测试项；DNS 测试还有一级菜单，选推荐的第 1 项；最后 0 退出
        "bench.latency" => {
            let mode = if LATENCY_MODES.iter().any(|m| m.0 == input) {
                input
            } else {
                "1"
            };
            let sub = if mode == "2" { "1\n" } else { "" };
            ("", Some(format!("{mode}\n{sub}\n0\n")))
        }
        _ => ("", None),
    }
}

/// 第三方脚本的计划：需要 root（这些脚本会自行安装依赖），在右侧输出区运行。
/// 第三方脚本的下载地址。
pub fn remote_url(id: &str) -> Option<&'static str> {
    REMOTE
        .iter()
        .find(|r| r.0 == id)
        .and_then(|r| r.3.split_whitespace().last())
}

pub fn remote_plan(ctx: &Ctx, id: &str) -> Result<Plan, String> {
    remote_plan_with(ctx, id, "")
}

pub fn remote_plan_with(ctx: &Ctx, id: &str, input: &str) -> Result<Plan, String> {
    let (_, title, _, fetch, estimate) = REMOTE
        .iter()
        .find(|r| r.0 == id)
        .ok_or_else(|| format!("未知脚本 {id}"))?;
    let url = fetch.split_whitespace().last().unwrap_or("");
    let mut p = Plan::new(Risk::Change);
    p.say(format!(
        "{ESTIMATE_MARK}约 {estimate}（{title}）。期间会持续输出；可以切换到其他功能，任务在后台继续"
    ));
    // 有 curl 用 curl，否则用 wget；都没有时先安装 curl
    let has_curl = ctx.has("curl") || !ctx.has("wget");
    if !ctx.has("curl") && !ctx.has("wget") {
        p.runs(ctx.require_pm()?.install(&["curl"]));
    }
    if !ctx.has("bash") {
        return Err("需要 bash".into());
    }
    let (args, stdin) = script_args(id, input);
    // 先下载检查再运行：脚本失效时明确提示是外部脚本的问题
    let script = super::external_script(has_curl, url, "bash", args);
    // 脚本会自行用 apt 安装依赖：强制非交互，避免 debconf 提问（如 iperf3
    // 是否作为服务启动）在没有终端的输出区一直等待，被取消后 dpkg 处于中断状态
    let mut cmd = CommandSpec::new("bash", ["-c", &script])
        .root()
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("NEEDRESTART_MODE", "a");
    if let Some(answers) = stdin {
        cmd = cmd.input(answers);
    }
    p.run(cmd.label(format!("运行外部脚本 {url}")));
    p.note(format!(
        "使用外部脚本（{url}），由其作者维护，请自行审查内容；将以 root 身份运行。脚本失效时只影响这一项，不影响工具箱的其他功能"
    ));
    p.note("结果显示在输出区，脚本的提问自动使用默认答案；运行中可切换到其他功能，回到这里或在「执行记录」按 x 取消");
    Ok(p)
}

/// 输出中标记预计耗时的行，界面据此在运行时显示「已运行 / 预计」。
pub const ESTIMATE_MARK: &str = "⏱ 预计耗时";

/// 从任务输出中取出预计耗时（如「10–20 分钟」）。
pub fn estimate_of<'a>(lines: impl IntoIterator<Item = &'a String>) -> Option<&'a str> {
    lines
        .into_iter()
        .take(20)
        .find_map(|l| l.strip_prefix(ESTIMATE_MARK))
        .and_then(|r| r.trim_start_matches('约').split('（').next())
        .map(str::trim)
}

/// 计划中标注的预计耗时（界面显示在功能说明里，不在命令预览中重复）。
pub fn plan_estimate(plan: &Plan) -> Option<String> {
    plan.steps.iter().find_map(|s| match s {
        crate::exec::Step::Say(text) => estimate_of([text]).map(String::from),
        _ => None,
    })
}

// ─── 带宽 ───────────────────────────────────────────────────────

const SPEEDTEST_VERSION: &str = "1.2.0";

/// 脚本开头：独占创建私有临时目录 `$d`（mktemp -d，权限 700，同名路径已存在时失败），
/// 正常结束、失败或被取消（SIGTERM）时都删除。脚本中不用单引号，预览更易读。
const PRIVATE_TMP: &str = "d=$(mktemp -d /tmp/yuju-speedtest.XXXXXX) || exit 1
trap \"rm -rf $d\" EXIT
trap \"exit 129\" HUP
trap \"exit 130\" INT
trap \"exit 143\" TERM
";

pub fn speedtest_arch(arch: &str) -> Option<&'static str> {
    Some(match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "armhf",
        "x86" => "i386",
        _ => return None,
    })
}

fn speedtest(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    let mut p = Plan::new(Risk::Safe);
    // JSON 输出由 yuju 转换为进度与结果表（见 SpeedtestView）
    let run = |p: &mut Plan, spec: CommandSpec| {
        p.say(format!(
            "{ESTIMATE_MARK}约 30–60 秒（带宽测试）：依次测试延迟、下载、上传"
        ));
        p.run(spec.format(OutputFormat::Speedtest));
    };
    if ctx.has("speedtest") {
        p.note(
            "使用外部程序：系统中已安装的 speedtest（由第三方提供）。程序出错时只影响这一项，不影响工具箱的其他功能",
        );
        let version = crate::exec::capture(&CommandSpec::new("speedtest", ["--version"]), Duration::from_secs(3))
            .unwrap_or_default();
        if version.contains("Ookla") {
            run(&mut p, ookla_with_retry("speedtest"));
        } else {
            // Python 版 speedtest-cli：测试结束后一次输出 JSON，期间没有进度
            run(&mut p, CommandSpec::new("speedtest", ["--secure", "--json"]));
        }
        return Ok(p);
    }
    let arch = speedtest_arch(&ctx.arch).ok_or_else(|| format!("Speedtest 官方命令行不支持 {} 架构", ctx.arch))?;
    let url = format!("https://install.speedtest.net/app/cli/ookla-speedtest-{SPEEDTEST_VERSION}-linux-{arch}.tgz");
    if !ctx.has("tar") {
        return Err("需要 tar".into());
    }
    let fetch = if ctx.has("curl") {
        format!("curl -fL --proto =https --proto-redir =https --retry 2 -o \"$d/speedtest.tgz\" {url}")
    } else if ctx.has("wget") {
        format!("wget -O \"$d/speedtest.tgz\" {url}")
    } else {
        return Err("需要 curl 或 wget 下载 Speedtest".into());
    };
    // 下载、解包与运行都在同一个私有临时目录中完成，结束后删除
    let prelude = format!(
        "{PRIVATE_TMP}echo \"↓ 下载 Ookla Speedtest 官方命令行：{url}\"
{fetch} || exit 1
tar -xzf \"$d/speedtest.tgz\" -C \"$d\" speedtest || exit 1
bin=\"$d/speedtest\"
"
    );
    run(
        &mut p,
        ookla_script(&prelude).label("下载 Speedtest 到私有临时目录并测速（节点断开时自动换节点重试，结束后删除）"),
    );
    p.note("使用外部程序：Ookla Speedtest 官方命令行（install.speedtest.net），每次下载到新建的私有临时目录，测完删除，不安装到系统。下载失败或程序出错时只影响这一项，不影响工具箱的其他功能");
    if ctx.public.as_ref().and_then(|p| p.country.as_deref()) == Some("CN") {
        p.note("出口 IP 位于中国大陆，Speedtest 自动选择的节点可能不稳定");
    }
    Ok(p)
}

/// 运行系统中已安装的 Ookla 官方命令行（`bin` 为固定的命令名或路径）。
fn ookla_with_retry(bin: &str) -> CommandSpec {
    // 路径来自固定位置，脚本中不用单引号，预览更易读
    debug_assert!(!bin.contains(|c: char| c.is_whitespace() || "'\"$`\\".contains(c)));
    ookla_script(&format!("bin={bin}\n{PRIVATE_TMP}"))
}

/// 运行 Ookla 官方命令行；测速节点中途断开（如 `Cannot read from socket`）时，
/// 换离得近的另外两个节点重试。输出照常逐行显示（tee），退出码取最后一次测速。
/// `prelude` 负责创建私有临时目录 `$d` 并设置程序路径 `$bin`。
fn ookla_script(prelude: &str) -> CommandSpec {
    let script = format!(
        r#"{prelude}log="$d/log" rcf="$d/rc"
run() {{
  {{ "$bin" --accept-license --accept-gdpr --format=jsonl --progress=yes "$@"; echo $? > "$rcf"; }} | tee "$log"
  return "$(cat "$rcf")"
}}
run && exit 0
rc=$?
case $rc in 130|143) exit $rc ;; esac
used=$(grep -o "\"server\":{{[^}}]*" "$log" | grep -o "\"id\":[0-9]*" | head -n 1 | grep -o "[0-9]*$")
ids=$("$bin" --accept-license --accept-gdpr -L --format=json 2>/dev/null | grep -o "\"id\":[0-9]*" | grep -o "[0-9]*$" | grep -vx "${{used:-none}}" | head -n 2)
for id in $ids; do
  echo "⟳ 测速节点中途断开，换一个节点重试（节点 $id）…"
  run --server-id="$id" && exit 0
  rc=$?
done
exit $rc"#
    );
    CommandSpec::shell(&script).label("Speedtest 带宽测试（节点断开时自动换节点重试）")
}

/// 把 Speedtest 的 JSON 输出转换为易读的中文进度与结果表。
///
/// 支持 Ookla 官方命令行的 `--format=jsonl --progress=yes`（逐行事件）与
/// Python speedtest-cli 的 `--json`（结束时一个对象）；无法解析的行原样显示。
#[derive(Debug, Default)]
pub struct SpeedtestView {
    /// 当前阶段（ping / download / upload）与已显示到的进度（25% 一档）。
    phase: Option<String>,
    shown: u32,
}

/// 速度：Mbps 与 MB/s（字节/秒）。
fn speed_text(bytes_per_sec: f64) -> String {
    format!(
        "{:>8.2} Mbps  ({:.1} MB/s)",
        bytes_per_sec * 8.0 / 1e6,
        bytes_per_sec / 1e6
    )
}

/// 结果表的一行：标签按显示宽度对齐（中文占两列）。
fn row(label: &str, value: impl AsRef<str>) -> String {
    let w = unicode_width::UnicodeWidthStr::width(label);
    format!("  {label}{}  {}", " ".repeat(8usize.saturating_sub(w)), value.as_ref())
}

/// 节点说明：名称（城市，国家）。
fn server_text(name: &str, location: &str, country: &str) -> String {
    let place: Vec<&str> = [location, country].into_iter().filter(|s| !s.is_empty()).collect();
    if place.is_empty() {
        name.to_string()
    } else {
        format!("{name}（{}）", place.join("，"))
    }
}

/// 带宽档位，帮助判断结果。
fn speed_grade(mbps: f64) -> &'static str {
    match mbps {
        m if m >= 2000.0 => "万兆级端口",
        m if m >= 800.0 => "千兆级",
        m if m >= 300.0 => "数百兆",
        m if m >= 80.0 => "百兆级",
        m if m >= 10.0 => "较慢",
        _ => "很慢",
    }
}

/// 汇总的结果数据（两种命令行统一后的形式）。
struct SpeedResult {
    server: String,
    isp: String,
    ip: String,
    /// 空载延迟与抖动（ms）。
    ping: Option<(f64, Option<f64>)>,
    /// 下载 / 上传速度（字节/秒）与负载延迟（ms）。
    down: Option<(f64, Option<f64>)>,
    up: Option<(f64, Option<f64>)>,
    loss: Option<f64>,
    url: String,
}

impl SpeedResult {
    fn ookla(v: &serde_json::Value) -> Self {
        let s = |p: &str| v.pointer(p).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let f = |p: &str| v.pointer(p).and_then(|x| x.as_f64());
        let bw = |k: &str| {
            f(&format!("/{k}/bandwidth"))
                .filter(|b| *b > 0.0)
                .map(|b| (b, f(&format!("/{k}/latency/iqm"))))
        };
        Self {
            server: server_text(&s("/server/name"), &s("/server/location"), &s("/server/country")),
            isp: s("/isp"),
            ip: s("/interface/externalIp"),
            ping: f("/ping/latency").map(|l| (l, f("/ping/jitter"))),
            down: bw("download"),
            up: bw("upload"),
            loss: f("/packetLoss"),
            url: s("/result/url"),
        }
    }

    /// Python speedtest-cli：速度单位为 bit/s。
    fn python(v: &serde_json::Value) -> Self {
        let s = |p: &str| v.pointer(p).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let f = |p: &str| v.pointer(p).and_then(|x| x.as_f64());
        let bw = |k: &str| f(&format!("/{k}")).filter(|b| *b > 0.0).map(|b| (b / 8.0, None));
        Self {
            server: server_text(&s("/server/sponsor"), &s("/server/name"), &s("/server/country")),
            isp: s("/client/isp"),
            ip: s("/client/ip"),
            ping: f("/ping").map(|l| (l, None)),
            down: bw("download"),
            up: bw("upload"),
            loss: None,
            url: s("/share"),
        }
    }

    fn lines(&self) -> Vec<String> {
        let mut out = vec![String::new(), "── 带宽测试结果 ──".to_string()];
        if !self.server.is_empty() {
            out.push(row("测速节点", &self.server));
        }
        match (self.isp.is_empty(), self.ip.is_empty()) {
            (false, false) => out.push(row("运营商", format!("{} · 出口 IP {}", self.isp, self.ip))),
            (false, true) => out.push(row("运营商", &self.isp)),
            (true, false) => out.push(row("出口 IP", &self.ip)),
            _ => {}
        }
        if let Some((lat, jitter)) = self.ping {
            let j = jitter.map(|j| format!("   抖动 {j:.2} ms")).unwrap_or_default();
            out.push(row("空载延迟", format!("{lat:>8.2} ms{j}")));
        }
        for (label, v) in [("下载", self.down), ("上传", self.up)] {
            match v {
                Some((bw, lat)) => {
                    let l = lat.map(|l| format!("   负载延迟 {l:.1} ms")).unwrap_or_default();
                    out.push(row(label, format!("{}{l}", speed_text(bw))));
                }
                None => out.push(row(label, "未测出")),
            }
        }
        if let Some(loss) = self.loss {
            out.push(row("丢包率", format!("{loss:>8.2} %")));
        }
        if !self.url.is_empty() {
            out.push(row("结果链接", &self.url));
        }
        // 结论：一行概括，并提示异常
        let mbps = |v: Option<(f64, Option<f64>)>| v.map(|(b, _)| b * 8.0 / 1e6);
        match (mbps(self.down), mbps(self.up)) {
            (Some(d), Some(u)) => out.push(format!(
                "✔ 下载 {d:.0} Mbps（{}）· 上传 {u:.0} Mbps（{}）",
                speed_grade(d),
                speed_grade(u)
            )),
            _ => out.push("! 下载或上传未能测出，可稍后重试或检查到测速节点的网络".into()),
        }
        if let Some(loss) = self.loss.filter(|l| *l >= 1.0) {
            out.push(format!("! 丢包率 {loss:.1}%，线路可能不稳定"));
        }
        if let Some((lat, _)) = self.ping.filter(|(l, _)| *l >= 100.0) {
            out.push(format!(
                "! 到测速节点的延迟较高（{lat:.0} ms），速度可能偏低，结果仅供参考"
            ));
        }
        out
    }
}

impl crate::exec::LineFormat for SpeedtestView {
    /// 处理一行输出，返回要显示的行（可能为空）。
    fn line(&mut self, raw: &str) -> Vec<String> {
        let t = raw.trim();
        let Some(v) = t
            .starts_with('{')
            .then(|| serde_json::from_str::<serde_json::Value>(t).ok())
            .flatten()
        else {
            return vec![raw.to_string()];
        };
        let s = |p: &str| v.pointer(p).and_then(|x| x.as_str()).unwrap_or("").to_string();
        match v.get("type").and_then(|x| x.as_str()) {
            Some("testStart") => {
                let mut out = vec![row(
                    "测速节点",
                    server_text(&s("/server/name"), &s("/server/location"), &s("/server/country")),
                )];
                if !s("/isp").is_empty() {
                    out.push(row("运营商", s("/isp")));
                }
                out
            }
            Some(kind @ ("ping" | "download" | "upload")) => self.progress(kind, &v),
            Some("result") => SpeedResult::ookla(&v).lines(),
            Some("log") => {
                let msg = s("/message");
                match v.get("level").and_then(|x| x.as_str()) {
                    Some("error") => vec![format!("✘ Speedtest 出错：{msg}")],
                    Some("warning") => vec![format!("! {msg}")],
                    _ => Vec::new(),
                }
            }
            Some(_) => Vec::new(),
            // 测速中途出错：{"error":"Cannot read from socket: "}
            None if v.get("error").is_some() => {
                let msg = s("/error");
                let msg = msg.trim().trim_end_matches(':');
                if msg.contains("socket") || msg.contains("connection") {
                    vec![format!(
                        "✘ 测速节点中途断开了连接（{msg}）：这是 Speedtest 节点的问题，不是本机故障"
                    )]
                } else {
                    vec![format!("✘ Speedtest 出错：{msg}")]
                }
            }
            // Python speedtest-cli 的结果
            None if v.get("download").is_some_and(|d| d.is_number()) => SpeedResult::python(&v).lines(),
            None => vec![raw.to_string()],
        }
    }
}

impl SpeedtestView {
    /// 阶段开始时提示一次，之后每 25% 显示一次进度与当前速度。
    fn progress(&mut self, kind: &str, v: &serde_json::Value) -> Vec<String> {
        let name = match kind {
            "ping" => "延迟",
            "download" => "下载",
            _ => "上传",
        };
        let mut out = Vec::new();
        if self.phase.as_deref() != Some(kind) {
            self.phase = Some(kind.to_string());
            self.shown = 0;
            out.push(format!("▸ 正在测试{name}…"));
        }
        if kind == "ping" {
            return out;
        }
        let pct = v
            .pointer(&format!("/{kind}/progress"))
            .and_then(|x| x.as_f64())
            .map(|p| (p.clamp(0.0, 1.0) * 100.0) as u32)
            .unwrap_or(0);
        let step = pct / 25 * 25;
        if step > self.shown && step < 100 {
            self.shown = step;
            if let Some(bw) = v.pointer(&format!("/{kind}/bandwidth")).and_then(|x| x.as_f64()) {
                out.push(format!("  {name} {step:>3}%  当前{}", speed_text(bw)));
            }
        }
        out
    }
}

/// 把 fio 的 JSON 输出（多行）转换为易读的结果表；非 JSON 行原样显示。
#[derive(Debug, Default)]
pub struct FioView {
    buf: String,
    depth: i32,
}

/// IOPS 的简写：12.3k。
fn iops_text(v: f64) -> String {
    if v >= 1000.0 {
        format!("{:.1}k", v / 1000.0)
    } else {
        format!("{v:.0}")
    }
}

/// 延迟（纳秒）的易读写法。
fn ns_text(ns: f64) -> String {
    if ns >= 1e6 {
        format!("{:.2} ms", ns / 1e6)
    } else {
        format!("{:.0} µs", ns / 1e3)
    }
}

impl crate::exec::LineFormat for FioView {
    fn line(&mut self, raw: &str) -> Vec<String> {
        if self.depth == 0 && !raw.trim_start().starts_with('{') {
            return vec![raw.to_string()];
        }
        for c in raw.chars() {
            match c {
                '{' => self.depth += 1,
                '}' => self.depth -= 1,
                _ => {}
            }
        }
        self.buf.push_str(raw);
        self.buf.push('\n');
        if self.depth > 0 {
            return Vec::new();
        }
        self.depth = 0;
        let text = std::mem::take(&mut self.buf);
        match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => fio_summary(&v),
            Err(_) => text.lines().map(String::from).collect(),
        }
    }
}

/// fio 结果表：每个任务的读、写各一行（IOPS、速度、平均与 99% 延迟）。
pub fn fio_summary(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for job in v.get("jobs").and_then(|j| j.as_array()).into_iter().flatten() {
        let name = job.get("jobname").and_then(|n| n.as_str()).unwrap_or("");
        let (title, random) = match name {
            "rand4k" => ("4K 随机读写", true),
            "seq1m" => ("1M 顺序读写", false),
            other => (other, false),
        };
        out.push(String::new());
        out.push(format!("── 硬盘 I/O 结果 · {title} ──"));
        out.push(fio_row("", "IOPS", "速度", "平均延迟", "99% 延迟"));
        let mut total_iops = 0.0;
        let mut total_mb = 0.0;
        for (key, label) in [("read", "读取"), ("write", "写入")] {
            let Some(d) = job.get(key) else { continue };
            let f = |p: &str| d.pointer(p).and_then(|x| x.as_f64());
            let iops = f("/iops").unwrap_or(0.0);
            if iops <= 0.0 {
                continue;
            }
            // 新版 fio 有 bw_bytes（字节/秒），旧版只有 bw（KiB/s）
            let bytes = f("/bw_bytes").or_else(|| f("/bw").map(|k| k * 1024.0)).unwrap_or(0.0);
            let mb = bytes / 1e6;
            total_iops += iops;
            total_mb += mb;
            let lat = f("/lat_ns/mean").map(ns_text).unwrap_or_else(|| "-".into());
            let p99 = d
                .pointer("/clat_ns/percentile/99.000000")
                .and_then(|x| x.as_f64())
                .map(ns_text)
                .unwrap_or_else(|| "-".into());
            out.push(fio_row(label, &iops_text(iops), &format!("{mb:.1} MB/s"), &lat, &p99));
        }
        if total_iops > 0.0 {
            out.push(if random {
                format!(
                    "✔ 4K 随机读写合计 {} IOPS：{}",
                    iops_text(total_iops),
                    iops_grade(total_iops)
                )
            } else {
                format!("✔ 1M 顺序读写合计 {total_mb:.0} MB/s：{}", seq_grade(total_mb))
            });
        } else {
            out.push(format!("! {title} 没有测出结果"));
        }
    }
    if out.is_empty() {
        out.push("! fio 没有输出测试结果".into());
    }
    out
}

/// fio 结果表的一行：标签左对齐，各列按显示宽度右对齐（中文占两列）。
fn fio_row(label: &str, iops: &str, speed: &str, lat: &str, p99: &str) -> String {
    let w = |s: &str| unicode_width::UnicodeWidthStr::width(s);
    let r = |s: &str, n: usize| format!("{}{s}", " ".repeat(n.saturating_sub(w(s))));
    format!(
        "  {label}{}{}{}{}{}",
        " ".repeat(4usize.saturating_sub(w(label))),
        r(iops, 9),
        r(speed, 13),
        r(lat, 12),
        r(p99, 12)
    )
}

// ─── IPv4/IPv6 优先级 ───────────────────────────────────────────

pub const GAI: &str = "/etc/gai.conf";
const GAI_V4: &str = "precedence ::ffff:0:0/96  100";

/// gai.conf 中是否有生效的 IPv4 优先规则。
pub fn gai_prefers_v4(text: &str) -> bool {
    text.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 3 && f[0] == "precedence" && f[1] == "::ffff:0:0/96" && f[2].parse::<u32>().is_ok_and(|v| v >= 100)
    })
}

/// 设置或取消 IPv4 优先：只增删 yuju 管理的规则行，其他内容保持不变。
pub fn gai_set_v4(text: &str, v4: bool) -> String {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            !(f.len() >= 2 && f[0] == "precedence" && f[1] == "::ffff:0:0/96")
        })
        .map(String::from)
        .collect();
    if v4 {
        lines.push("# yuju: IPv4 优先".into());
        lines.push(GAI_V4.into());
    } else {
        lines.retain(|l| l != "# yuju: IPv4 优先");
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn probe(addr: &str) -> Result<Duration, String> {
    let addr: SocketAddr = addr.parse().map_err(|e| format!("{e}"))?;
    let t = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map(|_| t.elapsed())
        .map_err(|e| e.to_string())
}

/// 把地址族序列压缩为 `v4×2 → v6×2`。
fn family_runs(addrs: &[SocketAddr]) -> String {
    let mut runs: Vec<(&str, usize)> = Vec::new();
    for a in addrs {
        let fam = if a.is_ipv6() { "v6" } else { "v4" };
        match runs.last_mut() {
            Some((f, n)) if *f == fam => *n += 1,
            _ => runs.push((fam, 1)),
        }
    }
    runs.iter()
        .map(|(f, n)| if *n > 1 { format!("{f}×{n}") } else { f.to_string() })
        .collect::<Vec<_>>()
        .join(" → ")
}

/// 内部检查：连通性 + getaddrinfo 的实际排序。
pub fn ip_priority_check(out: &dyn Fn(String)) -> anyhow::Result<()> {
    let v4pref = gai_prefers_v4(&read_or_empty(GAI));
    out(format!(
        "/etc/gai.conf：{}",
        if v4pref {
            "已设置 IPv4 优先"
        } else {
            "未设置，使用默认规则（IPv6 优先）"
        }
    ));
    let v4 = probe("1.1.1.1:443");
    let v6 = probe("[2606:4700:4700::1111]:443");
    let show = |r: &Result<Duration, String>| match r {
        Ok(d) => format!("✔ 可用（{} ms）", d.as_millis()),
        Err(e) => format!("✘ 不可用（{e}）"),
    };
    out(format!("IPv4 连通性：{}", show(&v4)));
    out(format!("IPv6 连通性：{}", show(&v6)));
    let mut first_v6 = None;
    for host in ["www.cloudflare.com", "www.google.com"] {
        match (host, 443).to_socket_addrs() {
            Ok(addrs) => {
                let addrs: Vec<SocketAddr> = addrs.collect();
                let fams = family_runs(&addrs);
                if let Some(a) = addrs.first() {
                    first_v6.get_or_insert(a.is_ipv6());
                    out(format!("{host:<20} 解析顺序 {fams}，首选 {}", a.ip()));
                }
            }
            Err(e) => out(format!("{host:<20} 解析失败：{e}")),
        }
    }
    let verdict = match (v4.is_ok(), v6.is_ok(), first_v6) {
        (true, true, Some(true)) => "IPv4 与 IPv6 都可用，访问双栈站点时优先使用 IPv6",
        (true, true, _) => "IPv4 与 IPv6 都可用，访问双栈站点时优先使用 IPv4",
        (true, false, _) => "只有 IPv4 可用",
        (false, true, _) => "只有 IPv6 可用",
        (false, false, _) => "IPv4 与 IPv6 均无法连通外网",
    };
    out(format!("结论：{verdict}"));
    Ok(())
}

fn ipprio(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let check = Step::Native("IPv4/IPv6 优先级检测".into(), crate::exec::native(ip_priority_check));
    if input == "test" || input.is_empty() {
        let mut p = Plan::new(Risk::Safe);
        p.steps.push(check);
        return Ok(p);
    }
    if ctx.family() == Family::Alpine {
        return Err("Alpine 使用 musl libc，不支持 /etc/gai.conf".into());
    }
    let text = ctx.read(GAI);
    let new = gai_set_v4(&text, input == "v4");
    let mut p = Plan::new(Risk::Change);
    if new == text {
        p.say("gai.conf 已是目标设置");
    } else {
        if ctx.exists(GAI) {
            p.run(backup(GAI));
            p.run(CommandSpec::edit_file(GAI, &text, new));
        } else {
            p.run(CommandSpec::write_file(GAI, new));
        }
    }
    p.steps.push(check);
    p.note("对新启动的程序生效，已运行的服务需重启");
    Ok(p)
}

// ─── 硬盘 I/O ───────────────────────────────────────────────────

/// 测试文件目录：/var/tmp 通常在磁盘上（/tmp 可能是内存盘）。
fn io_dir() -> &'static str {
    if std::path::Path::new("/var/tmp").is_dir() {
        "/var/tmp"
    } else {
        "/tmp"
    }
}

/// 从 dd 的统计行中取出速度，换算为 MB/s。
pub fn parse_dd_speed(stderr: &str) -> Option<f64> {
    let line = stderr
        .lines()
        .rev()
        .find(|l| l.contains("copied") || l.contains("bytes"))?;
    let speed = line.rsplit(',').next()?.trim();
    let mut it = speed.split_whitespace();
    let v: f64 = it.next()?.replace(',', ".").parse().ok()?;
    let unit = it.next()?;
    Some(match unit {
        u if u.starts_with("GB") => v * 1000.0,
        u if u.starts_with("GiB") => v * 1073.741824,
        u if u.starts_with("MiB") => v * 1.048576,
        u if u.starts_with("kB") => v / 1000.0,
        u if u.starts_with("KiB") => v / 976.5625,
        _ => v,
    })
}

/// 顺序读写速度（MB/s）的档位说明。
fn seq_grade(mbps: f64) -> &'static str {
    match mbps {
        m if m >= 1500.0 => "很快，NVMe SSD 水平",
        m if m >= 400.0 => "较快，SATA SSD / 高性能云盘水平",
        m if m >= 150.0 => "一般，普通云盘水平",
        m if m >= 50.0 => "偏慢，机械硬盘或限速云盘水平",
        _ => "很慢，可能被严格限速或磁盘繁忙",
    }
}

/// 4K 随机读写 IOPS 的档位说明。
fn iops_grade(iops: f64) -> &'static str {
    match iops {
        i if i >= 50_000.0 => "很快，NVMe SSD 水平",
        i if i >= 10_000.0 => "较快，SSD 水平",
        i if i >= 3_000.0 => "一般，普通云盘水平",
        i if i >= 500.0 => "偏慢，机械硬盘或限速云盘水平",
        _ => "很慢，数据库等小文件负载会明显卡顿",
    }
}

/// dd 测试结果表。
pub fn dd_summary(speeds: &[f64]) -> Vec<String> {
    let mut out = vec![String::new(), "── 硬盘 I/O 测试结果（dd 顺序写入）──".to_string()];
    for (i, v) in speeds.iter().enumerate() {
        out.push(row(&format!("第 {} 次", i + 1), format!("{v:>9.1} MB/s")));
    }
    if speeds.is_empty() {
        return out;
    }
    let avg = speeds.iter().sum::<f64>() / speeds.len() as f64;
    let (min, max) = speeds
        .iter()
        .fold((f64::MAX, 0.0f64), |(a, b), v| (a.min(*v), b.max(*v)));
    out.push(row("平均", format!("{avg:>9.1} MB/s")));
    out.push(format!("✔ 顺序写入平均 {avg:.1} MB/s：{}", seq_grade(avg)));
    // 三次差距很大：可能有突发额度（先快后慢）或其他程序在读写
    if speeds.len() > 1 && max > min * 1.5 {
        out.push(format!(
            "! 各次结果相差较大（{min:.0}–{max:.0} MB/s），可能是云盘突发额度或其他程序在读写，可稍后重测"
        ));
    }
    out.push("  说明：dd 只测顺序写入（大文件），随机读写性能请选择 fio 测试".into());
    out
}

/// 在 [`io_dir`] 下独占创建的私有目录（权限 700，名称随机，同名路径已存在时换一个名字），
/// 离开作用域时连同其中的测试文件一起删除。共享的 /var/tmp 中，固定或可预测的文件名
/// 可能被其他用户预先放置同名文件或符号链接。
struct PrivateDir(std::path::PathBuf);

impl PrivateDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        for _ in 0..8 {
            let name = format!("{}/{prefix}.{:012x}", io_dir(), super::random_u64() & 0xffff_ffff_ffff);
            match std::fs::DirBuilder::new().mode(0o700).create(&name) {
                Ok(()) => return Ok(Self(name.into())),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "无法创建测试目录",
        ))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn dd_check(out: &dyn Fn(String)) -> anyhow::Result<()> {
    let dir = io_dir();
    let free = nix::sys::statvfs::statvfs(dir)
        .map(|s| s.blocks_available() * s.fragment_size())
        .unwrap_or(0);
    if free < 2 << 30 {
        anyhow::bail!("{dir} 可用空间不足 2G，无法测试");
    }
    let tmp = PrivateDir::new("yuju-io").map_err(|e| anyhow::anyhow!("无法在 {dir} 中创建测试目录：{e}"))?;
    let file = tmp.0.join("yuju-io-test").display().to_string();
    let mut speeds = Vec::new();
    out(format!("测试文件：{file}（每次写入 1G 后删除）"));
    for i in 1..=3 {
        out(format!("▸ 第 {i}/3 次写入 1G…"));
        let res = std::process::Command::new("dd")
            .args([
                "if=/dev/zero",
                &format!("of={file}"),
                "bs=64k",
                "count=16k",
                "conv=fdatasync",
            ])
            .env("LC_ALL", "C")
            .output();
        let _ = std::fs::remove_file(&file);
        let res = res?;
        let err = String::from_utf8_lossy(&res.stderr);
        match parse_dd_speed(&err).filter(|_| res.status.success()) {
            Some(v) => {
                out(format!("  完成：{v:.1} MB/s"));
                speeds.push(v);
            }
            None => anyhow::bail!("dd 执行失败：{}", err.trim()),
        }
    }
    for l in dd_summary(&speeds) {
        out(l);
    }
    Ok(())
}

fn disk(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if input == "fio" {
        let mut p = Plan::new(Risk::Safe);
        if !ctx.has("fio") {
            p.risk = Risk::Change;
            p.runs(ctx.require_pm()?.install(&["fio"]));
        }
        // 每项测试在独占创建的私有临时目录中写文件（mktemp -d），结束、失败或取消后删除
        let dir = io_dir();
        let base = |name: &str, rw: &str, bs: &str, depth: &str| {
            let script = format!(
                "d=$(mktemp -d {dir}/yuju-fio.XXXXXX) || exit 1
trap \"rm -rf $d\" EXIT
trap \"exit 129\" HUP
trap \"exit 130\" INT
trap \"exit 143\" TERM
fio --name={name} --filename=$d/fio.test --size=1G --direct=1 --ioengine=libaio --rw={rw} --rwmixread=50 --bs={bs} --iodepth={depth} --runtime=20 --time_based --group_reporting --output-format=json"
            );
            CommandSpec::shell(&script)
                .label(format!("fio {name}（测试文件写在 {dir} 下的私有临时目录，结束后删除）"))
                .format(OutputFormat::Fio)
        };
        p.say(format!(
            "{ESTIMATE_MARK}约 1 分钟（硬盘 I/O 测试）：4K 随机读写与 1M 顺序读写各 20 秒"
        ));
        p.say("▸ 4K 随机读写（数据库、小文件负载），约 20 秒…");
        p.run(base("rand4k", "randrw", "4k", "64"));
        p.say("▸ 1M 顺序读写（大文件、备份负载），约 20 秒…");
        p.run(base("seq1m", "rw", "1M", "16"));
        p.note(format!(
            "测试文件写在 {dir} 下新建的私有临时目录中（约 1G），完成后删除；每项约 20 秒"
        ));
        return Ok(p);
    }
    let mut p = Plan::new(Risk::Safe);
    p.steps
        .push(Step::Native("dd 顺序写入测试".into(), crate::exec::native(dd_check)));
    p.note(format!(
        "测试文件写在 {} 下新建的私有临时目录中（约 1G），每次测试后删除",
        io_dir()
    ));
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::text;
    use super::*;
    use crate::exec::LineFormat;

    #[test]
    fn remote_scripts_run_as_given() {
        for (id, ..) in REMOTE {
            let item = super::super::find(id).unwrap();
            let t = text(&(item.plan)(&Ctx::fake("/nonexistent"), "").unwrap());
            // 先下载到临时文件检查，再运行；失效时提示是外部脚本的问题
            assert!(t.contains("-o \"$tmp\"") && t.contains("bash \"$tmp\""), "{id}: {t}");
            assert!(
                t.contains("外部脚本下载失败") && t.contains("不影响工具箱的其他功能"),
                "{id}: {t}"
            );
        }
        let mut ctx = Ctx::fake("/nonexistent");
        let t = text(&remote_plan(&ctx, "bench.ipquality").unwrap());
        assert!(
            t.contains(
                "curl -fsSL --proto =https --proto-redir =https --retry 2 --connect-timeout 15 -o \"$tmp\" https://IP.Check.Place"
            ),
            "{t}"
        );
        assert!(t.contains("bash \"$tmp\" -y"), "{t}");
        // 在右侧输出区运行，提问通过标准输入回答
        let p = remote_plan(&ctx, "bench.nodequality").unwrap();
        assert!(!p.foreground);
        assert!(p.notes[0].contains("外部脚本"));
        assert!(!p.notes.iter().any(|n| n.contains("预计耗时")), "{:?}", p.notes);
        assert_eq!(plan_estimate(&p).as_deref(), Some("10–20 分钟"));
        let first = match &p.steps[0] {
            Step::Say(s) => vec![s.clone()],
            s => panic!("{s:?}"),
        };
        assert_eq!(estimate_of(&first), Some("10–20 分钟"));
        assert_eq!(p.commands().last().unwrap().stdin.as_deref(), Some("y\ny\ny\ny\n"));
        let p = remote_plan_with(&ctx, "bench.latency", "2").unwrap();
        assert_eq!(p.commands().last().unwrap().stdin.as_deref(), Some("2\n1\n\n0\n"));
        assert!(!speedtest(&ctx, "").unwrap().foreground);
        // 有 curl 用 curl；只有 wget 时用 wget；都没有时先安装 curl
        let t = text(&remote_plan(&ctx, "bench.latency").unwrap());
        assert!(t.contains("-o \"$tmp\" https://raw.githubusercontent.com/Cd1s/"), "{t}");
        ctx.cmds.remove("curl");
        ctx.cmds.insert("wget".into());
        assert!(text(&remote_plan(&ctx, "bench.latency").unwrap()).contains("wget -q -T 15 -O \"$tmp\""));
        ctx.cmds.remove("wget");
        assert!(text(&remote_plan(&ctx, "bench.hardware").unwrap()).contains("apt-get install -y curl"));
    }

    #[test]
    fn speedtest_downloads_official_cli() {
        let ctx = Ctx::fake("/nonexistent");
        let t = text(&speedtest(&ctx, "").unwrap());
        assert!(t.contains("ookla-speedtest-1.2.0-linux-x86_64.tgz"));
        // 下载、解包与运行都在独占创建的私有临时目录中，结束后删除
        assert!(t.contains("d=$(mktemp -d /tmp/yuju-speedtest.XXXXXX) || exit 1"), "{t}");
        assert!(t.contains("trap \"rm -rf $d\" EXIT"), "{t}");
        assert!(t.contains("bin=\"$d/speedtest\"\n"), "{t}");
        assert!(t.contains("--proto =https --proto-redir =https"), "{t}");
        assert!(!t.contains("mkdir -p"), "{t}");
        assert!(!t.contains(r"'\''"), "{t}");
        assert!(
            t.contains(r#""$bin" --accept-license --accept-gdpr --format=jsonl"#),
            "{t}"
        );
        assert!(t.contains("--server-id="), "节点断开时换节点重试\n{t}");
        let p = speedtest(&ctx, "").unwrap();
        assert_eq!(p.commands().last().unwrap().format, OutputFormat::Speedtest);
        assert_eq!(speedtest_arch("aarch64"), Some("aarch64"));
        assert_eq!(speedtest_arch("riscv64"), None);
    }

    #[test]
    fn speedtest_retries_other_servers() {
        use crate::exec::LineFormat;
        let dir = std::env::temp_dir().join(format!("yuju-st-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("speedtest");
        // 假的测速命令：自动选节点（111）时中途断开；-L 列出节点；指定其他节点时成功
        std::fs::write(
            &bin,
            r#"#!/bin/sh
case "$*" in
  *-L*) echo '{"type":"serverList","servers":[{"id":111},{"id":222},{"id":333}]}' ;;
  *--server-id=222*) echo '{"type":"result","server":{"id":222}}' ;;
  *) echo '{"type":"testStart","server":{"id":111,"name":"A"}}'; echo '{"error":"Cannot read from socket: "}'; exit 2 ;;
esac
"#,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let spec = ookla_with_retry(bin.to_str().unwrap());
        let out = std::process::Command::new(&spec.program)
            .args(&spec.args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        std::fs::remove_dir_all(&dir).ok();
        assert!(out.status.success(), "{text}");
        assert!(text.contains("换一个节点重试（节点 222）"), "{text}");
        assert!(!text.contains("节点 111）"), "跳过刚断开的节点\n{text}");
        let mut v = SpeedtestView::default();
        let line = v.line(r#"{"error":"Cannot read from socket: "}"#);
        assert!(
            line[0].contains("测速节点中途断开") && line[0].contains("不是本机故障"),
            "{line:?}"
        );
    }

    #[test]
    fn speedtest_json_is_readable() {
        let mut v = SpeedtestView::default();
        let start = r#"{"type":"testStart","isp":"Example ISP","server":{"id":1,"name":"Example","location":"Tokyo","country":"Japan"}}"#;
        let out = v.line(start);
        assert!(
            out[0].contains("测速节点") && out[0].contains("Example（Tokyo，Japan）"),
            "{out:?}"
        );
        assert_eq!(
            v.line(r#"{"type":"ping","ping":{"latency":3.1,"progress":0.5}}"#),
            ["▸ 正在测试延迟…"]
        );
        assert!(
            v.line(r#"{"type":"ping","ping":{"latency":3.1,"progress":0.9}}"#)
                .is_empty()
        );
        let dl = |p: f64| format!(r#"{{"type":"download","download":{{"bandwidth":117500000,"progress":{p}}}}}"#);
        assert_eq!(v.line(&dl(0.05)), ["▸ 正在测试下载…"]);
        let out = v.line(&dl(0.3));
        assert!(
            out[0].contains("下载  25%") && out[0].contains("940.00 Mbps"),
            "{out:?}"
        );
        assert!(v.line(&dl(0.4)).is_empty(), "同一档只显示一次");
        assert!(v.line(&dl(1.0)).is_empty(), "100% 由结果表显示");
        let result = r#"{"type":"result","ping":{"jitter":0.2,"latency":3.15},"download":{"bandwidth":117500000,"latency":{"iqm":12.3}},"upload":{"bandwidth":62500000,"latency":{"iqm":20.0}},"packetLoss":2.5,"isp":"Example ISP","interface":{"externalIp":"203.0.113.9"},"server":{"name":"Example","location":"Tokyo","country":"Japan"},"result":{"url":"https://www.speedtest.net/result/c/x"}}"#;
        let out = v.line(result).join("\n");
        assert!(out.contains("── 带宽测试结果 ──"), "{out}");
        assert!(
            out.contains("  下载        940.00 Mbps  (117.5 MB/s)   负载延迟 12.3 ms"),
            "{out}"
        );
        assert!(out.contains("  上传        500.00 Mbps  (62.5 MB/s)"), "{out}");
        assert!(out.contains("  空载延迟      3.15 ms   抖动 0.20 ms"), "{out}");
        assert!(out.contains("出口 IP 203.0.113.9"), "{out}");
        assert!(
            out.contains("✔ 下载 940 Mbps（千兆级）· 上传 500 Mbps（数百兆）"),
            "{out}"
        );
        assert!(out.contains("! 丢包率 2.5%"), "{out}");
        assert_eq!(
            v.line(r#"{"type":"log","level":"error","message":"No servers"}"#),
            ["✘ Speedtest 出错：No servers"]
        );
        assert_eq!(v.line("plain text"), ["plain text"]);
        // Python speedtest-cli：bit/s
        let py = r#"{"download":94000000.0,"upload":50000000.0,"ping":8.5,"server":{"sponsor":"Example","name":"Osaka","country":"Japan"},"client":{"ip":"203.0.113.9","isp":"Example ISP"},"share":null}"#;
        let out = SpeedtestView::default().line(py).join("\n");
        assert!(
            out.contains("94.00 Mbps  (11.8 MB/s)") && out.contains("Example（Osaka，Japan）"),
            "{out}"
        );
    }

    #[test]
    fn gai_rules() {
        let stock = "# precedence ::ffff:0:0/96  100\nlabel ::1/128 0\n";
        assert!(!gai_prefers_v4(stock));
        let v4 = gai_set_v4(stock, true);
        assert!(gai_prefers_v4(&v4));
        assert!(v4.contains("label ::1/128 0"));
        let back = gai_set_v4(&v4, false);
        assert!(!gai_prefers_v4(&back) && !back.contains("yuju"));
        let mut ctx = Ctx::fake("/nonexistent");
        assert!(text(&ipprio(&ctx, "v4").unwrap()).contains(GAI_V4));
        ctx.os_id = "alpine".into();
        assert!(ipprio(&ctx, "v4").is_err());
    }

    #[test]
    fn address_family_runs() {
        let a: Vec<SocketAddr> = ["1.1.1.1:443", "1.0.0.1:443", "[2606:4700::1]:443"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(family_runs(&a), "v4×2 → v6");
    }

    #[test]
    fn dd_output_parsing() {
        let gnu =
            "16384+0 records in\n16384+0 records out\n1073741824 bytes (1.1 GB, 1.0 GiB) copied, 1.52 s, 706 MB/s\n";
        assert_eq!(parse_dd_speed(gnu), Some(706.0));
        let gb = "1073741824 bytes (1.1 GB, 1.0 GiB) copied, 0.5 s, 2.1 GB/s";
        assert_eq!(parse_dd_speed(gb), Some(2100.0));
        let busybox = "1073741824 bytes (1.0GB) copied, 2.0 seconds, 512.0MB/s";
        assert_eq!(parse_dd_speed(busybox), None, "busybox 格式不同，按失败处理");
        assert!(parse_dd_speed("garbage").is_none());
    }

    #[test]
    fn disk_results_are_readable() {
        let out = dd_summary(&[700.0, 720.0, 300.0]).join("\n");
        assert!(out.contains("── 硬盘 I/O 测试结果（dd 顺序写入）──"), "{out}");
        assert!(out.contains("  平均          573.3 MB/s"), "{out}");
        assert!(out.contains("✔ 顺序写入平均 573.3 MB/s：较快"), "{out}");
        assert!(out.contains("! 各次结果相差较大"), "{out}");
        // fio 的 JSON 跨多行，结束后一次输出结果表
        let json = r#"{
  "fio version" : "fio-3.33",
  "jobs" : [
    {
      "jobname" : "rand4k",
      "read" : { "iops" : 12345.6, "bw_bytes" : 50567577, "lat_ns" : { "mean" : 2600000.0 },
                 "clat_ns" : { "percentile" : { "99.000000" : 8028160 } } },
      "write" : { "iops" : 12340.1, "bw_bytes" : 50545000, "lat_ns" : { "mean" : 2580000.0 } }
    }
  ]
}"#;
        let mut v = FioView::default();
        assert_eq!(v.line("fio: note: warning"), ["fio: note: warning"]);
        let mut shown = Vec::new();
        for l in json.lines() {
            shown.extend(v.line(l));
        }
        let out = shown.join("\n");
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{out}");
        }
        assert!(out.contains("── 硬盘 I/O 结果 · 4K 随机读写 ──"), "{out}");
        assert!(
            out.contains("读取") && out.contains("12.3k") && out.contains("50.6 MB/s"),
            "{out}"
        );
        assert!(out.contains("2.60 ms") && out.contains("8.03 ms"), "{out}");
        assert!(out.contains("✔ 4K 随机读写合计 24.7k IOPS：较快"), "{out}");
        assert!(!out.contains("fio version"), "{out}");
    }

    #[test]
    fn dd_uses_private_dir() {
        use std::os::unix::fs::PermissionsExt;
        let d = PrivateDir::new("yuju-io-unittest").unwrap();
        let path = d.0.clone();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(path.starts_with(io_dir()), "{}", path.display());
        std::fs::write(path.join("yuju-io-test"), "x").unwrap();
        drop(d);
        assert!(!path.exists(), "离开作用域后删除测试目录");
    }

    #[test]
    fn fio_installs_when_missing() {
        let ctx = Ctx::fake("/nonexistent");
        let t = text(&disk(&ctx, "fio").unwrap());
        assert!(t.contains("apt-get install -y fio"));
        assert!(t.contains("--rw=randrw") && t.contains("--bs=1M") && t.contains("--output-format=json"));
        // 测试文件写在独占创建的私有临时目录中，不使用共享目录中的固定文件名
        assert!(
            t.contains("mktemp -d /var/tmp/yuju-fio.XXXXXX") || t.contains("mktemp -d /tmp/yuju-fio.XXXXXX"),
            "{t}"
        );
        assert!(
            t.contains("--filename=$d/fio.test") && !t.contains("yuju-fio.test"),
            "{t}"
        );
        let p = disk(&ctx, "fio").unwrap();
        assert!(p.commands().any(|c| c.format == OutputFormat::Fio));
        assert!(matches!(disk(&ctx, "dd").unwrap().steps[0], Step::Native(..)));
    }
}
