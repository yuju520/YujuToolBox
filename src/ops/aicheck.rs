//! AI 服务检测：从本机出口检查 ChatGPT、Claude、Gemini、Grok 的网页与 API 是否可用。
//!
//! 由 `yuju ai-check` 子命令完成（yuju 内置实现，不运行第三方脚本），IPv4 与 IPv6 分别检测。
//! 判断依据：
//! - 识别地区：各服务 Cloudflare 节点 `/cdn-cgi/trace` 返回的 `loc=`，即服务看到的国家/地区；
//! - API：不带密钥请求，返回 401（或 Gemini 的密钥无效）说明可达且地区未被拒绝，
//!   返回地区不支持的错误则受限；
//! - 网页：ChatGPT 看 `compliance/cookie_requirements` 是否返回 `unsupported_country`，
//!   iOS App 入口返回 `VPN` / `"type":"dc"` 表示出口被识别为机房或代理 IP；Claude 看是否跳转到
//!   `app-unavailable-in-region`；Gemini 看页面中的地区代码；Grok 看 HTTP 状态。

use std::process::Command;
use std::thread;

use super::{Category, Ctx, Input, Item, Plan, Risk};
use crate::exec::CommandSpec;

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "ai.check",
        title: "AI 服务检测",
        category: Category::Ai,
        summary: "检测本机出口能否使用 ChatGPT、Claude、Gemini、Grok：网页是否可用、API 是否可达、服务识别到的地区，以及出口是否被识别为机房/代理 IP。IPv4 与 IPv6 分别检测，只发送不带密钥的请求。",
        input: Input::Choice {
            prompt: "检测哪种出口",
            options: &[
                ("auto", "IPv4 与 IPv6（有 IPv6 时）"),
                ("4", "只检测 IPv4"),
                ("6", "只检测 IPv6"),
            ],
            custom: None,
            pick: None,
        },
        status: |_| None,
        plan,
    }]
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if !ctx.has("curl") {
        return Err("需要 curl，请先在「常用工具下载」中安装".into());
    }
    let mode = match input {
        "4" | "6" | "auto" => input,
        other => return Err(format!("未知选项 {other}")),
    };
    let exe = super::self_exe();
    let mut p = Plan::new(Risk::Safe);
    p.run(CommandSpec::new(&exe, ["ai-check", mode]).label("检测 ChatGPT、Claude、Gemini、Grok"));
    p.note("只读检测，约 10–20 秒；结果反映本机出口，与你自己电脑的网络无关");
    Ok(p)
}

const UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// 一次 HTTP 请求的结果；连接失败时 `code` 为 0。
#[derive(Debug, Default, Clone)]
pub struct Resp {
    pub code: u16,
    pub body: String,
    pub url: String,
}

fn fetch(ip: char, url: &str, extra: &[&str]) -> Resp {
    let flag = format!("-{ip}");
    let out = Command::new("curl")
        .args(["-s", "-L", "--max-time", "12", "-A", UA, &flag])
        .args(extra)
        .args(["-w", "\n__YUJU__%{http_code} %{url_effective}", url])
        .output();
    let Ok(out) = out else { return Resp::default() };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let Some((body, tail)) = text.rsplit_once("\n__YUJU__") else {
        return Resp::default();
    };
    let (code, url) = tail.split_once(' ').unwrap_or((tail, ""));
    Resp {
        code: code.trim().parse().unwrap_or(0),
        body: body.to_string(),
        url: url.trim().to_string(),
    }
}

/// `/cdn-cgi/trace` 中的 `loc=`。
pub fn trace_loc(r: &Resp) -> Option<String> {
    r.body
        .lines()
        .find_map(|l| l.strip_prefix("loc="))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn trace_ip(r: &Resp) -> Option<String> {
    r.body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .map(|s| s.trim().to_string())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    Ok,
    Warn,
    Bad,
}

impl Verdict {
    fn icon(self) -> &'static str {
        match self {
            Verdict::Ok => "✔",
            Verdict::Warn => "!",
            Verdict::Bad => "✘",
        }
    }
}

pub type Check = (Verdict, String);

fn unreachable(r: &Resp) -> Option<Check> {
    (r.code == 0).then(|| (Verdict::Bad, "无法连接".to_string()))
}

/// 不带密钥的 API 请求：401 说明可达。
pub fn judge_api(r: &Resp) -> Check {
    if let Some(c) = unreachable(r) {
        return c;
    }
    let b = r.body.to_lowercase();
    if b.contains("unsupported_country")
        || b.contains("location is not supported")
        || b.contains("request not allowed")
        || b.contains("not available in your")
    {
        return (Verdict::Bad, "地区不支持".into());
    }
    match r.code {
        401 => (Verdict::Ok, "可达".into()),
        400 if b.contains("api_key_invalid") || b.contains("api key not valid") => (Verdict::Ok, "可达".into()),
        403 => (Verdict::Bad, "HTTP 403 拒绝访问（可能是地区限制）".into()),
        c => (Verdict::Warn, format!("HTTP {c}")),
    }
}

pub fn judge_chatgpt_web(cookie: &Resp) -> Check {
    if let Some(c) = unreachable(cookie) {
        return c;
    }
    if cookie.body.contains("unsupported_country") {
        (Verdict::Bad, "地区不支持".into())
    } else {
        (Verdict::Ok, "可用".into())
    }
}

pub fn judge_chatgpt_app(ios: &Resp) -> Check {
    if let Some(c) = unreachable(ios) {
        return c;
    }
    if ios.body.contains("VPN") || ios.body.contains("\"type\":\"dc\"") {
        (Verdict::Warn, "出口被识别为机房/代理 IP，手机 App 可能无法使用".into())
    } else {
        (Verdict::Ok, "手机 App 可用".into())
    }
}

pub fn judge_claude_web(r: &Resp) -> Check {
    if let Some(c) = unreachable(r) {
        return c;
    }
    if r.url.contains("app-unavailable-in-region") || r.url.contains("unavailable") {
        return (Verdict::Bad, "地区不支持".into());
    }
    match r.code {
        200 => (Verdict::Ok, "可用".into()),
        403 => (
            Verdict::Warn,
            "Cloudflare 人机验证（机房 IP 常见，以 API 结果为准）".into(),
        ),
        c => (Verdict::Warn, format!("HTTP {c}")),
    }
}

/// Gemini 页面中带有地区代码（如 `,2,1,200,"JPN"`）说明网页可用。
pub fn gemini_region(body: &str) -> Option<String> {
    let i = body.find(",2,1,200,\"")? + ",2,1,200,\"".len();
    let code: String = body[i..].chars().take_while(|c| c.is_ascii_uppercase()).collect();
    (code.len() == 3).then_some(code)
}

pub fn judge_gemini_web(r: &Resp) -> Check {
    if let Some(c) = unreachable(r) {
        return c;
    }
    match gemini_region(&r.body) {
        Some(code) => (Verdict::Ok, format!("可用（{code}）")),
        None if r.code == 200 => (Verdict::Warn, "页面没有返回地区，可能不可用".into()),
        None => (Verdict::Bad, format!("HTTP {}", r.code)),
    }
}

pub fn judge_grok_web(r: &Resp) -> Check {
    if let Some(c) = unreachable(r) {
        return c;
    }
    match r.code {
        200 => (Verdict::Ok, "可用".into()),
        403 => (Verdict::Bad, "HTTP 403（地区限制或机房 IP 被拦截）".into()),
        c => (Verdict::Warn, format!("HTTP {c}")),
    }
}

/// 一个服务的检测结果：识别地区与各项（网页 / App / API）结论。
#[derive(Debug, Clone)]
pub struct Service {
    pub name: &'static str,
    pub loc: Option<String>,
    pub rows: Vec<(&'static str, Check)>,
}

/// 检测一种出口（'4' 或 '6'）：返回出口 IP 与各服务结果。
pub fn check_all(ip: char) -> (Option<String>, Vec<Service>) {
    let jobs: Vec<thread::JoinHandle<Service>> = vec![
        thread::spawn(move || {
            let trace = fetch(ip, "https://chatgpt.com/cdn-cgi/trace", &[]);
            let cookie = fetch(
                ip,
                "https://api.openai.com/compliance/cookie_requirements",
                &["-H", "authorization: Bearer null"],
            );
            let ios = fetch(ip, "https://ios.chat.openai.com/", &[]);
            let api = fetch(ip, "https://api.openai.com/v1/models", &[]);
            Service {
                name: "ChatGPT",
                loc: trace_loc(&trace),
                rows: vec![
                    ("网页", judge_chatgpt_web(&cookie)),
                    ("App", judge_chatgpt_app(&ios)),
                    ("API", judge_api(&api)),
                ],
            }
        }),
        thread::spawn(move || {
            let trace = fetch(ip, "https://claude.ai/cdn-cgi/trace", &[]);
            let web = fetch(ip, "https://claude.ai/", &[]);
            let api = fetch(
                ip,
                "https://api.anthropic.com/v1/messages",
                &[
                    "-X",
                    "POST",
                    "-H",
                    "content-type: application/json",
                    "-H",
                    "anthropic-version: 2023-06-01",
                    "-d",
                    "{}",
                ],
            );
            Service {
                name: "Claude",
                loc: trace_loc(&trace),
                rows: vec![("网页", judge_claude_web(&web)), ("API", judge_api(&api))],
            }
        }),
        thread::spawn(move || {
            let web = fetch(ip, "https://gemini.google.com/", &[]);
            let api = fetch(
                ip,
                "https://generativelanguage.googleapis.com/v1beta/models?key=yuju-check",
                &[],
            );
            Service {
                name: "Gemini",
                loc: gemini_region(&web.body),
                rows: vec![("网页", judge_gemini_web(&web)), ("API", judge_api(&api))],
            }
        }),
        thread::spawn(move || {
            let trace = fetch(ip, "https://grok.com/cdn-cgi/trace", &[]);
            let web = fetch(ip, "https://grok.com/", &[]);
            let api = fetch(ip, "https://api.x.ai/v1/models", &[]);
            Service {
                name: "Grok",
                loc: trace_loc(&trace),
                rows: vec![("网页", judge_grok_web(&web)), ("API", judge_api(&api))],
            }
        }),
    ];
    let egress = trace_ip(&fetch(ip, "https://chatgpt.com/cdn-cgi/trace", &[]));
    (egress, jobs.into_iter().filter_map(|j| j.join().ok()).collect())
}

pub fn has_ipv6() -> bool {
    std::fs::read_to_string("/proc/net/ipv6_route")
        .map(|s| s.lines().any(|l| l.starts_with("00000000000000000000000000000000 00")))
        .unwrap_or(false)
}

/// `yuju ai-check [auto|4|6]` 子命令。
pub fn check_cmd(mode: &str) -> anyhow::Result<()> {
    let stacks: Vec<char> = match mode {
        "4" => vec!['4'],
        "6" => vec!['6'],
        _ if has_ipv6() => vec!['4', '6'],
        _ => vec!['4'],
    };
    for ip in stacks {
        println!();
        println!("── IPv{ip} 出口 ──");
        let (egress, services) = check_all(ip);
        match egress {
            Some(e) => println!("出口 IP：{e}"),
            None => {
                println!("✘ IPv{ip} 无法连接外网，跳过");
                continue;
            }
        }
        let mut blocked = Vec::new();
        for s in &services {
            let loc = s.loc.as_deref().map(|l| format!("  识别地区 {l}")).unwrap_or_default();
            println!();
            println!("{}{loc}", s.name);
            for (what, (v, text)) in &s.rows {
                let pad = 5usize.saturating_sub(unicode_width::UnicodeWidthStr::width(*what));
                println!("  {} {what}{} {text}", v.icon(), " ".repeat(pad));
                if *v == Verdict::Bad {
                    blocked.push(format!("{} {what}", s.name));
                }
            }
        }
        println!();
        if blocked.is_empty() {
            println!("✔ IPv{ip}：四个服务都可以使用");
        } else {
            println!("! IPv{ip} 受限：{}", blocked.join("、"));
        }
    }
    println!();
    println!(
        "ℹ 识别地区为服务看到的国家/地区；IPv4 与 IPv6 不一致时，程序可能走任意一个，可在「出口协议优先级」中调整"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(code: u16, body: &str, url: &str) -> Resp {
        Resp {
            code,
            body: body.into(),
            url: url.into(),
        }
    }

    #[test]
    fn verdicts() {
        assert_eq!(
            trace_loc(&r(200, "ip=1.2.3.4\nloc=JP\nwarp=off\n", "")).as_deref(),
            Some("JP")
        );
        assert_eq!(judge_api(&r(401, "Missing bearer", "")).0, Verdict::Ok);
        assert_eq!(
            judge_api(&r(
                403,
                r#"{"error":{"code":"unsupported_country_region_territory"}}"#,
                ""
            ))
            .0,
            Verdict::Bad
        );
        assert_eq!(
            judge_api(&r(400, "API key not valid. API_KEY_INVALID", "")).0,
            Verdict::Ok
        );
        assert_eq!(
            judge_api(&r(400, "User location is not supported for the API use.", "")).0,
            Verdict::Bad
        );
        assert_eq!(judge_api(&r(0, "", "")).1, "无法连接");
        assert_eq!(
            judge_chatgpt_web(&r(200, "{\"cookie_consent_required\": false}", "")).0,
            Verdict::Ok
        );
        assert_eq!(judge_chatgpt_web(&r(200, "unsupported_country", "")).0, Verdict::Bad);
        assert_eq!(
            judge_chatgpt_app(&r(403, r#"{"cf_details":"Request is not allowed.", "type":"dc"}"#, "")).0,
            Verdict::Warn
        );
        assert_eq!(
            judge_claude_web(&r(200, "", "https://www.anthropic.com/app-unavailable-in-region")).0,
            Verdict::Bad
        );
        assert_eq!(judge_claude_web(&r(403, "", "https://claude.ai/")).0, Verdict::Warn);
        assert_eq!(gemini_region(r#"xx,2,1,200,"JPN",yy"#).as_deref(), Some("JPN"));
        assert_eq!(judge_gemini_web(&r(200, "nothing", "")).0, Verdict::Warn);
        assert_eq!(judge_grok_web(&r(403, "", "")).0, Verdict::Bad);
    }

    #[test]
    fn plan_runs_subcommand() {
        let mut ctx = Ctx::fake("/nonexistent");
        ctx.cmds.insert("curl".into());
        let t = super::super::testutil::text(&plan(&ctx, "auto").unwrap());
        assert!(t.contains("ai-check auto"), "{t}");
        ctx.cmds.remove("curl");
        assert!(plan(&ctx, "auto").is_err());
    }
}
