//! 深色 / 浅色主题与终端背景色探测。
//!
//! 探测顺序：OSC 11 查询终端背景色 → `COLORFGBG` 环境变量 → 默认深色。

use std::time::{Duration, Instant};

use ratatui::style::Color;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Dark,
    Light,
}

impl Mode {
    /// 解析主题设置；auto（或无法识别的值）返回 `None`，由终端背景决定。
    pub fn from_setting(setting: &str) -> Option<Self> {
        match setting.trim().to_ascii_lowercase().as_str() {
            "dark" | "深色" => Some(Mode::Dark),
            "light" | "浅色" => Some(Mode::Light),
            _ => None,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Mode::Dark => Mode::Light,
            Mode::Light => Mode::Dark,
        }
    }
}

/// 一套完整的界面配色。
#[derive(Debug, Clone)]
pub struct Theme {
    pub mode: Mode,
    /// 终端是否支持 24 位真彩色；否则绘制后转换为最接近的 256 色。
    pub truecolor: bool,
    /// 整个界面的背景。
    pub bg: Color,
    /// 弹窗背景，比 `bg` 略突出。
    pub popup_bg: Color,
    pub fg: Color,
    /// 次要文字（标签、说明）。
    pub dim: Color,
    /// 更弱的文字（单位、编号）。
    pub off: Color,
    /// 进度条轨道、分隔线。
    pub track: Color,
    pub border: Color,
    pub title: Color,
    pub accent: Color,
    /// 选中行背景。
    pub selection: Color,
    /// 鼠标悬停在可点击的行或按钮上时的背景：介于背景与选中色之间的淡强调色，文字同时变为强调色。
    pub hover: Color,
    pub green: Color,
    pub yellow: Color,
    pub red: Color,
    pub blue: Color,
    /// 下行流量。
    pub rx: Color,
    /// 上行流量。
    pub tx: Color,
    /// 进度条未填充格子（btop 的 meter_bg）。
    pub meter_bg: Color,
    /// 绿 → 黄 → 红 的 101 级渐变（下标为百分比）。
    ramp: Vec<Color>,
}

const fn rgb(hex: u32) -> Color {
    Color::Rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

impl Theme {
    pub fn new(mode: Mode) -> Self {
        match mode {
            Mode::Dark => Self::dark(),
            Mode::Light => Self::light(),
        }
    }

    /// 深色：黑紫底、薰衣草紫与玫粉点缀，灵感来自库洛米的配色。
    pub fn dark() -> Self {
        let (green, yellow, red) = (rgb(0x8fd8b5), rgb(0xf5c46e), rgb(0xff5f8f));
        Self {
            mode: Mode::Dark,
            truecolor: true,
            bg: rgb(0x17131d),
            popup_bg: rgb(0x221b2c),
            fg: rgb(0xe4dcef),
            dim: rgb(0x9d90b5),
            off: rgb(0x6b5f82),
            track: rgb(0x2a2237),
            border: rgb(0x4d3f66),
            title: rgb(0xf6efff),
            accent: rgb(0xb98cf5),
            selection: rgb(0x322742),
            hover: rgb(0x2e2442),
            green,
            yellow,
            red,
            blue: rgb(0x9fb2ff),
            rx: rgb(0xb98cf5),
            tx: rgb(0xff7eb8),
            meter_bg: rgb(0x3a2f4b),
            ramp: ramp(&[green, yellow, red]),
        }
    }

    /// 浅色：奶白底、天空蓝与樱花粉点缀，灵感来自玉桂狗的配色。
    pub fn light() -> Self {
        let (green, yellow, red) = (rgb(0x3c9a7c), rgb(0xc98a1e), rgb(0xd9507a));
        Self {
            mode: Mode::Light,
            truecolor: true,
            bg: rgb(0xf8fbff),
            popup_bg: rgb(0xeaf4fd),
            fg: rgb(0x3b4c68),
            dim: rgb(0x6f84a3),
            off: rgb(0xa3b3c9),
            track: rgb(0xdce8f5),
            border: rgb(0xaccdee),
            title: rgb(0x264573),
            accent: rgb(0x3e8fd8),
            selection: rgb(0xdbebfb),
            hover: rgb(0xe6f0fb),
            green,
            yellow,
            red,
            blue: rgb(0x3e8fd8),
            rx: rgb(0x3e8fd8),
            tx: rgb(0xe0679a),
            meter_bg: rgb(0xdfe9f4),
            ramp: ramp(&[green, yellow, red]),
        }
    }

    /// 数值对应的颜色（0–100，越高越红）。
    pub fn level(&self, pct: f64) -> Color {
        pick(&self.ramp, pct)
    }
}

/// 在 101 级渐变中取百分比对应的颜色。
pub fn pick(ramp: &[Color], pct: f64) -> Color {
    ramp[(pct.clamp(0.0, 100.0).round() as usize).min(ramp.len() - 1)]
}

/// 在若干颜色之间线性插值，生成 101 级渐变。
fn ramp(stops: &[Color]) -> Vec<Color> {
    let rgb = |c: Color| match c {
        Color::Rgb(r, g, b) => (r as f64, g as f64, b as f64),
        _ => (0.0, 0.0, 0.0),
    };
    (0..=100)
        .map(|i| {
            let t = i as f64 / 100.0 * (stops.len() - 1) as f64;
            let k = (t.floor() as usize).min(stops.len() - 2);
            let f = t - k as f64;
            let (a, b) = (rgb(stops[k]), rgb(stops[k + 1]));
            let mix = |x: f64, y: f64| (x + (y - x) * f).round() as u8;
            Color::Rgb(mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
        })
        .collect()
}

// ─── 颜色能力 ───────────────────────────────────────────────────

/// 通过 `COLORTERM` 判断真彩色支持（truecolor / 24bit）。
pub fn supports_truecolor() -> bool {
    truecolor_from_env(
        std::env::var("COLORTERM").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    )
}

pub fn truecolor_from_env(colorterm: Option<&str>, term: Option<&str>) -> bool {
    let ct = colorterm.unwrap_or("").to_ascii_lowercase();
    if ct == "truecolor" || ct == "24bit" {
        return true;
    }
    let term = term.unwrap_or("").to_ascii_lowercase();
    term.contains("truecolor") || term.contains("24bit") || term.contains("direct")
}

/// 把 RGB 转换为 xterm 256 色中最接近的颜色（6×6×6 色立方或灰阶）。
pub fn to_256(c: Color) -> Color {
    let Color::Rgb(r, g, b) = c else { return c };
    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let nearest = |v: u8| {
        LEVELS
            .iter()
            .enumerate()
            .min_by_key(|(_, l)| (**l as i32 - v as i32).abs())
            .map(|(i, _)| i)
            .unwrap_or(0)
    };
    let (ri, gi, bi) = (nearest(r), nearest(g), nearest(b));
    let cube = (LEVELS[ri], LEVELS[gi], LEVELS[bi]);
    let dist = |a: (u8, u8, u8)| {
        let d = |x: u8, y: u8| (x as i32 - y as i32).pow(2);
        d(a.0, r) + d(a.1, g) + d(a.2, b)
    };
    // 灰阶 232–255：8, 18, …, 238
    let avg = (r as u32 + g as u32 + b as u32) / 3;
    let gi_idx = ((avg.saturating_sub(8)) / 10).min(23) as u8;
    let gv = 8 + gi_idx * 10;
    if dist((gv, gv, gv)) < dist(cube) {
        Color::Indexed(232 + gi_idx)
    } else {
        Color::Indexed(16 + 36 * ri as u8 + 6 * gi as u8 + bi as u8)
    }
}

// ─── 探测 ───────────────────────────────────────────────────────

/// Termux 对 DA2（次要设备属性）查询的固定应答：自称 xterm 320，真正的 xterm 早已是更高的版本号。
/// Google Play 版与 F-Droid / GitHub 版相同；由终端应答，所以经 SSH 连接时也能识别。
const TERMUX_DA2: &str = "\x1b[>41;320;0c";

/// 启动时向终端查询到的信息。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Probe {
    /// 背景色（0–1 分量）；没有查询或终端不支持时为 `None`。
    pub background: Option<(f64, f64, f64)>,
    /// 终端是手机上的 Termux。
    pub termux: bool,
}

impl Probe {
    fn parse(resp: &str) -> Self {
        Self {
            background: parse_osc11(resp),
            termux: resp.contains(TERMUX_DA2),
        }
    }

    /// 按背景色决定主题；没有查到时依次使用 `COLORFGBG` 与深色。
    pub fn mode(&self) -> Mode {
        if let Some((r, g, b)) = self.background {
            return mode_for_rgb(r, g, b);
        }
        std::env::var("COLORFGBG")
            .ok()
            .and_then(|v| mode_from_colorfgbg(&v))
            .unwrap_or(Mode::Dark)
    }
}

/// 向终端查询背景色（`background`）与终端类型（`kind`），都不需要时不发送查询。
/// 需在原始模式下调用。
pub fn probe(background: bool, kind: bool) -> Probe {
    let query = probe_query(background, kind, &std::env::var("TERM").unwrap_or_default());
    if query.is_empty() {
        return Probe::default();
    }
    // 终端总会应答 DA1 且排在最后，正常情况下很快结束；1.5s 上限用于高延迟 SSH。
    // 若应答在放弃等待后才到达，会被 crossterm 当作按键解析并卡住输入，所以宁可多等。
    query_terminal(&query, Duration::from_millis(1500))
        .map(|resp| Probe::parse(&resp))
        .unwrap_or_default()
}

/// 要发送的查询。Termux 的 TERM 是 xterm-256color，其他类型（tmux、Linux 控制台等）不必询问终端类型。
fn probe_query(background: bool, kind: bool, term: &str) -> String {
    let mut q = String::new();
    if background {
        q.push_str("\x1b]11;?\x1b\\");
    }
    if kind && term.starts_with("xterm") {
        q.push_str("\x1b[>c");
    }
    q
}

/// 亮度 > 0.5 视为浅色背景。
pub fn mode_for_rgb(r: f64, g: f64, b: f64) -> Mode {
    if 0.2126 * r + 0.7152 * g + 0.0722 * b > 0.5 {
        Mode::Light
    } else {
        Mode::Dark
    }
}

/// `COLORFGBG="前景;背景"`，背景为 7 或 15（白色）时为浅色。
pub fn mode_from_colorfgbg(v: &str) -> Option<Mode> {
    let bg: u8 = v.rsplit(';').next()?.trim().parse().ok()?;
    Some(if bg == 7 || bg == 15 { Mode::Light } else { Mode::Dark })
}

/// 解析 OSC 11 应答：`ESC ] 11 ; rgb:RRRR/GGGG/BBBB (BEL | ESC \)`，返回 0–1 分量。
pub fn parse_osc11(resp: &str) -> Option<(f64, f64, f64)> {
    let start = resp.find("]11;")? + 4;
    let body = &resp[start..];
    let body = body.strip_prefix("rgba:").or_else(|| body.strip_prefix("rgb:"))?;
    let end = body.find(['\x07', '\x1b']).unwrap_or(body.len());
    let mut parts = body[..end].split('/').map(|h| {
        let h = h.get(..h.len().min(4))?;
        let v = u32::from_str_radix(h, 16).ok()?;
        let max = (1u32 << (4 * h.len())) - 1;
        (max > 0).then(|| v as f64 / max as f64)
    });
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// 发送查询并返回收到的应答。末尾附带 DA1 查询：所有终端都会应答 DA1，且按顺序应答，
/// 收到它就说明前面的查询已应答完（或终端不支持），可立即结束等待。
fn query_terminal(query: &str, timeout: Duration) -> Option<String> {
    use std::io::{IsTerminal, Write};
    use std::os::fd::AsFd;

    let stdin = std::io::stdin();
    if !stdin.is_terminal() || !std::io::stdout().is_terminal() {
        return None;
    }
    let mut out = std::io::stdout();
    out.write_all(query.as_bytes()).ok()?;
    out.write_all(b"\x1b[c").ok()?;
    out.flush().ok()?;

    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let ms = left.as_millis().min(u16::MAX as u128) as u16;
        let fd = stdin.as_fd();
        let mut fds = [nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN)];
        match nix::poll::poll(&mut fds, ms) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return None,
        }
        let n = nix::unistd::read(stdin.as_fd(), &mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        // DA1 应答形如 ESC [ ? ... c，它总是排在其他应答之后（DA2 的应答以 ESC [ > 开头）
        let da1_done = text.find("\x1b[?").is_some_and(|i| text[i..].contains('c'));
        if da1_done {
            // 丢弃同一批次中可能残留的字节，避免进入 crossterm 的输入解析
            let _ = nix::sys::termios::tcflush(stdin.as_fd(), nix::sys::termios::FlushArg::TCIFLUSH);
            return Some(text.into_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osc11_responses() {
        let (r, g, b) = parse_osc11("\x1b]11;rgb:ffff/ffff/ffff\x1b\\").unwrap();
        assert_eq!((r, g, b), (1.0, 1.0, 1.0));
        let (r, _, _) = parse_osc11("\x1b]11;rgb:1d1d/2020/2121\x07\x1b[?62;c").unwrap();
        assert!((r - 0x1d1d as f64 / 65535.0).abs() < 1e-9);
        let (r, g, b) = parse_osc11("\x1b]11;rgb:fb/f1/c7\x07").unwrap();
        assert_eq!(mode_for_rgb(r, g, b), Mode::Light);
        assert!(parse_osc11("\x1b[?62;c").is_none());
        assert!(parse_osc11("\x1b]11;rgb:zz/00/00\x07").is_none());
    }

    #[test]
    fn luminance_threshold() {
        assert_eq!(mode_for_rgb(0.0, 0.0, 0.0), Mode::Dark);
        assert_eq!(mode_for_rgb(1.0, 1.0, 1.0), Mode::Light);
        assert_eq!(mode_for_rgb(0.11, 0.13, 0.13), Mode::Dark);
    }

    #[test]
    fn color_capability_and_fallback() {
        assert!(truecolor_from_env(Some("truecolor"), None));
        assert!(truecolor_from_env(Some("24bit"), Some("xterm")));
        assert!(!truecolor_from_env(None, Some("xterm-256color")));
        assert!(truecolor_from_env(None, Some("xterm-direct")));
        assert_eq!(to_256(Color::Rgb(255, 0, 0)), Color::Indexed(196));
        assert_eq!(to_256(Color::Rgb(0, 0, 0)), Color::Indexed(16));
        assert_eq!(to_256(Color::Rgb(128, 128, 128)), Color::Indexed(244));
        assert_eq!(to_256(Color::Yellow), Color::Yellow);
        // 主题背景转换后仍是深 / 浅
        assert!(matches!(to_256(Theme::dark().bg), Color::Indexed(232..=235)));
        assert!(matches!(
            to_256(Theme::light().bg),
            Color::Indexed(230 | 231 | 255 | 254 | 229)
        ));
    }

    #[test]
    fn colorfgbg() {
        assert_eq!(mode_from_colorfgbg("0;15"), Some(Mode::Light));
        assert_eq!(mode_from_colorfgbg("15;0"), Some(Mode::Dark));
        assert_eq!(mode_from_colorfgbg("0;default;7"), Some(Mode::Light));
        assert_eq!(mode_from_colorfgbg("garbage"), None);
    }

    #[test]
    fn explicit_settings_skip_detection() {
        assert_eq!(Mode::from_setting("light"), Some(Mode::Light));
        assert_eq!(Mode::from_setting(" DARK "), Some(Mode::Dark));
        assert_eq!(Mode::from_setting("auto"), None);
        // 主题与流量图都指定了时不发送查询
        assert_eq!(probe_query(false, false, "xterm-256color"), "");
        assert_eq!(probe_query(true, false, "xterm-256color"), "\x1b]11;?\x1b\\");
        // 只在 TERM 为 xterm* 时询问终端类型
        assert_eq!(probe_query(false, true, "xterm-256color"), "\x1b[>c");
        assert_eq!(probe_query(false, true, "linux"), "");
        assert_eq!(probe_query(false, true, "tmux-256color"), "");
    }

    #[test]
    fn recognizes_termux() {
        // Termux：支持 OSC 11 与 DA2，最后是 DA1
        let p = Probe::parse("\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[>41;320;0c\x1b[?64;1;2;6;9;15;18;21;22c");
        assert!(p.termux);
        assert_eq!(p.mode(), Mode::Dark);
        // 真正的 xterm、tmux 与不应答 DA2 的终端
        for other in [
            "\x1b[>41;390;0c\x1b[?64;1;2;6;9;15;16;17;18;21;22;28c",
            "\x1b[>84;0;0c\x1b[?1;2;4c",
            "\x1b[?62;c",
        ] {
            assert!(!Probe::parse(other).termux, "{other:?}");
        }
    }

    #[test]
    fn ramp_endpoints_and_levels() {
        let t = Theme::dark();
        assert_eq!(t.level(0.0), t.green);
        assert_eq!(t.level(100.0), t.red);
        assert_eq!(t.level(500.0), t.red);
        assert_eq!(t.level(50.0), t.yellow);
        assert_ne!(Theme::light().bg, Theme::dark().bg);
    }
}
