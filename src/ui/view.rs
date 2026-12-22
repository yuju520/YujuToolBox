//! 界面绘制。所有颜色都取自 [`Theme`]，以便在深色 / 浅色主题间切换。

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use super::app::{App, Focus, Hit, ListKind, Modal, PAGE_KEYS, PAGES, Page, ShownKey, Tab};
use super::theme::Theme;
use super::widgets::{self, ChartStyle};
use crate::exec::{ExecMode, Job, JobStatus, Privilege, Step};
use crate::i18n::{tr, tr_str};
use crate::ops::{self, Input, Plan, Risk};
use crate::pkg::CATALOG;
use crate::system::{Snapshot, human_bytes, human_duration, human_rate};

const SIDEBAR_WIDTH: u16 = 26;
/// 功能页左右分栏所需的最小宽度（列表 34 + 右侧 40）；更窄时上下排列。
const SPLIT_MIN: u16 = 74;
/// 主区域窄于此宽度时，功能栏与功能页不再并排，只显示当前焦点所在的一侧。
const NARROW_WIDTH: u16 = SIDEBAR_WIDTH + SPLIT_MIN;

// ─── 基础样式 ───────────────────────────────────────────────────

pub(super) fn card<'a>(t: &Theme, title: impl Into<Line<'a>>) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(t.border))
        .title(title.into().style(Style::default().fg(t.title).bold()))
}

/// 标题两侧带空格的卡片。
pub(super) fn titled<'a>(t: &Theme, title: &str) -> Block<'a> {
    card(t, format!(" {} ", crate::i18n::tr_str(title)))
}

pub(super) fn selected(t: &Theme) -> Style {
    Style::default()
        .bg(t.selection)
        .fg(t.title)
        .add_modifier(Modifier::BOLD)
}

/// 安装情况统一的标记：未安装为 ✘，已安装为 ✔；与安装无关的文字返回 None。
pub(super) fn install_mark(s: &str) -> Option<&'static str> {
    let not = [
        "未安装",
        tr("未安装"),
        "源中无",
        tr("源中无"),
        "软件源中没有",
        tr("软件源中没有"),
    ];
    let yes = ["已安装", tr("已安装")];
    if not.iter().any(|k| s.contains(k)) {
        Some("✘")
    } else if yes.iter().any(|k| s.contains(k)) {
        Some("✔")
    } else {
        None
    }
}

/// 在安装情况前加上 ✔ / ✘（已有标记或与安装无关时原样返回）。
pub(super) fn with_install_mark(s: &str) -> String {
    match install_mark(s) {
        Some(m) if !s.starts_with(['✔', '✘']) => format!("{m} {s}"),
        _ => s.to_string(),
    }
}

pub(super) fn dim(t: &Theme) -> Style {
    Style::default().fg(t.dim)
}

pub(super) fn display_width(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

/// 按显示宽度（中文占 2 列）右侧补空格；超长时截断并加省略号。
pub(super) fn pad(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w <= width {
        return format!("{s}{}", " ".repeat(width - w));
    }
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        if used + cw + 1 > width {
            break;
        }
        out.push(c);
        used += cw;
    }
    out.push('…');
    used += 1;
    out + &" ".repeat(width.saturating_sub(used))
}

/// 登记带边框列表 / 表格的可点击行。`header` 为表头行数，`item_h` 为每项行数。
fn register_rows(app: &App, outer: Rect, header: u16, item_h: u16, offset: usize, len: usize, kind: ListKind) {
    let inner = Rect::new(
        outer.x + 1,
        outer.y + 1,
        outer.width.saturating_sub(2),
        outer.height.saturating_sub(2),
    );
    app.register(inner, Hit::List(kind));
    let mut y = inner.y + header;
    let mut idx = offset;
    while idx < len && y + item_h <= inner.y + inner.height {
        app.register(Rect::new(inner.x, y, inner.width, item_h), Hit::Row(kind, idx));
        y += item_h;
        idx += 1;
    }
}

/// 按显示宽度左侧补空格（右对齐）；超长时截断。
pub(super) fn lpad(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w >= width {
        return pad(s, width);
    }
    format!("{}{s}", " ".repeat(width - w))
}

fn history(h: &std::collections::VecDeque<u64>) -> Vec<f64> {
    h.iter().map(|v| *v as f64).collect()
}

// ─── 总框架 ─────────────────────────────────────────────────────

pub fn draw(f: &mut Frame, app: &App) {
    app.hits.borrow_mut().clear();
    let t = &app.theme;
    // 先铺满主题背景色与前景色，后续部件在此之上绘制
    f.render_widget(Block::new().style(Style::default().bg(t.bg).fg(t.fg)), f.area());
    // 概览常驻顶部；下方为左侧功能栏 + 当前功能页
    let [top, main, footer] = Layout::vertical([
        Constraint::Length(overview_height(app, f.area())),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    draw_overview(f, app, top);
    app.narrow.set(main.width < NARROW_WIDTH);
    // 显示私钥时模拟终端最大化：不显示功能栏（← / Esc 返回），概览只留两行（见 main_min）
    let full = app.narrow.get() || app.key_view();
    let body = if full {
        // 窄屏：主菜单与功能页分开显示，← / Esc 返回主菜单，→ / Enter 进入功能页
        if app.focus == Focus::Sidebar {
            draw_sidebar(f, app, main);
            None
        } else {
            Some(main)
        }
    } else {
        let [sidebar, body] = Layout::horizontal([Constraint::Length(SIDEBAR_WIDTH), Constraint::Min(0)]).areas(main);
        draw_sidebar(f, app, sidebar);
        Some(body)
    };
    if let Some(body) = body {
        draw_body(f, app, body);
        if full {
            back_button(f, app, body);
        }
    }
    draw_corner_logo(f, t, main);
    draw_footer(f, app, footer);
    let modal_hits = app.hits.borrow().len();
    match &app.modal {
        Some(Modal::Help) => draw_help(f, app),
        Some(Modal::Search { query, selected }) => draw_search(f, app, query, *selected),
        Some(Modal::Quit { ok }) => draw_quit(f, app, *ok),
        Some(Modal::Language {
            selected,
            touched,
            first_run,
            ok,
        }) => draw_language(f, app, app.lang_choice(*selected, *touched), *first_run, *ok),
        Some(Modal::Terms { ok, scroll }) => draw_terms(f, app, *scroll, *ok),
        Some(Modal::FontHelp { scroll }) => draw_font_help(f, app, *scroll),
        Some(Modal::ExecShell { ok }) => draw_exec_shell(f, app, *ok),
        Some(Modal::Reboot { reason, ok }) => draw_reboot(f, app, reason, *ok),
        Some(Modal::Input { id, value, error, ok }) => draw_input(f, app, id, value, error.as_deref(), *ok),
        Some(Modal::Choice { id, selected, ok }) => draw_choice(f, app, id, *selected, *ok),
        Some(Modal::Tools {
            marked,
            cursor,
            error,
            ok,
            ..
        }) => draw_tools_modal(f, app, marked, *cursor, error.as_deref(), *ok),
        Some(Modal::Multi {
            id,
            marked,
            cursor,
            error,
            ok,
        }) => draw_multi(f, app, id, marked, *cursor, error.as_deref(), *ok),
        Some(Modal::Pick {
            id,
            option,
            items,
            marked,
            cursor,
            error,
            ok,
        }) => draw_pick(f, app, (id, option), items, marked, *cursor, error.as_deref(), *ok),
        Some(Modal::Confirm { id, plan, mode, ok }) => draw_confirm(f, app, id, plan, *mode, *ok),
        None => {}
    }
    // 弹窗打开时只高亮弹窗里的选项与按钮
    let from = if app.modal.is_some() { modal_hits } else { 0 };
    draw_hover(f, app, from);
    if !t.truecolor {
        downgrade_colors(f.buffer_mut());
    }
}

/// 鼠标悬停高亮：指针下可点击的行（分类、功能、选项）或按钮铺上 `hover` 背景。
/// 已有背景色的格子（选中行、选中按钮）保持不变。
fn draw_hover(f: &mut Frame, app: &App, from: usize) {
    let Some((x, y)) = app.hover else { return };
    let t = &app.theme;
    let hits = app.hits.borrow();
    let Some((r, hit)) = hits
        .get(from..)
        .unwrap_or_default()
        .iter()
        .rev()
        .find(|(r, _)| x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height)
    else {
        return;
    };
    if !matches!(
        hit,
        Hit::Page(_)
            | Hit::Row(..)
            | Hit::Button(_)
            | Hit::Back
            | Hit::Tab(_)
            | Hit::Key(_)
            | Hit::Press(_)
            | Hit::Lang
    ) {
        return;
    }
    let r = r.intersection(f.area());
    let buf = f.buffer_mut();
    let plain = |bg: Color| bg == t.bg || bg == t.popup_bg || bg == Color::Reset;
    // 已有背景色（选中行、选中按钮）时保持不变
    if (r.x..r.x + r.width).any(|cx| (r.y..r.y + r.height).any(|cy| !plain(buf[(cx, cy)].bg))) {
        return;
    }
    for cy in r.y..r.y + r.height {
        for cx in r.x..r.x + r.width {
            let cell = &mut buf[(cx, cy)];
            cell.set_bg(t.hover);
            // 普通文字变为强调色，图标保留原有颜色
            if cell.fg == t.fg || cell.fg == t.dim {
                cell.set_fg(t.accent);
            }
        }
    }
    // 分类与功能列表项间有空行时，和选中行一样向上下各延伸半行
    if matches!(hit, Hit::Page(_) | Hit::Row(ListKind::Items, _)) && r.height == 1 {
        let blank = |buf: &ratatui::buffer::Buffer, y: u16| {
            (r.x..r.x + r.width).all(|cx| buf[(cx, y)].symbol() == " " && buf[(cx, y)].bg == t.bg)
        };
        for (y, ch) in [(r.y.checked_sub(1), "▄"), (Some(r.y + 1), "▀")] {
            let Some(y) = y.filter(|y| *y < buf.area.y + buf.area.height) else {
                continue;
            };
            if blank(buf, y) {
                for cx in r.x..r.x + r.width {
                    buf[(cx, y)].set_symbol(ch).set_fg(t.hover);
                }
            } else {
                // 与选中行相邻、共用一行间隔时：间隔行一半是选中色，另一半补上悬停色，保持同样高度
                let other = if ch == "▄" { "▀" } else { "▄" };
                let shared = (r.x..r.x + r.width).all(|cx| buf[(cx, y)].symbol() == other && buf[(cx, y)].bg == t.bg);
                if shared {
                    for cx in r.x..r.x + r.width {
                        buf[(cx, y)].set_bg(t.hover);
                    }
                }
            }
        }
    }
}

fn draw_body(f: &mut Frame, app: &App, body: Rect) {
    match app.current_page() {
        Page::Cat(_) => super::console::draw_console(f, app, body),
        Page::Jobs => draw_jobs(f, app, body),
    }
}

/// 窄屏功能页顶部边框上的「‹ 返回」按钮（回到主菜单）。
fn back_button(f: &mut Frame, app: &App, body: Rect) {
    let label = format!(" ‹ {} ", tr("返回"));
    let w = display_width(&label) as u16;
    if body.width < w + 24 || body.height == 0 {
        return;
    }
    let x = body.x + body.width - w - 6;
    f.buffer_mut()
        .set_string(x, body.y, &label, Style::default().fg(app.theme.accent).bold());
    app.register(Rect::new(x, body.y, w, 1), Hit::Back);
}

/// 窄屏下上下排列时列表区的高度：有执行输出时列表紧凑排列，把空间留给输出。
pub(super) fn stacked_list_height(rows: usize, output: bool, height: u16) -> u16 {
    let rows = rows as u16;
    let want = if output { rows + 2 } else { rows * 2 + 3 };
    let cap = if output { height / 3 } else { height / 2 };
    want.min(cap).max(5.min(height))
}

/// 终端不支持真彩色时，把缓冲区中的 RGB 颜色换成最接近的 256 色。
fn downgrade_colors(buf: &mut ratatui::buffer::Buffer) {
    for cell in buf.content.iter_mut() {
        cell.fg = super::theme::to_256(cell.fg);
        cell.bg = super::theme::to_256(cell.bg);
    }
}

/// 某分类下是否有正在运行的任务。
fn running_in(app: &App, page: Page) -> usize {
    match page {
        Page::Jobs => app.jobs.running(),
        Page::Cat(c) => app
            .jobs
            .jobs
            .iter()
            .filter(|j| {
                j.status.is_running()
                    && ops::find(j.origin).is_some_and(|i| super::app::page_groups(c).contains(&i.category))
            })
            .count(),
    }
}

fn draw_sidebar(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let focused = app.focus == Focus::Sidebar;
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if focused { t.accent } else { t.border }))
        .title(Span::styled(
            format!(" {} ", tr("功能")),
            Style::default().fg(t.title).bold(),
        ));
    let inner = outer.inner(area);
    f.render_widget(outer, area);
    app.register(area, Hit::Sidebar);
    let n = PAGES.len() as u16;
    // 窄屏全宽的主菜单放不下一列（9 个分类 + logo）时排成两列（先竖后横：1–5 | 6–9），
    // 省下的行给上方的信息框
    let grid = inner.width >= GRID_MIN_W && inner.height < n + 1;
    let rows_n = if grid { n.div_ceil(2) } else { n };
    // 底部的状态行（身份、主题、演练模式）在高度不够时让位，保证 9 个分类都能显示
    let info_h = 2 + u16::from(app.jobs.dry_run);
    let info_h = if inner.height >= rows_n + info_h + u16::from(grid) {
        info_h
    } else {
        0
    };
    let [menu, info] = Layout::vertical([Constraint::Min(0), Constraint::Length(info_h)]).areas(inner);

    // 每个分类一行；空间足够时项之间空一行，选中背景上下各延伸半行
    let step = if !grid && menu.height > n * 2 { 2 } else { 1 };
    let top = u16::from(step == 2);
    let col_w = if grid { (menu.width - 1) / 2 } else { menu.width };
    let buf = f.buffer_mut();
    for (i, page) in PAGES.iter().enumerate() {
        let (col, line) = if grid {
            (i as u16 / rows_n, i as u16 % rows_n)
        } else {
            (0, i as u16)
        };
        let y = menu.y + top + line * step;
        if y >= menu.y + menu.height {
            break;
        }
        let is_sel = i == app.page;
        let row = Rect::new(menu.x + col * (col_w + 1), y, col_w, 1);
        app.register(row, Hit::Page(i));
        let (title_style, num_style) = if is_sel && focused {
            buf.set_style(row, Style::default().bg(t.accent));
            let s = Style::default().bg(t.accent).fg(t.bg);
            (s.bold(), s)
        } else if is_sel {
            buf.set_style(row, Style::default().bg(t.selection));
            // 整格竖条：与上下半行的 ▄ / ▀ 连成一条没有缺口的竖线
            buf.set_string(row.x, y, "█", Style::default().fg(t.accent));
            (Style::default().fg(t.accent).bold(), Style::default().fg(t.accent))
        } else {
            (Style::default().fg(t.fg), Style::default().fg(t.off))
        };
        if is_sel && step == 2 {
            selection_band(buf, t, row, menu, focused);
        }
        let mut title = format!("{} {}", page.icon(), page.title());
        let running = running_in(app, *page);
        if running > 0 {
            title.push_str(&format!(" ●{running}"));
        }
        buf.set_stringn(row.x + 2, y, &title, row.width.saturating_sub(5) as usize, title_style);
        if row.width > 4 {
            buf.set_string(row.x + row.width - 3, y, PAGE_KEYS[i].to_string(), num_style);
        }
    }

    if grid {
        // 两列之间的分隔线
        let x = menu.x + col_w;
        for line in 0..rows_n.min(menu.height) {
            buf.set_string(x, menu.y + line, "│", Style::default().fg(t.track));
        }
    }

    let max = info.width as usize;
    let mut lines = vec![
        Line::from(Span::styled("─".repeat(max), Style::default().fg(t.border))),
        Line::from(vec![
            Span::styled(
                " ● ",
                Style::default().fg(if app.privilege() == Privilege::Root {
                    t.red
                } else {
                    t.green
                }),
            ),
            Span::styled(app.privilege().label(), Style::default().fg(t.fg)),
            Span::raw("  "),
            // 当前语言，点击切换
            Span::styled(crate::i18n::lang().label(), Style::default().fg(t.accent)),
        ]),
    ];
    if app.jobs.dry_run {
        lines.push(Line::from(Span::styled(
            format!(" ◇ {}", tr("演练模式")),
            Style::default().fg(t.yellow).bold(),
        )));
    }
    if info.height >= 2 {
        let x = info.x + 3 + display_width(app.privilege().label()) as u16 + 2;
        let w = display_width(crate::i18n::lang().label()) as u16;
        app.register(Rect::new(x, info.y + 1, w, 1), Hit::Lang);
    }
    f.render_widget(Paragraph::new(lines), info);
}

/// 两种颜色按比例混合（非 RGB 颜色直接取前者）。
pub(super) fn mix(a: Color, b: Color, k: f64) -> Color {
    match (a, b) {
        (Color::Rgb(r1, g1, b1), Color::Rgb(r2, g2, b2)) => {
            let m = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * k).round() as u8;
            Color::Rgb(m(r1, r2), m(g1, g2), m(b1, b2))
        }
        _ => a,
    }
}

/// 一行渐变色的「YujuToolBox」。
fn logo_spans(t: &Theme) -> Vec<Span<'static>> {
    let name = "YujuToolBox";
    let n = name.chars().count() - 1;
    name.chars()
        .enumerate()
        .map(|(i, ch)| {
            let color = mix(t.accent, t.title, i as f64 / n as f64);
            Span::styled(ch.to_string(), Style::default().fg(color).bold())
        })
        .collect()
}

/// 只有一行空间时用的小樱桃。
const CHERRY_MINI: [&str; 2] = [".gG", "R.R"];

/// 把上下两行像素转成一行字符。
fn cherry_spans(t: &Theme, top: &str, bottom: &str) -> Vec<Span<'static>> {
    let black = Color::Rgb(0, 0, 0);
    // 果实偏向深樱桃红（主题的红色在深色主题下偏粉）；非真彩色终端直接用主题红色
    let cherry = mix(t.red, Color::Rgb(200, 16, 56), 0.75);
    let color = |c: u8| match c {
        b'g' => Some(mix(t.green, black, 0.45)),
        b'G' => Some(mix(t.green, Color::Rgb(220, 255, 120), 0.35)),
        b'D' => Some(mix(cherry, black, 0.55)),
        b'R' => Some(cherry),
        b'H' => Some(mix(t.red, Color::Rgb(255, 90, 140), 0.9)),
        _ => None,
    };
    top.bytes()
        .zip(bottom.bytes())
        .map(|(a, b)| match (color(a), color(b)) {
            (None, None) => Span::raw(" "),
            (Some(a), None) => Span::styled("▀", Style::default().fg(a)),
            (None, Some(b)) => Span::styled("▄", Style::default().fg(b)),
            (Some(a), Some(b)) => Span::styled("▀", Style::default().fg(a).bg(b)),
        })
        .collect()
}

/// 一行的标志：小樱桃 + 名称（+ 版本号）。
fn logo_line(t: &Theme, version: bool) -> Line<'static> {
    let mut spans = cherry_spans(t, CHERRY_MINI[0], CHERRY_MINI[1]);
    spans.push(Span::raw(" "));
    spans.extend(logo_spans(t));
    if version {
        spans.push(Span::styled(
            concat!(" v", env!("YUJU_VERSION")),
            Style::default().fg(t.off),
        ));
    }
    Line::from(spans)
}

/// 产品标志（小樱桃 + 名称 + 版本号）写在功能区底边框的最右侧（屏幕右下角）；
/// 放不下完整名称时只写「樱桃 v版本号」。
fn draw_corner_logo(f: &mut Frame, t: &Theme, main: Rect) {
    if main.height < 2 || main.width < 4 {
        return;
    }
    let room = main.width.saturating_sub(4) as usize;
    let wrap = |spans: Vec<Span<'static>>| {
        let mut v = vec![Span::raw(" ")];
        v.extend(spans);
        v.push(Span::raw(" "));
        Line::from(v)
    };
    let mut line = wrap(logo_line(t, true).spans);
    if line.width() > room {
        let mut spans = cherry_spans(t, CHERRY_MINI[0], CHERRY_MINI[1]);
        spans.push(Span::styled(
            concat!(" v", env!("YUJU_VERSION")),
            Style::default().fg(t.off),
        ));
        line = wrap(spans);
    }
    let w = line.width().min(room) as u16;
    let x = main.x + main.width - 2 - w;
    f.render_widget(line, Rect::new(x, main.y + main.height - 1, w, 1));
}

fn key_hints(app: &App) -> Vec<(&'static str, &'static str)> {
    match &app.modal {
        Some(Modal::Input { .. }) => {
            return vec![
                ("←→/Tab", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("Esc", "取消"),
                ("Ctrl-U", "清空"),
            ];
        }
        Some(Modal::Choice { .. }) => {
            return vec![
                ("↑↓/数字", "选择"),
                ("←→/Tab", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("Esc", "取消"),
            ];
        }
        Some(Modal::Tools { .. }) => {
            return vec![
                ("Space", "勾选"),
                ("a", "全选未安装"),
                ("←→/Tab", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("Esc", "取消"),
            ];
        }
        Some(Modal::Pick { .. }) => {
            return vec![
                ("Space", "勾选"),
                ("←→/Tab", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("Esc", "返回"),
            ];
        }
        Some(Modal::Search { .. }) => {
            return vec![("↑↓", "选择"), ("Enter", "打开"), ("Ctrl-U", "清空"), ("Esc", "关闭")];
        }
        Some(Modal::Language { first_run, .. }) => {
            let mut v = vec![("↑↓/数字", "选择"), ("←→", "切换按钮"), ("Enter", "执行选中的按钮")];
            if !first_run {
                v.push(("Esc", "取消"));
            }
            return v;
        }
        Some(Modal::Terms { .. }) => {
            return vec![
                ("↑↓/PgDn", "滚动"),
                ("←→", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("y", "同意"),
                ("n", "不同意并退出"),
            ];
        }
        Some(Modal::Multi { .. }) => {
            return vec![
                ("Space", "勾选"),
                ("a", "全选/全不选"),
                ("←→/Tab", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("Esc", "取消"),
            ];
        }
        Some(Modal::Confirm {
            mode: ExecMode::Blocked,
            ..
        }) => return vec![("Enter/Esc", "关闭")],
        Some(Modal::FontHelp { .. }) => return vec![("↑↓/PgDn", "滚动"), ("任意键", "关闭")],
        Some(Modal::Confirm { .. } | Modal::Quit { .. } | Modal::Reboot { .. } | Modal::ExecShell { .. }) => {
            return vec![
                ("←→", "切换按钮"),
                ("Enter", "执行选中的按钮"),
                ("y", "确认"),
                ("n/Esc", "取消"),
            ];
        }
        _ => {}
    }
    // 模拟终端显示私钥时只有这些按键（其余按键只提示先保存并清除私钥）
    if app.key_view() {
        return vec![
            ("c", "复制私钥"),
            ("Del×2", "清除私钥"),
            ("↑↓/PgUp/Dn", "滚动"),
            ("←/Esc", "返回"),
            ("q", "退出"),
        ];
    }
    let mut v = if app.focus == Focus::Sidebar {
        vec![("↑↓", "选择分类"), ("→/Enter", "进入")]
    } else {
        match app.current_page() {
            Page::Cat(_) => {
                let tab = app.tab();
                let mut v = Vec::new();
                if app.tabs().len() > 1 {
                    v.push(("←→", "切换标签"));
                }
                v.push(("↑↓", "选择"));
                let docker_tab = matches!(tab, Tab::Containers | Tab::Compose | Tab::Images);
                if docker_tab && !app.docker_installed() {
                    v.extend([("Enter", "安装 Docker"), ("Esc", "返回")]);
                } else {
                    v.extend(super::console::tab_keys(app, tab).into_iter().map(|(_, k, l)| (k, l)));
                    if tab.is_items() && app.showing_output() {
                        v.insert(v.len() - 2, ("s", "保存"));
                    }
                    v.insert(v.len() - 2, ("PgUp/Dn", "滚动"));
                }
                v
            }
            Page::Jobs => vec![
                ("↑↓", "选择记录"),
                ("c", "复制"),
                ("s", "保存"),
                ("S", "保存全部"),
                ("x", "取消任务"),
                ("PgUp/Dn", "滚动"),
            ],
        }
    };
    // 窄屏的提示行会被截断：「返回」放在最前面
    if app.narrow.get() && app.focus == Focus::Content {
        v.retain(|h| h.0 != "←" && h.0 != "Esc");
        v.insert(0, ("←/Esc", "返回"));
    }
    v.extend([("/", "搜索"), ("T", "主题"), ("?", "帮助"), ("q", "退出")]);
    v
}

/// 提示行中按键名对应的按键（组合说明如 `s/r/l/d/u` 不可点击）。
fn hint_code(k: &str) -> Option<ratatui::crossterm::event::KeyCode> {
    use ratatui::crossterm::event::KeyCode;
    Some(match k {
        "Enter" | "→/Enter" | "Enter/Esc" => KeyCode::Enter,
        "Esc" | "←/Esc" | "n/Esc" => KeyCode::Esc,
        "←" => KeyCode::Left,
        "Space" => KeyCode::Char(' '),
        "Del×2" => KeyCode::Delete,
        _ if k.chars().count() == 1 => KeyCode::Char(k.chars().next()?),
        _ => return None,
    })
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    if let Some((msg, _)) = &app.status {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" "),
                Span::styled(msg.clone(), Style::default().fg(t.yellow)),
                Span::styled(format!("  {}", tr("按任意键关闭")), Style::default().fg(t.off)),
            ])),
            area,
        );
        return;
    }
    // 功能键提示可点击（点击等同于按下该键）；切换标签、移动选择、滚动等方向键不可点击
    let mut x = area.x + 1;
    let right = area.x + area.width;
    let buf = f.buffer_mut();
    // 一行放不下时先省掉方向键提示（选择、切换标签、滚动），把位置留给功能键
    let mut hints: Vec<(&str, &str)> = key_hints(app);
    let total: usize = hints.iter().map(|(k, d)| display_width(k) + display_width(d) + 3).sum();
    if total > area.width as usize {
        hints.retain(|(k, _)| hint_code(k).is_some());
    }
    for (key, d) in hints {
        // 按键本身用于判断能否点击，显示时翻译（如「↑↓/数字」）
        let (k, d) = (crate::i18n::tr_str(key), crate::i18n::tr_str(d));
        let k = k.as_str();
        let text = format!("{k} {d}");
        let w = display_width(&text) as u16;
        if x + w > right {
            break;
        }
        buf.set_stringn(x, area.y, k, w as usize, Style::default().fg(t.accent).bold());
        let kw = display_width(k) as u16;
        buf.set_stringn(
            x + kw,
            area.y,
            format!(" {d}"),
            (w - kw) as usize,
            Style::default().fg(t.off),
        );
        if let Some(code) = hint_code(key) {
            app.register(Rect::new(x, area.y, w, 1), Hit::Press(code));
        }
        x += w + 2;
    }
}

// ─── 常驻概览 ───────────────────────────────────────────────────
//
// 四个分组各占一个框：
//   信息（纯文字：系统 | 网络两列） | 资源（详情 + ■ 进度条） | 流量（上下行曲线） | 进程（任务应用）

const OVERVIEW_HEIGHT: u16 = 10;
const LABEL_W: usize = 5;
const PCT_W: usize = 5;
const METERS_MIN: u16 = 34;
/// 资源框完整显示 CPU 型号、内存详情所需的宽度；放得下时才显示进程。
const METERS_WIDE: u16 = 46;
/// 信息框压缩时每列至少保留的宽度（标签 + 内容），IPv4 地址能完整显示。
const SYS_MIN: usize = LABEL_W + 14;
const NET_MIN: usize = LABEL_W + 15;
const TRAFFIC_MIN: u16 = 22;
const PROCS_W: u16 = 32;
/// 信息框两列之间的分隔 ` │ `。
const COL_GAP: usize = 3;

fn pct_span(t: &Theme, p: f64) -> Span<'static> {
    Span::styled(
        format!("{:>4.0}%", p.clamp(0.0, 999.0)),
        Style::default().fg(t.level(p)).bold(),
    )
}

/// `标签 ■■■■■■■■■■  42% 数值`，进度条宽度自适应。
fn meter_row(t: &Theme, width: usize, label: &str, p: f64, value: &str, value_w: usize) -> Line<'static> {
    // 空间不足时先压缩数值列，再压缩进度条
    let mut value_w = value_w.min(width.saturating_sub(LABEL_W + PCT_W + 1 + 3));
    if value_w < 4 {
        value_w = 0;
    }
    let value_total = if value_w > 0 { value_w + 1 } else { 0 };
    let bar_w = width.saturating_sub(LABEL_W + PCT_W + value_total);
    let mut spans = vec![Span::styled(
        pad(&info_label(label), LABEL_W),
        Style::default().fg(t.fg),
    )];
    spans.extend(widgets::meter(t, p, bar_w));
    spans.push(pct_span(t, p));
    if value_w > 0 {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(pad(value, value_w), dim(t)));
    }
    Line::from(spans)
}

/// 信息与资源标签的译文：标签列只有 4 列宽，「系统」在这里用缩写（其他地方是分类名）。
fn info_label(k: &str) -> String {
    if k == "系统" && !crate::i18n::is_zh() {
        "OS".into()
    } else {
        crate::i18n::tr_str(k)
    }
}

/// 两行一组的资源项：第一行 `标签 详情`，第二行缩进的 ■ 进度条与百分比。
fn detail_meter(t: &Theme, width: usize, label: &str, detail: &str, p: f64) -> [Line<'static>; 2] {
    let rest = width.saturating_sub(LABEL_W);
    [
        Line::from(vec![
            Span::styled(pad(&info_label(label), LABEL_W), Style::default().fg(t.title).bold()),
            Span::styled(pad(detail, rest), Style::default().fg(t.fg)),
        ]),
        {
            let mut spans = vec![Span::raw(" ".repeat(LABEL_W.min(width)))];
            spans.extend(widgets::meter(t, p, rest.saturating_sub(PCT_W)));
            if rest >= PCT_W {
                spans.push(pct_span(t, p));
            }
            Line::from(spans)
        },
    ]
}

/// 概览分组框：边框与标题使用分组色。
fn group<'a>(title: &str, color: Color) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color))
        .title(Span::styled(
            format!(" {} ", crate::i18n::tr_str(title)),
            Style::default().fg(color).bold(),
        ))
}

/// 信息框中的一行：标签、内容、内容样式。
pub(super) type InfoRow = (&'static str, String, Style);

fn col_width(rows: &[InfoRow]) -> usize {
    LABEL_W + rows.iter().map(|r| display_width(&r.1)).max().unwrap_or(0)
}

/// 信息框的两列：系统（主机、架构、运行、拥塞控制 · 队列算法、系统、内核）
/// 与网络（位置〔中文国名〕、时区、IPv4、IPv6、运营商）。
pub(super) fn info_columns(app: &App, s: &Snapshot) -> (Vec<InfoRow>, Vec<InfoRow>) {
    let t = &app.theme;
    let fg = Style::default().fg(t.fg);
    let congestion = |cc: &str, qdisc: &str| match (cc.is_empty(), qdisc.is_empty()) {
        (true, true) => "-".to_string(),
        (false, true) => cc.to_string(),
        (true, false) => format!("- · {qdisc}"),
        (false, false) => format!("{cc} · {qdisc}"),
    };
    // 所有界面统一顺序：短的项在前，较长的项（系统、内核、IP、ISP）在后；
    // 窄屏时长项连同其后的项在下面各占一整行，顺序不变
    let sys = vec![
        ("主机", s.hostname.clone(), Style::default().fg(t.title).bold()),
        ("架构", s.arch.clone(), fg),
        ("运行", human_duration(s.uptime_secs), fg),
        // 拥塞控制与队列算法合成一项，如「bbr · fq」
        ("TCP", congestion(&s.tcp_congestion, &s.qdisc), fg),
        ("系统", s.os.clone(), fg),
    ];

    // 本机地址：优先默认路由所在网卡
    let local = |v6: bool| {
        let usable = |a: &&String| a.contains(':') == v6 && a.as_str() != "::1";
        s.net
            .iter()
            .filter(|n| s.default_iface.as_deref() == Some(n.name.as_str()))
            .chain(s.net.iter())
            .find_map(|n| n.addrs.iter().find(usable))
            .cloned()
    };
    let public = app.public.as_ref();
    let pending = app.public_pending();
    let addr = |public: Option<&String>, local: Option<String>| match (public, local) {
        (Some(p), Some(l)) if *p != l => format!("{p} ({} {l})", tr("内网")),
        (Some(p), _) => p.clone(),
        (None, Some(l)) => l,
        (None, None) if pending => tr("查询中…").into(),
        (None, None) => tr("未配置").into(),
    };
    let ipv4 = addr(public.and_then(|p| p.ipv4.as_ref()), local(false));
    let ipv6 = addr(public.and_then(|p| p.ipv6.as_ref()), local(true));
    let isp = match public.and_then(|p| p.isp.clone()) {
        Some(isp) => isp,
        None if pending => tr("查询中…").into(),
        None if !app.config.network.lookup_public_ip => tr("未查询（配置已关闭）").into(),
        None => tr("未知").into(),
    };
    // 出口 IP 所在地：只显示中文国名（未收录的国家显示代码）
    let location = match public.and_then(|p| p.country.as_deref()) {
        Some(code) => match crate::net::country_name(code) {
            Some(name) => tr(name).to_string(),
            None => code.to_string(),
        },
        None if pending => tr("查询中…").into(),
        None if !app.config.network.lookup_public_ip => tr("未查询（配置已关闭）").into(),
        None => tr("未知").into(),
    };
    let net = vec![
        ("位置", location, fg),
        ("时区", format!("{} ({})", s.timezone, s.utc_offset), fg),
        ("IPv4", ipv4, fg),
        ("IPv6", ipv6, fg),
        ("ISP", isp, fg),
    ];
    (sys, net)
}

/// 窄窗口（如手机）下的布局：信息框占满整行放在最上面，左右两列（系统 | 网络），
/// 放不进半列的长内容在下面独占一行。返回完整显示所需的高度；宽窗口返回 None
/// （信息框与资源等并排）。
fn narrow_info_height(sys: &[InfoRow], net: &[InfoRow], width: u16) -> Option<u16> {
    let full_min = (2 + SYS_MIN + COL_GAP + NET_MIN) as u16;
    if width >= full_min + METERS_MIN {
        return None;
    }
    let inner = width.saturating_sub(2) as usize;
    Some(narrow_layout(sys, net, inner, usize::MAX).rows() as u16 + 2)
}

fn item_width(r: &InfoRow) -> usize {
    LABEL_W + display_width(&r.1)
}

/// 窄屏信息框的排列：放得进半列的项左右两列对齐；每列从第一个放不进的项开始
/// （通常是系统、IPv4/IPv6），其后的项在下面各占一整行。
struct NarrowInfo {
    left_w: usize,
    pairs: Vec<(Option<InfoRow>, Option<InfoRow>)>,
    full: Vec<InfoRow>,
}

impl NarrowInfo {
    fn rows(&self) -> usize {
        self.pairs.len() + self.full.len()
    }
}

/// 最多 `max_rows` 行。时区放不进半列时去掉 UTC 偏移；仍放不下时按重要程度去掉次要的项。
fn narrow_layout(sys: &[InfoRow], net: &[InfoRow], width: usize, max_rows: usize) -> NarrowInfo {
    let left_w = width.saturating_sub(COL_GAP) / 2;
    let right_w = width.saturating_sub(COL_GAP + left_w);
    // 窄屏时架构放在右列时区下面（左列常比右列多，这样两列更均衡，省出一行）
    let arch: Vec<InfoRow> = sys.iter().filter(|r| r.0 == "架构").cloned().collect();
    let sys: Vec<InfoRow> = sys.iter().filter(|r| r.0 != "架构").cloned().collect();
    let mut net: Vec<InfoRow> = net.to_vec();
    let at = net.iter().position(|r| r.0 == "时区").map_or(net.len(), |i| i + 1);
    net.splice(at..at, arch);
    let (sys, net) = (&sys[..], &net[..]);
    // 每列从第一个放不进半列的项开始，其后的项都移到下面各占一整行，保持统一顺序
    // （IPv6 太长时 IPv4 也随之独占一行，两者挨在一起）
    let cut_at = |rows: &[InfoRow], w: usize| rows.iter().position(|r| item_width(r) > w).unwrap_or(rows.len());
    let split_at = |rows: &[InfoRow], mut cut: usize| -> (Vec<InfoRow>, Vec<InfoRow>) {
        cut = cut.min(rows.len());
        if cut > 0 && cut < rows.len() && rows[cut].0 == "IPv6" && rows[cut - 1].0 == "IPv4" {
            cut -= 1;
        }
        (rows[..cut].to_vec(), rows[cut..].to_vec())
    };
    let build = |sys: &[InfoRow], net: &[InfoRow]| {
        let (mut lc, mut rc) = (cut_at(sys, left_w), cut_at(net, right_w));
        // 一列有项移到下面通栏时，另一列也不比它多出配对行，避免对面留空、通栏排在后面
        if lc < sys.len() {
            rc = rc.min(lc);
        }
        if rc < net.len() {
            lc = lc.min(rc);
        }
        let (ls, ll) = split_at(sys, lc);
        let (rs, rl) = split_at(net, rc);
        let n = ls.len().max(rs.len());
        NarrowInfo {
            left_w,
            pairs: (0..n).map(|i| (ls.get(i).cloned(), rs.get(i).cloned())).collect(),
            full: ll.into_iter().chain(rl).collect(),
        }
    };
    let short_tz: Vec<InfoRow> = net
        .iter()
        .map(|(k, v, st)| {
            let v = if *k == "时区" {
                shorten(v, right_w.saturating_sub(LABEL_W))
            } else {
                v.clone()
            };
            (*k, v, *st)
        })
        .collect();
    // 时区放不进半列时直接去掉 UTC 偏移，避免它连同架构挪到下面通栏、右列留空
    let l = build(sys, &short_tz);
    if l.rows() <= max_rows {
        return l;
    }
    let (mut s, mut n) = (sys.to_vec(), short_tz);
    for label in ONE_COL_PRIORITY.iter().rev() {
        s.retain(|r| r.0 != *label);
        n.retain(|r| r.0 != *label);
        let l = build(&s, &n);
        if l.rows() <= max_rows {
            return l;
        }
    }
    build(&s, &n)
}

/// 窄屏信息框：左列系统、右列网络，长内容在下面独占一行，内容完整不截断。
fn draw_info_narrow(f: &mut Frame, app: &App, sys: &[InfoRow], net: &[InfoRow], area: Rect) {
    let t = &app.theme;
    let block = group("信息", t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let width = inner.width as usize;
    let layout = narrow_layout(sys, net, width, inner.height as usize);
    let cell = |row: &Option<InfoRow>, w: usize| -> Vec<Span<'static>> {
        match row {
            Some((k, v, style)) if w > LABEL_W => vec![
                Span::styled(pad(&info_label(k), LABEL_W), dim(t)),
                Span::styled(pad(v, w - LABEL_W), *style),
            ],
            _ => vec![Span::raw(" ".repeat(w))],
        }
    };
    let right_w = width.saturating_sub(layout.left_w + COL_GAP);
    let mut lines: Vec<Line> = layout
        .pairs
        .iter()
        .map(|(l, r)| {
            let mut spans = cell(l, layout.left_w);
            spans.push(Span::styled(" │ ", Style::default().fg(t.track)));
            spans.extend(cell(r, right_w));
            Line::from(spans)
        })
        .collect();
    lines.extend(layout.full.iter().map(|r| Line::from(cell(&Some(r.clone()), width))));
    f.render_widget(Paragraph::new(lines), inner);
}

/// 概览下方至少给功能区保留的高度（不含底部按键提示行）。
const MAIN_MIN_H: u16 = 14;
/// 窄屏主菜单至少保留的高度（两列 5 行分类 + 边框；logo 放不下时写在底边框上）。
const MAIN_NARROW_MENU_H: u16 = 7;
/// 主菜单可以排成两列的最小内宽（每列放得下「↯ 一键优化 ●1  7」）。
const GRID_MIN_W: u16 = 34;
/// 窄屏进入分类控制台时功能区至少保留的高度。
const MAIN_NARROW_CONSOLE_H: u16 = 18;
/// 资源框紧凑模式（每项一行）的高度。
const METERS_COMPACT_H: u16 = 6;
/// 单独一行的流量框高度。
const TRAFFIC_H: u16 = 6;
/// 矮屏布局的高度：资源框（一行）+ 流量 | 进程两个单行框并排。
const STRIP_H: u16 = 6;
/// 屏幕很矮时功能区最少保留的高度（侧栏 11 页 + 边框，状态行让位）。
const MAIN_TIGHT_H: u16 = 13;

/// 概览中信息框之外按行排列的部件。
#[derive(Debug, Clone, Copy, PartialEq)]
enum OvRow {
    /// 宽窗口：信息 | 资源 | 流量 | 进程 横向排列；
    /// 为真时横向放不下流量、下方也没有空间，流量叠在资源框下面
    Wide(bool),
    /// 资源框单独一行
    Meters,
    /// 流量框单独一行
    Traffic,
    /// 资源 | 流量 并排
    MetersTraffic,
    /// 矮屏：资源框只占一行，下面流量与进程两个单行框并排（信息框完整放得下时才显示）。
    /// `border` 为假时不画边框，只写两行：资源；流量 │ 进程（极矮）
    Strip { border: bool },
}

/// 概览布局：窄窗口时顶部的信息框高度，以及其下按顺序排列的各行 (高度, 内容)。
#[derive(Debug, Default)]
struct OvPlan {
    info_h: Option<u16>,
    rows: Vec<(u16, OvRow)>,
}

impl OvPlan {
    fn height(&self) -> u16 {
        self.info_h.unwrap_or(0) + self.rows.iter().map(|r| r.0).sum::<u16>()
    }
}

/// 宽窗口横向布局：(信息框宽度, 信息框是否两列, 是否显示流量, 是否显示进程)。
fn wide_columns(sys: &[InfoRow], net: &[InfoRow], w: u16) -> (Option<u16>, bool, bool, bool) {
    let sys_need = col_width(sys).min(44);
    let net_need = col_width(net).clamp(26, 48);
    let full = (2 + sys_need + COL_GAP + net_need) as u16;
    let full_min = (2 + SYS_MIN + COL_GAP + NET_MIN) as u16;
    let half = (2 + sys_need) as u16;
    let half_min = (2 + SYS_MIN) as u16;
    if w >= full + METERS_WIDE + TRAFFIC_MIN + PROCS_W {
        (Some(full), true, true, true)
    } else if w >= full + METERS_MIN + TRAFFIC_MIN {
        // 资源框较窄时详情自动改用精简写法
        (Some(full), true, true, false)
    } else if w >= full_min + METERS_MIN {
        // 信息框优先：资源框保留最小宽度，其余给信息框
        (Some(full.min(w - METERS_MIN)), true, false, false)
    } else if w >= half_min + METERS_MIN {
        (Some(half.min(w - METERS_MIN)), false, false, false)
    } else {
        (None, false, false, false)
    }
}

/// 按窗口大小安排概览。所有栏目（信息、资源、流量、进程）在任何尺寸下都要出现：
/// 放得下时用完整的框，放不下时依次精简——资源改为每项一行、进程并入流量框的最后一行、
/// 信息框只保留重要的行，最后各栏目各占一行合在一个框里。功能区优先保留 MAIN_MIN_H，
/// 屏幕很矮时可以让到 MAIN_TIGHT_H。
fn overview_plan(sys: &[InfoRow], net: &[InfoRow], area: Rect, main_min: u16) -> OvPlan {
    let mut plan = overview_plan_raw(sys, net, area, main_min);
    // 窄屏信息框按实际用到的行数收紧（放不下时会精简内容，可能比预估的少几行）
    if let Some(h) = plan.info_h
        && narrow_info_height(sys, net, area.width).is_some()
    {
        let inner = area.width.saturating_sub(2) as usize;
        let used = narrow_layout(sys, net, inner, h.saturating_sub(2) as usize).rows() as u16 + 2;
        plan.info_h = Some(h.min(used));
    }
    plan
}

fn overview_plan_raw(sys: &[InfoRow], net: &[InfoRow], area: Rect, main_min: u16) -> OvPlan {
    let budget = area.height.saturating_sub(main_min + 1);
    // 主菜单在屏幕很矮时可以让到 MAIN_TIGHT_H；窄屏控制台不再让
    let tight_min = if main_min != MAIN_MIN_H { main_min } else { MAIN_TIGHT_H };
    let tight = area.height.saturating_sub(tight_min + 1);
    let w = area.width;
    let Some(ih) = narrow_info_height(sys, net, w) else {
        let traffic = wide_columns(sys, net, w).2;
        let b = if budget >= OVERVIEW_HEIGHT { budget } else { tight };
        if b >= OVERVIEW_HEIGHT {
            // 横向放不下流量框：高度够时在下面单独放一行，否则叠在资源框下面（如手机横屏）
            let below = !traffic && b >= OVERVIEW_HEIGHT + TRAFFIC_H;
            let mut rows = vec![(OVERVIEW_HEIGHT, OvRow::Wide(!traffic && !below))];
            if below {
                rows.push((TRAFFIC_H, OvRow::Traffic));
            }
            return OvPlan { info_h: None, rows };
        }
        // 太矮放不下横向的一排：信息框（两列）占满整行，其余并入合并框
        let ih = sys.len().max(net.len()) as u16 + 2;
        return strip_plan(ih, tight).unwrap_or_default();
    };
    let r = budget.saturating_sub(ih);
    let mut rows = Vec::new();
    if w >= METERS_MIN + TRAFFIC_MIN {
        if r >= OVERVIEW_HEIGHT {
            rows.push((OVERVIEW_HEIGHT, OvRow::MetersTraffic));
        } else if r >= METERS_COMPACT_H {
            rows.push((METERS_COMPACT_H, OvRow::MetersTraffic));
        }
    } else if r >= OVERVIEW_HEIGHT + TRAFFIC_H {
        rows.push((OVERVIEW_HEIGHT, OvRow::Meters));
        rows.push((TRAFFIC_H, OvRow::Traffic));
    } else if r >= METERS_COMPACT_H + 4 {
        // 手机竖屏：资源改为每项一行，换出流量（流量框至少两行，第二行放进程）
        rows.push((METERS_COMPACT_H, OvRow::Meters));
        rows.push(((r - METERS_COMPACT_H).min(TRAFFIC_H), OvRow::Traffic));
    }
    if rows.is_empty() {
        // 优先保住信息框（功能区可以让到 MAIN_TIGHT_H），其次才是并入合并框
        return strip_plan(ih, budget)
            .filter(|p| p.info_h.is_some())
            .or_else(|| strip_plan(ih, tight))
            .unwrap_or_default();
    }
    OvPlan { info_h: Some(ih), rows }
}

/// 矮屏布局：信息框能完整放下时放在合并框（资源 + 流量 │ 进程）上方；放不下时不显示信息，
/// 只留合并框；再矮时合并框去掉边框，只写两行。
fn strip_plan(ih: u16, budget: u16) -> Option<OvPlan> {
    let strip = |border: bool| OvRow::Strip { border };
    if budget >= STRIP_H + ih {
        return Some(OvPlan {
            info_h: Some(ih),
            rows: vec![(STRIP_H, strip(true))],
        });
    }
    if budget >= STRIP_H {
        return Some(OvPlan {
            info_h: None,
            rows: vec![(STRIP_H, strip(true))],
        });
    }
    (budget >= 1).then(|| OvPlan {
        info_h: None,
        rows: vec![(budget.min(2), strip(false))],
    })
}

/// 概览下方至少给功能区保留的高度。窄屏进入分类后只显示控制台（功能列表、说明与终端
/// 上下排列），需要更多行，概览改用更紧凑的写法。
fn main_min(app: &App, area: Rect) -> u16 {
    if app.key_view() {
        // 显示私钥：概览只留两行（无边框的合并栏），其余都给模拟终端
        area.height.saturating_sub(3)
    } else if area.width >= NARROW_WIDTH {
        MAIN_MIN_H
    } else if app.focus == Focus::Content {
        MAIN_NARROW_CONSOLE_H
    } else if area.width.saturating_sub(2) >= GRID_MIN_W {
        // 窄屏主菜单排成两列，状态行让位，多出的行给信息框
        MAIN_NARROW_MENU_H
    } else {
        // 太窄排不下两列：一列 9 个分类 + logo
        PAGES.len() as u16 + 3
    }
}

fn overview_height(app: &App, area: Rect) -> u16 {
    let Some(s) = &app.snapshot else {
        return OVERVIEW_HEIGHT;
    };
    let (sys, net) = info_columns(app, s);
    overview_plan(&sys, &net, area, main_min(app, area)).height()
}

fn draw_overview(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let Some(s) = &app.snapshot else {
        f.render_widget(Paragraph::new(tr("正在采集…")).block(titled(t, "概览")), area);
        return;
    };
    let (sys, net) = info_columns(app, s);
    let plan = overview_plan(&sys, &net, f.area(), main_min(app, f.area()));
    let mut y = area.y;
    let bottom = area.y + area.height;
    let mut take = |h: u16| {
        let h = h.min(bottom - y);
        let r = Rect::new(area.x, y, area.width, h);
        y += h;
        r
    };
    if let Some(ih) = plan.info_h {
        let info = take(ih);
        draw_info_narrow(f, app, &sys, &net, info);
    }
    for (h, row) in plan.rows {
        let a = take(h);
        if a.height == 0 {
            break;
        }
        match row {
            OvRow::Wide(stack) => draw_wide(f, app, s, &sys, &net, a, stack),
            OvRow::Meters => draw_meters(f, t, s, a),
            // 单独一行的流量框：旁边或下方放独立的进程框
            OvRow::Traffic => draw_traffic_procs(f, app, s, a),
            OvRow::Strip { border } => draw_strip(f, app, s, a, border),
            OvRow::MetersTraffic => {
                // 资源框优先保留完整宽度，剩下的给流量
                let mw = (a.width * 3 / 5).max(METERS_MIN).min(a.width - TRAFFIC_MIN);
                let [m, tr] = Layout::horizontal([Constraint::Length(mw), Constraint::Min(0)]).areas(a);
                draw_meters(f, t, s, m);
                draw_traffic_procs(f, app, s, tr);
            }
        }
    }
}

/// 窄屏信息框各项的重要程度（靠前的优先保留）。
const ONE_COL_PRIORITY: &[&str] = &[
    "主机", "IPv4", "系统", "位置", "运行", "ISP", "TCP", "IPv6", "时区", "架构",
];

/// 资源的一行写法：CPU / 内存 / SWAP / 磁盘 占用；放不下时先去掉数值，再去掉 SWAP。
fn res_line(t: &Theme, s: &Snapshot, w: usize) -> Line<'static> {
    let disk = s.disks.iter().find(|d| d.mountpoint == "/").or(s.disks.first());
    let mut items: Vec<(&str, f64, String)> = vec![
        ("CPU", s.cpu_percent, String::new()),
        (
            "内存",
            s.mem_percent(),
            format!("{}/{}", human_bytes(s.mem.used()), human_bytes(s.mem.total)),
        ),
    ];
    if s.mem.swap_total > 0 {
        items.push(("SWAP", s.swap_percent(), String::new()));
    }
    if let Some(d) = disk {
        items.push((
            "磁盘",
            d.percent(),
            format!("{}/{}", human_bytes(d.used), human_bytes(d.total)),
        ));
    }
    let line = |items: &[(&str, f64, String)], values: bool| {
        let mut spans = Vec::new();
        for (i, (label, p, v)) in items.iter().enumerate() {
            if i > 0 {
                spans.push(Span::raw("  "));
            }
            spans.push(Span::styled(
                format!("{} ", info_label(label)),
                Style::default().fg(t.dim),
            ));
            spans.push(Span::styled(
                format!("{p:.0}%"),
                Style::default().fg(t.level(*p)).bold(),
            ));
            if values && !v.is_empty() {
                spans.push(Span::styled(format!(" {v}"), Style::default().fg(t.dim)));
            }
        }
        Line::from(spans)
    };
    let swapless: Vec<_> = items.iter().filter(|i| i.0 != "SWAP").cloned().collect();
    [line(&items, true), line(&items, false), line(&swapless, false)]
        .into_iter()
        .find(|l| l.width() <= w)
        .unwrap_or_else(|| line(&swapless, false))
}

/// 进程的一行写法：CPU 占用最高的几个进程，放得下几个写几个。`label` 为真时行首写「进程」。
fn proc_line(t: &Theme, s: &Snapshot, w: usize, label: bool) -> Line<'static> {
    let mut spans = Vec::new();
    if label {
        spans.push(Span::styled(format!("{} ", tr("进程")), Style::default().fg(t.dim)));
    }
    let start = if label { 5 } else { 0 };
    let mut used = start;
    for p in s.processes.iter().take(5) {
        let cpu = format!("{:.1}%", p.cpu);
        let mut name = format!("{} ", p.name);
        let mut need = display_width(&name) + cpu.len() + 2;
        if used + need > w {
            if used > start {
                break;
            }
            // 第一个进程名太长：截断名称，保证 CPU 占用可见
            let room = w.saturating_sub(used + cpu.len() + 1).max(2);
            name = format!("{} ", pad(&p.name, room - 1).trim_end());
            need = display_width(&name) + cpu.len() + 2;
        }
        spans.push(Span::styled(name, Style::default().fg(t.fg)));
        spans.push(Span::styled(cpu, Style::default().fg(t.level(p.cpu.min(100.0)))));
        spans.push(Span::raw("  "));
        used += need;
    }
    if s.processes.is_empty() {
        spans.push(Span::styled(tr("采集中…"), Style::default().fg(t.off)));
    }
    Line::from(spans)
}

/// 矮屏布局（不显示信息）。有边框时：上方为单行资源框，下方流量与进程两个单行框并排；
/// 无边框（极矮）时只写两行：资源；流量 │ 进程。
fn draw_strip(f: &mut Frame, app: &App, s: &Snapshot, area: Rect, border: bool) {
    let t = &app.theme;
    if border {
        let [top, bottom] = Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(area);
        let block = group("资源", t.green);
        let inner = block.inner(top);
        f.render_widget(block, top);
        f.render_widget(Paragraph::new(res_line(t, s, inner.width as usize)), inner);
        draw_traffic_procs(f, app, s, bottom);
        return;
    }
    let inner = area;
    if inner.height == 0 || inner.width < 8 {
        return;
    }
    // 极矮（如手机弹出键盘）：第一行资源，第二行「流量 │ 进程」，不写系统信息
    let w = inner.width as usize;
    let res = Rect::new(inner.x, inner.y, inner.width, 1);
    f.buffer_mut().set_line(res.x, res.y, &res_line(t, s, w), res.width);
    if inner.height >= 2 {
        let mut line = traffic_compact(app, t);
        // 宽度够时（进程至少留 16 列）在速率后写累计流量
        let (rx, tx) = s
            .net
            .iter()
            .fold((0u64, 0u64), |(r, x), n| (r + n.rx_bytes, x + n.tx_bytes));
        let total = format!("  {}", traffic_totals(rx, tx)[0]);
        if line.width() + display_width(&total) + 3 + 16 <= w {
            line.spans.push(Span::styled(total, Style::default().fg(t.dim)));
        }
        line.spans.push(Span::styled(" │ ", Style::default().fg(t.track)));
        let rest = w.saturating_sub(line.width());
        line.spans.extend(proc_line(t, s, rest, true).spans);
        f.buffer_mut().set_line(inner.x, inner.y + 1, &line, inner.width);
    }
}

/// 流量的紧凑一行：「↓ 速率  ↑ 速率」。
fn traffic_compact(app: &App, t: &Theme) -> Line<'static> {
    let now = |h: &std::collections::VecDeque<u64>| history(h).last().copied().unwrap_or(0.0);
    Line::from(vec![
        Span::styled(
            format!("↓ {}", human_rate(now(&app.rx_history))),
            Style::default().fg(t.rx).bold(),
        ),
        Span::raw("  "),
        Span::styled(
            format!("↑ {}", human_rate(now(&app.tx_history))),
            Style::default().fg(t.tx).bold(),
        ),
    ])
}

/// 宽窗口的横向概览。信息框按内容定宽，尽量完整显示。宽度不足时依次：
/// 隐藏进程 → 隐藏流量（高度够时移到下一行）→ 压缩信息框两列（过长的值以 … 截断）
/// → 只留系统列 → 隐藏信息框。
fn draw_wide(f: &mut Frame, app: &App, s: &Snapshot, sys: &[InfoRow], net: &[InfoRow], area: Rect, stack: bool) {
    let t = &app.theme;
    let sys_need = col_width(sys).min(44);
    // 网络列预留最小宽度，出口 IP / 运营商查询结果返回时布局不跳动
    let net_need = col_width(net).clamp(26, 48);
    let w = area.width;
    let (info_w, two_cols, traffic, procs) = wide_columns(sys, net, w);
    // 资源框与流量框按 3:2 分剩余宽度，但资源框至少保留 METERS_WIDE，避免内容被截断
    let mut constraints = Vec::new();
    let mut rest = w;
    if let Some(iw) = info_w {
        constraints.push(Constraint::Length(iw));
        rest -= iw;
    }
    if procs {
        rest -= PROCS_W;
    }
    if traffic {
        let meters = (rest * 3 / 5).max(METERS_WIDE).min(rest - TRAFFIC_MIN);
        constraints.push(Constraint::Length(meters));
        constraints.push(Constraint::Length(rest - meters));
    } else {
        constraints.push(Constraint::Fill(1));
    }
    if procs {
        constraints.push(Constraint::Length(PROCS_W));
    }
    // 横向放不下流量（如手机展开）：左边信息框下面放流量，右边资源框下面放进程框（与资源同宽）
    let net_rows = if two_cols { net.len() } else { 0 };
    let info_h = sys.len().max(net_rows) as u16 + 2;
    if stack
        && let Some(iw) = info_w
        && area.height >= info_h + 3
        && area.height >= METERS_COMPACT_H + 3
    {
        let [left, right] = Layout::horizontal([Constraint::Length(iw), Constraint::Fill(1)]).areas(area);
        let [info, tr] = Layout::vertical([Constraint::Length(info_h), Constraint::Min(0)]).areas(left);
        let net = if two_cols { net } else { &[] };
        draw_info(f, app, sys, net, (sys_need, net_need), info);
        draw_traffic(f, app, s, tr);
        let [m, pr] = Layout::vertical([Constraint::Length(METERS_COMPACT_H), Constraint::Min(0)]).areas(right);
        draw_meters(f, t, s, m);
        draw_top_processes(f, t, s, pr);
        return;
    }
    let areas = Layout::horizontal(constraints).split(area);
    let mut it = areas.iter().copied();
    if info_w.is_some() {
        let a = it.next().expect("info");
        let net = if two_cols { net } else { &[] };
        draw_info(f, app, sys, net, (sys_need, net_need), a);
    }
    let meters = it.next().expect("meters");
    if stack && meters.height >= METERS_COMPACT_H + 4 {
        // 资源改为每项一行，下面放流量（与进程框）
        let [m, tr] = Layout::vertical([Constraint::Length(METERS_COMPACT_H), Constraint::Min(0)]).areas(meters);
        draw_meters(f, t, s, m);
        if procs {
            draw_traffic(f, app, s, tr);
        } else {
            draw_traffic_procs(f, app, s, tr);
        }
    } else {
        draw_meters(f, t, s, meters);
    }
    if traffic {
        let tr = it.next().expect("traffic");
        if procs {
            draw_traffic(f, app, s, tr);
        } else {
            draw_traffic_procs(f, app, s, tr);
        }
    }
    if procs {
        draw_top_processes(f, t, s, it.next().expect("procs"));
    }
}

/// 纯文字信息，分系统、网络两列。
fn draw_info(f: &mut Frame, app: &App, sys: &[InfoRow], net: &[InfoRow], need: (usize, usize), area: Rect) {
    let t = &app.theme;
    let block = group("信息", t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let total = inner.width as usize;
    // 两列放不下时，系统列先按精简后的长度（如「Debian 13 (trixie)」）让出宽度给网络列，
    // 让 ISP、IPv6 等尽量完整；仍放不下再按比例压缩
    let sys_compact = sys
        .iter()
        .map(|r| LABEL_W + display_width(&r.1.replace(" GNU/Linux", "")))
        .max()
        .unwrap_or(0)
        .max(SYS_MIN);
    let sys_w = if net.is_empty() {
        total
    } else if total < need.0 + COL_GAP + need.1 && sys_compact + COL_GAP + need.1 <= total {
        total - COL_GAP - need.1
    } else {
        split_info(total, need)
    };
    let net_w = total.saturating_sub(sys_w + COL_GAP);
    let cell = |row: Option<&InfoRow>, width: usize| -> Vec<Span<'static>> {
        match row {
            Some((k, v, style)) if width > LABEL_W => vec![
                Span::styled(pad(&info_label(k), LABEL_W), dim(t)),
                Span::styled(pad(&shorten(v, width - LABEL_W), width - LABEL_W), *style),
            ],
            _ => vec![Span::raw(" ".repeat(width))],
        }
    };
    let lines: Vec<Line> = (0..inner.height as usize)
        .map(|i| {
            let mut spans = cell(sys.get(i), sys_w);
            if !net.is_empty() && net_w > 0 {
                spans.push(Span::styled(" │ ", Style::default().fg(t.track)));
                spans.extend(cell(net.get(i), net_w));
            }
            Line::from(spans)
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

/// 放不下时先去掉不影响辨认的部分，再由 `pad` 截断：
/// 「Debian GNU/Linux 13 (trixie)」→「Debian 13 (trixie)」→「Debian 13」，
/// 「Asia/Tokyo (UTC+09:00)」→「Asia/Tokyo」，「1.2.3.4 (内网 10.0.0.2)」→「1.2.3.4」。
fn shorten(v: &str, width: usize) -> String {
    let mut s = v.to_string();
    if display_width(&s) <= width {
        return s;
    }
    s = s.replace(" GNU/Linux", "");
    if display_width(&s) <= width {
        return s;
    }
    if let Some(i) = s.rfind(" (")
        && s.ends_with(')')
    {
        s.truncate(i);
    }
    s
}

/// 信息框两列宽度不够时，按两列各自超出最小宽度的部分等比例压缩，返回系统列宽度。
fn split_info(total: usize, (sys_need, net_need): (usize, usize)) -> usize {
    let need = sys_need + COL_GAP + net_need;
    if total >= need {
        return sys_need;
    }
    let slack_s = sys_need.saturating_sub(SYS_MIN);
    let slack = slack_s + net_need.saturating_sub(NET_MIN);
    if slack == 0 {
        return sys_need.min(total);
    }
    let cut = (need - total).min(slack);
    let cut_s = (cut * slack_s).div_ceil(slack).min(slack_s);
    sys_need - cut_s
}

/// 资源：CPU、内存、SWAP、磁盘。高度足够时每项先列详情、下方为进度条；
/// 否则每项一行。详情按宽度选用完整或精简的写法，避免被截断。
fn draw_meters(f: &mut Frame, t: &Theme, s: &Snapshot, area: Rect) {
    let block = group("资源", t.green);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let w = inner.width as usize;
    let freq = if s.cpu_mhz > 0.0 {
        format!(" {:.2}GHz", s.cpu_mhz / 1000.0)
    } else {
        String::new()
    };
    let model = crate::system::proc::short_cpu_model(&s.cpu_model);
    let (used, total) = (human_bytes(s.mem.used()), human_bytes(s.mem.total));
    let mem_avail = human_bytes(s.mem.available);
    // 每项的详情从完整到精简排列，选第一个放得下的
    let cpu = vec![
        format!("{}{}{freq} {model}", s.cpu_cores, tr("核")),
        format!("{}{}{freq}", s.cpu_cores, tr("核")),
        format!("{}{}", s.cpu_cores, tr("核")),
    ];
    let mem = vec![
        format!(
            "{used} / {total} · {} {mem_avail} · {} {}",
            tr("可用"),
            tr("缓存"),
            human_bytes(s.mem.cached)
        ),
        format!("{used} / {total} · {} {mem_avail}", tr("可用")),
        format!("{used} / {total}"),
        format!("{used}/{total}"),
    ];
    let swap = if s.mem.swap_total == 0 {
        vec![tr("未启用").to_string()]
    } else {
        let (u, t) = (human_bytes(s.mem.swap_used()), human_bytes(s.mem.swap_total));
        vec![
            format!("{u} / {t} · {} {}", tr("空闲"), human_bytes(s.mem.swap_free)),
            format!("{u} / {t}"),
            format!("{u}/{t}"),
        ]
    };
    // 根分区优先，其余磁盘在有空余行时以单行形式补充
    let mut disks: Vec<_> = s.disks.iter().collect();
    disks.sort_by_key(|d| d.mountpoint != "/");
    let disk = disks.first().map(|d| {
        let (u, t) = (human_bytes(d.used), human_bytes(d.total));
        (
            vec![
                format!("{} {} · {u} / {t}", d.mountpoint, d.fstype),
                format!("{} · {u} / {t}", d.mountpoint),
                format!("{u} / {t}"),
                format!("{u}/{t}"),
            ],
            d.percent(),
        )
    });
    let mut items: Vec<(&str, Vec<String>, f64)> = vec![
        ("CPU", cpu, s.cpu_percent),
        ("内存", mem, s.mem_percent()),
        ("SWAP", swap, s.swap_percent()),
    ];
    if let Some((d, p)) = disk {
        items.push(("磁盘", d, p));
    }
    let mut lines = Vec::new();
    let detailed = inner.height as usize >= items.len() * 2;
    // 每项一行时各行数值列取同一宽度（左对齐），进度条长度一致
    let value_w = items
        .iter()
        .map(|(_, d, _)| d.last().map_or(0, |v| display_width(v)))
        .max()
        .unwrap_or(0)
        .max(4);
    for (label, details, p) in &items {
        if detailed {
            let rest = w.saturating_sub(LABEL_W);
            lines.extend(detail_meter(t, w, label, fit(details, rest), *p));
        } else {
            // 每项一行：标签 + 进度条 + 百分比 + 最精简的数值（CPU 为核数）
            let value = details.last().map(String::as_str).unwrap_or("");
            lines.push(meter_row(t, w, label, *p, value, value_w));
        }
    }
    let room = (inner.height as usize).saturating_sub(lines.len());
    for d in disks.iter().skip(1).take(room) {
        lines.push(meter_row(
            t,
            w,
            &d.mountpoint,
            d.percent(),
            &human_bytes(d.used),
            value_w,
        ));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

/// 从完整到精简的几种写法中，选第一个能在 `width` 内完整显示的；都放不下时用最短的。
fn fit(options: &[String], width: usize) -> &str {
    options
        .iter()
        .find(|o| display_width(o) <= width)
        .or(options.last())
        .map(String::as_str)
        .unwrap_or("")
}

/// 流量框与进程框分开放在 `area` 里：高度够时进程框（一行）放在流量框下方，
/// 否则放在右侧。
fn draw_traffic_procs(f: &mut Frame, app: &App, s: &Snapshot, area: Rect) {
    let (w, h) = (area.width, area.height);
    let below = h >= 6 && (w < 40 || h >= 3 + 5);
    if below {
        let [tr, pr] = Layout::vertical([Constraint::Min(0), Constraint::Length(3)]).areas(area);
        draw_traffic(f, app, s, tr);
        draw_top_processes(f, &app.theme, s, pr);
    } else {
        let mut pw = (w * 2 / 5).clamp(14, PROCS_W);
        // 流量只有一行时只写速率（最宽约「↓ 123.4M/s  ↑ 123.4M/s」），上边框写累计流量，
        // 多出的宽度给进程框
        if h <= 3 {
            pw = pw.max(w.saturating_sub(27));
        }
        let [tr, pr] = Layout::horizontal([Constraint::Min(0), Constraint::Length(pw)]).areas(area);
        draw_traffic(f, app, s, tr);
        draw_top_processes(f, &app.theme, s, pr);
    }
}

/// 流量框：高度足够时上下行同图折线，否则退回分行或单行写法。
fn draw_traffic(f: &mut Frame, app: &App, s: &Snapshot, area: Rect) {
    let t = &app.theme;
    let full_title = match &s.default_iface {
        Some(i) => format!("{} {i}", tr("流量")),
        None => tr("流量").to_string(),
    };
    let (rx_total, tx_total) = s
        .net
        .iter()
        .fold((0u64, 0u64), |(r, x), n| (r + n.rx_bytes, x + n.tx_bytes));
    let hist = [history(&app.rx_history), history(&app.tx_history)];
    if area.height == 3 && area.width >= 10 {
        // 只有一行：只写速率（一行的图看不出变化）；累计流量放在速率右侧，放不下时写在上边框右侧
        let inner = Rect::new(area.x + 1, area.y + 1, area.width - 2, 1);
        let now = [&hist[0], &hist[1]].map(|h| h.last().copied().unwrap_or(0.0));
        let totals = traffic_totals(rx_total, tx_total);
        let in_row = traffic_one_line(t, inner.width as usize, now, &totals[0]);
        f.render_widget(group(&full_title, t.blue), area);
        let buf = f.buffer_mut();
        for (dx, text, style) in in_row.0 {
            let room = (inner.width as usize).saturating_sub(dx);
            buf.set_stringn(inner.x + dx as u16, inner.y, text, room, style);
        }
        if !in_row.1 {
            totals_on_border(f, t, area, &full_title, &totals);
        }
        return;
    }
    let block = group(&full_title, t.blue);
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width < 8 {
        return;
    }
    // 两行以上：第一行写速率与累计，下面是点状折线图或柱状图
    let hist = [hist[0].as_slice(), hist[1].as_slice()];
    let buf = f.buffer_mut();
    let total_shown = traffic_head(buf, t, inner, hist, [rx_total, tx_total]);
    let chart = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1);
    match app.chart {
        ChartStyle::Dots => traffic_dots(buf, t, chart, hist),
        ChartStyle::Bars => traffic_bars(buf, t, chart, hist),
    }
    if !total_shown {
        totals_on_border(f, t, area, &full_title, &traffic_totals(rx_total, tx_total));
    }
}

/// 框内写不下累计流量时写在上边框右侧：╭ 标题 ─ 累计 ╮，依次去掉网卡名、「共」字。
fn totals_on_border(f: &mut Frame, t: &Theme, area: Rect, full_title: &str, totals: &[String; 2]) {
    let short = tr("流量");
    let fits = |ttl: &str, tt: &str| display_width(ttl) + display_width(tt) + 8 <= area.width as usize;
    let Some((ttl, tt)) = [(full_title, &totals[0]), (short, &totals[0]), (short, &totals[1])]
        .into_iter()
        .find(|(ttl, tt)| fits(ttl, tt))
    else {
        return;
    };
    if ttl != full_title {
        // 只重画边框与标题，框内内容不变
        f.render_widget(group(ttl, t.blue), area);
    }
    let x = area.x + area.width - 2 - display_width(tt) as u16 - 2;
    f.buffer_mut()
        .set_string(x, area.y, format!(" {tt} "), Style::default().fg(t.dim));
}

/// 累计流量的两种写法：「共 ↓101G ↑42.0G」与省掉「共」字的「↓101G ↑42.0G」。
fn traffic_totals(rx: u64, tx: u64) -> [String; 2] {
    let short = format!("↓{} ↑{}", human_bytes(rx), human_bytes(tx));
    [format!("{} {short}", tr("共")), short]
}

/// 只有一行时的内容：下行、上行速率，宽度够时右侧写累计流量。
/// 返回要写的片段（列偏移, 文字, 样式）以及累计流量是否已写在行内。
fn traffic_one_line(t: &Theme, width: usize, now: [f64; 2], total: &str) -> (Vec<(usize, String, Style)>, bool) {
    let rx_s = Style::default().fg(t.rx).bold();
    let tx_s = Style::default().fg(t.tx).bold();
    let dim_s = Style::default().fg(t.dim);
    let (r, x) = (human_rate(now[0]), human_rate(now[1]));
    let forms = [
        [format!("↓ {} {r}", tr("下载")), format!("↑ {} {x}", tr("上传"))],
        [format!("↓ {r}"), format!("↑ {x}")],
    ];
    let tw = display_width(total);
    // 速率与累计写在同一行
    for [down, up] in &forms {
        let used = display_width(down) + 2 + display_width(up);
        if used + 3 + tw <= width {
            return (
                vec![
                    (0, down.clone(), rx_s),
                    (display_width(down) + 2, up.clone(), tx_s),
                    (width - tw, total.to_string(), dim_s),
                ],
                true,
            );
        }
    }
    // 放不下累计：下行、上行各占一半
    let half = width / 2;
    let form = if half >= 16 { &forms[0] } else { &forms[1] };
    (vec![(0, form[0].clone(), rx_s), (half, form[1].clone(), tx_s)], false)
}

/// 点状图的纵轴：可见范围内较大的峰值（顶部留 12% 余量）与刻度；
/// 上下行相差 20 倍以上时用对数刻度，否则小的那条会贴在底部看不出起伏。
fn traffic_scale(hist: [&[f64]; 2], width: usize) -> (f64, widgets::Scale) {
    // 每列画两个样本
    let peaks = hist.map(|h| traffic_peak(h, width * 2));
    let (big, small) = (peaks[0].max(peaks[1]), peaks[0].min(peaks[1]));
    let scale = if big / small > 20.0 {
        widgets::Scale::Log { floor: 1024.0 }
    } else {
        widgets::Scale::Linear
    };
    (big * 1.12, scale)
}

/// 纵轴刻度的简写：48.8M/s → 48.8M。
fn axis_label(v: f64) -> String {
    if v < 1.0 { "0".into() } else { human_bytes(v as u64) }
}

/// 流量图上方的一行：当前上下行速率，宽度够时加上比特写法与累计流量。
/// 返回累计流量是否已写在这一行。
fn traffic_head(buf: &mut ratatui::buffer::Buffer, t: &Theme, area: Rect, hist: [&[f64]; 2], totals: [u64; 2]) -> bool {
    let width = area.width as usize;
    let now = hist.map(|h| h.last().copied().unwrap_or(0.0));
    let rx_s = Style::default().fg(t.rx).bold();
    let tx_s = Style::default().fg(t.tx).bold();
    let dim_s = Style::default().fg(t.dim);

    // 依次精简，直到放得下
    let (r, x) = (human_rate(now[0]), human_rate(now[1]));
    let (rb, xb) = (bit_rate(now[0]), bit_rate(now[1]));
    let (tot_rx, tot_tx) = (human_bytes(totals[0]), human_bytes(totals[1]));
    let lefts: [Vec<(String, Style)>; 3] = [
        vec![
            (format!("↓ {} {r} · {rb}", tr("下行")), rx_s),
            ("   ".into(), dim_s),
            (format!("↑ {} {x} · {xb}", tr("上行")), tx_s),
        ],
        vec![
            (format!("↓ {} {r}", tr("下行")), rx_s),
            ("  ".into(), dim_s),
            (format!("↑ {} {x}", tr("上行")), tx_s),
        ],
        vec![(format!("↓ {r}"), rx_s), (" ".into(), dim_s), (format!("↑ {x}"), tx_s)],
    ];
    let rights = [format!("{} ↓{tot_rx} ↑{tot_tx}", tr("共")), String::new()];
    let seg_w = |v: &[(String, Style)]| v.iter().map(|s| display_width(&s.0)).sum::<usize>();
    const FORMS: [(usize, usize); 5] = [(0, 0), (1, 0), (0, 1), (1, 1), (2, 1)];
    let (li, ri) = FORMS
        .into_iter()
        .find(|&(l, r)| {
            let rw = display_width(&rights[r]);
            seg_w(&lefts[l]) + if rw == 0 { 0 } else { rw + 2 } <= width
        })
        .unwrap_or((2, 1));
    let mut x0 = area.x;
    for (text, style) in &lefts[li] {
        let room = (area.x + area.width).saturating_sub(x0) as usize;
        buf.set_stringn(x0, area.y, text, room, *style);
        x0 += display_width(text) as u16;
    }
    let total_shown = !rights[ri].is_empty() && seg_w(&lefts[li]) + 2 + display_width(&rights[ri]) <= width;
    if total_shown {
        let rx0 = area.x + (width - display_width(&rights[ri])) as u16;
        buf.set_string(rx0, area.y, &rights[ri], dim_s);
    }
    total_shown
}

/// 上下行流量的折线图，两条线共用左侧的纵轴。
///
/// 下行蓝、上行粉，都是盲文点连成的线，线下方不填充；两者相差 20 倍以上时改用对数刻度
/// （纵轴中间的刻度随之变为几何中值），否则小的那条会贴在底部看不出起伏。
fn traffic_dots(buf: &mut ratatui::buffer::Buffer, t: &Theme, area: Rect, hist: [&[f64]; 2]) {
    let width = area.width as usize;
    let rows = area.height as usize;
    // 纵轴刻度宽度先按完整刻度估算，确定曲线宽度后再取可见范围内的峰值
    let guess_w = width.saturating_sub(6).max(1);
    let (top, scale) = traffic_scale(hist, guess_w);
    // 刻度标在所在行的中心
    let at_row = |row: usize| {
        let r = 1.0 - (row as f64 * 4.0 + 1.5) / (rows * 4 - 1) as f64;
        axis_label(scale.value_at(r.clamp(0.0, 1.0), top))
    };
    let mut labels: Vec<(usize, String)> = vec![(0, axis_label(top)), (rows - 1, "0".into())];
    if rows >= 3 {
        let mid = (rows - 1) / 2;
        labels.push((mid, at_row(mid)));
    }
    // 曲线至少保留 16 列，放不下纵轴时不画
    let label_w = labels.iter().map(|l| display_width(&l.1)).max().unwrap_or(1);
    let show_axis = rows >= 2 && width >= label_w + 1 + 16;
    let lw = if show_axis { label_w } else { 0 };

    let chart_x = area.x + if show_axis { lw as u16 + 1 } else { 0 };
    let chart = Rect::new(chart_x, area.y, area.width - (chart_x - area.x), area.height);
    if show_axis {
        let off = Style::default().fg(t.off);
        for row in 0..rows {
            let y = area.y + row as u16;
            let label = labels.iter().find(|l| l.0 == row);
            if let Some((_, text)) = label {
                let pad = lw - display_width(text);
                buf.set_string(area.x + pad as u16, y, text, off);
            }
            let tick = match (label.is_some(), row + 1 == rows) {
                (_, true) => "┴",
                (true, false) => "┤",
                _ => "│",
            };
            buf.set_string(area.x + lw as u16, y, tick, off);
        }
    }
    let series = [
        widgets::DotSeries {
            data: hist[0],
            color: t.rx,
        },
        widgets::DotSeries {
            data: hist[1],
            color: t.tx,
        },
    ];
    widgets::dot_chart(buf, chart, &series, top, scale);
}

/// 上下行分开的柱状图（[`ChartStyle::Bars`]）：下行在上、上行在下，各用各的刻度，
/// 左侧标出图中的最高速率。只有一行时左右各占一半，不标刻度。
fn traffic_bars(buf: &mut ratatui::buffer::Buffer, t: &Theme, area: Rect, hist: [&[f64]; 2]) {
    /// 刻度最长 5 列（如 99.9M）加一列空隙；宽度固定，数值变化时柱图不会左右移动。
    const LABEL_W: u16 = 6;
    let parts: [Rect; 2] = if area.height == 1 {
        Layout::horizontal([Constraint::Fill(1); 2]).spacing(1).areas(area)
    } else {
        Layout::vertical([Constraint::Length(area.height.div_ceil(2)), Constraint::Min(0)]).areas(area)
    };
    // 柱图至少保留 14 列，放不下时不标刻度
    let label_w = if area.height > 1 && area.width >= LABEL_W + 14 {
        LABEL_W
    } else {
        0
    };
    for ((part, data), color) in parts.into_iter().zip(hist).zip([t.rx, t.tx]) {
        let chart = Rect::new(part.x + label_w, part.y, part.width - label_w, part.height);
        // 每列画一个样本
        let peak = traffic_peak(data, chart.width as usize);
        if label_w > 0 {
            // 四舍五入后偶尔多出一列（100.0K），占用空隙即可
            let text = format!("{:>5}", axis_label(peak));
            buf.set_string(part.x, part.y, text, Style::default().fg(mix(t.bg, color, 0.7)));
        }
        widgets::bar_chart(buf, chart, data, peak, color, t.bg);
    }
}

/// 最近 `samples` 个样本的峰值（至少 1K/s，避免空闲时噪声被放大）。
fn traffic_peak(hist: &[f64], samples: usize) -> f64 {
    hist.iter()
        .rev()
        .take(samples)
        .fold(0.0f64, |m, v| m.max(*v))
        .max(1024.0)
}

/// 速率的比特写法（测速与运营商带宽常用）：940 Mbps / 9.4 Mbps / 160 Kbps。
fn bit_rate(bytes_per_sec: f64) -> String {
    let mbps = bytes_per_sec * 8.0 / 1e6;
    if mbps >= 100.0 {
        format!("{mbps:.0} Mbps")
    } else if mbps >= 1.0 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{:.0} Kbps", mbps * 1000.0)
    }
}

/// 任务应用：CPU 占用最高的进程。
fn draw_top_processes(f: &mut Frame, t: &Theme, s: &Snapshot, area: Rect) {
    let block = group("进程", t.tx);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let w = inner.width as usize;
    if inner.height == 0 {
        return;
    }
    if inner.height == 1 {
        // 只有一行：横排写 CPU 占用最高的几个进程
        f.buffer_mut()
            .set_line(inner.x, inner.y, &proc_line(t, s, w, false), inner.width);
        return;
    }
    if w < 26 || inner.height < 3 {
        // 矮框：不要表头与内存列，每格「名称 CPU%」；宽度够时排成两列（按占用先左列后右列）
        let rows = inner.height as usize;
        let cols = if w >= 30 { 2 } else { 1 };
        let col_w = (w.saturating_sub(3 * (cols - 1))) / cols;
        let cell = |p: Option<&crate::system::ProcInfo>| -> Vec<Span<'static>> {
            match p {
                Some(p) => vec![
                    Span::styled(pad(&p.name, col_w.saturating_sub(6)), Style::default().fg(t.fg)),
                    Span::styled(
                        format!("{:>5.1}%", p.cpu.min(99.9)),
                        Style::default().fg(t.level(p.cpu.min(100.0))),
                    ),
                ],
                None => vec![Span::raw(" ".repeat(col_w))],
            }
        };
        let lines: Vec<Line> = (0..rows)
            .map(|r| {
                let mut spans = cell(s.processes.get(r));
                if cols == 2 {
                    spans.push(Span::styled(" │ ", Style::default().fg(t.track)));
                    spans.extend(cell(s.processes.get(rows + r)));
                }
                Line::from(spans)
            })
            .collect();
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }
    let name_w = w.saturating_sub(13);
    let mut lines = vec![Line::from(Span::styled(
        format!("{}{} {}", pad(tr("名称"), name_w), lpad("CPU", 6), lpad(tr("内存"), 6)),
        // 表头用标题色加粗，深浅主题下都清楚可见
        Style::default().fg(t.title).bold(),
    ))];
    lines.extend(
        s.processes
            .iter()
            .take((inner.height as usize).saturating_sub(1))
            .map(|p| {
                Line::from(vec![
                    Span::styled(pad(&p.name, name_w), Style::default().fg(t.fg)),
                    Span::styled(
                        format!("{:>5.1}%", p.cpu),
                        Style::default().fg(t.level(p.cpu.min(100.0))),
                    ),
                    Span::styled(format!("{:>7}", human_bytes(p.rss)), dim(t)),
                ])
            }),
    );
    f.render_widget(Paragraph::new(lines), inner);
}

// ─── 任务输出 ───────────────────────────────────────────────────

pub(super) fn status_icon(t: &Theme, s: &JobStatus) -> (&'static str, Color) {
    match s {
        JobStatus::Running => ("●", t.yellow),
        JobStatus::Succeeded => ("✔", t.green),
        JobStatus::Failed(_) => ("✘", t.red),
        JobStatus::Cancelled => ("■", t.off),
    }
}

pub(super) fn draw_output(f: &mut Frame, t: &Theme, job: Option<&Job>, scroll: usize, area: Rect, empty: &str) {
    draw_output_with(f, t, job, scroll, area, empty, None);
}

/// 同 [`draw_output`]；`key` 为这次执行生成的私钥时，接在输出的最后显示（不在执行记录中）。
pub(super) fn draw_output_with(
    f: &mut Frame,
    t: &Theme,
    job: Option<&Job>,
    scroll: usize,
    area: Rect,
    empty: &str,
    key: Option<&ShownKey>,
) {
    let Some(job) = job else {
        f.render_widget(
            Paragraph::new(empty.to_string())
                .style(dim(t))
                .wrap(Wrap { trim: false })
                .block(titled(t, "输出")),
            area,
        );
        return;
    };
    let (icon, color) = status_icon(t, &job.status);
    let title = Line::from(vec![
        Span::styled(format!(" {icon} "), Style::default().fg(color).bold()),
        Span::styled(job.title.clone(), Style::default().fg(t.title).bold()),
        Span::styled(format!(" {} ", elapsed_text(job.elapsed())), dim(t)),
    ]);
    let mut b = card(t, title);
    let inner = b.inner(area);
    let inner_h = inner.height as usize;
    // 长行按宽度折行（续行缩进两格），滚动按折行后的行数计算
    // 命令输出中保留的颜色按主题配色显示
    // 输出超过保留上限时，开头注明省略了多少行
    let dropped = (job.dropped > 0).then(|| {
        crate::i18n::pick(
            format!("…（输出较长，最早的 {} 行未保留）", job.dropped),
            format!("… (long output: the earliest {} lines were not kept)", job.dropped),
        )
    });
    let mut rows: Vec<Vec<(String, Style)>> = dropped
        .iter()
        .map(|d| vec![(d.clone(), dim(t))])
        .chain(job.lines.iter().flat_map(|l| {
            let base = output_style(t, &crate::exec::plain(l));
            wrap_spans(ansi_spans(t, l, base), inner.width.max(4) as usize, base)
        }))
        .collect();
    if let Some(k) = key {
        rows.extend(key_rows(t, k, inner.width.max(4) as usize));
    }
    // 运行中较长时间没有新输出（例如等待服务启动）：最后一行显示「仍在执行」，
    // 避免用户以为卡住而退出
    let waiting = job.quiet_for(Duration::from_secs(3)).filter(|_| inner_h > 1);
    // 耗时较长的任务（带预计耗时，或已运行 10 秒以上）：底部常驻进度提示
    let estimate = crate::ops::bench::estimate_of(&job.lines);
    let running = (waiting.is_none()
        && job.status.is_running()
        && inner_h > 1
        && (estimate.is_some() || job.elapsed() >= Duration::from_secs(10)))
    .then(|| running_line(t, job.elapsed(), estimate, inner.width as usize));
    // 原地刷新的进度（脚本的转圈动画、百分比），显示在状态行上方
    let progress = job
        .progress
        .as_deref()
        .filter(|_| job.status.is_running() && inner_h > 2)
        .map(|p| {
            let base = Style::default().fg(t.accent);
            let mut spans = ansi_spans(t, p, base);
            // 只显示一行，超出部分截断
            let mut w = 0;
            spans.retain_mut(|(s, _)| {
                let room = (inner.width as usize).saturating_sub(w);
                if room == 0 {
                    return false;
                }
                if display_width(s) > room {
                    *s = s
                        .chars()
                        .scan(0, |acc, c| {
                            *acc += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
                            (*acc <= room).then_some(c)
                        })
                        .collect();
                }
                w += display_width(s);
                true
            });
            Line::from(spans.into_iter().map(|(s, st)| Span::styled(s, st)).collect::<Vec<_>>())
        });
    let rows_h = inner_h - usize::from(waiting.is_some() || running.is_some()) - usize::from(progress.is_some());
    let total = rows.len();
    let scroll = scroll.min(total.saturating_sub(rows_h));
    let end = total - scroll;
    let start = end.saturating_sub(rows_h);
    let mut lines: Vec<Line> = rows[start..end]
        .iter()
        .map(|r| Line::from(r.iter().map(|(s, st)| Span::styled(s.clone(), *st)).collect::<Vec<_>>()))
        .collect();
    if progress.is_some() || waiting.is_some() || running.is_some() {
        lines.resize(rows_h, Line::from(""));
    }
    if let Some(p) = progress {
        lines.push(p);
    }
    if let Some((cmd, quiet)) = waiting {
        lines.push(waiting_line(t, &cmd, quiet, inner.width as usize));
    } else if let Some(l) = running {
        lines.push(l);
    }
    if scroll > 0 {
        b = b.title_bottom(
            Line::from(crate::i18n::pick(
                format!(" ↑ 已向上滚动 {scroll} 行，End 回到底部 "),
                format!(" ↑ Scrolled up {scroll} lines, End to bottom "),
            ))
            .right_aligned()
            .fg(t.yellow),
        );
    } else if let JobStatus::Failed(e) = &job.status {
        b = b.title_bottom(Line::from(format!(" {}{e} ", tr("失败："))).right_aligned().fg(t.red));
    }
    f.render_widget(Paragraph::new(lines).block(b), area);
}

/// 模拟终端中私钥的显示：说明在前、私钥在最后（窗口较矮时也能看到私钥）。
/// 私钥逐行原样显示，不缩进；宽度不够时按宽度截成多段（换行不影响 OpenSSH 读取）。
fn key_rows(t: &Theme, k: &ShownKey, width: usize) -> Vec<Vec<(String, Style)>> {
    let mut rows: Vec<Vec<(String, Style)>> = vec![Vec::new()];
    let mut text = |s: &str, style: Style| rows.extend(wrap_spans(vec![(s.to_string(), style)], width, style));
    text(
        &format!("━━ {} ━━", tr("私钥：只显示这一次，不写入执行记录")),
        Style::default().fg(t.red).bold(),
    );
    for l in &k.lines {
        text(l, Style::default().fg(t.fg));
    }
    text(
        tr("c 复制私钥到本机剪贴板 · 连按两次 Del 清除（清除后无法再显示）"),
        Style::default().fg(t.yellow),
    );
    rows.push(Vec::new());
    let style = Style::default().fg(t.title);
    for line in k.key.lines() {
        let chars: Vec<char> = line.chars().collect();
        for part in chars.chunks(width.max(1)) {
            rows.push(vec![(part.iter().collect(), style)]);
        }
    }
    rows
}

/// 用时：1 分钟内显示到 0.1 秒，之后显示为「3分12秒」。
fn elapsed_text(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{:.1}s", d.as_secs_f64()),
        60..3600 if crate::i18n::is_zh() => format!("{}分{:02}秒", s / 60, s % 60),
        60..3600 => format!("{}m{:02}s", s / 60, s % 60),
        _ if crate::i18n::is_zh() => format!("{}小时{:02}分", s / 3600, s % 3600 / 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

/// 运行中的进度提示行：已运行时长、预计耗时与操作说明（按宽度逐项省略）。
fn running_line(t: &Theme, elapsed: Duration, estimate: Option<&str>, width: usize) -> Line<'static> {
    const SPIN: [&str; 4] = ["◐", "◓", "◑", "◒"];
    let mut parts = vec![format!(
        "{} 已运行 {}",
        SPIN[(elapsed.as_millis() / 250 % 4) as usize],
        elapsed_text(elapsed)
    )];
    if let Some(e) = estimate {
        parts.push(format!("{} {e}", tr("预计约")));
    }
    parts.push(tr("x 取消").into());
    parts.push(tr("可切换到其他功能，任务在后台继续").into());
    let mut text = String::new();
    for p in parts {
        let next = if text.is_empty() { p } else { format!("{text} · {p}") };
        if display_width(&next) > width && !text.is_empty() {
            break;
        }
        text = next;
    }
    Line::styled(text, Style::default().fg(t.yellow).bold())
}

/// 「仍在执行」提示行：转圈图标 + 等待时长 + 正在执行的命令（过长时截断）。
fn waiting_line(t: &Theme, cmd: &str, quiet: Duration, width: usize) -> Line<'static> {
    const SPIN: [&str; 4] = ["◐", "◓", "◑", "◒"];
    let secs = quiet.as_secs();
    let head = format!(
        "{} 正在执行，已 {secs} 秒没有新输出，请稍候，不要退出",
        SPIN[(quiet.as_millis() / 250 % 4) as usize]
    );
    let rest = width.saturating_sub(display_width(&head) + 3);
    let mut spans = vec![Span::styled(head, Style::default().fg(t.yellow).bold())];
    if rest > 6 {
        let mut c = String::new();
        for ch in cmd.chars() {
            if display_width(&c) + 2 > rest {
                c.push('…');
                break;
            }
            c.push(ch);
        }
        spans.push(Span::styled(format!(" · {c}"), dim(t)));
    }
    Line::from(spans)
}

/// 输出行的颜色：命令、失败、成功、小节标题、提醒。
fn output_style(t: &Theme, l: &str) -> Style {
    if l.starts_with("$ ") {
        Style::default().fg(t.accent)
    } else if l.starts_with("──") && l.contains('✘') {
        Style::default().fg(t.red).bold()
    } else if l.starts_with("──") {
        Style::default().fg(t.yellow).bold()
    } else if l.contains('✘')
        || l.starts_with("错误")
        || l.starts_with("Error: ")
        || l.starts_with("E: ")
        || l.starts_with("   原因")
        || l.starts_with("   Reason: ")
    {
        Style::default().fg(t.red)
    } else if l.starts_with('✔') {
        Style::default().fg(t.green)
    } else if l.starts_with("! ") || l.starts_with("   说明") || l.starts_with("   Note: ") {
        Style::default().fg(t.yellow)
    } else {
        Style::default().fg(t.fg)
    }
}

/// 把带 SGR 颜色序列的行拆成 (文字, 样式) 片段。16 色映射到主题的同类颜色
/// （深浅主题下都清晰可读），256 色与真彩色原样使用。
fn ansi_spans(t: &Theme, line: &str, base: Style) -> Vec<(String, Style)> {
    if !line.contains('\u{1b}') {
        return vec![(line.to_string(), base)];
    }
    // 30–37 / 90–97 / 40–47 / 100–107 的个位就是颜色序号
    let basic = |n: u16| match n % 10 {
        0 => t.dim,
        1 => t.red,
        2 => t.green,
        3 => t.yellow,
        4 => t.blue,
        5 => t.accent,
        6 => t.rx,
        _ => t.fg,
    };
    let mut spans = Vec::new();
    let mut style = base;
    let mut rest = line;
    while let Some(i) = rest.find('\u{1b}') {
        if i > 0 {
            spans.push((rest[..i].to_string(), style));
        }
        let after = &rest[i + 1..];
        let Some(end) = after.strip_prefix('[').and_then(|a| a.find('m')) else {
            rest = &rest[i + 1..];
            continue;
        };
        // after = "[参数m…"，end 是 m 在 "[" 之后的位置
        let params: Vec<u16> = after[1..1 + end].split(';').map(|p| p.parse().unwrap_or(0)).collect();
        let mut it = params.iter().copied();
        while let Some(p) = it.next() {
            style = match p {
                0 => base,
                1 => style.add_modifier(Modifier::BOLD),
                2 => style.add_modifier(Modifier::DIM),
                3 => style.add_modifier(Modifier::ITALIC),
                4 => style.add_modifier(Modifier::UNDERLINED),
                7 => style.add_modifier(Modifier::REVERSED),
                22 => style.remove_modifier(Modifier::BOLD | Modifier::DIM),
                23 => style.remove_modifier(Modifier::ITALIC),
                24 => style.remove_modifier(Modifier::UNDERLINED),
                27 => style.remove_modifier(Modifier::REVERSED),
                30..=37 | 90..=97 => style.fg(basic(p)),
                39 => style.fg(base.fg.unwrap_or(t.fg)),
                // 有背景色时文字用主题底色，保证对比度
                40..=47 | 100..=107 => style.bg(basic(p)).fg(t.bg),
                49 => style.bg(t.bg),
                38 | 48 => {
                    let color = match it.next() {
                        Some(5) => it.next().map(|n| Color::Indexed(n as u8)),
                        Some(2) => match (it.next(), it.next(), it.next()) {
                            (Some(r), Some(g), Some(b)) => Some(Color::Rgb(r as u8, g as u8, b as u8)),
                            _ => None,
                        },
                        _ => None,
                    };
                    match (p, color) {
                        (38, Some(c)) => style.fg(c),
                        (48, Some(c)) => style.bg(c),
                        _ => style,
                    }
                }
                _ => style,
            };
        }
        rest = &after[end + 2..];
    }
    if !rest.is_empty() {
        spans.push((rest.to_string(), style));
    }
    spans
}

/// 按显示宽度把片段折行，续行缩进两格。
fn wrap_spans(spans: Vec<(String, Style)>, width: usize, base: Style) -> Vec<Vec<(String, Style)>> {
    let mut rows = vec![Vec::new()];
    let mut w = 0;
    for (text, style) in spans {
        let mut cur = String::new();
        for c in text.chars() {
            let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
            if w + cw > width && w > 2 {
                if !cur.is_empty() {
                    rows.last_mut().expect("row").push((std::mem::take(&mut cur), style));
                }
                rows.push(vec![("  ".to_string(), base)]);
                w = 2;
            }
            cur.push(c);
            w += cw;
        }
        if !cur.is_empty() {
            rows.last_mut().expect("row").push((cur, style));
        }
    }
    rows
}

/// 适合中文的折行：中文字符之间、空格处都可以断开；英文单词、路径与 URL
/// 尽量整体放到下一行，单词过长（超过半行）时才从中间断开。
/// ratatui 自带的折行只在空格处断开，一大段中文会被当成一个"单词"整体挪行。
pub(super) fn cjk_wrap(lines: Vec<Line<'_>>, width: usize) -> Vec<Line<'static>> {
    let width = width.max(4);
    let mut out = Vec::new();
    for line in lines {
        let align = line.alignment;
        let base = line.style;
        let chars: Vec<(char, Style)> = line
            .spans
            .iter()
            .flat_map(|sp| {
                let st = base.patch(sp.style);
                sp.content.chars().map(move |c| (c, st))
            })
            .collect();
        for row in wrap_chars(&chars, width) {
            // 相邻同样式的字符合并为一个 Span
            let mut spans: Vec<Span<'static>> = Vec::new();
            let mut cur = String::new();
            let mut cur_st = None;
            for (c, st) in row {
                if cur_st != Some(st) && !cur.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut cur), cur_st.unwrap_or_default()));
                }
                cur_st = Some(st);
                cur.push(c);
            }
            if !cur.is_empty() {
                spans.push(Span::styled(cur, cur_st.unwrap_or_default()));
            }
            let mut l = Line::from(spans).style(base);
            l.alignment = align;
            out.push(l);
        }
    }
    out
}

/// 不放在行首的中文标点（避头）。
const NO_LINE_START: &str = "，。、；：？！）」』】》〉,.;:?!)]}”’…—";
/// 不放在行尾的开括号（避尾）。
const NO_LINE_END: &str = "（「『【《〈“‘([{";

/// 把一行字符按显示宽度分成多行（见 [`cjk_wrap`]）。
fn wrap_chars(chars: &[(char, Style)], width: usize) -> Vec<Vec<(char, Style)>> {
    let cw = |c: char| unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
    let breakable_before = |c: char| cw(c) > 1 && !NO_LINE_START.contains(c);
    let mut rows = Vec::new();
    let mut row: Vec<(char, Style)> = Vec::new();
    let mut w = 0;
    // 行内最后一个可断开的位置（该位置之前的字符留在本行）
    let mut brk: Option<usize> = None;
    // brk 之前的一个断点：遇到避头标点时退回到这里（标点与前一个字一起换行）
    let mut prev: Option<usize> = None;
    let set_brk = |brk: &mut Option<usize>, prev: &mut Option<usize>, at: usize| {
        if *brk != Some(at) {
            *prev = *brk;
            *brk = Some(at);
        }
    };
    for &(c, st) in chars {
        let c_w = cw(c);
        if NO_LINE_START.contains(c) && brk == Some(row.len()) {
            brk = prev.filter(|p| *p < row.len());
        }
        if breakable_before(c) && row.last().is_some_and(|x| !NO_LINE_END.contains(x.0)) {
            set_brk(&mut brk, &mut prev, row.len());
        }
        if w + c_w > width && !row.is_empty() {
            // 从断点挪到下一行的部分（加上当前字符）放得下一整行时在断点处断开，
            // 否则（超长的单词、路径、URL）直接从中间断开
            let cut = match brk {
                Some(b) if b > 0 && row[b..].iter().map(|x| cw(x.0)).sum::<usize>() + c_w <= width => b,
                _ => row.len(),
            };
            let rest = row.split_off(cut);
            // 断开处的空格不带到行尾 / 下一行开头
            while row.last().is_some_and(|x| x.0 == ' ') {
                row.pop();
            }
            rows.push(std::mem::take(&mut row));
            row = rest.into_iter().skip_while(|x| x.0 == ' ').collect();
            w = row.iter().map(|x| cw(x.0)).sum();
            brk = None;
            prev = None;
            if c == ' ' && row.is_empty() {
                continue;
            }
            if breakable_before(c) && row.last().is_some_and(|x| !NO_LINE_END.contains(x.0)) {
                set_brk(&mut brk, &mut prev, row.len());
            }
        }
        row.push((c, st));
        w += c_w;
        // 空格与宽字符之后可以断开（下一个字符是避头标点时由上面的判断跳过）
        if c == ' ' || (c_w > 1 && !NO_LINE_END.contains(c)) {
            set_brk(&mut brk, &mut prev, row.len());
        }
    }
    rows.push(row);
    rows
}

// ─── 功能页 ─────────────────────────────────────────────────────

pub(super) fn job_icon(t: &Theme, job: Option<&Job>) -> (&'static str, Color) {
    match job {
        Some(j) => status_icon(t, &j.status),
        None => (" ", t.off),
    }
}

/// 选中行的背景向上下空行各延伸半行（半格字符），文字保持垂直居中。
/// `area` 为可绘制范围，超出时不画。
fn selection_band(buf: &mut ratatui::buffer::Buffer, t: &Theme, row: Rect, area: Rect, focused: bool) {
    let band = if focused { t.accent } else { t.selection };
    let mut half = |y: u16, ch: &str| {
        for x in row.x..row.x + row.width {
            buf.set_string(x, y, ch, Style::default().fg(band).bg(t.bg));
        }
        if !focused {
            buf.set_string(row.x, y, ch, Style::default().fg(t.accent).bg(t.bg));
        }
    };
    if row.y > area.y {
        half(row.y - 1, "▄");
    }
    if row.y + 1 < area.y + area.height {
        half(row.y + 1, "▀");
    }
}

/// 计划的完整展示行（预览区使用）。
/// 模拟终端的提示符：`用户@主机:~# `（主机名取第一段，与 bash 默认的 \h 一致）。
pub(super) fn prompt_spans(app: &App) -> Vec<Span<'static>> {
    let t = &app.theme;
    // 与信息框中显示的主机名一致
    let host = app
        .snapshot
        .as_ref()
        .map(|s| s.hostname.clone())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| app.ctx.hostname());
    let host = host.split('.').next().filter(|h| !h.is_empty()).unwrap_or("localhost");
    let root = app.ctx.user.uid == 0;
    vec![
        Span::styled(
            format!("{}@{host}", app.ctx.user.name),
            Style::default().fg(t.green).bold(),
        ),
        Span::styled(":", Style::default().fg(t.fg)),
        Span::styled("~", Style::default().fg(t.blue).bold()),
        Span::styled(if root { "# " } else { "$ " }, Style::default().fg(t.fg)),
    ]
}

/// 模拟终端中的命令预览：每条命令前带提示符，最后一行为等待输入的提示符；
/// 预计耗时显示在功能说明里，这里不重复。
pub(super) fn plan_lines<'a>(app: &App, plan: &Plan) -> Vec<Line<'a>> {
    let t = &app.theme;
    let privilege = app.privilege();
    let prompt = prompt_spans(app);
    let mut lines = Vec::new();
    for step in &plan.steps {
        match step {
            Step::Say(s) if s.starts_with(ops::bench::ESTIMATE_MARK) => {}
            Step::Run(c) => {
                for (i, l) in c.describe(privilege).into_iter().enumerate() {
                    let style = if i == 0 {
                        Style::default().fg(t.accent)
                    } else if l.starts_with("  ↳") {
                        Style::default().fg(t.yellow)
                    } else {
                        Style::default().fg(t.dim)
                    };
                    if i == 0 {
                        let mut spans = prompt.clone();
                        spans.push(Span::styled(l, style));
                        lines.push(Line::from(spans));
                    } else {
                        lines.push(Line::styled(format!("  {l}"), style));
                    }
                }
            }
            Step::Say(s) => lines.push(Line::styled(format!("· {s}"), Style::default().fg(t.fg))),
            Step::Native(s, _) if s.is_empty() => {}
            Step::Native(s, _) => lines.push(Line::styled(
                format!("▶ {}{s}", tr("内置检查：")),
                Style::default().fg(t.green),
            )),
            Step::Report(..) => lines.push(Line::styled(
                format!("▶ {}", tr("完成后汇总执行结果")),
                Style::default().fg(t.green),
            )),
        }
    }
    let mut idle = prompt;
    idle.push(Span::styled("█", Style::default().fg(t.accent)));
    lines.push(Line::from(idle));
    if !plan.notes.is_empty() {
        lines.push(Line::from(""));
        for n in &plan.notes {
            lines.push(Line::styled(format!("! {}", tr_str(n)), Style::default().fg(t.yellow)));
        }
    }
    lines
}

/// 选中功能将执行的命令（预览），画在模拟终端内部。返回是否还有没显示完的内容。
pub(super) fn draw_preview(f: &mut Frame, app: &App, area: Rect) -> bool {
    let t = &app.theme;
    let Some(item) = app.selected_item() else { return false };
    let mut lines = Vec::new();
    // 确认框打开时显示确认框中的计划（按所选的选项生成），而不是默认选项的预览
    let confirming = match &app.modal {
        Some(Modal::Confirm { id, plan, .. }) if *id == item.id => Some(plan),
        _ => None,
    };
    match &app.preview {
        _ if confirming.is_some() => lines.extend(plan_lines(app, confirming.unwrap())),
        Some((id, Ok(plan))) if *id == item.id => lines.extend(plan_lines(app, plan)),
        Some((id, Err(e))) if *id == item.id => {
            lines.push(Line::styled(
                format!("✘ {}{e}", tr("暂不能执行：")),
                Style::default().fg(t.red),
            ));
        }
        _ => lines.push(Line::styled(tr("正在生成预览…"), dim(t))),
    }
    let lines = cjk_wrap(lines, area.width.max(1) as usize);
    let total = lines.len();
    let max_scroll = total.saturating_sub(area.height as usize);
    let scroll = app.page_state().scroll.min(max_scroll);
    f.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), area);
    max_scroll > scroll
}

fn draw_jobs(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let [list_area, out_area] = if area.width < SPLIT_MIN {
        let h = stacked_list_height(app.jobs.jobs.len(), true, area.height);
        Layout::vertical([Constraint::Length(h), Constraint::Min(0)]).areas(area)
    } else {
        let list_w = (area.width * 2 / 5).clamp(30.min(area.width), 44);
        Layout::horizontal([Constraint::Length(list_w), Constraint::Min(0)]).areas(area)
    };
    let items: Vec<ListItem> = app
        .jobs
        .jobs
        .iter()
        .rev()
        .map(|j| {
            let (icon, color) = status_icon(t, &j.status);
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {icon} "), Style::default().fg(color)),
                Span::styled(format!("#{} ", j.id), Style::default().fg(t.off)),
                Span::styled(j.title.clone(), Style::default().fg(t.fg)),
                Span::styled(format!("  {}", elapsed_text(j.elapsed())), dim(t)),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(if items.is_empty() {
        None
    } else {
        Some(app.page_state().selected.min(items.len() - 1))
    });
    let focused = app.focus == Focus::Content;
    f.render_stateful_widget(
        List::new(items)
            .block(titled(t, "执行记录").border_style(Style::default().fg(if focused { t.accent } else { t.border })))
            .highlight_style(selected(t)),
        list_area,
        &mut state,
    );
    register_rows(
        app,
        list_area,
        0,
        1,
        state.offset(),
        app.jobs.jobs.len(),
        ListKind::Jobs,
    );
    app.register(out_area, Hit::Output);
    draw_output(
        f,
        t,
        app.selected_job(),
        app.page_state().scroll,
        out_area,
        tr("还没有执行过任何功能。"),
    );
}

// ─── 弹窗：输入、单选、多选、确认 ───────────────────────────────

fn draw_input(f: &mut Frame, app: &App, id: &str, value: &str, error: Option<&str>, ok: bool) {
    let t = &app.theme;
    let Some(item) = ops::find(id) else { return };
    let Some((prompt, hint, _)) = item.input.text_spec() else {
        return;
    };
    let (prompt, hint) = (tr(prompt), tr(hint));
    let width = 76u16.min(f.area().width.saturating_sub(2));
    let field_w = width.saturating_sub(6) as usize;
    // 内容过长时只显示末尾，保证光标可见
    let mut shown: Vec<char> = value.chars().collect();
    while display_width(&shown.iter().collect::<String>()) > field_w.saturating_sub(1) {
        shown.remove(0);
    }
    let shown: String = shown.into_iter().collect();
    let mut lines = vec![
        Line::from(Span::styled(format!("{prompt}："), Style::default().fg(t.title).bold())),
        Line::from(Span::styled(hint, dim(t))),
        Line::from(""),
        Line::from(vec![
            Span::styled(" › ", Style::default().fg(t.accent).bold()),
            Span::styled(
                pad(&format!("{shown}▏"), field_w),
                Style::default().fg(t.title).bg(t.selection),
            ),
        ]),
        Line::from(""),
    ];
    match error {
        Some(e) => lines.push(Line::from(Span::styled(format!("✘ {e}"), Style::default().fg(t.red)))),
        None => lines.push(Line::from("")),
    }
    lines.push(Line::from(""));
    lines.push(Line::from(""));
    let wrap_extra = error
        .map(|e| (display_width(e) as u16 + 2) / width.saturating_sub(4).max(1))
        .unwrap_or(0);
    let area = centered(f.area(), width, lines.len() as u16 + 2 + wrap_extra);
    let block = popup(f, t, area, item.name(), t.accent);
    let lines = cjk_wrap(lines, block.inner(area).width as usize);
    f.render_widget(Paragraph::new(lines).block(block), area);
    draw_buttons_focus(f, app, area, Some(" 确定 "), " 取消 ", t.accent, Some(ok));
}

fn draw_choice(f: &mut Frame, app: &App, id: &str, selected_idx: usize, ok: bool) {
    let t = &app.theme;
    let Some(item) = ops::find(id) else { return };
    let Input::Choice {
        prompt,
        options,
        custom,
        ..
    } = &item.input
    else {
        return;
    };
    // 末尾的「手动输入…」项
    let manual = custom
        .as_ref()
        .map(|c| format!("✎ {}{}…", tr("手动输入"), crate::i18n::tr(c.prompt)));
    let prompt = tr(prompt);
    let labels: Vec<&str> = options.iter().map(|o| tr(o.1)).chain(manual.as_deref()).collect();
    // 选项效果预览：按所有选项中最多的行数留出空间，切换选项时弹窗大小不变
    let previews: Vec<Option<Vec<Vec<ops::Seg>>>> = options.iter().map(|o| ops::preview(id, o.0)).collect();
    let preview_lines = previews.iter().flatten().map(Vec::len).max().unwrap_or(0) as u16;
    let preview_w = previews
        .iter()
        .flatten()
        .flatten()
        .map(|l| l.iter().map(|s| display_width(s.text)).sum::<usize>() as u16 + 6)
        .max()
        .unwrap_or(0);
    let preview_h = if preview_lines > 0 { preview_lines + 4 } else { 0 };
    let width = labels
        .iter()
        .map(|l| display_width(l) as u16 + 10)
        .max()
        .unwrap_or(40)
        .max(preview_w)
        .clamp(44, 80);
    let area = centered(f.area(), width, labels.len() as u16 + 6 + preview_h);
    let block = popup(f, t, area, item.name(), t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let buf = f.buffer_mut();
    buf.set_stringn(
        inner.x + 1,
        inner.y,
        format!("{prompt}："),
        inner.width as usize,
        dim(t),
    );
    for (i, label) in labels.iter().enumerate() {
        let y = inner.y + 2 + i as u16;
        if y >= inner.y + inner.height {
            break;
        }
        let row = Rect::new(inner.x, y, inner.width, 1);
        let is_manual = i == options.len();
        let style = if i == selected_idx {
            buf.set_style(row, selected(t));
            selected(t)
        } else if is_manual {
            Style::default().fg(t.accent)
        } else {
            Style::default().fg(t.fg)
        };
        let marker = if i == selected_idx { "›" } else { " " };
        buf.set_stringn(
            row.x + 1,
            y,
            format!("{marker} {}. {label}", i + 1),
            row.width.saturating_sub(2) as usize,
            style,
        );
        app.register(row, Hit::Row(ListKind::Choice, i));
    }
    if preview_lines > 0 {
        let y = inner.y + 2 + labels.len() as u16 + 1;
        let lines = previews.get(selected_idx).cloned().flatten();
        draw_option_preview(
            f,
            t,
            Rect::new(inner.x + 1, y, inner.width.saturating_sub(2), preview_lines + 3),
            lines,
        );
    }
    draw_buttons_focus(f, app, area, Some(" 确定 "), " 取消 ", t.accent, Some(ok));
}

/// 单选弹窗下方的效果预览：标题行 + 模拟终端背景上的示例行 + 字体提示。
pub(super) fn draw_option_preview(f: &mut Frame, t: &Theme, area: Rect, lines: Option<Vec<Vec<ops::Seg>>>) {
    if area.height < 3 || area.width < 10 {
        return;
    }
    let buf = f.buffer_mut();
    buf.set_stringn(area.x, area.y, tr("预览："), area.width as usize, dim(t));
    let Some(lines) = lines else {
        buf.set_stringn(
            area.x + 6,
            area.y,
            tr("（此选项没有预览）"),
            area.width as usize,
            Style::default().fg(t.off),
        );
        return;
    };
    // 示例行画在随主题变化的「终端」背景上；浅色主题下压暗过亮的文字颜色
    let term_bg = t.bg;
    let light = t.mode == super::theme::Mode::Light;
    let rgb = |c: u32| Color::Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8);
    let readable = |c: u32| {
        let (r, g, b) = ((c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff);
        if light && (r * 299 + g * 587 + b * 114) / 1000 > 150 {
            let k = |x: u32| (x * 55 / 100) as u8;
            Color::Rgb(k(r), k(g), k(b))
        } else {
            rgb(c)
        }
    };
    let body = Rect::new(area.x, area.y + 1, area.width, area.height - 2);
    buf.set_style(body, Style::default().bg(term_bg));
    let mut nerd = false;
    for (i, line) in lines.iter().enumerate().take(body.height as usize) {
        let spans: Vec<Span> = std::iter::once(Span::raw(" "))
            .chain(line.iter().map(|s| {
                nerd |= s.text.chars().any(|c| ('\u{e000}'..='\u{f8ff}').contains(&c));
                let mut st = Style::default().bg(s.bg.map(rgb).unwrap_or(term_bg));
                if let Some(fg) = s.fg {
                    st = st.fg(if s.bg.is_some() { rgb(fg) } else { readable(fg) });
                } else {
                    st = st.fg(t.fg);
                }
                if s.bold {
                    st = st.bold();
                }
                Span::styled(s.text, st)
            }))
            .collect();
        buf.set_line(body.x, body.y + i as u16, &Line::from(spans), body.width);
    }
    let note = if nerd {
        tr("图标显示为方框或问号，说明本地终端没有 Nerd Font")
    } else {
        tr("任何字体都能正常显示")
    };
    buf.set_stringn(
        area.x,
        area.y + area.height - 1,
        note,
        area.width as usize,
        Style::default().fg(t.off),
    );
}

fn draw_multi(f: &mut Frame, app: &App, id: &str, marked: &[bool], cursor: usize, error: Option<&str>, ok: bool) {
    let Some(item) = ops::find(id) else { return };
    let Input::Multi { prompt, options } = &item.input else {
        return;
    };
    let prompt = tr(prompt);
    let labels: Vec<&str> = options.iter().map(|o| tr(o.1)).collect();
    let count = marked.iter().filter(|m| **m).count();
    let head = crate::i18n::pick(
        format!("{prompt}（已选 {count}/{}，按顺序执行）：", options.len()),
        format!("{prompt} ({count}/{} selected, run in order):", options.len()),
    );
    let c = Checklist {
        title: item.name(),
        head: &head,
        hint: tr("Space 勾选 · a 全选/全不选 · ←→ 切换按钮"),
        ok_label: " 确定 ",
        color: app.theme.accent,
        danger: false,
    };
    draw_checklist(f, app, &c, &labels, marked, cursor, error, ok);
}

/// 单选某项的二级勾选列表（如删除公钥）。
#[allow(clippy::too_many_arguments)]
fn draw_pick(
    f: &mut Frame,
    app: &App,
    (id, option): (&str, &str),
    items: &[(String, String)],
    marked: &[bool],
    cursor: usize,
    error: Option<&str>,
    ok: bool,
) {
    let Some(item) = ops::find(id) else { return };
    let Input::Choice {
        options,
        pick: Some(pk),
        ..
    } = &item.input
    else {
        return;
    };
    let labels: Vec<&str> = items.iter().map(|i| i.1.as_str()).collect();
    let count = marked.iter().filter(|m| **m).count();
    // 多个选项共用勾选列表时，标题注明当前操作（如「停止容器」）
    let action = options
        .iter()
        .find(|o| o.0 == option)
        .map(|o| tr(o.1).trim_end_matches('…'))
        .filter(|_| pk.options.len() > 1);
    let head = match action {
        Some(a) => format!("{a} · {}（{count}/{}）：", tr(pk.prompt), items.len()),
        None => format!("{}（{count}/{}）：", tr(pk.prompt), items.len()),
    };
    let danger = pk.danger.contains(&option);
    let c = Checklist {
        title: item.name(),
        head: &head,
        hint: tr("Space 勾选 · a 全选 · ←→ 切换按钮 · Esc 返回"),
        ok_label: " 确定 ",
        color: if danger { app.theme.red } else { app.theme.accent },
        danger,
    };
    draw_checklist(f, app, &c, &labels, marked, cursor, error, ok);
}

struct Checklist<'a> {
    title: &'a str,
    head: &'a str,
    hint: &'a str,
    ok_label: &'a str,
    color: Color,
    /// 勾选表示删除：勾选项标红，未勾选项不变暗。
    danger: bool,
}

#[allow(clippy::too_many_arguments)]
fn draw_checklist(
    f: &mut Frame,
    app: &App,
    c: &Checklist,
    labels: &[&str],
    marked: &[bool],
    cursor: usize,
    error: Option<&str>,
    ok: bool,
) {
    let t = &app.theme;
    let width = labels
        .iter()
        .map(|l| display_width(l) as u16 + 12)
        .max()
        .unwrap_or(40)
        .clamp(50, 84)
        .min(f.area().width.saturating_sub(2));
    let height = (labels.len() as u16 + 7).min(f.area().height.saturating_sub(2));
    let area = centered(f.area(), width, height);
    let block = popup(f, t, area, c.title, c.color);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let list_h = inner.height.saturating_sub(5) as usize;
    let offset = cursor.saturating_sub(list_h.saturating_sub(1));
    let buf = f.buffer_mut();
    buf.set_stringn(inner.x + 1, inner.y, c.head, inner.width as usize, dim(t));
    for (row_i, (i, label)) in labels.iter().enumerate().skip(offset).take(list_h).enumerate() {
        let y = inner.y + 2 + row_i as u16;
        let row = Rect::new(inner.x, y, inner.width, 1);
        let on = marked.get(i).copied().unwrap_or(false);
        let base = if i == cursor {
            buf.set_style(row, selected(t));
            selected(t)
        } else if on || c.danger {
            Style::default().fg(t.fg)
        } else {
            Style::default().fg(t.off)
        };
        // 删除类列表：勾选项用红色 ✘ 标出
        let (mark, mark_style) = match (on, c.danger) {
            (true, true) => ("✘", base.fg(t.red)),
            (true, false) => ("■", base.fg(t.green)),
            (false, _) => ("□", base),
        };
        buf.set_string(row.x + 1, y, mark, mark_style);
        let w = row.width.saturating_sub(4) as usize;
        buf.set_stringn(row.x + 3, y, pad(&format!("{:>2}. {label}", i + 1), w), w, base);
        app.register(row, Hit::Row(ListKind::Multi, i));
    }
    let bottom = inner.y + inner.height.saturating_sub(2);
    match error {
        Some(e) => buf.set_stringn(
            inner.x + 1,
            bottom,
            format!("✘ {e}"),
            inner.width as usize,
            Style::default().fg(t.red),
        ),
        None => buf.set_stringn(
            inner.x + 1,
            bottom,
            c.hint,
            inner.width as usize,
            Style::default().fg(t.off),
        ),
    };
    draw_buttons_focus(f, app, area, Some(c.ok_label), " 取消 ", c.color, Some(ok));
}

fn draw_tools_modal(f: &mut Frame, app: &App, marked: &[bool], cursor: usize, error: Option<&str>, ok: bool) {
    let t = &app.theme;
    let height = (CATALOG.len() as u16 + 7).min(f.area().height.saturating_sub(2));
    let area = centered(f.area(), 76, height);
    let block = popup(f, t, area, tr("常用工具下载"), t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let list_h = inner.height.saturating_sub(4) as usize;
    let offset = cursor.saturating_sub(list_h.saturating_sub(1));
    let pm = app.ctx.pm;
    let buf = f.buffer_mut();
    let count = marked.iter().filter(|m| **m).count();
    buf.set_stringn(
        inner.x + 1,
        inner.y,
        format!(
            "{} {} · {} {count}",
            tr("包管理器"),
            pm.map(|p| p.name()).unwrap_or(tr("未识别")),
            tr("已勾选")
        ),
        inner.width as usize,
        dim(t),
    );
    for (row_i, (i, tool)) in CATALOG.iter().enumerate().skip(offset).take(list_h).enumerate() {
        let y = inner.y + 1 + row_i as u16;
        let row = Rect::new(inner.x, y, inner.width, 1);
        let installed = tool.installed();
        let unavailable = pm.is_some_and(|p| tool.package(p).is_none());
        let mark = if installed {
            "✔"
        } else if marked[i] {
            "■"
        } else {
            "□"
        };
        let state = if installed {
            format!("✔ {}", tr("已安装"))
        } else if unavailable {
            format!("✘ {}", tr("源中无"))
        } else {
            format!("✘ {}", tr("未安装"))
        };
        let base = if i == cursor {
            buf.set_style(row, selected(t));
            selected(t)
        } else if installed || unavailable {
            Style::default().fg(t.off)
        } else {
            Style::default().fg(t.fg)
        };
        let mark_style = if marked[i] { base.fg(t.green) } else { base };
        buf.set_string(row.x + 1, y, mark, mark_style);
        let text = format!(
            "{} {} {}",
            pad(tool.id, 14),
            pad(tool.category.label(), 5),
            tool.description
        );
        let w = row.width.saturating_sub(15) as usize;
        buf.set_stringn(row.x + 3, y, pad(&text, w), w, base);
        let state_style = if i == cursor {
            base
        } else {
            base.fg(if installed { t.green } else { t.red })
        };
        buf.set_stringn(row.x + row.width.saturating_sub(11), y, &state, 10, state_style);
        app.register(row, Hit::Row(ListKind::Tools, i));
    }
    let bottom = inner.y + inner.height.saturating_sub(2);
    match error {
        Some(e) => buf.set_stringn(
            inner.x + 1,
            bottom,
            format!("✘ {e}"),
            inner.width as usize,
            Style::default().fg(t.red),
        ),
        None => buf.set_stringn(
            inner.x + 1,
            bottom,
            tr("Space 勾选 · a 全选未安装 · ←→ 切换按钮"),
            inner.width as usize,
            Style::default().fg(t.off),
        ),
    };
    draw_buttons_focus(f, app, area, Some(" 安装 "), " 取消 ", t.accent, Some(ok));
}

fn draw_confirm(f: &mut Frame, app: &App, id: &str, plan: &Plan, mode: ExecMode, focus_ok: bool) {
    let t = &app.theme;
    let Some(item) = ops::find(id) else { return };
    let danger = plan.risk == Risk::Danger;
    // 普通操作用主题强调色（浅色主题为天空蓝、深色主题为薰衣草紫），危险操作用红色
    let color = if danger { t.red } else { t.accent };
    let width = 84u16.min(f.area().width.saturating_sub(2));
    let text_w = width.saturating_sub(4) as usize;
    let max_h = f.area().height.saturating_sub(2);
    let mut tail: Vec<Line> = vec![Line::from("")];
    for n in &plan.notes {
        tail.push(Line::styled(format!("! {}", tr_str(n)), Style::default().fg(color)));
    }
    let mode_note = match mode {
        ExecMode::Background => tr("在后台执行，输出显示在下方终端，也可在「执行记录」页查看。"),
        ExecMode::Foreground if plan.foreground => tr("将临时切换到终端运行，结束后按回车返回 yuju。"),
        ExecMode::Foreground => tr("需要输入 sudo 密码：将临时切换到终端执行，结束后返回 yuju。"),
        ExecMode::Blocked => tr("✘ 需要 root 权限，但当前用户没有 sudo。请用 root 运行 yuju。"),
    };
    tail.push(Line::styled(
        mode_note,
        Style::default().fg(if mode == ExecMode::Blocked { t.red } else { t.fg }),
    ));
    if app.jobs.dry_run {
        tail.push(Line::styled(
            tr("演练模式：只显示命令，不会真正执行。"),
            Style::default().fg(color),
        ));
    }
    tail.push(Line::from(""));
    tail.push(Line::from(""));
    let tail_h: u16 = tail
        .iter()
        .map(|l| l.width().max(1).div_ceil(text_w.max(1)) as u16)
        .sum();
    // 命令在下方的模拟终端中已经列出，确认框只写名称与注意事项；
    // 屏幕放不下时注意事项可能被截掉，它们也列在下方命令的末尾
    let mut lines = vec![
        Line::from(Span::styled(
            item.name().to_string(),
            Style::default().fg(t.title).bold(),
        )),
        Line::styled(tr("PgUp / PgDn 或滚轮翻看下方将执行的命令与注意事项"), dim(t)),
    ];
    let body_h = lines.len() as u16;
    lines.extend(tail);
    let height = (body_h + tail_h + 2).min(max_h);
    let area = centered(f.area(), width, height);
    let block = popup(f, t, area, tr(if danger { "危险操作确认" } else { "确认执行" }), color);
    let text = Text::from(cjk_wrap(lines, block.inner(area).width as usize));
    f.render_widget(Paragraph::new(text).block(block), area);
    let ok = match mode {
        ExecMode::Blocked => None,
        _ if danger => Some(" 确认执行 "),
        _ => Some(" 确认 "),
    };
    draw_buttons_focus(
        f,
        app,
        area,
        ok,
        if mode == ExecMode::Blocked {
            " 关闭 "
        } else {
            " 取消 "
        },
        color,
        Some(focus_ok && ok.is_some()),
    );
}

/// 搜索弹窗：顶部输入框，下面为结果列表（名称、所在位置、说明）。
fn draw_search(f: &mut Frame, app: &App, query: &str, selected: usize) {
    let t = &app.theme;
    let hits = crate::ui::app::search(query);
    let area = centered(f.area(), 96, 24);
    let block = popup(f, t, area, tr("搜索"), t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height < 3 || inner.width < 10 {
        return;
    }
    let w = inner.width as usize;
    let buf = f.buffer_mut();
    // 输入行
    let prompt = Line::from(vec![
        Span::styled(" / ", Style::default().fg(t.accent).bold()),
        Span::styled(query.to_string(), Style::default().fg(t.title).bold()),
        Span::styled("█", Style::default().fg(t.accent)),
        if query.is_empty() {
            Span::styled(
                format!(" {}", tr("输入功能名称、说明或工具名，如 ssh、docker、btop")),
                dim(t),
            )
        } else {
            Span::raw("")
        },
    ]);
    buf.set_line(inner.x, inner.y, &prompt, inner.width);
    let count = format!("{} {} ", hits.len(), tr("项"));
    let cw = display_width(&count);
    if w > cw + 20 {
        buf.set_string(inner.x + (w - cw) as u16, inner.y, &count, dim(t));
    }
    buf.set_string(inner.x, inner.y + 1, "─".repeat(w), Style::default().fg(t.border));
    let rows = (inner.height - 2) as usize;
    if hits.is_empty() {
        buf.set_stringn(inner.x + 1, inner.y + 2, tr("没有匹配的功能"), w - 1, dim(t));
        return;
    }
    let selected = selected.min(hits.len() - 1);
    let offset = selected.saturating_sub(rows.saturating_sub(1));
    let title_w = 22.min(w / 3);
    let path_w = 20.min(w / 4);
    for (i, h) in hits.iter().enumerate().skip(offset).take(rows) {
        let y = inner.y + 2 + (i - offset) as u16;
        let on = i == selected;
        let base = if on {
            Style::default().bg(t.selection)
        } else {
            Style::default()
        };
        let desc_w = w.saturating_sub(2 + title_w + path_w + 2);
        let line = Line::from(vec![
            Span::styled(if on { "› " } else { "  " }, base.fg(t.accent).bold()),
            Span::styled(pad(&h.title, title_w), base.fg(if on { t.title } else { t.fg }).bold()),
            Span::styled(pad(&h.path, path_w), base.fg(t.accent)),
            Span::styled("  ", base),
            Span::styled(pad(&h.desc, desc_w), base.fg(t.dim)),
        ]);
        buf.set_line(inner.x, y, &line, inner.width);
        app.register(Rect::new(inner.x, y, inner.width, 1), Hit::Row(ListKind::Search, i));
    }
}

fn draw_help(f: &mut Frame, app: &App) {
    let t = &app.theme;
    let sec = |s: &'static str| Line::from(Span::styled(tr(s), Style::default().fg(t.accent).bold()));
    let kv = |k: &'static str, v: &'static str| {
        Line::from(vec![
            Span::styled(format!("  {}", pad(tr(k), 12)), Style::default().fg(t.accent)),
            Span::styled(tr(v), Style::default().fg(t.fg)),
        ])
    };
    let lines = vec![
        sec("导航"),
        kv("↑↓", "在左侧功能栏中选择分类"),
        kv("→ / Enter", "进入分类；← / Esc 返回功能栏"),
        kv("1-9 / Tab", "直接切换分类"),
        kv("鼠标", "单击选择，双击执行，滚轮移动 / 滚动输出"),
        sec("功能"),
        kv("Enter", "执行选中的功能（先输入或选择，再确认）"),
        kv("x", "取消正在运行的任务"),
        kv("c", "复制执行记录到剪贴板（含系统信息，便于反馈问题）"),
        kv("s / S", "保存当前 / 全部执行记录到 ~/yuju-logs/"),
        kv("PgUp/PgDn", "滚动输出或预览，End 回到底部"),
        sec("确认"),
        kv(
            "← → / Tab",
            "所有弹窗中在「确定」与「取消」之间切换，Enter 执行选中的按钮",
        ),
        kv("y / n / Esc", "直接确认 / 取消；危险操作默认选中「取消」"),
        sec("全局"),
        kv("h", "打开「系统优化 › 系统体检」"),
        kv("/", "搜索功能、标签页与常用工具，Enter 跳转到所在位置"),
        kv("T", "切换深色 / 浅色主题"),
        kv("L", "切换界面语言（中文 / English），也可点击左下角的语言"),
        kv("? / q / Esc", "帮助 / 退出（主菜单中按 Esc 也会退出，均需确认）"),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "{}{}  ·  {}",
                tr("权限："),
                app.privilege().label(),
                tr("所有操作都会先展示完整命令并请求确认")
            ),
            dim(t),
        )),
        Line::from(Span::styled(
            tr("外部脚本由其作者维护，失效时不影响工具箱的其他功能"),
            dim(t),
        )),
        Line::from(Span::styled(tr("按任意键关闭"), dim(t))).alignment(Alignment::Center),
    ];
    let area = centered(f.area(), 64, lines.len() as u16 + 2);
    let block = popup(f, t, area, tr("帮助"), t.accent);
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    Rect::new(area.x + (area.width - w) / 2, area.y + (area.height - h) / 2, w, h)
}

/// 清空区域并铺上弹窗背景。
fn popup<'a>(f: &mut Frame, t: &Theme, area: Rect, title: &str, border: Color) -> Block<'a> {
    f.render_widget(Clear, area);
    titled(t, title)
        .border_style(Style::default().fg(border))
        .style(Style::default().bg(t.popup_bg).fg(t.fg))
}

/// 在弹窗底部居中绘制两个按钮并登记点击区域。`focus` 为当前选中的按钮
/// （true = 确认），选中的按钮以实心底色和 ▸ ◂ 标出；None 表示只有「关闭」。
fn draw_buttons_focus(
    f: &mut Frame,
    app: &App,
    area: Rect,
    ok: Option<&str>,
    cancel: &str,
    color: Color,
    focus: Option<bool>,
) {
    let t = &app.theme;
    if area.height < 3 {
        return;
    }
    let y = area.y + area.height - 2;
    // 按钮文字两侧各有一个空格（如「 确认 」），翻译时保留
    let label = |s: &str, on: bool| {
        let s = format!(" {} ", crate::i18n::tr_str(s.trim()));
        match focus {
            Some(_) if on => format!("▸{s}◂"),
            Some(_) => format!(" {s} "),
            None => s,
        }
    };
    let ok_s = ok.map(|s| label(s, focus == Some(true)));
    let cancel_s = label(cancel, focus == Some(false) || ok.is_none());
    let ok_w = ok_s.as_deref().map(|s| display_width(s) as u16).unwrap_or(0);
    let cancel_w = display_width(&cancel_s) as u16;
    let total = ok_w + cancel_w + if ok.is_some() { 4 } else { 0 };
    let mut x = area.x + area.width.saturating_sub(total) / 2;
    let on = |c: Color| Style::default().bg(c).fg(t.bg).bold();
    let off = Style::default().bg(t.selection).fg(t.dim);
    let buf = f.buffer_mut();
    if let Some(s) = &ok_s {
        let style = if focus != Some(false) { on(color) } else { off };
        buf.set_string(x, y, s, style);
        app.register(Rect::new(x, y, ok_w, 1), Hit::Button(true));
        x += ok_w + 4;
    }
    let style = match focus {
        Some(false) => on(t.accent),
        _ if ok.is_none() => on(t.accent),
        _ => Style::default().bg(t.selection).fg(t.fg),
    };
    buf.set_string(x, y, &cancel_s, if focus == Some(true) { off } else { style });
    app.register(Rect::new(x, y, cancel_w, 1), Hit::Button(false));
}

/// 语言选择：首次使用时说明按服务器位置推荐的语言，文字中英对照（用户还没选语言）。
fn draw_language(f: &mut Frame, app: &App, selected_idx: usize, first_run: bool, ok: bool) {
    use crate::i18n::Lang;
    let t = &app.theme;
    let rec = app.recommended_lang();
    let country = app
        .public
        .as_ref()
        .and_then(|p| p.country.as_deref())
        .map(|c| match crate::net::country_name(c) {
            Some(zh) => format!("{zh} / {}", crate::i18n::tr_to(Lang::En, zh)),
            None => c.to_string(),
        });
    let mut head = vec![Line::from(Span::styled(
        "请选择界面语言 / Choose your language",
        Style::default().fg(t.title).bold(),
    ))];
    if first_run {
        // 按实际状态说明：查询中、配置中已关闭、查询失败
        let hint = match &country {
            Some(c) => format!("按服务器位置推荐 · Recommended for server location: {c}"),
            None if app.public_pending() => "正在查询服务器位置… · Detecting server location…".to_string(),
            None if !app.config.network.lookup_public_ip => {
                "未查询服务器位置（配置中已关闭）· Server location lookup is off".to_string()
            }
            None => "无法获取服务器位置 · Server location unavailable".to_string(),
        };
        head.push(Line::from(Span::styled(hint, dim(t))));
    }
    let foot = Line::from(Span::styled(
        "之后可在「工具箱」页或按 L 修改 · Change it later on the Toolbox tab or with L",
        dim(t),
    ));
    let width = 64u16.min(f.area().width.saturating_sub(2));
    let inner_w = width.saturating_sub(4).max(8) as usize;
    let mut head = cjk_wrap(head, inner_w);
    let mut foot = cjk_wrap(vec![foot], inner_w);
    let n = Lang::ALL.len() as u16;
    // 屏幕矮时（如弹出键盘）先省掉底部说明，再省掉推荐说明与标题，保证选项和按钮可见
    let avail = f.area().height.saturating_sub(2);
    let need = |head: &[Line], foot: &[Line]| {
        let gap = |v: &[Line]| if v.is_empty() { 0 } else { v.len() as u16 + 1 };
        gap(head) + n + gap(foot) + 4
    };
    if need(&head, &foot) > avail {
        foot.clear();
    }
    while need(&head, &foot) > avail && !head.is_empty() {
        head.pop();
    }
    let height = need(&head, &foot);
    let area = centered(f.area(), width, height);
    let block = popup(f, t, area, "界面语言 / Language", t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let body = Rect::new(inner.x + 1, inner.y, inner.width.saturating_sub(2), inner.height);
    f.render_widget(Paragraph::new(head.clone()), body);
    let buf = f.buffer_mut();
    let top = body.y + if head.is_empty() { 0 } else { head.len() as u16 + 1 };
    for (i, l) in Lang::ALL.iter().enumerate() {
        let y = top + i as u16;
        if y + 3 > inner.y + inner.height {
            break;
        }
        let row = Rect::new(inner.x, y, inner.width, 1);
        let on = i == selected_idx;
        let style = if on {
            buf.set_style(row, selected(t));
            selected(t)
        } else {
            Style::default().fg(t.fg)
        };
        let marker = if on { "›" } else { " " };
        let star = if *l == rec && first_run {
            "  ★ 推荐 / Recommended"
        } else {
            ""
        };
        buf.set_stringn(
            row.x + 1,
            y,
            format!("{marker} {}. {}{star}", i + 1, l.label()),
            row.width.saturating_sub(2) as usize,
            style,
        );
        app.register(row, Hit::Row(ListKind::Choice, i));
    }
    let fy = top + n + 1;
    if !foot.is_empty() && fy + foot.len() as u16 + 2 <= inner.y + inner.height {
        f.render_widget(
            Paragraph::new(foot.clone()),
            Rect::new(body.x, fy, body.width, foot.len() as u16),
        );
    }
    let cancel = if first_run { " 退出 " } else { " 取消 " };
    draw_buttons_focus(f, app, area, Some(" 确定 "), cancel, t.accent, Some(ok));
}

/// 首次使用的使用须知与免责声明：正文可滚动，「同意」后才能使用，「不同意」退出。
fn draw_terms(f: &mut Frame, app: &App, scroll: u16, ok: bool) {
    let t = &app.theme;
    let width = 76u16.min(f.area().width.saturating_sub(2));
    let inner_w = width.saturating_sub(4).max(8) as usize;
    let lines: Vec<Line> = super::welcome::terms()
        .iter()
        .map(|l| Line::from(Span::styled(*l, Style::default().fg(t.fg))))
        .collect();
    let lines = cjk_wrap(lines, inner_w);
    // 正文 + 滚动提示一行 + 按钮区（空行、按钮、边框）
    let want = lines.len() as u16 + 1 + 4;
    let area = centered(f.area(), width, want);
    let block = popup(f, t, area, "使用须知与免责声明", t.yellow);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let view_h = inner.height.saturating_sub(3).max(1);
    let max_scroll = (lines.len() as u16).saturating_sub(view_h);
    app.popup_max_scroll.set(max_scroll);
    let scroll = scroll.min(max_scroll);
    let body = Rect::new(inner.x + 1, inner.y, inner.width.saturating_sub(2), view_h);
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), body);
    if max_scroll > 0 {
        let rest = max_scroll - scroll;
        let hint = if rest > 0 {
            crate::i18n::pick(
                format!("↓ 还有 {rest} 行，↑↓ / PgDn 滚动"),
                format!("↓ {rest} more line(s), ↑↓ / PgDn to scroll"),
            )
        } else {
            tr("已到末尾").to_string()
        };
        f.buffer_mut()
            .set_stringn(body.x, inner.y + view_h, hint, body.width as usize, dim(t));
    }
    draw_buttons_focus(f, app, area, Some(" 同意 "), " 不同意并退出 ", t.yellow, Some(ok));
}

/// Nerd Font 的安装方法：字体装在运行终端的设备上（电脑或手机），不是服务器上。
fn draw_font_help(f: &mut Frame, app: &App, scroll: u16) {
    let t = &app.theme;
    let zh = crate::i18n::is_zh();
    let pk = |z: &'static str, e: &'static str| if zh { z } else { e };
    let head = |s: &'static str| Line::from(Span::styled(s, Style::default().fg(t.title).bold()));
    let text = |s: &'static str| Line::from(Span::styled(s, Style::default().fg(t.fg)));
    let lines = vec![
        Line::from(vec![
            Span::styled(pk("图标测试：", "Icon test: "), dim(t)),
            Span::styled(
                "\u{f418}  \u{e7a8}  \u{f31b}  \u{e0b0}",
                Style::default().fg(t.accent).bold(),
            ),
            Span::styled(
                pk(
                    "   ← 显示为方框或问号说明还没有 Nerd Font",
                    "   ← boxes or question marks mean no Nerd Font yet",
                ),
                dim(t),
            ),
        ]),
        Line::from(""),
        text(pk(
            "Nerd Font 要装在你自己运行终端的设备上（电脑或手机），不是装在服务器上；装好后在终端 App 的设置里把字体换成它。",
            "Install the Nerd Font on the device running your terminal (computer or phone), not on the server, then pick it in your terminal app's font settings.",
        )),
        Line::from(""),
        head(pk("1. 下载字体", "1. Download")),
        text(pk(
            "   nerdfonts.com/font-downloads，推荐 JetBrainsMono Nerd Font、FiraCode Nerd Font 或 MesloLGS NF",
            "   nerdfonts.com/font-downloads — e.g. JetBrainsMono Nerd Font, FiraCode Nerd Font or MesloLGS NF",
        )),
        head(pk("2. 安装并选用", "2. Install and select")),
        text(pk(
            "   Windows：解压后右键 .ttf「为所有用户安装」；Windows Terminal → 设置 → 配置文件 → 外观 → 字体",
            "   Windows: unzip, right-click the .ttf → Install for all users; Windows Terminal → Settings → Profile → Appearance → Font",
        )),
        text(pk(
            "   macOS：brew install --cask font-jetbrains-mono-nerd-font（或双击 .ttf）；iTerm2 → Settings → Profiles → Text → Font",
            "   macOS: brew install --cask font-jetbrains-mono-nerd-font (or double-click the .ttf); iTerm2 → Settings → Profiles → Text → Font",
        )),
        text(pk(
            "   Linux：复制 .ttf 到 ~/.local/share/fonts 后执行 fc-cache -fv，在终端的配置文件里选择字体",
            "   Linux: copy the .ttf to ~/.local/share/fonts, run fc-cache -fv, then choose it in your terminal profile",
        )),
        text(pk(
            "   手机：Termux 把 .ttf 放到 ~/.termux/font.ttf 后执行 termux-reload-settings；iOS 等 App 请在其设置中查看是否支持自定义字体",
            "   Phone: Termux — save the .ttf as ~/.termux/font.ttf and run termux-reload-settings; on iOS apps, check whether their settings allow custom fonts",
        )),
        head(pk("3. 不想装字体", "3. No font install")),
        text(pk(
            "   选择「纯文本符号」或「Pure 极简」风格，任何字体都能正常显示",
            "   Choose the “Plain text symbols” or “Pure minimal” style; it works with any font",
        )),
    ];
    let width = 90u16.min(f.area().width.saturating_sub(2));
    let lines = cjk_wrap(lines, width.saturating_sub(4).max(8) as usize);
    let area = centered(f.area(), width, lines.len() as u16 + 5);
    let block = popup(f, t, area, pk("Nerd Font 安装方法", "Installing a Nerd Font"), t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    // 屏幕矮时正文可滚动，最后一行写剩余行数
    let total = lines.len() as u16;
    let room = inner.height.saturating_sub(3);
    let view_h = if total > room { room.saturating_sub(1) } else { room };
    let max = total.saturating_sub(view_h);
    app.popup_max_scroll.set(max);
    let scroll = scroll.min(max);
    let body = Rect::new(inner.x + 1, inner.y, inner.width.saturating_sub(2), view_h);
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), body);
    if max > 0 {
        let rest = max - scroll;
        let hint = if rest > 0 {
            crate::i18n::pick(
                format!("↓ 还有 {rest} 行，↑↓ 滚动"),
                format!("↓ {rest} more line(s), ↑↓ to scroll"),
            )
        } else {
            tr("已到末尾").to_string()
        };
        f.buffer_mut()
            .set_stringn(body.x, inner.y + view_h, hint, body.width as usize, dim(t));
    }
    draw_buttons_focus(f, app, area, None, " 关闭 ", t.accent, None);
}

/// 退出 yuju 并进入 zsh：相当于在终端里执行 exec zsh，新提示符立即生效。
fn draw_exec_shell(f: &mut Frame, app: &App, ok: bool) {
    let t = &app.theme;
    let width = 60u16.min(f.area().width.saturating_sub(2));
    let lines = cjk_wrap(
        vec![
            Line::from(Span::styled(tr("提示符已应用"), Style::default().fg(t.title).bold())),
            Line::from(""),
            Line::from(tr(
                "现在退出 yuju 并进入 zsh 查看效果？（相当于执行 exec zsh，输入 yuju 可再次打开工具箱）",
            )),
            Line::from(""),
            Line::from(""),
        ],
        width.saturating_sub(4).max(8) as usize,
    );
    let area = centered(f.area(), width, lines.len() as u16 + 2);
    let block = popup(f, t, area, "zsh", t.accent);
    let inner = block.inner(area);
    f.render_widget(block, area);
    f.render_widget(
        Paragraph::new(lines),
        Rect::new(inner.x + 1, inner.y, inner.width.saturating_sub(2), inner.height),
    );
    draw_buttons_focus(f, app, area, Some(" 进入 zsh "), " 留在 yuju ", t.accent, Some(ok));
}

fn draw_quit(f: &mut Frame, app: &App, ok: bool) {
    let t = &app.theme;
    let running = app.jobs.running();
    // 生成的私钥还没有清除（或正在生成）：退出后无法再显示
    let keys = app.unsaved_keys() > 0;
    let area = centered(f.area(), 52, if keys { 8 } else { 7 });
    // 平时用主题强调色；有任务在运行时用黄色提醒
    let color = if running > 0 || keys { t.yellow } else { t.accent };
    let block = popup(f, t, area, tr("退出"), color);
    let text = if running > 0 {
        crate::i18n::pick(
            format!("还有 {running} 个任务在运行，退出将终止它们。"),
            format!("{running} task(s) still running; quitting will stop them."),
        )
    } else {
        tr("确定退出 YujuToolBox 吗？").to_string()
    };
    let mut lines = vec![Line::from(""), Line::from(text).alignment(Alignment::Center)];
    if keys {
        lines.push(
            Line::styled(
                tr("生成的私钥退出后无法再显示，请先确认已保存。"),
                Style::default().fg(t.red),
            )
            .alignment(Alignment::Center),
        );
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
    let ok_label = if running > 0 { " 终止并退出 " } else { " 退出 " };
    draw_buttons_focus(f, app, area, Some(ok_label), " 返回 ", color, Some(ok));
}

fn draw_reboot(f: &mut Frame, app: &App, reason: &str, ok: bool) {
    let t = &app.theme;
    let width = 64u16.min(f.area().width.saturating_sub(2));
    let lines = vec![
        Line::from(Span::styled(
            tr("需要重启才能完成配置"),
            Style::default().fg(t.title).bold(),
        )),
        Line::from(""),
        Line::from(reason.to_string()),
        Line::from(""),
        Line::from(Span::styled(
            tr("立即重启会断开 SSH 连接，约 1-2 分钟后可重新连接；也可以稍后自己执行 reboot。"),
            dim(t),
        )),
        Line::from(""),
        Line::from(""),
    ];
    let inner_w = width.saturating_sub(2).max(1) as usize;
    let lines = cjk_wrap(lines, inner_w);
    let area = centered(f.area(), width, lines.len() as u16 + 2);
    let block = popup(f, t, area, tr("重启"), t.accent);
    f.render_widget(Paragraph::new(lines).block(block), area);
    draw_buttons_focus(f, app, area, Some(" 立即重启 "), " 稍后手动重启 ", t.accent, Some(ok));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::ops::testutil::fake_root;
    use crate::ui::theme::Mode;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::crossterm::event::{KeyCode, KeyEvent};

    fn render_buf(app: &App, w: u16, h: u16) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, app)).unwrap();
        term.backend().buffer().clone()
    }

    fn render(app: &App, w: u16, h: u16) -> String {
        let buf = render_buf(app, w, h);
        let mut s = String::new();
        for y in 0..buf.area.height {
            let mut x = 0;
            while x < buf.area.width {
                let sym = buf[(x, y)].symbol();
                s.push_str(sym);
                // 宽字符后面的占位格不计入文本
                x += unicode_width::UnicodeWidthStr::width(sym).max(1) as u16;
            }
            s.push('\n');
        }
        s
    }

    fn app() -> App {
        let (_dir, ctx) = fake_root("view", &[("/etc/ssh/sshd_config", "Port 22\n")]);
        let mut cfg = Config::default();
        cfg.network.lookup_public_ip = false;
        App::with_ctx(cfg, ctx, true)
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::from(c)
    }

    #[test]
    fn every_page_renders_in_both_themes() {
        for mode in [Mode::Dark, Mode::Light] {
            let mut a = app();
            a.theme = Theme::new(mode);
            for (i, expect) in [
                "修改主机名",
                "带宽测试",
                "基础工具",
                "提示符风格",
                "尚未安装 Docker",
                "AI 工具",
                "已选 14/16",
                "当前版本",
                "执行记录",
            ]
            .iter()
            .enumerate()
            {
                a.switch_page(i);
                let out = render(&a, 140, 40);
                assert!(out.contains(expect), "{mode:?} page {i} missing {expect}:\n{out}");
                // 概览常驻顶部，每个页面都可见
                let top: String = out.lines().take(4).collect();
                assert!(
                    top.contains("CPU") && top.contains("内存"),
                    "{mode:?} page {i} overview:\n{out}"
                );
                assert!(out.contains("演练模式"));
            }
        }
    }

    #[test]
    fn category_page_shows_status_and_preview() {
        let mut a = app();
        // 选中 SSH 端口：右侧显示说明与命令预览
        assert!(a.focus_item("sys.ssh_port"));
        a.update_preview();
        let out = render(&a, 140, 60);
        assert!(out.contains("将执行的命令"), "{out}");
        assert!(out.contains("sshd -t"), "{out}");
        // 「功能说明」窗口：说明下方显示当前状态
        assert!(out.contains("╭ 功能说明"), "{out}");
        assert!(out.lines().any(|l| l.contains("当前端口") && l.contains("22")), "{out}");
        // 无法执行时显示原因
        a.ctx.container = Some("lxc".into());
        a.preview = None;
        assert!(a.focus_item("sys.swap"));
        a.update_preview();
        assert!(render(&a, 140, 60).contains("暂不能执行"));
    }

    #[test]
    fn modals_render() {
        let mut a = app();
        assert!(a.focus_item("sys.timezone"));
        a.handle_key(key(KeyCode::Enter));
        let out = render(&a, 120, 40);
        assert!(
            out.contains("1. auto：按出口 IP") && out.contains("9. ✎ 手动输入时区…"),
            "{out}"
        );
        a.handle_key(key(KeyCode::Char('9')));
        let out = render(&a, 120, 40);
        assert!(out.contains("时区：") && out.contains("IANA 时区名"), "{out}");
        a.handle_key(key(KeyCode::Esc));
        a.handle_key(key(KeyCode::Esc));

        let idx = a.items().iter().position(|i| i.id == "sys.journald").unwrap();
        a.pages[0].selected = idx;
        a.handle_key(key(KeyCode::Enter));
        let out = render(&a, 120, 40);
        assert!(
            out.contains("1. 查看大小与过期时间") && out.contains("3. 恢复默认设置"),
            "{out}"
        );
        a.handle_key(key(KeyCode::Char('2')));
        let out = render(&a, 120, 40);
        assert!(
            out.contains("确认执行")
                && !out.contains("将执行的命令见下方终端")
                && out.contains("99-yuju.conf")
                && out.contains("最多占用 500M"),
            "{out}"
        );
        a.handle_key(key(KeyCode::Esc));

        a.switch_page(4);
        a.activate(ops::find("tools.common").unwrap());
        let out = render(&a, 120, 40);
        assert!(out.contains("包管理器 apt") && out.contains("curl"), "{out}");
    }

    #[test]
    fn danger_confirm_uses_red_y_button() {
        let mut a = app();
        assert!(a.focus_item("sys.ssh_port"));
        a.handle_key(key(KeyCode::Enter));
        // 选择「手动输入…」，输入固定端口
        a.handle_key(key(KeyCode::Char('3')));
        for c in "40022".chars() {
            a.handle_key(key(KeyCode::Char(c)));
        }
        a.handle_key(key(KeyCode::Enter));
        let out = render(&a, 120, 44);
        assert!(out.contains("危险操作确认"), "{out}");
        // 危险操作默认选中「取消」
        assert!(out.contains("确认执行") && out.contains("▸ 取消 ◂"), "{out}");
        assert!(out.contains("不要关闭当前连接"));
        assert!(a.hits.borrow().iter().any(|(_, h)| *h == Hit::Button(true)));
    }

    #[test]
    fn theme_paints_background_and_text() {
        for mode in [Mode::Dark, Mode::Light] {
            let mut a = app();
            a.theme = Theme::new(mode);
            let buf = render_buf(&a, 120, 40);
            assert_eq!(buf[(60, 39)].bg, a.theme.bg, "{mode:?} footer");
        }
        assert_ne!(Theme::dark().fg, Theme::light().fg);
    }

    #[test]
    fn tiny_terminal_does_not_panic() {
        let mut a = app();
        for i in 0..6 {
            a.switch_page(i);
            render(&a, 20, 6);
            render(&a, 1, 1);
            render(&a, 60, 15);
        }
        a.modal = Some(Modal::Help);
        render(&a, 10, 5);
        a.switch_page(2);
        a.focus = Focus::Content;
        a.handle_key(key(KeyCode::Enter));
        render(&a, 30, 8);
    }

    /// 内容固定的应用，避免测试结果依赖本机主机名、网卡等。
    fn fixed_app() -> App {
        let mut a = app();
        a.prime();
        let s = a.snapshot.as_mut().unwrap();
        s.hostname = "web-01".into();
        s.os = "Debian GNU/Linux 13 (trixie)".into();
        s.kernel = "6.12.113+deb13-amd64".into();
        s.arch = "x86_64".into();
        s.timezone = "Asia/Shanghai".into();
        s.utc_offset = "UTC+08:00".into();
        s.locale = "zh_CN.UTF-8".into();
        s.tcp_congestion = "bbr".into();
        s.qdisc = "fq".into();
        s.default_iface = Some("eth0".into());
        s.cpu_model = "Intel(R) Xeon(R) Platinum 8255C CPU @ 2.50GHz".into();
        s.cpu_mhz = 2500.0;
        s.net.clear();
        a.public = Some(crate::net::PublicInfo {
            ipv4: Some("203.0.113.7".into()),
            ipv6: Some("2001:db8::7".into()),
            isp: Some("AS13335 Cloudflare".into()),
            country: Some("JP".into()),
            city: Some("Tokyo".into()),
            ..Default::default()
        });
        a
    }

    /// 手机展开（约 105×24）：信息框下面放流量，资源框下面放与它同宽的进程框；
    /// 资源每项一行时进度条等长，数值左对齐。
    #[test]
    fn expanded_phone_stacks_under_info_and_meters() {
        let a = fixed_app();
        let out = render(&a, 105, 24);
        let lines: Vec<&str> = out.lines().collect();
        let find = |k: &str| {
            lines
                .iter()
                .enumerate()
                .find_map(|(y, l)| l.find(k).map(|x| (y, display_width(&l[..x]))))
                .unwrap_or_else(|| panic!("{k}\n{out}"))
        };
        let (info, traffic, meters, procs) = (find("╭ 信息"), find("╭ 流量"), find("╭ 资源"), find("╭ 进程"));
        assert!(traffic.0 > info.0 && traffic.1 == info.1, "流量在信息下方\n{out}");
        assert!(procs.0 > meters.0 && procs.1 == meters.1, "进程在资源下方\n{out}");
        // 进程框与资源框同宽
        let right_edge = |y: usize| display_width(lines[y].trim_end());
        assert_eq!(right_edge(meters.0), right_edge(procs.0), "{out}");
        // 进度条等长：各行百分比在同一列，数值左对齐在同一列
        let rows: Vec<&str> = lines[meters.0 + 1..meters.0 + 5].to_vec();
        let col = |l: &str, pat: char| display_width(&l[..l.rfind(pat).unwrap()]);
        let pcts: Vec<usize> = rows.iter().map(|l| col(l, '%')).collect();
        assert!(pcts.windows(2).all(|w| w[0] == w[1]), "百分比对齐 {pcts:?}\n{out}");
        assert!(!out.contains("6.12.113+deb13-amd64"), "不显示内核\n{out}");
        // 流量一行只写速率与累计流量（不画图）；进程排成两列
        let row = lines[traffic.0 + 1];
        let dots = |l: &str| l.chars().any(|c| ('\u{2800}'..='\u{28ff}').contains(&c));
        assert!(
            !dots(row) && row.contains("↓ 下载") && row.contains("共 ↓"),
            "流量\n{out}"
        );
        assert!(lines[procs.0 + 1].matches(" │ ").count() >= 1, "进程两列\n{out}");
    }

    /// 折叠：资源一行按 CPU、内存、SWAP、磁盘的顺序，下面是流量。
    #[test]
    fn folded_resource_order() {
        let mut a = fixed_app();
        let m = &mut a.snapshot.as_mut().unwrap().mem;
        m.swap_total = 4 << 30;
        m.swap_free = 4 << 30;
        let out = render(&a, 45, 24);
        let line = out
            .lines()
            .find(|l| l.contains("CPU"))
            .unwrap_or_else(|| panic!("{out}"));
        let pos: Vec<usize> = ["CPU", "内存", "SWAP", "磁盘"]
            .iter()
            .map(|k| line.find(k).unwrap_or_else(|| panic!("{k}\n{out}")))
            .collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]), "{line}");
        let row = |k: &str| out.lines().position(|l| l.contains(k)).unwrap();
        assert!(row("╭ 流量") > row("CPU"), "{out}");
    }

    /// 手机展开并弹出输入法（约 105×10）、折叠弹出输入法（45×11）：二级菜单（功能列表、
    /// 提示符风格）至少显示 3 项，终端预览放不下时让位。
    #[test]
    fn keyboard_open_keeps_item_list() {
        let mut a = fixed_app();
        a.switch_page(1);
        a.focus = Focus::Content;
        for (w, h) in [(105, 10), (105, 9), (45, 11)] {
            let out = render(&a, w, h);
            for item in ["带宽测试", "网络质量测试", "网络 PING/DNS 测试"] {
                assert!(out.contains(item), "{w}x{h} 缺少 {item}\n{out}");
            }
        }
        a.switch_page(3);
        let out = render(&a, 105, 10);
        assert!(out.contains("纯文本符号") && out.contains("Pure 极简"), "{out}");
    }

    /// 手机横屏（信息与资源占满宽度、下方没有空间）：流量叠在资源框下面。
    #[test]
    fn landscape_stacks_traffic_under_meters() {
        let a = fixed_app();
        for (w, h) in [(98, 24), (90, 22), (110, 26)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
            let top: String = out.lines().take(10).collect::<Vec<_>>().join("\n");
            // 主菜单排成两列后概览高度更宽裕，流量可能单独放在信息与资源下方
            assert!(
                out.contains("流量") && out.contains("↓") && top.contains("磁盘") && out.contains("执行记录"),
                "{w}x{h}\n{out}"
            );
            assert!(top.contains("IPv4") || top.contains("203.0.113.7"), "{w}x{h}\n{out}");
        }
    }

    /// 所有栏目（信息、资源、流量、进程）在 36～240 列 × 17～60 行的任何尺寸下都能看到，
    /// 功能栏的 9 个分类也完整显示。
    #[test]
    fn every_size_shows_every_panel() {
        let mut a = fixed_app();
        // 完整扫描（每个宽度 × 每个高度）耗时较长，这里按步长抽样；矮屏部分逐行检查
        for swap in [false, true] {
            a.snapshot.as_mut().unwrap().mem.swap_total = if swap { 4 << 30 } else { 0 };
            let widths: Vec<u16> = (36..=100).step_by(2).chain((104..=240).step_by(8)).collect();
            let heights: Vec<u16> = (17..=32).chain((36..=60).step_by(6)).collect();
            for &w in &widths {
                for &h in &heights {
                    let out = render(&a, w, h);
                    for want in ["磁盘", "↓", "↑", "进程", "执行记录"] {
                        assert!(out.contains(want), "{w}x{h} 缺少「{want}」\n{out}");
                    }
                    // 信息框要么完整显示，要么不显示（不再压成一行）
                    assert!(!out.contains("╭ 概览"), "{w}x{h}\n{out}");
                    if out.contains("╭ 信息") {
                        assert!(out.contains("web-01"), "{w}x{h}\n{out}");
                    }
                    // 有流量框时进程必须是独立的框，不能写在流量框里
                    if out.contains("╭ 流量") {
                        assert!(out.contains("╭ 进程"), "{w}x{h} 进程没有独立成框\n{out}");
                    }
                }
            }
        }
        // 矮屏信息框放不下完整内容时不显示信息，只留资源、流量与进程（如宽屏 150×23）
        for (w, h) in [(47, 15), (150, 23)] {
            let out = render(&a, w, h);
            assert!(
                out.contains("╭ 资源") && !out.contains("╭ 信息") && !out.contains("web-01 ·"),
                "{w}x{h}\n{out}"
            );
        }
        let out = render(&a, 47, 23);
        assert!(out.contains("╭ 信息") && out.contains("主机 web-01"), "{out}");
    }

    #[test]
    fn hover_highlights_clickable_rows() {
        let mut a = fixed_app();
        a.switch_page(0);
        let out = render(&a, 150, 46);
        let y = out.lines().position(|l| l.contains("终端美化")).unwrap() as u16;
        let x = 4;
        a.hover = Some((x, y));
        let buf = render_buf(&a, 150, 46);
        assert_eq!(buf[(x, y)].bg, a.theme.hover);
        // 与选中行同样高：上下各延伸半行
        assert_eq!(buf[(x, y - 1)].symbol(), "▄");
        assert_eq!(buf[(x, y + 1)].symbol(), "▀");
        assert_eq!(buf[(x, y + 1)].fg, a.theme.hover);
        // 当前选中的分类保持选中色，不被悬停色覆盖
        let sel = out.lines().position(|l| l.contains("⚙ 系统")).unwrap() as u16;
        a.hover = Some((x, sel));
        let buf = render_buf(&a, 150, 46);
        assert_ne!(buf[(x, sel)].bg, a.theme.hover);
        // 不可点击的区域（概览）不高亮
        a.hover = Some((x, 2));
        let buf = render_buf(&a, 150, 46);
        assert_ne!(buf[(x, 2)].bg, a.theme.hover);
    }

    #[test]
    fn starship_choice_shows_preview() {
        let mut a = fixed_app();
        for (sel, want) in [(1usize, "git main"), (5, "~/project")] {
            a.modal = Some(Modal::Choice {
                id: "tools.zsh",
                selected: sel,
                ok: true,
            });
            let out = render(&a, 120, 40);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("{out}");
            }
            assert!(out.contains("预览：") && out.contains(want), "{out}");
        }
        assert!(render(&a, 120, 40).contains("Nerd Font"));
    }

    fn docker_app() -> App {
        use crate::ops::docker::{Container, DockerState, Image, Project};
        let mut a = fixed_app();
        let c = |name: &str, image: &str, state: &str, status: &str, ports: &str, project: &str| Container {
            id: format!("{name}0123456789abcdef"),
            name: name.into(),
            image: image.into(),
            state: state.into(),
            status: status.into(),
            ports: ports.into(),
            project: project.into(),
        };
        a.ctx.docker = Some(DockerState {
            containers: vec![
                c(
                    "web",
                    "nginx:latest",
                    "running",
                    "Up 3 days",
                    "0.0.0.0:80->80/tcp",
                    "site",
                ),
                c("db", "postgres:16", "exited", "Exited (0) 2 hours ago", "", "site"),
            ],
            projects: vec![Project {
                name: "site".into(),
                status: "running(1), exited(1)".into(),
                config_files: vec!["/srv/site/compose.yaml".into()],
            }],
            images: vec![
                Image {
                    id: "sha256:aaaa".into(),
                    name: "nginx:latest".into(),
                    size: "192MB".into(),
                    created: "2 weeks ago".into(),
                    used: true,
                },
                Image {
                    id: "sha256:bbbb".into(),
                    name: "redis:7".into(),
                    size: "117MB".into(),
                    created: "1 month ago".into(),
                    used: false,
                },
            ],
            compose: Some(vec!["docker".into(), "compose".into()]),
            error: None,
        });
        a
    }

    #[test]
    fn docker_console_fills_right_side() {
        let mut a = docker_app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::Docker))
            .unwrap();
        a.switch_page(page);
        a.focus = Focus::Content;
        // 未安装 Docker：只显示安装提示与按钮
        let out = render(&a, 140, 46);
        assert!(
            out.contains("▣ Docker ") && out.contains("尚未安装 Docker") && out.contains("安装 Docker（Enter）"),
            "{out}"
        );
        assert!(a.hits.borrow().iter().any(|(_, h)| *h == Hit::Key('\r')));
        a.ctx.cmds.insert("docker".into());
        let out = render(&a, 140, 46);
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{out}");
        }
        assert!(!out.contains("功能说明"), "控制台替代了功能列表与说明\n{out}");
        assert!(
            out.contains(" 容器 2 ") && out.contains(" 镜像 2 ") && out.contains(" 设置 "),
            "{out}"
        );
        // 控制台样式：表格占满宽度（含端口列），右侧详情栏，没有任务时下方没有模拟终端
        assert!(
            out.contains("web") && out.contains("nginx:latest") && out.contains("80→80"),
            "{out}"
        );
        assert!(!out.contains("终端 ·") && !out.contains("容器 · 2"), "{out}");
        assert!(out.contains("Compose 项目") && out.contains("site"), "{out}");
        assert!(out.contains(" s 启动/停止 ") && out.contains(" Esc 返回 "), "{out}");
        let hits = a.hits.borrow().clone();
        assert!(hits.iter().any(|(_, h)| *h == Hit::Tab(3)));
        // 底部提示行可点击：点击「s 启动/停止」等同于按下 s
        let (r, _) = *hits.iter().find(|(_, h)| *h == Hit::Press(KeyCode::Char('s'))).unwrap();
        a.click(Some(Hit::Press(KeyCode::Char('s'))));
        assert!(
            matches!(
                a.modal,
                Some(Modal::Confirm {
                    id: "docker.containers",
                    ..
                })
            ),
            "{r:?}"
        );
        a.modal = None;
        assert!(hits.iter().any(|(_, h)| *h == Hit::Row(ListKind::Console, 1)));
        // 设置页：其余 Docker 功能
        a.page_state_mut().tab = 3;
        let out = render(&a, 140, 46);
        assert!(
            out.contains("安装 Docker")
                && out.contains("更换 Docker 源")
                && out.contains("功能说明")
                && out.contains("更新 Docker"),
            "{out}"
        );
        // 窄屏也能显示
        a.page_state_mut().tab = 0;
        let out = render(&a, 60, 30);
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{out}");
        }
        assert!(out.contains("web") && out.contains("容器"), "{out}");
    }

    /// 每个分类的每个控制台标签页在宽屏与窄屏下都能显示，按键提示可点击。
    /// 模拟终端中每条命令前带「用户@主机:~#」提示符；预计耗时写在功能说明里。
    #[test]
    fn terminal_prompt_and_estimate() {
        let mut a = fixed_app();
        assert!(a.focus_item("bench.nodequality"));
        let out = render(&a, 150, 50);
        let lines: Vec<&str> = out.lines().collect();
        let term = lines
            .iter()
            .position(|l| l.contains("终端 · 将执行的命令"))
            .expect("terminal");
        let prompt = format!("{}@web-01:~", a.ctx.user.name);
        let cmd = lines[term + 1..]
            .iter()
            .find(|l| l.contains("bash -c"))
            .expect("command");
        assert!(cmd.contains(&prompt), "{out}");
        assert!(
            lines[term + 1..].iter().any(|l| l.contains(&prompt) && l.contains("█")),
            "{out}"
        );
        assert!(!lines[term..].concat().contains("预计耗时"), "{out}");
        let est = lines[..term]
            .iter()
            .find(|l| l.contains("预计耗时"))
            .expect("estimate in detail");
        assert!(est.contains("约 10–20 分钟"), "{out}");
    }

    /// 按 / 搜索：输入关键词后 Enter 跳到功能所在的分类、标签页并选中。
    #[test]
    fn slash_search_jumps_to_item() {
        let mut a = fixed_app();
        a.handle_key(key(KeyCode::Char('/')));
        for c in "体检".chars() {
            a.handle_key(key(KeyCode::Char(c)));
        }
        let out = render(&a, 140, 40);
        assert!(
            out.contains("╭ 搜索") && out.contains("系统体检") && out.contains("系统 › 系统优化"),
            "{out}"
        );
        // 搜索框中的 q、h 等字母是输入而不是快捷键
        a.handle_key(key(KeyCode::Char('q')));
        assert!(
            matches!(&a.modal, Some(Modal::Search { query, .. }) if query == "体检q"),
            "q 被当作输入"
        );
        a.handle_key(key(KeyCode::Backspace));
        a.handle_key(key(KeyCode::Enter));
        assert!(a.modal.is_none());
        assert_eq!(a.selected_item().map(|i| i.id), Some("sys.checkup"));
        assert_eq!(a.focus, Focus::Content);

        // 工具名：跳到常用工具对应的标签页与行
        let hits = crate::ui::app::search("BTOP");
        let h = hits.first().expect("btop");
        assert_eq!(h.title, "btop");
        a.open_hit(h);
        assert!(matches!(a.tab(), Tab::CommonTools(_)));
        assert_eq!(Some(a.page_state().cursor), h.row);

        // 控制台标签页本身也能搜到；没有匹配时提示
        assert!(
            crate::ui::app::search("容器")
                .iter()
                .any(|h| h.row.is_none() && h.path == "Docker › 容器")
        );
        a.modal = Some(Modal::Search {
            query: "不存在的功能xyz".into(),
            selected: 0,
        });
        assert!(render(&a, 140, 40).contains("没有匹配的功能"));
        // 点击结果行即跳转
        a.modal = Some(Modal::Search {
            query: "主机名".into(),
            selected: 0,
        });
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{}", render(&a, 140, 40));
        }
        render(&a, 140, 40);
        let hit = a
            .hits
            .borrow()
            .iter()
            .find(|(_, h)| matches!(h, Hit::Row(ListKind::Search, 0)))
            .copied();
        a.click(hit.map(|(_, h)| h));
        assert_eq!(a.selected_item().map(|i| i.id), Some("sys.hostname"));
    }

    #[test]
    fn every_console_tab_renders() {
        let mut a = app();
        a.focus = Focus::Content;
        for (i, page) in PAGES.iter().enumerate() {
            let Page::Cat(cat) = page else { continue };
            a.switch_page(i);
            for tab in 0..a.tabs().len() {
                a.set_tab(tab);
                for (w, h) in [(140, 44), (80, 30), (50, 24)] {
                    let out = render(&a, w, h);
                    if std::env::var_os("YUJU_PRINT").is_some() && w == 140 {
                        println!("── {} / {:?} ──\n{out}", cat.title(), a.tab());
                    }
                    if w >= 80 {
                        assert!(
                            out.contains(&format!("{} {} ", cat.icon(), cat.title())),
                            "{w}x{h}\n{out}"
                        );
                        assert!(out.contains("Esc 返回"), "{w}x{h}\n{out}");
                    }
                }
                let hits = a.hits.borrow();
                assert!(
                    hits.iter().any(|(_, h)| *h == Hit::Press(KeyCode::Esc)),
                    "{:?}",
                    a.tab()
                );
            }
        }
        // AI：只有一个「AI 检测」页；进入时不检测，按 Enter 后同时检测环境、服务与 AI 工具
        let ai = PAGES.iter().position(|p| *p == Page::Cat(ops::Category::Ai)).unwrap();
        a.switch_page(ai);
        a.focus = Focus::Content;
        assert_eq!(a.tabs().len(), 1);
        a.config.network.lookup_public_ip = true;
        a.tick();
        assert!(!a.ai_started && a.ai_checks.lock().is_ok_and(|s| !s.running && s.at.is_none()));
        a.config.network.lookup_public_ip = false;
        for (w, h) in [(140, 44), (45, 24)] {
            let out = render(&a, w, h);
            assert!(
                out.contains("开始检测（Enter）") && out.contains("AI 工具"),
                "{w}×{h}\n{out}"
            );
            assert!(a.hits.borrow().iter().any(|(_, h)| *h == Hit::Key('t')), "{w}×{h}");
        }
        // 模拟检测完成（不联网）
        a.ai_started = true;
        a.refresh_ctx();
        {
            let mut st = a.ai_checks.lock().unwrap();
            st.running = false;
            st.at = Some(std::time::SystemTime::now());
        }
        assert!(a.ai_ready());
        let rows = a.ai_rows();
        assert!(rows.iter().any(|r| r.id == "locale"), "{rows:?}");
        assert!(rows.iter().all(|r| !r.id.contains("install")), "AI 工具不在勾选列表中");
        // 需要处理的环境项默认勾选
        for r in &rows {
            assert_eq!(a.ai_marked(r), r.level == Some(false), "{r:?}");
        }
        for (w, h) in [(140, 44), (105, 24), (150, 23), (45, 24)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("{out}");
            }
            assert!(
                out.contains("设置 · 已选") && out.contains("对齐时区语言与时钟"),
                "{w}×{h}\n{out}"
            );
            assert!(
                out.contains("环境") && (w < 100 || out.contains("AI 出口检测")),
                "{w}×{h}\n{out}"
            );
        }
        let out = render(&a, 140, 44);
        assert!(
            out.contains("Claude Code") && out.contains("AI 出口检测") && out.contains("说明"),
            "{out}"
        );
        // 终端很高时：环境检测与 AI 工具紧挨着，不留空白，多出的高度给设置与说明
        let out = render(&a, 140, 70);
        let lines: Vec<&str> = out.lines().collect();
        let tools_y = lines.iter().position(|l| l.contains("AI 工具 · 已安装")).unwrap();
        let last_env = lines
            .iter()
            .rposition(|l| l.contains("Ping ") && l.contains("ℹ") || l.contains("✔ Ping"))
            .unwrap();
        assert!(tools_y <= last_env + 2, "AI 工具应紧接环境检测\n{out}");
        let set_y = lines.iter().position(|l| l.contains("设置 · 已选")).unwrap();
        assert!(lines[set_y].contains("说明"), "说明与设置顶端对齐\n{out}");
        // AI 工具单独成列表：光标移到工具上时说明与按键随之变化
        a.page_state_mut().cursor = rows.len();
        let out = render(&a, 140, 44);
        assert!(
            out.contains("AI 工具 · 已安装") && out.contains("Enter / i 安装"),
            "{out}"
        );
        assert!(out.contains("i 安装") && out.contains("d 卸载"), "{out}");
        a.page_state_mut().cursor = 0;
        // Space 切换勾选，a 全选
        a.page_state_mut().cursor = 1;
        let before = a.ai_marked(&a.ai_rows()[1]);
        a.handle_key(KeyEvent::from(KeyCode::Char(' ')));
        assert_ne!(a.ai_marked(&a.ai_rows()[1]), before);
        a.handle_key(KeyEvent::from(KeyCode::Char('a')));
        assert!(a.ai_rows().iter().all(|r| a.ai_marked(r)));
        a.ai_marks.clear();
        // 工具箱：当前版本与操作
        let tb = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::Toolbox))
            .unwrap();
        a.switch_page(tb);
        let out = render(&a, 140, 44);
        assert!(
            out.contains(concat!("v", env!("YUJU_VERSION"))) && out.contains("快捷命令"),
            "{out}"
        );
    }

    /// 悬停在与选中行相邻的分类上：共用的间隔行补上悬停色，与选中行同样高度。
    #[test]
    fn hover_next_to_selected_keeps_height() {
        let mut a = app();
        a.switch_page(1);
        let out = render(&a, 140, 50);
        let hits = a.hits.borrow().clone();
        let (r, _) = hits.iter().find(|(_, h)| *h == Hit::Page(2)).unwrap();
        a.hover = Some((r.x + 2, r.y));
        let backend = ratatui::backend::TestBackend::new(140, 50);
        let mut term = ratatui::Terminal::new(backend).unwrap();
        term.draw(|f| draw(f, &a)).unwrap();
        let buf = term.backend().buffer().clone();
        let t = &a.theme;
        assert_eq!(buf[(r.x + 2, r.y)].bg, t.hover, "{out}");
        // 上方共用的间隔行：上半是选中色（▀ 前景），下半是悬停色（背景）
        let above = &buf[(r.x + 2, r.y - 1)];
        assert_eq!(above.symbol(), "▀");
        assert_eq!(above.bg, t.hover);
        // 下方的间隔行向下延伸半行
        let below = &buf[(r.x + 2, r.y + 1)];
        assert_eq!((below.symbol(), below.fg), ("▀", t.hover));
    }

    /// 一键优化的执行按钮：宽屏时是列表底部三行高的渐变胶囊，矮屏时画在列表框底边上；都可以点击。
    /// 勾选了 SSH 项目时换成暖色。
    #[test]
    fn oneclick_run_button() {
        let mut a = app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::OneClick))
            .unwrap();
        a.switch_page(page);
        a.focus = Focus::Content;
        let find = |a: &App, w: u16, h: u16| {
            let backend = ratatui::backend::TestBackend::new(w, h);
            let mut term = ratatui::Terminal::new(backend).unwrap();
            term.draw(|f| draw(f, a)).unwrap();
            let buf = term.backend().buffer().clone();
            let pos = (0..h)
                .flat_map(|y| (0..w).map(move |x| (x, y)))
                .find(|&(x, y)| buf[(x, y)].symbol() == "▶")
                .unwrap_or_else(|| panic!("{w}×{h} 没有执行按钮"));
            let bg = buf[pos].bg;
            // 宽字符后面的占位格会变成空格，比较时去掉所有空格
            let row: String = (0..w)
                .map(|x| buf[(x, pos.1)].symbol().to_string())
                .collect::<String>()
                .replace(' ', "");
            (pos, bg, row)
        };
        let (pos, bg, row) = find(&a, 140, 44);
        assert!(row.contains("开始一键优化") && row.contains("已选14项"), "{row}");
        assert_eq!(bg, a.theme.accent, "纯色强调底色");
        assert!(
            a.hits
                .borrow()
                .iter()
                .any(|(r, h)| *h == Hit::Key('\r') && r.y <= pos.1 && pos.1 < r.y + r.height)
        );
        // 不勾选 SSH 项目时按钮颜色不变
        let opts = match ops::find("oneclick").map(|i| &i.input) {
            Some(Input::Multi { options, .. }) => *options,
            _ => unreachable!(),
        };
        for (i, o) in opts.iter().enumerate() {
            if o.0.starts_with("ssh_") {
                a.inline_marked[i] = false;
            }
        }
        let (_, bg2, _) = find(&a, 140, 44);
        assert_eq!(bg2, bg);
        // 矮屏：按钮画在列表框底边，用简短的文字
        let (pos, _, row) = find(&a, 105, 24);
        assert!(row.contains("执行11项"), "{row}");
        assert!(
            a.hits
                .borrow()
                .iter()
                .any(|(r, h)| *h == Hit::Key('\r') && r.y == pos.1)
        );
    }

    /// 登录信息与提示符风格一样：选项列表 + 当前状态，切换选项时下方终端预览效果；
    /// 自定义文字按 Enter 打开输入框。
    #[test]
    fn login_preview_tab() {
        let mut a = app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::Beautify))
            .unwrap();
        a.switch_page(page);
        a.set_tab(1);
        a.focus = Focus::Content;
        for (w, h) in [(140, 50), (45, 24), (105, 24), (150, 23)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("{out}");
            }
            assert!(
                out.contains("登录预览") && out.contains("YujuToolBox 风格"),
                "{w}×{h}\n{out}"
            );
        }
        let out = render(&a, 140, 50);
        assert!(
            out.contains("ssh root@web-01") && out.contains("输入 yuju 打开工具箱"),
            "{out}"
        );
        a.handle_key(KeyEvent::from(KeyCode::Down));
        let out = render(&a, 140, 50);
        assert!(
            out.contains("负载") && !out.contains("输入 yuju 打开工具箱"),
            "简洁\n{out}"
        );
        a.handle_key(KeyEvent::from(KeyCode::Down));
        a.handle_key(KeyEvent::from(KeyCode::Down));
        let out = render(&a, 140, 50);
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{out}");
        }
        assert!(
            out.contains("欢迎回来，root！") && out.contains("web-01 · 203.0.113.7"),
            "{out}"
        );
        a.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(matches!(a.modal, Some(Modal::Input { id: "beauty.motd", .. })));
    }

    /// 提示符风格的预览画在模拟终端中：提示符 → ls → 输出 → 提示符与光标。
    #[test]
    fn styles_preview_in_terminal() {
        let mut a = app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::Beautify))
            .unwrap();
        a.switch_page(page);
        a.focus = Focus::Content;
        let out = render(&a, 140, 50);
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{out}");
        }
        // 需要 Nerd Font 的风格：各种尺寸下都有可点击的字体说明（等同于按 f）
        for (w, h) in [(140, 50), (45, 24), (105, 24), (150, 23)] {
            let small = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("{small}");
            }
            assert!(small.contains("点击此处或按 f"), "{w}×{h}\n{small}");
            assert!(a.hits.borrow().iter().any(|(_, h)| *h == Hit::Key('f')), "{w}×{h}");
        }
        let out = render(&a, 140, 50);
        assert!(
            out.contains("终端 · 提示符预览") && out.contains("Cargo.toml  README.md"),
            "{out}"
        );
        assert!(
            out.contains("当前 shell") && out.contains("点击此处或按 f") && out.contains("需要 Nerd Font"),
            "{out}"
        );
        assert!(out.contains("█"), "{out}");
    }

    /// 樱桃、名称与版本号写在功能区底边框最右侧（屏幕右下角），各种尺寸都一样。
    #[test]
    fn language_switch_hover() {
        let mut a = fixed_app();
        render(&a, 150, 46);
        let r = a
            .hits
            .borrow()
            .iter()
            .find(|(_, h)| *h == Hit::Lang)
            .map(|(r, _)| *r)
            .expect("lang hit");
        a.hover = Some((r.x, r.y));
        let backend = render_buf(&a, 150, 46);
        let cell = &backend[(r.x, r.y)];
        assert_eq!(cell.bg, a.theme.hover);
        assert!(!cell.modifier.contains(Modifier::UNDERLINED));
    }

    /// 首次使用的语言选择按出口 IP 查询的实际状态说明：关闭、查询中、失败。
    #[test]
    fn language_dialog_reports_lookup_state() {
        let mut a = app();
        a.start_welcome(true, false);
        let out = render(&a, 120, 30);
        assert!(out.contains("未查询服务器位置（配置中已关闭）"), "{out}");
        assert!(!out.contains("正在查询服务器位置"), "{out}");
        a.config.network.lookup_public_ip = true;
        let out = render(&a, 120, 30);
        assert!(out.contains("无法获取服务器位置"), "{out}");
        a.public_rx_for_test();
        let out = render(&a, 120, 30);
        assert!(out.contains("正在查询服务器位置"), "{out}");
    }

    /// 英文界面：确认框里的关键风险提示与搜索结果的位置都显示英文。
    #[test]
    fn english_confirm_notes_and_search_path() {
        use crate::i18n::{Lang, set_lang};
        set_lang(Lang::En);
        let mut a = app();
        let item = crate::ops::find("sys.ssh_port").unwrap();
        assert!(a.prepare_for_test(item, "40000").is_none());
        let out = render(&a, 140, 42);
        let hits = crate::ui::app::search("Health check");
        set_lang(Lang::Zh);
        assert!(out.contains("Do not close this connection!"), "{out}");
        assert!(!out.contains("不要关闭当前连接"), "{out}");
        let hit = hits.first().expect("found");
        assert!(
            !hit.path.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
            "{}",
            hit.path
        );
    }

    /// 确认框打开时，下方终端显示即将执行的计划，PgDn 与滚轮可以翻看。
    #[test]
    fn confirm_dialog_can_scroll_the_plan() {
        let mut a = app();
        a.handle_key(key(KeyCode::Char('1')));
        let Some(item) = crate::ops::find("sys.ssh_port") else {
            panic!()
        };
        assert!(a.prepare_for_test(item, "40000").is_none());
        assert_eq!(a.page_state().scroll, 0);
        a.handle_key(key(KeyCode::PageDown));
        assert!(matches!(a.modal, Some(Modal::Confirm { .. })), "PgDn 不关闭确认框");
        assert!(a.page_state().scroll > 0, "PgDn 翻看下方的计划");
        a.handle_key(key(KeyCode::Home));
        assert_eq!(a.page_state().scroll, 0);
        assert!(!a.showing_output());
    }

    /// 所有流量框都写累计流量：写在速率右侧，放不下时写在上边框右侧。
    /// 首次使用的语言选择与条款在各尺寸下完整可用：按钮可见，条款能滚动到末尾。
    #[test]
    fn welcome_dialogs_fit() {
        for (w, h) in [(105, 24), (45, 24), (45, 11), (150, 46)] {
            let mut a = fixed_app();
            a.start_welcome(true, true);
            let out = render(&a, w, h);
            assert!(out.contains("请选择界面语言") || h < 14, "{w}x{h}\n{out}");
            assert!(
                out.contains("中文") && out.contains("English"),
                "两个选项都可见 {w}x{h}\n{out}"
            );
            assert!(
                out.contains("English") && out.contains("确定") && out.contains("退出"),
                "{w}x{h}\n{out}"
            );
            // 服务器在日本：默认推荐英文；按 1 选中文
            assert!(out.contains("★"), "{w}x{h}\n{out}");
            a.handle_key(ratatui::crossterm::event::KeyEvent::from(
                ratatui::crossterm::event::KeyCode::Char('1'),
            ));
            let out = render(&a, w, h);
            assert!(out.contains("同意") && out.contains("不同意并退出"), "{w}x{h}\n{out}");
            // 滚到底能看到最后一句
            for _ in 0..40 {
                a.handle_key(ratatui::crossterm::event::KeyEvent::from(
                    ratatui::crossterm::event::KeyCode::Down,
                ));
                render(&a, w, h);
            }
            let out = render(&a, w, h);
            assert!(out.contains("退出工具箱"), "{w}x{h}\n{out}");
        }
        crate::i18n::set_lang(crate::i18n::Lang::Zh);
    }

    #[test]
    fn traffic_totals_everywhere() {
        let a = fixed_app();
        for (w, h) in [(105, 24), (150, 46), (150, 23), (45, 24), (45, 13), (45, 11)] {
            let out = render(&a, w, h);
            let top: Vec<&str> = out.lines().take(16).collect();
            let top = top.join("\n");
            assert!(top.contains("↓") && top.contains("↑"), "{w}x{h}\n{out}");
            // 累计流量与速率不能混淆：累计写「↓数值」紧挨着，没有 /s
            let has_total = top
                .match_indices('↓')
                .any(|(i, _)| top[i + '↓'.len_utf8()..].starts_with(|c: char| c.is_ascii_digit()));
            // 窄屏极矮（无边框两行，如折叠屏弹出键盘）放不下累计，只写速率
            if !(w < 60 && h <= 13) {
                assert!(has_total, "{w}x{h}\n{out}");
            }
        }
    }

    #[test]
    fn english_interface() {
        crate::i18n::set_lang(crate::i18n::Lang::En);
        let mut a = fixed_app();
        let main = render(&a, 105, 24);
        assert!(a.focus_item("sys.update"));
        let console = render(&a, 105, 24);
        let folded = render(&a, 45, 24);
        let tall = render(&a, 150, 46);
        crate::i18n::set_lang(crate::i18n::Lang::Zh);
        for s in ["Info", "Resources", "Mem", "Quit", "System"] {
            assert!(main.contains(s), "{s}\n{main}");
        }
        assert!(console.contains("Update packages"), "{console}");
        assert!(folded.contains("Mem "), "{folded}");
        assert!(tall.contains("English"), "{tall}");
        assert!(!console.contains("更新系统软件包"), "{console}");
    }

    #[test]
    fn logo_in_bottom_right_corner() {
        let a = fixed_app();
        for (w, h) in [(140, 60), (105, 24), (45, 24), (45, 13)] {
            let out = render(&a, w, h);
            assert!(!out.contains("🍒"), "no emoji\n{out}");
            let lines: Vec<&str> = out.lines().collect();
            // 最后一行是快捷键提示，倒数第二行是底边框
            let border = lines[lines.len() - 2];
            let v = concat!("v", env!("YUJU_VERSION"));
            assert!(border.trim_end().ends_with(&format!("{v} ─╯")), "{w}x{h}\n{out}");
            assert_eq!(out.matches(v).count(), 1, "{w}x{h}\n{out}");
        }
    }

    #[test]
    fn item_list_and_logo() {
        let mut a = fixed_app();
        assert!(a.focus_item("sys.update"));
        a.statuses.insert("sys.update", Some("apt".into()));
        let out = render(&a, 150, 46);
        let lines: Vec<&str> = out.lines().collect();
        let row = |s: &str| {
            lines
                .iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}\n{out}"))
        };
        // 顶部为再分类的标签页；列表只有功能名称，当前状态在右侧的功能说明中
        assert!(
            !out.contains(" 系统信息 ")
                && out.contains(" 系统设置 ")
                && out.contains(" 系统安全 ")
                && out.contains(" 系统优化 "),
            "{out}"
        );
        let sel = lines
            .iter()
            .position(|l| l.contains("更新系统软件包") && l.contains("›"))
            .unwrap();
        // 列表一侧（说明框左边）只有名称
        assert!(!lines[sel].split("││").nth(1).unwrap_or("").contains("apt"), "{out}");
        assert!(row("╭ 功能说明") < row("刷新软件源索引"), "{out}");
        assert!(row("刷新软件源索引") < row("软件源刷新"), "{out}");
        assert!(lines[row("软件源刷新")].contains("apt"), "{out}");
        assert!(!out.contains("操作方式") && out.contains("影响程度"), "{out}");
        assert!(!out.contains("切换命令预览"), "功能说明中不再显示按键提示\n{out}");
        // 功能说明在列表右侧，将执行的命令在下方并占满整行
        assert!(row("影响程度") < row("终端 · 将执行的命令"), "{out}");
        // 终端中直接列出将执行的命令，没有「yuju plan」提示符与按键说明
        assert!(row("终端 · 将执行的命令") + 1 == row("# "), "{out}");
        assert!(!out.contains("yuju plan") && !out.contains("按 Enter 输入"), "{out}");
        let col = |line: &str, pat: &str| line.split(pat).next().unwrap().chars().count();
        let cmd_x = col(lines[row("终端 · 将执行的命令")], "╭ ● ● ●");
        let det_x = col(lines[row("╭ 功能说明")], "╭ 功能说明");
        assert!(cmd_x < det_x, "{out}");
        assert!(
            !out.contains("🍒") && out.contains("YujuToolBox") && out.contains(concat!("v", env!("YUJU_VERSION"))),
            "logo"
        );

        // 高度不足：概览并入合并框，功能列表仍完整显示；logo 写到底边框
        let out = render(&a, 150, 20);
        assert!(
            out.contains("时间同步") && out.contains("执行记录") && out.contains("4/7"),
            "{out}"
        );
        assert!(out.contains(concat!("v", env!("YUJU_VERSION"))), "logo\n{out}");
    }

    #[test]
    fn overview_layout() {
        let a = fixed_app();
        if std::env::var_os("YUJU_PRINT").is_some() {
            for w in [100, 180] {
                println!("{}", render(&a, w, 40));
            }
        }
        let out = render(&a, 180, 40);
        let lines: Vec<&str> = out.lines().collect();
        // 顶部四个分组：信息 | 资源 | 流量 | 进程
        let pos = |s: &str| {
            lines[0]
                .find(s)
                .unwrap_or_else(|| panic!("group {s} missing: {}", lines[0]))
        };
        assert!(pos("信息") < pos("资源") && pos("资源") < pos("流量 eth0") && pos("流量") < pos("进程"));
        for (row, sys, net) in [
            // 统一顺序：短的项在前，系统、内核、IP、ISP 在后
            // 拥塞与队列合成一项；位置只显示中文国名；不显示语言
            (1, "主机 web-01", "位置 日本 "),
            (2, "架构 x86_64", "时区 Asia/Shanghai (UTC+08:00)"),
            (3, "运行", "IPv4 203.0.113.7"),
            (4, "TCP  bbr · fq", "IPv6 2001:db8::7"),
            (5, "系统 Debian GNU/Linux 13 (trixie)", "ISP  AS13335 Cloudflare"),
            // 不显示内核
            (6, "", ""),
        ] {
            assert!(
                lines[row].contains(sys) && lines[row].contains(net),
                "row {row}: {}",
                lines[row]
            );
        }
        assert!(!out.contains("6.12.113+deb13-amd64"), "no kernel\n{out}");
        assert!(!lines[9].contains("体检"), "no checkup summary: {}", lines[9]);
        assert!(!lines[..10].concat().contains("负载"), "load row removed");
        for (row, label) in [
            (1, "CPU  4核 2.50GHz Intel Xeon"),
            (3, "内存"),
            (5, "SWAP"),
            (7, "磁盘 /"),
        ] {
            assert!(
                lines[row].contains(label),
                "row {row} should have {label}: {}",
                lines[row]
            );
            assert!(lines[row + 1].contains('■') && lines[row + 1].contains('%'));
        }
        // 流量框：第一行为上下行速率，下方为共用纵轴的折线图
        assert!(lines[1].contains("↓ 下行") && lines[1].contains("↑ 上行"), "{out}");
        assert!(lines[2].contains("┤"), "{out}");
        let buf = render_buf(&a, 160, 40);
        assert_eq!(buf[(SIDEBAR_WIDTH - 1, 14)].symbol(), "│", "sidebar right border");

        // 宽度不足时依次：隐藏进程 → 隐藏流量 → 压缩信息框 → 隐藏网络列
        let top = |w| render(&a, w, 40).lines().take(2).collect::<Vec<_>>().join("\n");
        let t120 = top(150);
        assert!(
            t120.contains("流量") && !t120.contains("进程") && t120.contains("位置"),
            "{t120}"
        );
        let t100 = top(110);
        assert!(
            !t100.contains("流量") && t100.contains("位置") && t100.contains("资源"),
            "{t100}"
        );
        let t85 = top(85);
        assert!(t85.contains("位置 日本") && t85.contains("资源"), "{t85}");
        // 窄窗口：信息框占满整行放在最上面，宽度够时两列，否则排成一列
        let full = |w, h| render(&a, w, h);
        let t70 = full(70, 40);
        assert!(t70.contains("主机 web-01") && t70.contains("IPv4 203.0.113.7"), "{t70}");
        assert!(t70.contains("资源"), "高度足够时资源框放在信息框下方\n{t70}");
        let t24 = full(70, 24);
        assert!(
            t24.contains("╭ 资源") && t24.contains("╭ 流量") && t24.contains("╭ 进程") && t24.contains("主机 web-01"),
            "高度不够时压缩信息框，资源只占一行，流量与进程分框并排\n{t24}"
        );
        let t40 = full(40, 50);
        let rows: Vec<&str> = t40.lines().collect();
        let host = rows.iter().position(|l| l.contains("主机 web-01")).unwrap();
        let loc = rows.iter().position(|l| l.contains("位置 日本")).unwrap();
        let sys = rows.iter().position(|l| l.contains("系统 Debian")).unwrap();
        assert!(
            loc == host && sys > host,
            "左右两列，放不进半列的长内容在下面独占一行\n{t40}"
        );
        assert!(
            t40.contains("ISP") && !t40.contains("语言") && !t40.contains("Tokyo"),
            "{t40}"
        );
    }

    #[test]
    fn info_pending_states() {
        let mut a = fixed_app();
        a.public = None;
        a.public_rx_for_test();
        assert!(render(&a, 160, 40).contains("ISP  查询中…"));
        let mut b = fixed_app();
        b.public = None;
        b.config.network.lookup_public_ip = false;
        assert!(render(&b, 160, 40).contains("未查询"));
    }

    #[test]
    fn mouse_targets_are_registered() {
        let mut a = app();
        assert!(a.focus_item("sys.hostname"));
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{}", render(&a, 140, 40));
        }
        render(&a, 140, 40);
        let hits = a.hits.borrow();
        for i in 0..PAGES.len() {
            assert!(hits.iter().any(|(_, h)| *h == Hit::Page(i)), "page {i}");
        }
        assert!(hits.iter().any(|(_, h)| *h == Hit::Row(ListKind::Items, 0)));
        assert!(hits.iter().any(|(_, h)| *h == Hit::Output));
    }

    #[test]
    fn color_downgrade_without_truecolor() {
        let mut a = app();
        a.theme.truecolor = false;
        let buf = render_buf(&a, 120, 40);
        assert!(
            buf.content
                .iter()
                .all(|c| !matches!(c.fg, Color::Rgb(..)) && !matches!(c.bg, Color::Rgb(..)))
        );
    }

    #[test]
    fn install_marks() {
        assert_eq!(with_install_mark("未安装"), "✘ 未安装");
        assert_eq!(with_install_mark("未安装快捷命令"), "✘ 未安装快捷命令");
        assert_eq!(with_install_mark("快捷命令已安装"), "✔ 快捷命令已安装");
        assert_eq!(with_install_mark("运行中"), "运行中");
        assert_eq!(with_install_mark("✔ 已安装"), "✔ 已安装");
    }

    #[test]
    fn padding_and_truncation() {
        assert_eq!(pad("主机", 6), "主机  ");
        assert_eq!(pad("CPU", 6), "CPU   ");
        assert_eq!(pad("abcdefgh", 5), "abcd…");
        assert_eq!(display_width(&pad("中文很长的名字", 7)), 7);
    }

    #[test]
    fn meter_row_fits_width() {
        let t = Theme::dark();
        for w in [20usize, 40, 60] {
            let line = meter_row(&t, w, "CPU", 50.0, "4 核", 11);
            assert_eq!(line.width(), w, "width {w}");
        }
    }

    /// 一键优化在本页的模拟终端中显示输出；结尾「接下来请处理」及其事项用红色显示。
    #[test]
    fn oneclick_todo_is_red_in_terminal() {
        use crate::ops::report;
        let mut a = fixed_app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::OneClick))
            .unwrap();
        a.switch_page(page);
        a.focus = Focus::Content;
        let lines = std::cell::RefCell::new(Vec::new());
        let out = |l: String| lines.borrow_mut().push(l);
        report::ok(&out, "已完成 1 项：");
        report::warn(&out, "跳过「时区修改」：示例");
        report::todo_head(&out, "接下来请处理：");
        report::todo(&out, "1. 私钥会在最后单独显示");
        let steps = lines.take().into_iter().map(crate::exec::Step::Say).collect();
        let id = a.jobs.spawn_steps("一键优化", "oneclick", steps);
        a.jobs.wait(id, std::time::Duration::from_secs(5));
        let buf = render_buf(&a, 140, 44);
        let text = render(&a, 140, 44);
        // 找到某段文字在屏幕上的第一个格子，返回它的前景色
        let color_of = |needle: &str| {
            let row = text
                .lines()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{text}"));
            let first = needle.chars().next().unwrap().to_string();
            let x = (0..buf.area.width)
                .find(|&x| {
                    buf[(x, row as u16)].symbol() == first
                        && (x..buf.area.width)
                            .map(|x| buf[(x, row as u16)].symbol())
                            .collect::<String>()
                            .replace(' ', "")
                            .starts_with(&needle.replace(' ', ""))
                })
                .unwrap();
            buf[(x, row as u16)].fg
        };
        assert_eq!(color_of("接下来请处理"), a.theme.red, "{text}");
        assert_eq!(color_of("1. 私钥会在最后单独显示"), a.theme.red);
        assert_eq!(color_of("跳过「时区修改」"), a.theme.yellow, "其他提醒仍是黄色");
        assert_eq!(color_of("已完成 1 项"), a.theme.green);
    }

    /// 生成的私钥显示在一键优化页模拟终端的最后：终端占满整个区域，常见窗口尺寸下
    /// 私钥每一行都完整可见；执行记录页（及其复制、保存）中没有私钥。
    #[test]
    fn generated_key_is_shown_last_in_terminal() {
        let mut a = fixed_app();
        let page = PAGES
            .iter()
            .position(|p| *p == Page::Cat(ops::Category::OneClick))
            .unwrap();
        a.switch_page(page);
        a.focus = Focus::Content;
        let steps = (1..=30).map(|i| Step::Say(format!("输出第 {i} 行"))).collect();
        let id = a.jobs.spawn_steps("一键优化", "oneclick", steps);
        a.jobs.wait(id, Duration::from_secs(5));
        // 与 ECDSA P-384 私钥同样大小：BEGIN、8 行内容（每行最多 70 列）、END
        let body: Vec<String> = (0..8)
            .map(|i| {
                let c = (b'A' + i as u8) as char;
                c.to_string().repeat(if i == 7 { 24 } else { 70 })
            })
            .collect();
        let key = ["-----BEGIN OPENSSH PRIVATE KEY-----".to_string()]
            .into_iter()
            .chain(body.iter().cloned())
            .chain(["-----END OPENSSH PRIVATE KEY-----".to_string()])
            .collect::<Vec<_>>()
            .join("\n");
        a.keys.push(ShownKey {
            job: id,
            origin: "oneclick",
            lines: vec![
                "在你的电脑上：".into(),
                "  1. 把下面从 BEGIN 到 END 的全部内容保存为 ~/.ssh/web-01_ecdsa".into(),
                "  2. chmod 600 ~/.ssh/web-01_ecdsa".into(),
            ],
            key,
        });
        assert!(a.shown_key().is_some());
        // 终端最大化（不显示功能栏与标签页，概览只留两行）：78×20 起私钥完整可见
        for (w, h) in [(78, 20), (80, 24), (100, 30), (140, 44)] {
            let text = render(&a, w, h);
            let rows: Vec<&str> = text.lines().collect();
            let row_of = |needle: &str| rows.iter().position(|r| r.contains(needle));
            let begin = row_of("-----BEGIN OPENSSH PRIVATE KEY-----").unwrap_or_else(|| panic!("{w}x{h}\n{text}"));
            let end = row_of("-----END OPENSSH PRIVATE KEY-----").unwrap_or_else(|| panic!("{w}x{h}\n{text}"));
            assert_eq!(end, begin + 9, "私钥每行完整显示、中间不折行 {w}x{h}\n{text}");
            for line in &body {
                assert!(
                    rows[begin..end].iter().any(|r| r.contains(line.as_str())),
                    "{w}x{h}\n{text}"
                );
            }
            // 私钥是输出的最后一部分：END 下面紧接着终端的下边框
            assert!(
                rows[end + 1].contains('─') || rows[end + 1].contains('╰'),
                "{w}x{h}\n{text}"
            );
            assert!(text.contains("c 复制私钥"), "{w}x{h}\n{text}");
            assert!(!text.contains("⚙ 系统"), "不显示功能栏 {w}x{h}\n{text}");
            let footer = rows.last().unwrap();
            assert!(
                footer.contains("Del×2 清除私钥") && !footer.contains("Enter"),
                "{footer}"
            );
        }
        // 焦点回到功能栏：恢复原来的布局（私钥仍在本页，回来后继续显示）
        a.focus = Focus::Sidebar;
        assert!(render(&a, 140, 44).contains("⚙ 系统"));
        a.focus = Focus::Content;
        // 执行记录页显示同一个任务，但没有私钥
        a.switch_page(crate::ui::app::JOBS_PAGE);
        assert!(a.shown_key().is_none());
        let text = render(&a, 140, 44);
        assert!(text.contains("输出第 30 行"), "{text}");
        assert!(!text.contains("PRIVATE KEY") && !text.contains(&body[0]), "{text}");
    }

    /// 窗口变窄时信息框先压缩、后隐藏：任何宽度都不崩溃，网络列尽量保留，
    /// 宽度足够时信息完整显示，资源框不被流量框挤到截断。
    #[test]
    fn jobs_footer_and_wrapped_output() {
        let mut a = fixed_app();
        a.switch_page(crate::ui::app::JOBS_PAGE);
        a.focus = Focus::Content;
        let id = a.jobs.spawn_steps(
            "测试",
            "sys.clean",
            vec![
                crate::exec::Step::Say(format!("开头{}结尾", "很长的输出".repeat(40))),
                crate::exec::Step::Say("! 提醒".into()),
            ],
        );
        a.jobs.wait(id, std::time::Duration::from_secs(5));
        let out = render(&a, 160, 40);
        let footer = out.lines().last().unwrap();
        assert!(footer.contains("c 复制") && footer.contains("s 保存"), "{footer}");
        // 长行折行显示，结尾不会被截掉
        assert!(out.contains("结尾"), "{out}");
        let wrap = |s: &str, w| -> Vec<String> {
            wrap_spans(vec![(s.to_string(), Style::default())], w, Style::default())
                .into_iter()
                .map(|r| r.into_iter().map(|x| x.0).collect())
                .collect()
        };
        assert_eq!(wrap("abcdef", 4), vec!["abcd", "  ef"]);
        assert_eq!(wrap("短", 4), vec!["短"]);
        // 颜色序列转为样式，不占宽度
        let t = Theme::dark();
        let sp = ansi_spans(&t, "a\u{1b}[31mred\u{1b}[0m b", Style::default());
        assert_eq!(sp.iter().map(|x| x.0.as_str()).collect::<String>(), "ared b");
        assert_eq!(sp[1].1.fg, Some(t.red));
        assert_eq!(sp[2].1.fg, None);
    }

    /// 中文折行：不把整段中文挪到下一行，英文路径整体换行，标点不放在行首。
    #[test]
    fn cjk_text_wraps_naturally() {
        let wrap = |s: &str, w| -> Vec<String> {
            cjk_wrap(vec![Line::from(s.to_string())], w)
                .iter()
                .map(|l| l.to_string())
                .collect()
        };
        // 旧的折行会得到「! 预计耗时约 2–5」+ 下一行
        assert_eq!(
            wrap("! 预计耗时约 2–5 分钟：结果显示在输出区", 20),
            ["! 预计耗时约 2–5 分", "钟：结果显示在输出区"]
        );
        assert_eq!(
            wrap("$ curl -o /tmp/yuju-speedtest/speedtest.tgz", 30),
            ["$ curl -o", "/tmp/yuju-speedtest/speedtest.", "tgz"]
        );
        assert_eq!(wrap("一二三四五，六七", 10), ["一二三四", "五，六七"]);
        assert_eq!(wrap("一二三在「执行记录」", 10), ["一二三在", "「执行记", "录」"]);
        for l in wrap("回到这里或在「执行记录」按 x 取消，运行中可切换到其他功能", 12) {
            assert!(
                !l.ends_with('「') && !l.starts_with('，') && !l.starts_with('」'),
                "{l}"
            );
        }
        // 预览中不再出现只有「!」的行
        let mut a = fixed_app();
        a.switch_page(1);
        a.focus = Focus::Content;
        for i in 0..a.items().len() {
            a.pages[1].selected = i;
            a.preview = None;
            a.update_preview();
            let out = render(&a, 120, 44);
            assert!(
                !out.lines().any(|l| l.trim_end_matches(['│', ' ']).ends_with("│!")),
                "{out}"
            );
        }
    }

    /// 窄屏：主菜单与功能页分开显示，功能页上下排列，执行结果可见。
    #[test]
    fn narrow_screen_shows_output() {
        let mut a = fixed_app();
        a.switch_page(1);
        let id = a.items()[0].id;
        let job = a.jobs.spawn_steps(
            "测试",
            id,
            vec![crate::exec::Step::Say("✔ 测速完成：下载 940 Mbps".into())],
        );
        a.jobs.wait(job, std::time::Duration::from_secs(5));
        for (w, h) in [(45, 60), (60, 45), (90, 40)] {
            a.focus = Focus::Sidebar;
            let out = render(&a, w, h);
            assert!(out.contains("执行记录"), "{w}x{h} 主菜单:\n{out}");
            a.focus = Focus::Content;
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
            assert!(out.contains("测速完成"), "{w}x{h} 看不到执行结果:\n{out}");
            assert!(out.contains("‹ 返回"), "{w}x{h}:\n{out}");
            assert!(a.narrow.get());
        }
        // 点击「返回」回到主菜单，窄屏下点击分类直接进入功能页
        a.click(Some(Hit::Back));
        assert_eq!(a.focus, Focus::Sidebar);
        a.click(Some(Hit::Page(2)));
        assert_eq!(a.focus, Focus::Content);
        // 宽屏保持左右分栏
        let out = render(&a, 140, 40);
        assert!(!a.narrow.get() && !out.contains("‹ 返回"));
    }

    /// 长时间任务：用时易读，底部提示已运行时长与预计耗时。
    #[test]
    fn long_job_shows_elapsed_and_estimate() {
        assert_eq!(elapsed_text(Duration::from_millis(12_340)), "12.3s");
        assert_eq!(elapsed_text(Duration::from_secs(192)), "3分12秒");
        assert_eq!(elapsed_text(Duration::from_secs(3720)), "1小时02分");
        let t = Theme::dark();
        let text = |w| running_line(&t, Duration::from_secs(192), Some("10–20 分钟"), w).to_string();
        let wide = text(120);
        assert!(
            wide.contains("已运行 3分12秒 · 预计约 10–20 分钟 · x 取消 · 可切换"),
            "{wide}"
        );
        let narrow = text(40);
        assert!(
            narrow.contains("预计约 10–20 分钟") && !narrow.contains("可切换"),
            "{narrow}"
        );
        // 输出中的预计耗时行被识别
        let mut a = fixed_app();
        let item = ops::find("bench.nodequality").unwrap();
        let id = item.id;
        let plan = (item.plan)(&a.ctx, "").unwrap();
        let job = a.jobs.spawn_steps("NodeQuality", id, vec![plan.steps[0].clone()]);
        a.jobs.wait(job, Duration::from_secs(5));
        let lines: Vec<String> = a.jobs.get(job).unwrap().lines.iter().cloned().collect();
        assert_eq!(crate::ops::bench::estimate_of(&lines), Some("10–20 分钟"), "{lines:?}");
    }

    /// 流量图（点线）：上下行画在同一张折线图里，标出当前速率与累计，不显示峰值。
    #[test]
    fn traffic_shows_direction_and_rate() {
        let mut a = fixed_app();
        a.rx_history.clear();
        a.tx_history.clear();
        for i in 0..120u64 {
            a.rx_history.push_back(1_250_000 + (i % 20) * 300_000);
            a.tx_history.push_back(20_000 + (i % 7) * 5_000);
        }
        for (w, h) in [(140, 40), (90, 34), (45, 50), (60, 45)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
            // 标题行同时显示两个方向，下行在前
            let head = out
                .lines()
                .find(|l| l.contains("↓ ") && l.contains("↑ "))
                .unwrap_or_else(|| panic!("{w}x{h}\n{out}"));
            assert!(head.find("↓ ") < head.find("↑ "), "{head}");
        }
        let out = render(&a, 260, 40);
        assert!(out.contains("↓ 下行 6.6M/s") && out.contains("↑ 上行 19.5K/s"), "{out}");
        assert!(out.contains("共 ↓") && !out.contains("峰"), "{out}");
        // 相差 300 多倍：对数刻度，中间刻度为几何中值（远小于最大值的一半）
        assert!(out.contains("┤") && out.contains("┴") && out.contains("7.4M┤"), "{out}");
        let mid_label = out.lines().filter(|l| l.contains("┤")).nth(1).unwrap_or("");
        assert!(mid_label.contains("K┤"), "{out}");
        // 两个方向差不多时用普通刻度
        a.tx_history.clear();
        for i in 0..120u64 {
            a.tx_history.push_back(1_000_000 + (i % 7) * 200_000);
        }
        let out = render(&a, 260, 40);
        let mid_label = out.lines().filter(|l| l.contains("┤")).nth(1).unwrap_or("");
        assert!(mid_label.contains("M┤"), "{out}");
        assert_eq!(bit_rate(117_500_000.0), "940 Mbps");
        assert_eq!(bit_rate(1_250_000.0), "10.0 Mbps");
        assert_eq!(bit_rate(2_000.0), "16 Kbps");
    }

    /// 柱图（Termux 自动使用）：整个界面不出现盲文字符，上下行各占一段、各自顶到最高；默认仍是点线。
    #[test]
    fn traffic_bars_without_braille() {
        let mut a = fixed_app();
        a.rx_history.clear();
        a.tx_history.clear();
        for i in 0..120u64 {
            a.rx_history.push_back(1_000_000 + (i % 20) * 300_000);
            a.tx_history.push_back(20_000 + (i % 7) * 5_000);
        }
        let braille = |s: &str| s.chars().any(|c| ('\u{2800}'..='\u{28ff}').contains(&c));
        assert_eq!(a.chart, ChartStyle::Dots);
        assert!(braille(&render(&a, 140, 40)));
        a.chart = ChartStyle::Bars;
        for (w, h) in [
            (260, 40),
            (140, 40),
            (105, 24),
            (90, 34),
            (60, 45),
            (52, 34),
            (45, 50),
            (40, 40),
            (45, 20),
            (30, 60),
        ] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
            assert!(!braille(&out), "{w}x{h}\n{out}");
            assert!(!out.contains('┤') && !out.contains('┴'), "{w}x{h}\n{out}");
        }
        // 相差 100 多倍也各用各的刻度，两段都有顶到最高的柱子
        for (w, h) in [(260, 40), (140, 40), (52, 34)] {
            let out = render(&a, w, h);
            assert!(out.contains(" 6.4M ") && out.contains("48.8K "), "{w}x{h}\n{out}");
            let buf = render_buf(&a, w, h);
            let full = |c: Color| buf.content().iter().any(|cell| cell.symbol() == " " && cell.bg == c);
            assert!(full(a.theme.rx) && full(a.theme.tx), "{w}x{h}\n{out}");
        }
        // 只有一行图时左右各占一半
        let area = Rect::new(0, 0, 21, 1);
        let mut buf = Buffer::empty(area);
        traffic_bars(&mut buf, &a.theme, area, [&[9e6; 40], &[5e4; 40]]);
        let bg = |x: u16| buf[(x, 0)].bg;
        assert_eq!((bg(0), bg(9)), (a.theme.rx, a.theme.rx));
        assert_eq!(bg(10), Color::Reset);
        assert_eq!((bg(11), bg(20)), (a.theme.tx, a.theme.tx));
    }

    #[test]
    fn mobile_overview_shows_meters_and_traffic() {
        let a = fixed_app();
        for (w, h) in [(40, 60), (45, 50), (60, 45), (90, 34), (40, 40)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
        }
        // 手机竖屏：信息、资源、流量自上而下
        let out = render(&a, 45, 50);
        let (i, m, tr) = (
            out.find("信息").unwrap(),
            out.find("资源").unwrap(),
            out.find("流量").unwrap(),
        );
        assert!(i < m && m < tr, "{out}");
        assert!(out.contains("主机 web-01"), "{out}");
        // 窄屏下资源详情改用精简写法，不被截断
        assert!(!out.contains('…') || !out[m..tr].contains('…'), "{out}");
        // 横屏中等宽度：流量框移到下一行
        let out = render(&a, 90, 34);
        assert!(out.contains("流量"), "{out}");
        // 手机矮屏（54x25、40x30）：信息框只留重要的行，资源一行，流量与进程分框并排
        for (w, h) in [(54, 25), (40, 30)] {
            let out = render(&a, w, h);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("── {w}x{h} ──\n{out}");
            }
            assert!(
                out.contains("╭ 资源") && out.contains("磁盘 ") && out.contains("↓ ") && out.contains("╭ 进程"),
                "{w}x{h}\n{out}"
            );
            assert!(
                out.contains("主机 web-01") && out.contains("执行记录"),
                "{w}x{h}\n{out}"
            );
        }
        // 手机竖屏（40x40）：资源改为每项一行，换出流量
        let out = render(&a, 40, 40);
        assert!(
            out.contains("流量") && out.contains("↓ ") && out.contains("↑ "),
            "{out}"
        );
        // 极矮时仍优先保证功能区（两列菜单完整显示）
        let out = render(&a, 40, 18);
        assert!(out.contains("执行记录") && out.contains("YujuToolBox"), "{out}");
    }

    #[test]
    fn overview_degrades_gracefully() {
        let mut a = fixed_app();
        let p = a.public.as_mut().unwrap();
        p.ipv6 = Some("2a01:4f8:c012:3f5e::1".into());
        p.isp = Some("AS24940 Hetzner Online GmbH".into());
        for w in 1..=240 {
            render(&a, w, 30);
        }
        let top = |w| render(&a, w, 30).lines().take(10).collect::<Vec<_>>().join("\n");
        // 80 列仍保留两列信息，IPv4 完整
        let t = top(80);
        assert!(t.contains("IPv4 203.0.113.7") && t.contains("主机 web-01"), "{t}");
        // 足够宽时全部信息完整
        for w in [110, 140, 180, 220] {
            let t = top(w);
            for v in ["2a01:4f8:c012:3f5e::1", "AS24940 Hetzner Online GmbH", "位置 日本 "] {
                assert!(t.contains(v), "{w}: {v}\n{t}");
            }
            if w >= 140 {
                assert!(t.contains("Platinum 8255C"), "{w}\n{t}");
            }
        }
        // 两列压缩按比例分配，系统列不小于最小宽度
        assert_eq!(split_info(100, (30, 40)), 30);
        let s = split_info(50, (30, 40));
        assert!(s >= SYS_MIN && 50 - s - COL_GAP >= NET_MIN);
    }

    /// iPhone Duo 折叠（约 45×25）与展开（约 105×24）两种尺寸下各栏目显示完整。
    #[test]
    fn foldable_phone_sizes() {
        let mut a = fixed_app();
        // 折叠后实际可能只有 24 行：架构并入系统一行，信息仍然全部显示
        {
            let mut a = fixed_app();
            let p = a.public.as_mut().unwrap();
            p.ipv6 = Some("2403:71c0:2000:1455::a".into());
            p.isp = Some("AS2497 Internet Initiative Japan Inc.".into());
            let out = render(&a, 45, 24);
            if std::env::var_os("YUJU_PRINT").is_some() {
                println!("{out}");
            }
            // 架构单独显示在右列时区下面
            let lines: Vec<&str> = out.lines().collect();
            let row = |k: &str| {
                lines
                    .iter()
                    .position(|l| l.contains(k))
                    .unwrap_or_else(|| panic!("{k}\n{out}"))
            };
            assert_eq!(row("│ 架构 x86_64"), row("│ 时区") + 1, "{out}");
            assert!(out.contains("系统 Debian GNU/Linux 13 (trixie)  "), "{out}");
            // 单行流量只写速率，不画曲线
            let traffic = lines[row("↓")];
            assert!(
                !traffic.chars().any(|c| ('\u{2801}'..='\u{28ff}').contains(&c)),
                "{out}"
            );
            for label in ["主机", "运行", "TCP  bbr · fq", "位置", "时区", "IPv4", "IPv6", "ISP"] {
                assert!(out.contains(label), "45x24 缺少 {label}\n{out}");
            }
        }
        // 折叠：主菜单
        let out = render(&a, 45, 25);
        // 信息框中的长内容独占一行，不截断
        let lines: Vec<&str> = out.lines().collect();
        let info: Vec<&str> = lines.iter().take_while(|l| !l.starts_with("╰")).copied().collect();
        assert!(
            out.contains("Debian GNU/Linux 13 (trixie)") && !out.contains("6.12.113+deb13-amd64"),
            "{out}"
        );
        assert!(!info.concat().contains('…'), "信息框没有截断\n{out}");
        let row = |s: &str| {
            info.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}\n{out}"))
        };
        // 左右两列（系统 | 网络），顺序与宽屏一致；IPv4 与 IPv6 挨在一起；
        // 系统、内核等长内容在下面独占一行
        assert_eq!(row("主机"), row("位置"), "{out}");
        assert_eq!(row("IPv6"), row("IPv4") + 1, "{out}");
        assert!(
            row("系统 Debian") > row("时区") && !info[row("系统 Debian")].contains(" │ "),
            "{out}"
        );
        // 主菜单排成两列（1–5 | 6–9），信息框 10 项全部显示，logo 仍完整
        for label in [
            "主机",
            "系统",
            "架构",
            "运行",
            "TCP  bbr · fq",
            "IPv4",
            "IPv6",
            "位置",
            "ISP",
            "时区",
        ] {
            assert!(out.contains(label), "{label}\n{out}");
        }
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines.iter().any(|l| l.contains("系统") && l.contains("AI")),
            "两列\n{out}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Docker") && !l.contains("执行记录")),
            "{out}"
        );
        assert!(out.contains("执行记录") && out.contains("YujuToolBox"), "{out}");
        assert!(
            out.contains("YujuToolBox") && out.contains(concat!("v", env!("YUJU_VERSION"))),
            "{out}"
        );

        // 展开：控制台中终端显示命令，「查看更多」写在边框上；功能栏写得下名称与版本号
        assert!(a.focus_item("sys.hostname"));
        let out = render(&a, 105, 24);
        assert!(out.contains("hostnamectl set-hostname"), "{out}");
        assert!(out.contains("PgDn 查看更多") && out.contains("影响程度"), "{out}");
        assert!(
            out.contains("YujuToolBox") && out.contains(concat!("v", env!("YUJU_VERSION"))),
            "{out}"
        );
        // 展开：AI 检测页（检测前的说明与按钮）
        a.switch_page(5);
        a.set_tab(0);
        let out = render(&a, 105, 24);
        assert!(out.contains("开始检测"), "{out}");
        a.set_tab(0);

        // 折叠：进入分类后概览压成几行，控制台显示列表、说明与终端命令
        assert!(a.focus_item("sys.hostname"));
        let out = render(&a, 45, 25);
        // 概览只有资源、流量与进程（不写系统信息）
        let top: String = out.lines().take(6).collect::<Vec<_>>().join("\n");
        assert!(
            top.contains("CPU") && top.contains("↓") && top.contains("进程"),
            "{out}"
        );
        assert!(!out.contains("203.0.113.7"), "{out}");
        assert!(out.contains("时区修改") && out.contains("hostnamectl"), "{out}");
        // 标签页放不下时滚动，当前标签页始终可见
        a.switch_page(2);
        a.set_tab(4);
        let out = render(&a, 45, 25);
        assert!(out.contains("安全工具") && out.contains("‹"), "{out}");
        a.set_tab(0);
        assert!(render(&a, 45, 25).contains("›"), "右侧还有标签页");
        // 底栏放不下时省掉方向键提示，保留功能键
        assert!(out.contains("Space 勾选") && !out.contains("切换标签"), "{out}");
        // 工具箱：与其他页相同的布局（操作列表、说明、终端）
        a.switch_page(7);
        let out = render(&a, 45, 25);
        assert!(
            out.contains("操作 · 5") && out.contains("╭ 工具箱") && out.contains("终端"),
            "{out}"
        );
    }
}
