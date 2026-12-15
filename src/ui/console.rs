//! 分类控制台：每个分类右侧整块区域。顶部为标签页，中间为列表（宽屏时右侧为详情），
//! 下方为相关任务的输出，底部为可点击的按键提示。
//!
//! 「功能」标签页沿用功能列表的选中、预览与执行逻辑；其余标签页（Docker 容器、AI 工具、
//! 服务检测、环境检测、常用工具、提示符风格、工具箱）各有专门的列表与按键。

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use super::app::{App, Focus, Hit, ListKind, Page, TOOLBOX_ACTIONS, Tab, tool_rows};
use super::theme::Theme;
use super::view::{
    cjk_wrap, dim, display_width, draw_output, draw_output_with, draw_preview, job_icon, pad, plan_lines, titled,
};
use crate::i18n::{pick, tr, tr_str};
use crate::ops;
use crate::ops::aicheck::Verdict;
use crate::pkg::CATALOG;

/// 列表的一行：(图标, 图标颜色, 各列文字)。
type Row = (&'static str, Color, Vec<String>);

/// Docker 控制台：宽度达到这个值时列表右侧显示详情栏。
const DETAIL_MIN_W: u16 = 88;
const DETAIL_W: u16 = 36;

pub(super) fn draw_console(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let Page::Cat(cat) = app.current_page() else { return };
    let focused = app.focus == Focus::Content;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if focused { t.accent } else { t.border }))
        .title(Span::styled(
            format!(" {} {} ", cat.icon(), cat.title()),
            Style::default().fg(t.title).bold(),
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height < 4 || inner.width < 20 {
        return;
    }
    // 显示私钥时模拟终端占满整个功能页（不显示标签页），私钥尽量完整显示
    if app.key_view() && app.tab().is_items() {
        return draw_items_tab(f, app, inner);
    }
    draw_tabs(f, app, cat, Rect::new(inner.x, inner.y, inner.width, 1));
    // 标签页下方的分隔线；高度紧张时省掉，把这一行留给内容
    let rule_h = u16::from(inner.height >= 14 && inner.width >= 60);
    if rule_h == 1 {
        f.buffer_mut().set_stringn(
            inner.x,
            inner.y + 1,
            "─".repeat(inner.width as usize),
            inner.width as usize,
            Style::default().fg(t.track),
        );
    }
    let body = Rect::new(
        inner.x,
        inner.y + 1 + rule_h,
        inner.width,
        inner.height.saturating_sub(1 + rule_h),
    );
    let tab = app.tab();
    let docker_tab = matches!(tab, Tab::Containers | Tab::Compose | Tab::Images);
    if docker_tab && !app.docker_installed() {
        draw_docker_missing(f, app, body);
        return;
    }
    match tab {
        Tab::Items | Tab::Group(_) => draw_items_tab(f, app, body),
        Tab::AiCheck => draw_ai_check(f, app, body),
        Tab::Styles => draw_styles(f, app, body),
        Tab::Login => draw_login(f, app, body),
        Tab::Toolbox => draw_toolbox(f, app, body),
        _ => draw_list_tab(f, app, tab, body),
    }
}

/// 标签页一行；右侧为分类的附加信息（如 Docker 版本与可用更新）。
fn draw_tabs(f: &mut Frame, app: &App, cat: ops::Category, row: Rect) {
    let t = &app.theme;
    let focused = app.focus == Focus::Content;
    let d = app.ctx.docker.as_ref();
    let labels: Vec<String> = app
        .tabs()
        .iter()
        .map(|(tab, name)| {
            let count = match tab {
                Tab::Containers => d.map(|d| d.containers.len()),
                Tab::Compose => d.map(|d| d.projects.len()),
                Tab::Images => d.map(|d| d.images.len()),
                _ => None,
            };
            let name = tr(name);
            match count {
                Some(n) => format!(" {name} {n} "),
                None => format!(" {name} "),
            }
        })
        .collect();
    let widths: Vec<u16> = labels.iter().map(|l| display_width(l) as u16).collect();
    let cur = app.page_state().tab.min(labels.len().saturating_sub(1));
    // 放不下全部标签页时左右滚动：保证当前标签页可见，两端用 ‹ › 提示还有更多
    let avail = row.width.saturating_sub(1);
    let fits = |a: usize, b: usize| widths[a..=b].iter().map(|w| w + 1).sum::<u16>() + 4 <= avail;
    let all = widths.iter().map(|w| w + 1).sum::<u16>() <= avail;
    let (start, end) = if all || labels.is_empty() {
        (0, labels.len())
    } else {
        let mut start = 0;
        while start < cur && !fits(start, cur) {
            start += 1;
        }
        let mut end = cur + 1;
        while end < labels.len() && fits(start, end) {
            end += 1;
        }
        (start, end)
    };
    let mut x = row.x + 1;
    if start > 0 {
        f.buffer_mut()
            .set_string(row.x, row.y, "‹", Style::default().fg(t.accent));
        x = row.x + 2;
    }
    for (i, label) in labels.iter().enumerate().take(end).skip(start) {
        let lw = widths[i];
        if x + lw > row.x + row.width {
            break;
        }
        let style = if i == app.page_state().tab {
            if focused {
                Style::default().fg(t.bg).bg(t.accent).bold()
            } else {
                Style::default().fg(t.accent).bg(t.selection).bold()
            }
        } else {
            Style::default().fg(t.dim)
        };
        f.buffer_mut().set_stringn(x, row.y, label, lw as usize, style);
        app.register(Rect::new(x, row.y, lw, 1), Hit::Tab(i));
        x += lw + 1;
    }
    if end < labels.len() {
        f.buffer_mut().set_string(x, row.y, "›", Style::default().fg(t.accent));
        x += 2;
    }
    let note = match cat {
        ops::Category::Docker if app.docker_installed() => app.statuses.get("docker.update").cloned().flatten(),
        _ => None,
    };
    if let Some(note) = note {
        let upgrade = note.contains("可更新");
        let text = if upgrade && cat == ops::Category::Docker {
            format!("Docker {} · {} ", tr_str(&note), tr("按 U 更新"))
        } else {
            format!("{} ", tr_str(&note))
        };
        let w = display_width(&text) as u16;
        let right = row.x + row.width;
        if x + w < right {
            let style = if upgrade {
                Style::default().fg(t.yellow).bold()
            } else {
                Style::default().fg(t.off)
            };
            f.buffer_mut().set_stringn(right - w, row.y, &text, w as usize, style);
        }
    }
}

/// 按显示宽度把文字切成多段（中文占 2 列）。
fn wrap_width(s: &str, width: usize) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut used = 0;
    for c in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        if used + cw > width && used > 0 {
            out.push(String::new());
            used = 0;
        }
        out.last_mut().expect("non-empty").push(c);
        used += cw;
    }
    out
}

/// 各标签页底部的按键提示。
pub(super) fn tab_keys(app: &App, tab: Tab) -> Vec<(char, &'static str, &'static str)> {
    let mut v: Vec<(char, &str, &str)> = match tab {
        Tab::Items if app.inline_multi().is_some() => {
            vec![(' ', "Space", "勾选"), ('a', "a", "全选"), ('\r', "Enter", "执行")]
        }
        Tab::Items | Tab::Group(_) => vec![('\r', "Enter", "执行"), ('x', "x", "取消"), ('c', "c", "复制")],
        Tab::Containers => vec![
            ('s', "s", "启动/停止"),
            ('r', "r", "重启"),
            ('l', "l", "日志"),
            ('d', "d", "删除"),
        ],
        Tab::Compose => vec![
            ('u', "u", "更新"),
            ('s', "s", "启动/停止"),
            ('r', "r", "重启"),
            ('l', "l", "日志"),
        ],
        Tab::Images => vec![('d', "d", "删除未使用的镜像")],
        Tab::AiCheck if !app.ai_ready() => vec![('t', "Enter / t", "开始检测")],
        // 光标在 AI 工具上：安装 / 更新 / 卸载；在环境设置上：勾选与处理
        Tab::AiCheck if app.page_state().cursor >= app.ai_rows().len() => vec![
            ('\r', "Enter", "安装/更新"),
            ('i', "i", "安装"),
            ('u', "u", "更新"),
            ('d', "d", "卸载"),
            ('t', "t", "重新检测"),
        ],
        Tab::AiCheck => vec![
            (' ', "Space", "勾选"),
            ('a', "a", "全选"),
            ('\r', "Enter", "处理所选"),
            ('t', "t", "重新检测"),
        ],
        Tab::CommonTools(_) => vec![
            (' ', "Space", "勾选"),
            ('a', "a", "全选未安装"),
            ('\r', "Enter", "安装"),
        ],
        Tab::Styles => vec![
            ('\r', "Enter", "应用此风格"),
            ('z', "z", "进入 zsh"),
            ('f', "f", "字体帮助"),
        ],
        Tab::Login => vec![('\r', "Enter", "应用")],
        Tab::Toolbox => vec![('\r', "Enter", "执行")],
    };
    let docker_tab = matches!(tab, Tab::Containers | Tab::Compose | Tab::Images);
    if docker_tab
        && app
            .statuses
            .get("docker.update")
            .cloned()
            .flatten()
            .is_some_and(|s| s.contains("可更新"))
    {
        v.push(('U', "U", "更新 Docker"));
    }
    v.push(('\x1b', "Esc", "返回"));
    v
}

// ─── 通用列表 ───────────────────────────────────────────────────

/// Docker 控制台的分区：列表占满（有任务时下方留出输出区），宽屏时列表右侧留出详情栏。
fn split(app: &App, body: Rect, rows: usize) -> (Rect, Option<Rect>, Rect) {
    let job = app.tab_job();
    let list_h = if job.is_some() {
        (rows as u16 + 1).clamp(4, (body.height / 2).max(4)).min(body.height)
    } else {
        body.height
    };
    let [list_area, out] = Layout::vertical([Constraint::Length(list_h), Constraint::Min(0)]).areas(body);
    if list_area.width >= DETAIL_MIN_W {
        let [l, r] = Layout::horizontal([Constraint::Min(0), Constraint::Length(DETAIL_W)]).areas(list_area);
        (l, Some(r), out)
    } else {
        (list_area, None, out)
    }
}

/// Docker 控制台的详情栏（左边一条竖线分隔）。
fn draw_detail(f: &mut Frame, t: &Theme, area: Rect, lines: Vec<Line<'static>>) {
    let block = Block::new()
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(t.track));
    let inner = block.inner(area).inner(Margin::new(1, 0));
    f.render_widget(block, area);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// 下方的输出区：顶边写任务名称。
fn draw_tab_output(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    if area.height < 3 {
        return;
    }
    let job = app.tab_job();
    app.register(area, Hit::Output);
    let title = job.map_or(tr("输出").to_string(), |j| format!("{} · {}", tr("输出"), j.title));
    let ob = Block::default()
        .borders(Borders::TOP)
        .border_style(Style::default().fg(t.track))
        .title(Span::styled(format!(" {title} "), dim(t)));
    let oi = ob.inner(area);
    f.render_widget(ob, area);
    draw_output(f, t, job, app.page_state().scroll, oi, "");
}

/// 表格：表头 + 各行，选中行保持可见。列宽 (最小, 最大)，最后一列占用剩余宽度。
#[allow(clippy::too_many_arguments)]
fn table(
    f: &mut Frame,
    app: &App,
    area: Rect,
    heads: &[&str],
    cols: &[(usize, usize)],
    rows: &[Row],
    cursor: usize,
    empty: &str,
) {
    let t = &app.theme;
    app.register(area, Hit::List(ListKind::Console));
    if area.height < 2 {
        return;
    }
    let heads: Vec<String> = heads.iter().map(|h| tr_str(h)).collect();
    let empty = tr_str(empty);
    if rows.is_empty() {
        f.render_widget(
            Paragraph::new(empty.to_string())
                .style(Style::default().fg(t.dim))
                .wrap(Wrap { trim: false }),
            Rect::new(area.x + 1, area.y + 1, area.width.saturating_sub(2), area.height - 1),
        );
        return;
    }
    let w = area.width.saturating_sub(4) as usize;
    let mut widths: Vec<usize> = cols
        .iter()
        .enumerate()
        .map(|(i, (lo, hi))| {
            rows.iter()
                .map(|r| display_width(&r.2[i]))
                .chain(std::iter::once(display_width(&heads[i])))
                .max()
                .unwrap_or(0)
                .clamp(*lo, *hi)
        })
        .collect();
    // 放不下时最后一列收窄，再不够就去掉后面的列
    while widths.len() > 1 && widths.iter().sum::<usize>() + 2 * (widths.len() - 1) > w {
        let last = widths.len() - 1;
        let others: usize = widths[..last].iter().sum::<usize>() + 2 * last;
        if w > others + 6 {
            widths[last] = w - others;
        } else {
            widths.pop();
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        widths
            .iter()
            .enumerate()
            .map(|(i, w)| pad(&cells[i], *w))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let focused = app.focus == Focus::Content;
    let buf = f.buffer_mut();
    buf.set_stringn(area.x + 3, area.y, fmt_row(&heads), w, Style::default().fg(t.off));
    let visible = (area.height - 1) as usize;
    let cursor = cursor.min(rows.len() - 1);
    let offset = cursor.saturating_sub(visible.saturating_sub(1));
    for (i, (icon, color, cells)) in rows.iter().enumerate().skip(offset).take(visible) {
        let y = area.y + 1 + (i - offset) as u16;
        let row = Rect::new(area.x, y, area.width, 1);
        // 与功能栏一致：获得焦点时选中行为强调色，否则为淡色并在行首标出
        let style = if i == cursor && focused {
            buf.set_style(row, Style::default().bg(t.accent));
            Style::default().bg(t.accent).fg(t.bg).bold()
        } else if i == cursor {
            buf.set_style(row, Style::default().bg(t.selection));
            buf.set_string(row.x, y, "▌", Style::default().fg(t.accent));
            Style::default().fg(t.accent).bold()
        } else {
            Style::default().fg(t.fg)
        };
        let icon_style = if i == cursor && focused {
            style
        } else {
            style.fg(*color)
        };
        buf.set_stringn(area.x + 1, y, icon, 1, icon_style);
        buf.set_stringn(area.x + 3, y, fmt_row(cells), w, style);
        app.register(row, Hit::Row(ListKind::Console, i));
    }
    if rows.len() > visible {
        let more = format!(" {}/{} ", cursor + 1, rows.len());
        let mw = more.len() as u16;
        buf.set_stringn(
            area.x + area.width.saturating_sub(mw + 1),
            area.y,
            &more,
            mw as usize,
            Style::default().fg(t.off),
        );
    }
}

/// 列表右侧的详情栏（左侧一条竖线）。
/// 说明中的一项：「标签  值」，多行的值（端口、配置文件）续行与值对齐。
fn kv(t: &Theme, k: &str, v: String) -> Vec<Line<'static>> {
    let label = tr_str(k);
    let w = display_width(&label).max(8);
    let v = if v.is_empty() { "—".to_string() } else { v };
    v.lines()
        .enumerate()
        .map(|(i, part)| {
            let head = if i == 0 { pad(&label, w) } else { " ".repeat(w) };
            Line::from(vec![
                Span::styled(format!("{head}  "), dim(t)),
                Span::styled(part.to_string(), Style::default().fg(t.fg)),
            ])
        })
        .collect()
}

fn heading(t: &Theme, s: impl Into<String>) -> Line<'static> {
    Line::from(Span::styled(s.into(), Style::default().fg(t.title).bold()))
}

/// 有专门列表的标签页：Docker 容器 / Compose / 镜像、AI 工具、环境检测、常用工具。
fn draw_list_tab(f: &mut Frame, app: &App, tab: Tab, body: Rect) {
    let t = &app.theme;
    let cursor = app.page_state().cursor;
    let (heads, cols, rows, empty, detail) = list_content(app, tab, cursor);
    // Docker 保持控制台样式：表格占满宽度，右侧详情栏，只有执行任务时下方才显示输出
    if matches!(tab, Tab::Containers | Tab::Compose | Tab::Images) {
        let (list, detail_area, out) = split(app, body, rows.len());
        table(f, app, list, &heads, &cols, &rows, cursor, empty);
        if let Some(r) = detail_area {
            draw_detail(f, t, r, detail);
        }
        draw_tab_output(f, app, out);
        return;
    }
    // 常用工具：预览安装命令（勾选的多个，或选中的这一个）
    let preview = match tab {
        Tab::CommonTools(k) => {
            let mut ids: Vec<&str> = tool_rows(k)
                .iter()
                .filter(|i| app.tool_marks[**i])
                .map(|i| crate::pkg::CATALOG[*i].id)
                .collect();
            if ids.is_empty()
                && let Some(i) = tool_rows(k).get(cursor)
            {
                ids.push(crate::pkg::CATALOG[*i].id);
            }
            ops::find("tools.common").map(|item| (item.plan)(&app.ctx, &ids.join(",")))
        }
        _ => None,
    };
    // 与功能列表相同的布局：左边列表、右边说明，下方模拟终端
    let (_, _, detail_w) = side_widths(body);
    let detail = cjk_wrap(detail, detail_w.saturating_sub(4).max(1) as usize);
    let n = rows.len().max(1) as u16 + 1;
    let job = app.tab_job().is_some();
    let (list_area, detail_area, lower) =
        side_layout_with(body, n, detail.len() as u16 + 2, job, job || preview.is_some());
    let title = match tab {
        Tab::Containers => "容器",
        Tab::Compose => "Compose 项目",
        Tab::Images => "镜像",
        Tab::CommonTools(_) => "工具",
        _ => heads[0],
    };
    let lb = titled(t, &format!("{} · {}", tr(title), rows.len()));
    let li = lb.inner(list_area);
    f.render_widget(lb, list_area);
    table(f, app, li, &heads, &cols, &rows, cursor, empty);
    if !detail.is_empty() {
        draw_side_detail(f, app, detail_area, "说明", detail);
    }
    draw_tab_terminal(f, app, lower, preview);
}

type ListContent = (
    Vec<&'static str>,
    Vec<(usize, usize)>,
    Vec<Row>,
    &'static str,
    Vec<Line<'static>>,
);

fn list_content(app: &App, tab: Tab, cursor: usize) -> ListContent {
    let t = &app.theme;
    let empty_state = ops::docker::DockerState::default();
    let d = app.ctx.docker.as_ref().unwrap_or(&empty_state);
    let mut detail = Vec::new();
    match tab {
        Tab::Containers => {
            let rows = d
                .containers
                .iter()
                .map(|c| {
                    let (icon, color) = if c.running() { ("●", t.green) } else { ("○", t.off) };
                    let cells = vec![
                        c.name.clone(),
                        ops::docker::status_zh(&c.status),
                        c.image.clone(),
                        ops::docker::ports_short(&c.ports),
                    ];
                    (icon, color, cells)
                })
                .collect();
            if let Some(c) = d.containers.get(cursor) {
                detail.push(heading(t, c.name.clone()));
                detail.extend(kv(t, "状态", c.status.clone()));
                detail.extend(kv(t, "镜像", c.image.clone()));
                detail.extend(kv(t, "端口", c.ports.replace(", ", "\n")));
                detail.extend(kv(t, "Compose 项目", c.project.clone()));
                detail.extend(kv(t, "ID", c.id.chars().take(12).collect()));
            }
            let empty = match &d.error {
                Some(_) => tr("无法读取 Docker 状态，可在「设置」页中修复或重新安装 Docker"),
                None => tr("还没有任何容器"),
            };
            (
                vec!["名称", "状态", "镜像", "端口"],
                vec![(6, 24), (8, 22), (10, 32), (0, 40)],
                rows,
                empty,
                detail,
            )
        }
        Tab::Compose => {
            let rows = d
                .projects
                .iter()
                .map(|pr| {
                    let n = d.containers.iter().filter(|c| c.project == pr.name).count();
                    let up = d
                        .containers
                        .iter()
                        .filter(|c| c.project == pr.name && c.running())
                        .count();
                    let (icon, color) = match up {
                        0 => ("○", t.off),
                        u if u < n => ("◐", t.yellow),
                        _ => ("●", t.green),
                    };
                    let file = pr
                        .config_files
                        .first()
                        .cloned()
                        .unwrap_or_else(|| tr("（未知）").into());
                    (
                        icon,
                        color,
                        vec![pr.name.clone(), format!("{up}/{n}"), pr.status.clone(), file],
                    )
                })
                .collect();
            if let Some(pr) = d.projects.get(cursor) {
                detail.push(heading(t, pr.name.clone()));
                detail.extend(kv(t, "状态", pr.status.clone()));
                detail.push(Line::from(Span::styled(tr("容器"), dim(t))));
                for c in d.containers.iter().filter(|c| c.project == pr.name) {
                    let (icon, color) = if c.running() {
                        ("● ", t.green)
                    } else {
                        ("○ ", t.off)
                    };
                    detail.push(Line::from(vec![
                        Span::styled(icon, Style::default().fg(color)),
                        Span::styled(c.name.clone(), Style::default().fg(t.fg)),
                    ]));
                }
                detail.extend(kv(t, "配置文件", pr.config_files.join("\n")));
            }
            (
                vec!["项目", "运行", "状态", "配置文件"],
                vec![(6, 24), (5, 7), (8, 18), (0, 60)],
                rows,
                tr("没有 Compose 项目（用 docker compose up 部署过的项目才会出现在这里）"),
                detail,
            )
        }
        Tab::Images => {
            let rows = d
                .images
                .iter()
                .map(|i| {
                    let (icon, color) = if i.used { ("●", t.green) } else { ("○", t.off) };
                    let used = tr(if i.used { "使用中" } else { "未使用" });
                    (
                        icon,
                        color,
                        vec![i.name.clone(), i.size.clone(), i.created.clone(), used.into()],
                    )
                })
                .collect();
            if let Some(i) = d.images.get(cursor) {
                detail.push(heading(t, i.name.clone()));
                detail.extend(kv(t, "大小", i.size.clone()));
                detail.extend(kv(t, "创建", i.created.clone()));
                let users: Vec<String> = d
                    .containers
                    .iter()
                    .filter(|c| {
                        !c.image.is_empty()
                            && (c.image == i.name
                                || format!("{}:latest", c.image) == i.name
                                || i.id.trim_start_matches("sha256:").starts_with(&c.image))
                    })
                    .map(|c| c.name.clone())
                    .collect();
                let used = match (users.is_empty(), i.used) {
                    (false, _) => users.join("、"),
                    (true, true) => tr("有容器在使用").into(),
                    (true, false) => tr("未使用，可以删除").into(),
                };
                detail.extend(kv(t, "使用的容器", used));
                detail.extend(kv(
                    t,
                    "ID",
                    i.id.trim_start_matches("sha256:").chars().take(12).collect(),
                ));
            }
            (
                vec!["镜像", "大小", "创建", "使用"],
                vec![(10, 48), (6, 9), (8, 16), (0, 8)],
                rows,
                tr("没有镜像"),
                detail,
            )
        }
        Tab::CommonTools(kind) => {
            let pm = app.ctx.pm;
            let idx = super::app::tool_rows(kind);
            let rows = idx
                .iter()
                .map(|i| (&CATALOG[*i], &app.tool_marks[*i]))
                .map(|(tool, marked)| {
                    let installed = tool.installed();
                    let (icon, color) = match (marked, installed) {
                        (true, _) => ("☑", t.accent),
                        (false, true) => ("✔", t.green),
                        (false, false) => ("✘", t.red),
                    };
                    let state = match (installed, pm.map(|p| tool.package(p))) {
                        (true, _) => tr("已安装"),
                        (false, Some(None)) => tr("软件源中没有"),
                        (false, _) => tr("未安装"),
                    };
                    (
                        icon,
                        color,
                        vec![tool.id.to_string(), state.into(), tool.description.to_string()],
                    )
                })
                .collect();
            let marked = app.tool_marks.iter().filter(|m| **m).count();
            if let Some(tool) = idx.get(cursor).map(|i| &CATALOG[*i]) {
                detail.push(heading(t, tool.id));
                detail.push(Line::from(Span::styled(tool.description, Style::default().fg(t.fg))));
                detail.push(Line::from(""));
                detail.extend(kv(
                    t,
                    "状态",
                    if tool.installed() {
                        format!("✔ {}", tr("已安装"))
                    } else {
                        format!("✘ {}", tr("未安装"))
                    },
                ));
                detail.extend(kv(t, "命令", tool.binary.to_string()));
            }
            detail.push(Line::from(""));
            detail.push(Line::from(Span::styled(
                if marked > 0 {
                    crate::i18n::pick(
                        format!("已勾选 {marked} 个，按 Enter 安装"),
                        format!("{marked} selected, press Enter to install"),
                    )
                } else {
                    tr("Space 勾选多个后按 Enter 一起安装；不勾选时安装选中的这一个").into()
                },
                dim(t),
            )));
            (
                vec!["工具", "状态", "说明"],
                vec![(6, 14), (6, 12), (0, 60)],
                rows,
                "",
                detail,
            )
        }
        _ => (vec![], vec![], vec![], "", detail),
    }
}

// ─── Docker ───────────────────────────────────────────────────

/// 未安装 Docker：说明与「安装 Docker」按钮。
fn draw_docker_missing(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let lines = vec![
        Line::from(Span::styled(
            format!("✘ {}", tr("此系统尚未安装 Docker")),
            Style::default().fg(t.yellow).bold(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            tr("需要先安装 Docker 才能管理容器、Compose 项目和镜像。镜像源、IPv6、日志限制等在「设置」页。"),
            Style::default().fg(t.fg),
        )),
        Line::from(""),
        Line::from(Span::styled(
            tr("安装使用官方软件源（中国大陆自动选用镜像源），执行前会显示完整的命令并确认。"),
            dim(t),
        )),
    ];
    let text = cjk_wrap(lines, area.width.saturating_sub(4).max(1) as usize);
    let h = text.len() as u16;
    let top = area.y + area.height.saturating_sub(h + 3) / 2;
    f.render_widget(
        Paragraph::new(text).alignment(Alignment::Center),
        Rect::new(area.x + 2, top, area.width.saturating_sub(4), h.min(area.height)),
    );
    let label = format!(" ▸ {} ◂ ", tr("安装 Docker（Enter）"));
    let label = label.as_str();
    let w = display_width(label) as u16;
    let y = (top + h + 1).min(area.y + area.height.saturating_sub(1));
    let x = area.x + area.width.saturating_sub(w) / 2;
    f.buffer_mut()
        .set_stringn(x, y, label, w as usize, Style::default().fg(t.bg).bg(t.accent).bold());
    app.register(Rect::new(x, y, w, 1), Hit::Key('\r'));
}

// ─── 功能列表 ───────────────────────────────────────────────────

/// 功能列表类的标签页：上半部分左边为功能列表、右边为功能说明，下半部分为模拟终端。
fn draw_items_tab(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    let items = app.items();
    let inline = app.inline_multi();
    let n = inline.map_or(items.len(), |(_, o)| o.len()) as u16;
    let output = app.showing_output();
    let item = app.selected_item();
    let (_, _, detail_w) = side_widths(body);
    let inner_w = detail_w.saturating_sub(4).max(1) as usize;
    // 高度紧张时功能说明去掉空行，保证状态与影响程度可见
    let compact = body.width < SIDE_STACK_W || body.height < 16;
    let detail = item
        .map(|i| cjk_wrap(item_detail(app, i, inner_w, compact), inner_w))
        .unwrap_or_default();
    // 这次执行生成了私钥：模拟终端占满整个区域，私钥在最后，尽量完整显示
    if let Some(item) = item
        && app.shown_key().is_some()
    {
        return draw_terminal_pane(f, app, item, true, body);
    }
    let (list_area, detail_area, lower) = side_layout(body, n, detail.len() as u16 + 2, output);
    draw_items_list(f, app, &items, list_area);
    let Some(item) = item else { return };
    if detail_area.height < 3 {
        draw_terminal_pane(f, app, item, output, lower);
        return;
    }
    let db = titled(t, "功能说明");
    let di = db.inner(detail_area).inner(Margin::new(1, 0));
    f.render_widget(db, detail_area);
    f.render_widget(Paragraph::new(detail), di);
    draw_terminal_pane(f, app, item, output, lower);
}

/// 窄于此宽度时，「列表 + 说明」上下排列。
const SIDE_STACK_W: u16 = 74;

/// 「左边列表 + 右边说明」的宽度：返回 (是否上下排列, 列表宽, 说明宽)。
fn side_widths(body: Rect) -> (bool, u16, u16) {
    let stacked = body.width < SIDE_STACK_W;
    let list_w = if stacked {
        body.width
    } else {
        (body.width * 2 / 5).clamp(28.min(body.width), 44)
    };
    (stacked, list_w, if stacked { body.width } else { body.width - list_w })
}

/// 功能列表、常用工具、Docker、AI、工具箱共用的布局：上半部分左边列表（`n` 行内容）、
/// 右边说明（`detail_h` 行含边框，等高的两个框），下半部分是模拟终端。返回 (列表, 说明, 终端)。
fn side_layout(body: Rect, n: u16, detail_h: u16, output: bool) -> (Rect, Rect, Rect) {
    side_layout_with(body, n, detail_h, output, true)
}

/// 同 `side_layout`；`terminal` 为 false 时（没有可预览的命令也没有任务）不留终端，
/// 列表与说明占满高度。
fn side_layout_with(body: Rect, n: u16, detail_h: u16, output: bool, terminal: bool) -> (Rect, Rect, Rect) {
    let (stacked, list_w, _) = side_widths(body);
    // 终端至少显示两行命令（加边框 4 行）
    let term_min = if stacked { 9 } else { 7 }.min((body.height * 2 / 5).max(4));
    let top_max = body.height.saturating_sub(term_min);
    let top_h = if stacked {
        (n + 2 + detail_h).min(top_max)
    } else {
        (n + 3).max(detail_h + 1).max(body.height * 2 / 5).min(top_max)
    };
    // 很矮时（如手机展开并弹出输入法）优先保证列表：至少显示 3 项（执行输出时至少 1 项），
    // 终端让出行数，放不下边框时不画
    let list_min = (n + 2).min(if output { 3 } else { 5 });
    let mut top_h = top_h.max(list_min).min(body.height);
    if body.height.saturating_sub(top_h) < 3 || !terminal {
        top_h = body.height;
    }
    let [top, lower] = Layout::vertical([Constraint::Length(top_h), Constraint::Min(0)]).areas(body);
    let (list_area, detail_area) = if stacked {
        // 说明框优先完整显示（列表至少保留 3 项，可滚动）；没有终端时说明框可以更高
        let detail_cap = if terminal {
            detail_h.min(top.height / 2)
        } else {
            detail_h
        };
        let lh = (n + 2)
            .min(top.height.saturating_sub(detail_cap))
            .max(list_min.min(top.height));
        // 说明框放不下一行内容时不画，行数归列表
        let lh = if top.height.saturating_sub(lh) < 3 {
            top.height
        } else {
            lh
        };
        let [l, d] = Layout::vertical([Constraint::Length(lh), Constraint::Min(0)]).areas(top);
        (l, d)
    } else {
        let [l, d] = Layout::horizontal([Constraint::Length(list_w), Constraint::Min(0)]).areas(top);
        (l, d)
    };
    (list_area, detail_area, lower)
}

/// 右边的说明框（放不下一行内容时不画）。
fn draw_side_detail(f: &mut Frame, app: &App, area: Rect, title: &str, lines: Vec<Line<'static>>) {
    if area.height < 3 {
        return;
    }
    let block = titled(&app.theme, title);
    let inner = block.inner(area).inner(Margin::new(1, 0));
    f.render_widget(block, area);
    // 放不下时先去掉空行
    let lines = if lines.len() > inner.height as usize {
        lines.into_iter().filter(|l| l.width() > 0).collect()
    } else {
        lines
    };
    f.render_widget(Paragraph::new(lines), inner);
}

/// 列表类标签页下方的模拟终端：有任务时显示执行输出，否则显示将执行的命令（`preview`），
/// 没有可预览的命令时显示提示。
fn draw_tab_terminal(f: &mut Frame, app: &App, area: Rect, preview: Option<Result<ops::Plan, String>>) {
    let t = &app.theme;
    if area.height < 3 {
        return;
    }
    if let Some(job) = app.tab_job() {
        let inner = draw_terminal_frame(f, app, area, "执行输出", t.popup_bg);
        if inner.height > 0 {
            draw_output(f, t, Some(job), app.page_state().scroll, inner, "");
        }
        return;
    }
    let what = if preview.is_some() {
        "将执行的命令"
    } else {
        "执行输出"
    };
    let inner = draw_terminal_frame(f, app, area, what, t.popup_bg);
    if inner.height == 0 {
        return;
    }
    let lines = match preview {
        Some(Ok(plan)) => plan_lines(app, &plan),
        Some(Err(e)) => vec![Line::styled(
            format!("✘ {}{e}", tr("暂不能执行：")),
            Style::default().fg(t.red),
        )],
        None => vec![Line::styled(tr("执行后的输出显示在这里"), dim(t))],
    };
    let lines = cjk_wrap(lines, inner.width.max(1) as usize);
    let max_scroll = lines.len().saturating_sub(inner.height as usize);
    let scroll = app.page_state().scroll.min(max_scroll);
    f.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), inner);
}

/// 模拟终端的外框：窗口按钮与标题，返回内部区域。
fn draw_terminal_frame(f: &mut Frame, app: &App, area: Rect, what: &str, bg: Color) -> Rect {
    let t = &app.theme;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(t.track))
        .style(Style::default().bg(bg))
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled("●", Style::default().fg(t.red)),
            Span::raw(" "),
            Span::styled("●", Style::default().fg(t.yellow)),
            Span::raw(" "),
            Span::styled("●", Style::default().fg(t.green)),
            Span::styled(
                format!("  {} · {} ", tr("终端"), tr_str(what)),
                Style::default().fg(t.dim),
            ),
        ]));
    let inner = block.inner(area).inner(Margin::new(1, 0));
    f.render_widget(block, area);
    app.register(area, Hit::Output);
    inner
}

/// 模拟终端：窗口按钮，下面直接显示将执行的命令（预览）或执行输出。
fn draw_terminal_pane(f: &mut Frame, app: &App, item: &'static ops::Item, output: bool, area: Rect) {
    let t = &app.theme;
    if area.height < 3 {
        return;
    }
    let what = if output { "执行输出" } else { "将执行的命令" };
    let inner = draw_terminal_frame(f, app, area, what, t.popup_bg);
    if inner.height == 0 {
        return;
    }
    if output {
        let key = app.shown_key();
        draw_output_with(f, t, app.job_for(item.id), app.page_state().scroll, inner, "", key);
        // 显示私钥时，按键写在终端下边框上
        if key.is_some() {
            let hint = format!(" {} ", tr("c 复制私钥 · Del×2 清除"));
            let w = display_width(&hint) as u16;
            if area.width > w + 4 {
                f.buffer_mut().set_string(
                    area.x + area.width - w - 2,
                    area.y + area.height - 1,
                    &hint,
                    Style::default().fg(t.yellow).bold(),
                );
            }
        }
    } else if draw_preview(f, app, inner) {
        // 还有没显示的命令：提示写在终端下边框上，不占用内容行
        let hint = format!(" {} ", tr("PgDn 查看更多"));
        let hint = hint.as_str();
        let w = display_width(hint) as u16;
        let y = area.y + area.height - 1;
        if area.width > w + 4 {
            f.buffer_mut()
                .set_string(area.x + area.width - w - 2, y, hint, Style::default().fg(t.yellow));
        }
    }
}

/// 功能列表（带边框，与功能说明等高）：每项一行（任务状态与名称）；一键优化为勾选列表。
fn draw_items_list(f: &mut Frame, app: &App, items: &[&'static ops::Item], area: Rect) {
    let t = &app.theme;
    let focused = app.focus == Focus::Content;
    app.register(area, Hit::List(ListKind::Items));
    let inline = app.inline_multi();
    let rows: Vec<(&str, Color, String)> = match inline {
        Some((_, options)) => options
            .iter()
            .zip(&app.inline_marked)
            .map(|(o, m)| {
                let (icon, color) = if *m { ("☑", t.accent) } else { ("☐", t.off) };
                // 会改变登录方式的 SSH 项目标出 ⚠
                let mut name = tr(o.1).to_string();
                if o.0.starts_with("ssh_") {
                    name.insert_str(0, "⚠ ");
                }
                (icon, color, name)
            })
            .collect(),
        None => items
            .iter()
            .map(|i| {
                let (icon, color) = job_icon(t, app.job_for(i.id));
                (icon, color, i.name().to_string())
            })
            .collect(),
    };
    let head = match inline {
        Some((_, options)) => format!(
            "{} {}/{} · {}",
            tr("已选"),
            app.inline_marked.iter().filter(|m| **m).count(),
            options.len(),
            tr("按推荐顺序执行")
        ),
        None => format!("{} · {}", tr("功能"), rows.len()),
    };
    let block = titled(t, &head);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let n = rows.len();
    if n == 0 || inner.height == 0 || inner.width < 6 {
        return;
    }
    let w = inner.width.saturating_sub(4) as usize;
    // 勾选列表：底部放一行纯色的执行按钮，点击等同于 Enter
    let mut inner = inner;
    if let Some(n_marked) = inline.map(|_| app.inline_marked.iter().filter(|m| **m).count())
        && inner.height >= 4
    {
        let ssh = inline.is_some_and(|(_, options)| {
            options
                .iter()
                .zip(&app.inline_marked)
                .any(|(o, m)| *m && o.0.starts_with("ssh_"))
        });
        let bw = inner.width.saturating_sub(2).max(1);
        let r = Rect::new(inner.x + 1, inner.y + inner.height - 1, bw, 1);
        draw_run_button(f, app, r, n_marked);
        inner.height -= 2;
        // 勾选了 SSH 项目：按钮上方写明执行后要做的事
        if ssh {
            let warn = cjk_wrap(
                vec![Line::from(Span::styled(
                    format!(" {}", tr("⚠ 含 SSH 设置：保存私钥，新终端测试登录成功后再断开")),
                    Style::default().fg(t.yellow),
                ))],
                inner.width.max(1) as usize,
            );
            let h = warn.len() as u16;
            if inner.height >= h + 3 {
                let r = Rect::new(inner.x, inner.y + inner.height - h, inner.width, h);
                f.render_widget(Paragraph::new(warn), r);
                inner.height -= h;
            }
        }
    } else if let Some(n_marked) = inline.map(|_| app.inline_marked.iter().filter(|m| **m).count()) {
        // 矮屏放不下按钮：在列表框底边左侧画一行按钮（右侧是 1/16 计数）
        let room = area.width.saturating_sub(12);
        let bw = (display_width(&run_label(n_marked, room)) as u16 + 4).min(room);
        if bw > 6 {
            let r = Rect::new(area.x + 2, area.y + area.height - 1, bw, 1);
            draw_run_button(f, app, r, n_marked);
        }
    }
    let buf = f.buffer_mut();
    let visible = inner.height as usize;
    let sel = app.page_state().selected.min(n - 1);
    let mut offset = app.list_offset.get().min(n.saturating_sub(visible));
    if sel < offset {
        offset = sel;
    } else if sel >= offset + visible {
        offset = sel + 1 - visible;
    }
    app.list_offset.set(offset);
    for (i, (icon, color, name)) in rows.iter().enumerate().skip(offset).take(visible) {
        let y = inner.y + (i - offset) as u16;
        let row = Rect::new(inner.x, y, inner.width, 1);
        app.register(row, Hit::Row(ListKind::Items, i));
        let is_sel = i == sel;
        let style = if is_sel && focused {
            buf.set_style(row, Style::default().bg(t.accent));
            Style::default().bg(t.accent).fg(t.bg).bold()
        } else if is_sel {
            buf.set_style(row, Style::default().bg(t.selection));
            buf.set_string(row.x, y, "▌", Style::default().fg(t.accent));
            Style::default().fg(t.accent).bold()
        } else {
            Style::default().fg(t.fg)
        };
        let icon_style = if is_sel && focused { style } else { style.fg(*color) };
        let style = if !is_sel && name.starts_with('⚠') {
            style.fg(t.yellow)
        } else {
            style
        };
        buf.set_stringn(inner.x + 1, y, icon, 1, icon_style);
        buf.set_stringn(inner.x + 3, y, pad(name, w), w, style);
        if is_sel && w > 4 {
            buf.set_string(inner.x + inner.width - 2, y, "›", style);
        }
    }
    if n > visible {
        let more = format!(" {}/{} ", sel + 1, n);
        let mw = more.len() as u16;
        buf.set_stringn(
            area.x + area.width.saturating_sub(mw + 2),
            area.y + area.height - 1,
            &more,
            mw as usize,
            Style::default().fg(t.off),
        );
    }
}

/// 执行按钮的文字：放得下时用完整的说法，否则用简短的。
fn run_label(n: usize, room: u16) -> String {
    if n == 0 {
        return tr("请先勾选要执行的项目（Space）").to_string();
    }
    let (full, short) = if crate::i18n::is_zh() {
        (format!("▶  开始一键优化 · 已选 {n} 项   ⏎"), format!("▶ 执行 {n} 项 ⏎"))
    } else {
        (format!("▶  Run {n} selected   ⏎"), format!("▶ Run {n} ⏎"))
    };
    if display_width(&full) as u16 + 2 <= room {
        full
    } else {
        short
    }
}

/// 一键优化的执行按钮：一行纯色按钮（矮屏时画在列表框的底边上），一项都没选时为灰色提示。
fn draw_run_button(f: &mut Frame, app: &App, r: Rect, n: usize) {
    draw_button(f, app, r, &run_label(n, r.width), n > 0, '\r');
}

/// 一行纯色按钮：可用时为强调色并注册点击（等同按 key），不可用时灰色。
fn draw_button(f: &mut Frame, app: &App, r: Rect, label: &str, active: bool, key: char) {
    let t = &app.theme;
    let style = if !active {
        Style::default().fg(t.dim).bg(t.track)
    } else {
        Style::default().fg(t.bg).bg(t.accent).bold()
    };
    let buf = f.buffer_mut();
    buf.set_style(r, style);
    for x in r.x..r.x + r.width {
        buf[(x, r.y)].set_symbol(" ");
    }
    let lw = (display_width(label) as u16).min(r.width);
    let x = r.x + (r.width - lw) / 2;
    buf.set_stringn(x, r.y, label, lw as usize, style);
    if active {
        app.register(r, Hit::Key(key));
    }
}

/// 功能说明的内容：名称、说明，以及「当前状态 / 操作方式 / 影响程度」三行信息。
fn item_detail(app: &App, item: &'static ops::Item, width: usize, compact: bool) -> Vec<Line<'static>> {
    let t = &app.theme;
    let mut lines = vec![
        Line::from(Span::styled(
            item.name().to_string(),
            Style::default().fg(t.accent).bold(),
        )),
        Line::from(Span::styled(item.desc().to_string(), Style::default().fg(t.fg))),
    ];
    if !compact {
        lines.push(Line::from(""));
    }
    let label_w = display_width(ops::status_label(item.id)).max(8);
    let row = |label: &str, value: String, color: Color| -> Line<'static> {
        Line::from(vec![
            Span::styled(format!(" {}  ", pad(label, label_w)), Style::default().fg(t.dim)),
            Span::styled(value, Style::default().fg(color).bold()),
        ])
    };
    if let Some(s) = app
        .statuses
        .get(item.id)
        .cloned()
        .flatten()
        .filter(|s| !s.trim().is_empty())
    {
        // 当前状态最重要：整行淡色背景
        let mut l = row(ops::status_label(item.id), super::view::with_install_mark(&s), t.accent);
        let used: usize = l.spans.iter().map(|s| display_width(&s.content)).sum();
        l.spans.push(Span::raw(" ".repeat(width.saturating_sub(used))));
        lines.push(l.style(Style::default().bg(t.selection)));
    }
    let plan = match &app.preview {
        Some((id, Ok(plan))) if *id == item.id => Some(plan),
        _ => None,
    };
    let risk = plan.map(|p| p.risk);
    let (text, color) = match risk {
        Some(ops::Risk::Safe) => (tr("● 只读或测试，不修改系统"), t.green),
        Some(ops::Risk::Change) => (tr("● 会修改系统配置（执行前确认）"), t.yellow),
        Some(ops::Risk::Danger) => (tr("● 高风险：可能断开连接或丢失数据"), t.red),
        None => (tr("● 选中后生成计划时判断"), t.off),
    };
    lines.push(row("影响程度", text.into(), color));
    if let Some(e) = plan.and_then(ops::bench::plan_estimate) {
        lines.push(row("预计耗时", format!("{} {e}", tr("约")), t.fg));
    }
    if let Some(url) = ops::external_program(item.id) {
        lines.push(row("外部程序", tr(url).to_string(), t.yellow));
        if !compact {
            lines.push(Line::from(Span::styled(
                format!(
                    " {}  {}",
                    pad("", label_w),
                    tr("由第三方提供；下载失败或程序出错时只影响这一项，不影响工具箱的其他功能")
                ),
                Style::default().fg(t.dim),
            )));
        }
    }
    if let Some(url) = ops::external_source(item.id) {
        lines.push(row("外部脚本", tr(url).to_string(), t.yellow));
        if !compact {
            lines.push(Line::from(Span::styled(
                format!(
                    " {}  {}",
                    pad("", label_w),
                    tr("由第三方维护；脚本失效时只影响这一项，不影响工具箱的其他功能")
                ),
                Style::default().fg(t.dim),
            )));
        }
    }
    lines
}

// ─── AI 检测 ─────────────────────────────────────────────────────

/// AI 检测（AI 分类唯一的页面）：进入时不检测，按 Enter / t 或点击按钮后同时检测环境、AI 服务与
/// AI 工具，全部完成后统一显示。左侧三栏：环境检测、AI 工具（选取后安装 / 更新 / 卸载）、设置
/// （勾选，需要处理的默认勾选）；右侧两栏：AI 出口检测、说明（与设置同高，执行时为输出）。
fn draw_ai_check(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    if !app.ai_ready() {
        draw_ai_intro(f, app, body);
        return;
    }
    let rows = app.ai_rows();
    let job = app.tab_job();
    let scroll = if job.is_some() { 0 } else { app.page_state().scroll };
    // 窄屏：上面合并为一个检测结果框，下面是设置与 AI 工具
    if body.width < 76 {
        let need = rows.len() as u16 + ops::ai::AI_TOOLS.len() as u16 + 7;
        let h = need.min(body.height.saturating_sub(5).max(body.height / 2));
        let [r, l] = Layout::vertical([Constraint::Min(0), Constraint::Length(h)]).areas(body);
        if let Some(job) = job {
            let inner = draw_terminal_frame(f, app, r, "执行输出", t.popup_bg);
            if inner.height > 0 {
                draw_output(f, t, Some(job), app.page_state().scroll, inner, "");
            }
        } else {
            draw_ai_results(f, app, r, scroll);
        }
        let [s1, s2] = Layout::vertical([Constraint::Percentage(50), Constraint::Min(0)]).areas(l);
        draw_ai_list(f, app, s1, &rows);
        draw_ai_tools(f, app, s2, &rows);
        return;
    }
    // 左侧三栏：环境检测、AI 工具、设置；右侧两栏：AI 出口检测、说明（与设置同高对齐）
    let left_w = (body.width * 9 / 20).clamp(40, 60);
    let env_w = left_w.saturating_sub(4).max(1) as usize;
    let env = ai_env_lines(app, env_w);
    let svc_w = body.width.saturating_sub(left_w + 4).max(1) as usize;
    let svc = cjk_wrap(ai_service_lines(app, svc_w), svc_w);
    let h = body.height;
    let set_need = rows.len() as u16 + 4;
    let tools_need = ops::ai::AI_TOOLS.len() as u16 + 2;
    let env_need = env.len() as u16 + 2;
    // 环境检测与 AI 工具按内容取高度、紧挨着排；多出的高度给设置（说明与它对齐，一起变高）
    let (env_h, tools_h) = if env_need + tools_need + set_need <= h {
        (env_need, tools_need)
    } else {
        // 放不下时按比例压缩，各栏都能滚动
        let set_h = if h >= set_need + 10 {
            set_need
        } else {
            set_need.min((h / 3).max(if h < 12 { 4 } else { 5 }))
        }
        .min(h);
        let rest = h - set_h;
        // 环境检测与 AI 工具各至少留 3 行（一行内容）
        let tools_h = tools_need.min((rest / 2).max(3)).min(rest.saturating_sub(3));
        (rest - tools_h, tools_h)
    };
    // 高度有富余时先让 AI 出口检测完整显示（左侧的差额补给 AI 工具一栏），再多的给设置与说明
    let svc_need = svc.len() as u16 + 2;
    let left_top = env_h + tools_h;
    let tools_h = if left_top + set_need <= h && svc_need > left_top {
        tools_h + (svc_need.min(h - set_need) - left_top)
    } else {
        tools_h
    };
    let set_h = h.saturating_sub(env_h + tools_h);
    let [left, right] = Layout::horizontal([Constraint::Length(left_w), Constraint::Min(0)]).areas(body);
    let [env_area, tools_area, set_area] = Layout::vertical([
        Constraint::Length(env_h),
        Constraint::Length(tools_h),
        Constraint::Min(0),
    ])
    .areas(left);
    // 执行时输出占右侧下方（与 AI 工具顶端对齐），否则说明与设置同高
    let lower_h = if job.is_some() { set_h + tools_h } else { set_h };
    let [svc_area, detail_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(lower_h.min(h))]).areas(right);
    let bad = app.env_checks.iter().filter(|c| c.ok == Some(false)).count();
    let env_title = if bad > 0 {
        pick(
            format!("环境检测 · {bad} 项待处理"),
            format!("Environment · {bad} to fix"),
        )
    } else {
        format!("{} · {}", tr("环境检测"), tr("全部正常"))
    };
    draw_scroll_box(f, app, env_area, &env_title, env, scroll);
    let svc_title = if svc_area.width >= 52 {
        tr("AI 出口检测 · ChatGPT / Claude / Gemini / Grok")
    } else {
        tr("AI 出口检测")
    };
    draw_scroll_box(f, app, svc_area, svc_title, svc, scroll);
    draw_ai_tools(f, app, tools_area, &rows);
    draw_ai_list(f, app, set_area, &rows);
    if let Some(job) = job {
        let inner = draw_terminal_frame(f, app, detail_area, "执行输出", t.popup_bg);
        if inner.height > 0 {
            draw_output(f, t, Some(job), app.page_state().scroll, inner, "");
        }
    } else {
        let w = detail_area.width.saturating_sub(4).max(1) as usize;
        let detail = cjk_wrap(ai_detail(app, &rows), w);
        draw_side_detail(f, app, detail_area, "说明", detail);
    }
}

/// 带标题的框，内容放不下时按 scroll 滚动，并在下边框提示「PgDn 查看更多」。
fn draw_scroll_box(f: &mut Frame, app: &App, area: Rect, title: &str, lines: Vec<Line<'static>>, scroll: usize) {
    let t = &app.theme;
    let block = titled(t, title);
    let inner = block.inner(area).inner(Margin::new(1, 0));
    f.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let h = inner.height as usize;
    let scroll = scroll.min(lines.len().saturating_sub(h));
    let more = lines.len() > h + scroll;
    f.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), inner);
    if more {
        let hint = format!(" {} ", tr("PgDn 查看更多"));
        let hw = display_width(&hint) as u16;
        if area.width > hw + 4 {
            f.buffer_mut().set_string(
                area.x + area.width - hw - 2,
                area.y + area.height - 1,
                hint,
                Style::default().fg(t.yellow),
            );
        }
    }
}

/// 环境检测框的内容：每项一行（图标、项目、当前情况）。
fn ai_env_lines(app: &App, w: usize) -> Vec<Line<'static>> {
    let t = &app.theme;
    let mut lines = Vec::new();
    let lw = app
        .env_checks
        .iter()
        .map(|c| display_width(tr(c.label)))
        .max()
        .unwrap_or(4);
    for c in &app.env_checks {
        let (icon, color) = match c.ok {
            Some(true) => ("✔", t.green),
            Some(false) => ("!", t.yellow),
            None => ("ℹ", t.blue),
        };
        let value = tr_str(&c.value);
        let room = w.saturating_sub(lw + 4);
        let value = if display_width(&value) > room {
            ops::truncate_display(&value, room)
        } else {
            value
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{icon} "), Style::default().fg(color)),
            Span::styled(format!("{}  ", pad(tr(c.label), lw)), dim(t)),
            Span::styled(
                value,
                Style::default().fg(if c.ok == Some(false) { t.yellow } else { t.fg }),
            ),
        ]));
    }
    lines
}

/// 检测前与检测中：居中的说明卡片与「开始检测」按钮 / 进度。
fn draw_ai_intro(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    let w = body.width.min(76);
    let area = Rect::new(body.x + (body.width - w) / 2, body.y, w, body.height);
    let iw = w.saturating_sub(4).max(1) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let scanning = app.ai_scanning();
    if scanning {
        let done = |ok: bool| -> Span<'static> {
            if ok {
                Span::styled(format!("✔ {}", tr("完成")), Style::default().fg(t.green))
            } else {
                Span::styled(format!("● {}", tr("检测中…")), Style::default().fg(t.yellow))
            }
        };
        let svc_done = app.ai_checks.lock().is_ok_and(|s| !s.running);
        let steps = [
            ("环境", true),
            ("AI 工具", true),
            ("出口 IP", !app.public_pending()),
            ("AI 服务（约 10 秒）", svc_done),
        ];
        let lw = steps.iter().map(|(l, _)| display_width(tr(l))).max().unwrap_or(4);
        lines.push(heading(t, tr("正在检测，完成后统一显示结果…")));
        lines.push(Line::from(""));
        for (label, ok) in steps {
            lines.push(Line::from(vec![
                Span::styled(format!("  {}  ", pad(tr(label), lw)), Style::default().fg(t.fg)),
                done(ok),
            ]));
        }
    } else {
        lines.push(heading(
            t,
            tr("一次检测以下三类，完成后统一给出结果，再勾选要处理的项目："),
        ));
        lines.push(Line::from(""));
        for (k, v) in [
            ("环境", "时区、时钟、语言、DNS、IPv6、遥测、广播、Ping"),
            (
                "AI 服务",
                "ChatGPT、Claude、Gemini、Grok 的网页、App、API 与识别地区（IPv4 / IPv6）",
            ),
            ("AI 工具", "Claude Code、Codex CLI、Gemini CLI 等是否安装及版本"),
        ] {
            lines.push(Line::from(vec![
                Span::styled(format!("· {}  ", tr(k)), Style::default().fg(t.accent).bold()),
                Span::styled(tr(v).to_string(), Style::default().fg(t.fg)),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr("检测只读取系统状态，不做修改；服务检测只发送不带密钥的请求，约 10 秒"),
            dim(t),
        )));
    }
    let lines = cjk_wrap(lines, iw);
    let button = !scanning;
    let need = lines.len() as u16 + 2 + if button { 2 } else { 0 };
    let h = need.min(area.height);
    let card = Rect::new(area.x, area.y + area.height.saturating_sub(h) / 2, area.width, h);
    let block = titled(t, "AI 检测");
    let inner = block.inner(card).inner(Margin::new(1, 0));
    f.render_widget(block, card);
    f.render_widget(Paragraph::new(lines), inner);
    if button && inner.height >= 2 {
        let label = format!("▸ {}", tr("开始检测（Enter）"));
        let bw = (display_width(&label) as u16 + 6).min(inner.width);
        let r = Rect::new(inner.x + (inner.width - bw) / 2, inner.y + inner.height - 1, bw, 1);
        draw_button(f, app, r, &label, true, 't');
    }
}

/// 环境设置的勾选列表（与一键优化相同）；底部是执行按钮。光标在 AI 工具列表时不显示选中。
fn draw_ai_list(f: &mut Frame, app: &App, area: Rect, rows: &[super::app::AiRow]) {
    let t = &app.theme;
    let n_marked = rows.iter().filter(|r| app.ai_marked(r)).count();
    let block = titled(t, &format!("{} {}/{}", tr("设置 · 已选"), n_marked, rows.len()));
    let inner = block.inner(area);
    f.render_widget(block, area);
    app.register(area, Hit::List(ListKind::Console));
    if inner.height < 2 || inner.width < 10 {
        return;
    }
    let mut inner = inner;
    let bw = inner.width.saturating_sub(2).max(1);
    if inner.height >= 4 {
        let label = if n_marked == 0 {
            tr("请先勾选要处理的项目（Space）").to_string()
        } else {
            let full = pick(
                format!("▶  开始处理 · 已选 {n_marked} 项   ⏎"),
                format!("▶  Apply {n_marked} selected   ⏎"),
            );
            if display_width(&full) as u16 + 2 <= bw {
                full
            } else {
                pick(format!("▶ 处理 {n_marked} 项 ⏎"), format!("▶ Apply {n_marked} ⏎"))
            }
        };
        // 按钮紧跟在列表下方（空一行）；放不下时贴在框底，矮屏时省掉空行
        let gap = if inner.height >= 10 { 2 } else { 1 };
        let at = (rows.len() as u16 + gap).min(inner.height - 1);
        let r = Rect::new(inner.x + 1, inner.y + at, bw, 1);
        draw_button(f, app, r, &label, n_marked > 0, '\r');
        inner.height = inner.height.min(at + 1).saturating_sub(gap);
    }
    let lines: Vec<(Option<usize>, &str)> = (0..rows.len()).map(|i| (Some(i), "")).collect();
    let cursor = app.page_state().cursor;
    let at = lines.iter().position(|l| l.0 == Some(cursor)).unwrap_or(0);
    let visible = inner.height as usize;
    let offset = (at + 1).saturating_sub(visible);
    let focused = app.focus == Focus::Content;
    let w = inner.width as usize;
    // 状态列与 AI 工具的状态列对齐
    let col = ai_status_col(rows);
    let buf = f.buffer_mut();
    for (k, (idx, title)) in lines.iter().enumerate().skip(offset).take(visible) {
        let y = inner.y + (k - offset) as u16;
        let row_rect = Rect::new(inner.x, y, inner.width, 1);
        let Some(i) = idx else {
            buf.set_stringn(
                inner.x + 1,
                y,
                tr(title),
                w.saturating_sub(1),
                Style::default().fg(t.title).bold(),
            );
            continue;
        };
        let r = &rows[*i];
        let marked = app.ai_marked(r);
        let selected = *i == cursor;
        let base = if selected && focused {
            buf.set_style(row_rect, Style::default().bg(t.accent));
            Style::default().bg(t.accent).fg(t.bg)
        } else if selected {
            buf.set_style(row_rect, Style::default().bg(t.selection));
            buf.set_string(inner.x, y, "▌", Style::default().fg(t.accent));
            Style::default().fg(t.accent)
        } else {
            Style::default().fg(t.fg)
        };
        let plain = selected && focused;
        let (icon, icolor) = if marked { ("☑", t.accent) } else { ("☐", t.off) };
        buf.set_string(inner.x + 1, y, icon, if plain { base } else { base.fg(icolor) });
        let name_style = match r.level {
            Some(false) if !plain => base.fg(t.yellow).bold(),
            _ => base.bold(),
        };
        let name = r.name.as_str();
        let x = inner.x + 3;
        let room = w.saturating_sub(3);
        buf.set_stringn(x, y, name, room, name_style);
        // 状态：✔ 已处理（绿）/ ! 需要处理（黄）/ · 可选（灰）
        if w > col as usize + 2 {
            let (icon, color) = match r.level {
                Some(true) => ("✔", t.green),
                Some(false) => ("!", t.yellow),
                None => ("·", t.off),
            };
            let note = format!("{icon} {}", r.note);
            let style = if plain { base } else { base.fg(color) };
            buf.set_stringn(inner.x + col, y, &note, w - col as usize, style);
        }
        app.register(row_rect, Hit::Row(ListKind::Console, *i));
    }
    if lines.len() > visible && cursor < rows.len() {
        let more = format!(" {}/{} ", cursor + 1, rows.len());
        let mw = more.len() as u16;
        buf.set_string(
            area.x + area.width.saturating_sub(mw + 1),
            area.y + area.height - 1,
            more,
            dim(t),
        );
    }
}

/// 设置与 AI 工具两个列表中状态列的起点（相对框内左边），两列垂直对齐。
fn ai_status_col(rows: &[super::app::AiRow]) -> u16 {
    let names = rows.iter().map(|r| display_width(&r.name));
    let tools = ops::ai::AI_TOOLS.iter().map(|x| display_width(x.name));
    names.chain(tools).max().unwrap_or(8) as u16 + 5
}

/// AI 工具列表：选取后 Enter / i 安装、u 更新、d 卸载。光标位置接在环境设置之后（offset）。
fn draw_ai_tools(f: &mut Frame, app: &App, area: Rect, rows: &[super::app::AiRow]) {
    let offset = rows.len();
    let col = ai_status_col(rows);
    let t = &app.theme;
    let tools = ops::ai::AI_TOOLS;
    let installed: Vec<Option<ops::ai::Installed>> = tools.iter().map(|x| ops::ai::installed(&app.ctx, x)).collect();
    let n_inst = installed.iter().filter(|i| i.is_some()).count();
    let block = titled(
        t,
        &format!("{} · {} {}/{}", tr("AI 工具"), tr("已安装"), n_inst, tools.len()),
    );
    let inner = block.inner(area);
    f.render_widget(block, area);
    app.register(area, Hit::List(ListKind::Console));
    if inner.height == 0 || inner.width < 10 {
        return;
    }
    let cursor = app.page_state().cursor;
    let sel = cursor.checked_sub(offset).filter(|i| *i < tools.len());
    let visible = inner.height as usize;
    let first = sel.map_or(0, |i| (i + 1).saturating_sub(visible));
    let focused = app.focus == Focus::Content;
    let nw = tools.iter().map(|x| display_width(x.name)).max().unwrap_or(8);
    let w = inner.width as usize;
    let buf = f.buffer_mut();
    for (i, (tool, inst)) in tools.iter().zip(&installed).enumerate().skip(first).take(visible) {
        let y = inner.y + (i - first) as u16;
        let row = Rect::new(inner.x, y, inner.width, 1);
        let selected = sel == Some(i);
        let base = if selected && focused {
            buf.set_style(row, Style::default().bg(t.accent));
            Style::default().bg(t.accent).fg(t.bg)
        } else if selected {
            buf.set_style(row, Style::default().bg(t.selection));
            buf.set_string(inner.x, y, "▌", Style::default().fg(t.accent));
            Style::default().fg(t.accent)
        } else {
            Style::default().fg(t.fg)
        };
        let plain = selected && focused;
        // 安装情况只写在状态列（与设置的状态列对齐），左边不再重复图标
        let (color, state) = match inst {
            Some(v) => (t.green, format!("✔ {}{}", v.version(), tr(v.how()))),
            None => (t.red, format!("✘ {}", tr("未安装"))),
        };
        buf.set_stringn(inner.x + 3, y, pad(tool.name, nw), w.saturating_sub(3), base.bold());
        if w > col as usize + 2 {
            buf.set_stringn(
                inner.x + col,
                y,
                &state,
                w - col as usize,
                if plain { base } else { base.fg(color) },
            );
        }
        app.register(row, Hit::Row(ListKind::Console, offset + i));
    }
    // 放不下全部工具时在下边框标出位置
    if tools.len() > visible {
        let more = match sel {
            Some(i) => format!(" {}/{} ", i + 1, tools.len()),
            None => format!(" {}-{}/{} ", first + 1, first + visible, tools.len()),
        };
        let mw = more.len() as u16;
        buf.set_string(
            area.x + area.width.saturating_sub(mw + 1),
            area.y + area.height - 1,
            more,
            dim(t),
        );
    }
}

/// 说明：光标在环境设置上时为功能说明与对应的检测结果，在 AI 工具上时为工具信息与可用按键。
fn ai_detail(app: &App, rows: &[super::app::AiRow]) -> Vec<Line<'static>> {
    let t = &app.theme;
    let cursor = app.page_state().cursor;
    if let Some(tool) = cursor.checked_sub(rows.len()).and_then(|i| ops::ai::AI_TOOLS.get(i)) {
        let inst = ops::ai::installed(&app.ctx, tool);
        // 可用按键放在前面，说明框矮时也能看到
        let keys = if inst.is_some() {
            tr("Enter / u 更新，d 卸载（保留登录信息与配置）")
        } else {
            tr("Enter / i 安装（Node.js 不足 22 时自动安装 24 LTS）")
        };
        let mut lines = vec![
            heading(t, tool.name),
            Line::from(Span::styled(tr(tool.desc).to_string(), Style::default().fg(t.fg))),
            Line::from(Span::styled(keys, Style::default().fg(t.accent))),
            Line::from(""),
        ];
        lines.extend(kv(
            t,
            "状态",
            inst.as_ref().map_or(format!("✘ {}", tr("未安装")), |i| {
                format!("✔ {} {}{}", tr("已安装"), i.version(), tr(i.how()))
            }),
        ));
        lines.extend(kv(t, "命令", tool.bin.to_string()));
        lines.extend(kv(t, "npm 包", tool.pkg.to_string()));
        lines.extend(kv(t, "配置目录", tool.config.to_string()));
        return lines;
    }
    let Some(row) = rows.get(cursor) else { return Vec::new() };
    let key = row.id.split(':').next().unwrap_or("");
    let mut lines = vec![heading(t, row.name.clone())];
    let item = match key {
        "locale" => "ai.locale",
        "ipv6" => "ai.ipv6",
        "dns" => "ai.dns",
        "quiet" => "ai.quiet",
        _ => "ai.ping",
    };
    if let Some(item) = ops::find(item) {
        lines.push(Line::from(Span::styled(
            item.desc().to_string(),
            Style::default().fg(t.fg),
        )));
    }
    // 这一项对应的检测结果与建议
    let checks: Vec<&ops::privacy::EnvCheck> = app.env_checks.iter().filter(|c| c.fix == item).collect();
    if !checks.is_empty() {
        lines.push(Line::from(""));
    }
    for c in checks {
        let (icon, color) = match c.ok {
            Some(true) => ("✔", t.green),
            Some(false) => ("!", t.yellow),
            None => ("ℹ", t.blue),
        };
        let mut spans = vec![
            Span::styled(format!("{icon} {}  ", tr(c.label)), Style::default().fg(color)),
            Span::styled(tr_str(&c.value), Style::default().fg(t.fg)),
        ];
        if !c.hint.is_empty() && c.ok != Some(true) {
            spans.push(Span::styled(format!("  · {}", tr(c.hint)), dim(t)));
        }
        lines.push(Line::from(spans));
    }
    if key == "ipv6" && row.level == Some(false) {
        lines.push(Line::from(Span::styled(
            row.note.clone(),
            Style::default().fg(t.yellow),
        )));
    }
    lines
}

/// 窄屏的检测结果：环境与 AI 出口两部分，内容多时 PgUp / PgDn 滚动。
fn draw_ai_results(f: &mut Frame, app: &App, area: Rect, scroll: usize) {
    let t = &app.theme;
    let block = titled(t, "检测结果");
    let inner = block.inner(area).inner(Margin::new(1, 0));
    f.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let w = inner.width.max(1) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let bad = app.env_checks.iter().filter(|c| c.ok == Some(false)).count();
    let env_title = if bad > 0 {
        pick(format!("环境 · {bad} 项待处理"), format!("Environment · {bad} to fix"))
    } else {
        format!("{} · {}", tr("环境"), tr("全部正常"))
    };
    lines.push(heading(t, env_title));
    let lw = app
        .env_checks
        .iter()
        .map(|c| display_width(tr(c.label)))
        .max()
        .unwrap_or(4);
    for c in &app.env_checks {
        let (icon, color) = match c.ok {
            Some(true) => ("✔", t.green),
            Some(false) => ("!", t.yellow),
            None => ("ℹ", t.blue),
        };
        let mut spans = vec![
            Span::styled(format!("{icon} "), Style::default().fg(color)),
            Span::styled(format!("{}  ", pad(tr(c.label), lw)), dim(t)),
            Span::styled(tr_str(&c.value), Style::default().fg(t.fg)),
        ];
        if !c.hint.is_empty() && c.ok != Some(true) {
            let hc = if c.ok == Some(false) { t.yellow } else { t.off };
            spans.push(Span::styled(format!("  · {}", tr(c.hint)), Style::default().fg(hc)));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    lines.push(heading(t, tr("AI 服务 · ChatGPT / Claude / Gemini / Grok")));
    lines.extend(ai_service_lines(app, w));
    let lines = cjk_wrap(lines, w);
    let total = lines.len();
    let h = inner.height as usize;
    let scroll = scroll.min(total.saturating_sub(h));
    let more = total > h + scroll;
    f.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), inner);
    if more {
        let hint = format!(" {} ", tr("PgDn 查看更多"));
        let hw = display_width(&hint) as u16;
        if area.width > hw + 4 {
            f.buffer_mut().set_string(
                area.x + area.width - hw - 2,
                area.y + area.height - 1,
                hint,
                Style::default().fg(t.yellow),
            );
        }
    }
}

/// 服务检测结果：每个出口一张表（服务、识别地区、网页、App、API），需要留意的项写出完整说明。
fn ai_service_lines(app: &App, w: usize) -> Vec<Line<'static>> {
    let t = &app.theme;
    let st = app.ai_checks.lock().expect("lock");
    let mut lines = Vec::new();
    let head = if st.running {
        Line::from(Span::styled(
            tr("● 正在检测…（约 10 秒）"),
            Style::default().fg(t.yellow),
        ))
    } else if let Some(at) = st.at {
        let secs = at.elapsed().map(|d| d.as_secs()).unwrap_or(0);
        let ago = if secs < 60 {
            crate::i18n::pick(format!("{secs} 秒前"), format!("{secs}s ago"))
        } else {
            crate::i18n::pick(format!("{} 分钟前", secs / 60), format!("{} min ago", secs / 60))
        };
        Line::from(vec![
            Span::styled(format!("{}{ago}", tr("上次检测：")), dim(t)),
            Span::styled(format!("  · {}", tr("按 t 重新检测")), Style::default().fg(t.off)),
        ])
    } else {
        Line::from(Span::styled(
            tr("尚未检测。按 t 或点击下方按钮开始（只发送不带密钥的请求，约 10 秒）"),
            dim(t),
        ))
    };
    lines.push(head);
    // 宽度不够时收窄各列
    let (nw, lw, cw, aw) = if w >= 76 { (10, 10, 18, 16) } else { (8, 7, 12, 10) };
    for (ip, egress, services) in &st.results {
        lines.push(Line::from(""));
        let title = match egress {
            Some(e) => format!("IPv{ip} {} {e}", tr("出口")),
            None => format!("IPv{ip} {}", tr("无法连接外网")),
        };
        lines.push(Line::from(Span::styled(title, Style::default().fg(t.title).bold())));
        if egress.is_none() {
            continue;
        }
        lines.push(Line::from(Span::styled(
            format!(
                "{}{}{}{}API",
                pad(tr("服务"), nw),
                pad(tr("地区"), lw),
                pad(tr("网页"), cw),
                pad("App", cw)
            ),
            Style::default().fg(t.off),
        )));
        for s in services {
            let mut spans = vec![
                Span::styled(pad(s.name, nw), Style::default().fg(t.fg).bold()),
                Span::styled(pad(s.loc.as_deref().unwrap_or("-"), lw), Style::default().fg(t.accent)),
            ];
            for what in ["网页", "App", "API"] {
                let cell = s.rows.iter().find(|r| r.0 == what).map(|r| &r.1);
                let (text, color) = match cell {
                    Some((v, msg)) => {
                        let (icon, color) = match v {
                            Verdict::Ok => ("✔", t.green),
                            Verdict::Warn => ("!", t.yellow),
                            Verdict::Bad => ("✘", t.red),
                        };
                        let short: String = msg.split(['（', '，']).next().unwrap_or(msg).to_string();
                        (format!("{icon} {short}"), color)
                    }
                    None => ("—".into(), t.off),
                };
                let width = if what == "API" { aw } else { cw };
                spans.push(Span::styled(pad(&text, width), Style::default().fg(color)));
            }
            lines.push(Line::from(spans));
        }
        for s in services {
            for (what, (v, msg)) in &s.rows {
                if *v != Verdict::Ok {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{} {} {what}：{msg}",
                            if *v == Verdict::Bad { "✘" } else { "!" },
                            s.name
                        ),
                        Style::default().fg(if *v == Verdict::Bad { t.red } else { t.yellow }),
                    )));
                }
            }
        }
    }
    drop(st);
    cjk_wrap(lines, w.max(1))
}

// ─── 终端美化 ───────────────────────────────────────────────────

fn draw_styles(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    let cursor = app.page_state().cursor;
    let styles = ops::tools::STARSHIP_STYLES;
    let home = app.ctx.user.home.trim_end_matches('/');
    let cfg = format!("{home}/.config/starship.toml");
    let cfg_text = app.ctx.read_priv(&cfg).unwrap_or_default();
    // 当前使用的风格：yuju 应用时在 starship.toml 末尾写的标记
    let current = cfg_text
        .lines()
        .find_map(|l| l.strip_prefix(ops::tools::STYLE_MARK))
        .map(str::trim)
        .map(str::to_string);
    let rows: Vec<Row> = styles
        .iter()
        .map(|(id, label)| {
            let nerd = ops::tools::starship_preset(id).is_some_and(|p| p.1);
            let mut text = tr(label).to_string();
            if current.as_deref() == Some(*id) {
                text.push_str(&format!("  ✔ {}", tr("当前")));
            }
            ("❖", if nerd { t.blue } else { t.green }, vec![text])
        })
        .collect();
    let (list_area, info_area, lower) = preview_tab_layout(body, rows.len() as u16);
    let lb = titled(t, "提示符风格");
    let li = lb.inner(list_area);
    f.render_widget(lb, list_area);
    table(f, app, li, &["风格"], &[(10, 46)], &rows, cursor, "");
    let shell = app
        .statuses
        .get("tools.zsh")
        .cloned()
        .flatten()
        .unwrap_or_else(|| "-".into());
    let cfg_state = match &current {
        Some(id) => styles
            .iter()
            .find(|s| s.0 == id)
            .map(|s| tr(s.1).to_string())
            .unwrap_or_else(|| id.clone()),
        None if !cfg_text.is_empty() => format!("{cfg}（{}）", tr("已有配置")),
        None => tr("未应用").into(),
    };
    let lines = styles.get(cursor).and_then(|(id, _)| ops::preview("tools.zsh", id));
    let nerd = lines.as_ref().is_some_and(|l| {
        l.iter()
            .flatten()
            .any(|s| s.text.chars().any(|c| ('\u{e000}'..='\u{f8ff}').contains(&c)))
    });
    let label_w = 12;
    let kv_line = |k: &str, v: String, c: Color| {
        Line::from(vec![
            Span::styled(
                format!(" {}", pad(tr_str(k).as_str(), label_w)),
                Style::default().fg(t.dim),
            ),
            Span::styled(v, Style::default().fg(c).bold()),
        ])
    };
    let width = titled(t, "当前状态").inner(info_area).width.max(1) as usize;
    let mut info = cjk_wrap(
        vec![
            kv_line("当前 shell", shell, t.accent),
            kv_line("当前风格", cfg_state, t.fg),
        ],
        width,
    );
    // 字体：需要 Nerd Font 的风格给出可点击的说明入口（预览本身就是图标测试）
    let font_at = info.len();
    let font = if nerd {
        vec![Line::from(vec![
            Span::styled(format!(" {}", pad(tr("字体"), label_w)), Style::default().fg(t.dim)),
            Span::styled(tr("需要 Nerd Font"), Style::default().fg(t.yellow).bold()),
            Span::styled(format!("（{}）", tr(FONT_HINT)), Style::default().fg(t.yellow)),
        ])]
    } else {
        vec![kv_line("字体", tr("任何字体都能正常显示").into(), t.green)]
    };
    info.extend(cjk_wrap(font, width));
    let font_rows = info.len() - font_at;
    info.extend(cjk_wrap(
        vec![
            Line::from(""),
            Line::from(Span::styled(
                format!(
                    " {}",
                    tr(
                        "按 Enter 应用：安装 zsh、插件与 Starship（已安装的跳过），写入所选预设；已有的 starship.toml 先备份。应用后可直接进入 zsh（z）。"
                    )
                ),
                dim(t),
            )),
        ],
        width,
    ));
    let ib = titled(t, "当前状态");
    let ii = ib.inner(info_area);
    f.render_widget(ib, info_area);
    f.render_widget(Paragraph::new(info), ii);
    // 说明行是否完整显示在当前状态框中；放不下时（如手机竖屏）改写在预览终端的最后一行
    let font_shown = ii.height as usize >= font_at + font_rows;
    if nerd && font_shown {
        for r in 0..font_rows as u16 {
            app.register(Rect::new(ii.x, ii.y + font_at as u16 + r, ii.width, 1), Hit::Key('f'));
        }
    }

    // 模拟终端：正在应用时显示输出；应用完成后，选中刚应用的风格时显示输出，选中其他风格时照常预览
    let preset = styles
        .get(cursor)
        .and_then(|(id, _)| ops::tools::starship_preset(id))
        .map(|p| p.0);
    let applied_here =
        |j: &crate::exec::Job| preset.is_some_and(|p| j.commands.iter().any(|c| c.contains(&format!("preset {p} -o"))));
    if let Some(job) = app.tab_job().filter(|j| j.status.is_running() || applied_here(j)) {
        let inner = draw_terminal_frame(f, app, lower, "执行输出", t.popup_bg);
        if inner.height > 0 {
            draw_output(f, t, Some(job), app.page_state().scroll, inner, "");
        }
        return;
    }
    // 终端背景随主题；浅色主题下把预设中过亮的文字颜色压暗，保证看得清
    let term_bg = t.popup_bg;
    let inner = draw_terminal_frame(f, app, lower, "提示符预览", term_bg);
    let Some(lines) = lines else { return };
    let to_line = |segs: &Vec<ops::Seg>, tail: Option<(&str, Color)>| seg_line(t, term_bg, segs, tail);
    // 一段示例会话：提示符 → ls → 输出 → 提示符与光标
    let last = lines.len().saturating_sub(1);
    let mut session: Vec<Line> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        session.push(to_line(l, (i == last).then_some(("ls", t.fg))));
    }
    session.push(Line::from(Span::styled(
        "Cargo.toml  README.md  src  target",
        Style::default().fg(t.blue).bg(term_bg),
    )));
    for (i, l) in lines.iter().enumerate() {
        session.push(to_line(l, (i == last).then_some(("█", t.accent))));
    }
    for (i, l) in session.iter().enumerate().take(inner.height as usize) {
        f.buffer_mut().set_line(inner.x, inner.y + i as u16, l, inner.width);
    }
    if nerd && !font_shown && inner.height as usize > session.len() {
        let y = inner.y + inner.height - 1;
        let hint = Line::from(Span::styled(
            format!("（{}）", tr(FONT_HINT)),
            Style::default().fg(t.yellow).bg(term_bg),
        ));
        f.buffer_mut().set_line(inner.x, y, &hint, inner.width);
        app.register(Rect::new(inner.x, y, inner.width, 1), Hit::Key('f'));
    }
}

/// 登录信息：左边选项（最后一项为自定义文字）、右边当前状态，下方模拟终端中预览 SSH 登录时的效果。
fn draw_login(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    let cursor = app.page_state().cursor;
    let styles = ops::beautify::STYLES;
    let current = ops::beautify::style_of(&app.ctx);
    let custom_text = ops::beautify::custom_text(&app.ctx);
    let is_current = |i: usize| match (styles.get(i), current) {
        (Some(("default", _)), None) => true,
        (Some((id, _)), Some(c)) => *id == c,
        (None, Some(c)) => c == "custom",
        _ => false,
    };
    // 列表用简短的名称，具体内容看下方预览
    let short = |id: &str| match id {
        "yuju" => tr("YujuToolBox 风格"),
        "simple" => tr("简洁"),
        _ => tr("恢复系统默认"),
    };
    let labels = styles
        .iter()
        .map(|(id, _)| short(id).to_string())
        .chain([tr("自定义文字").to_string()]);
    let rows: Vec<Row> = labels
        .enumerate()
        .map(|(i, mut text)| {
            if is_current(i) {
                text.push_str(&format!("  ✔ {}", tr("当前")));
            }
            let icon = if i == styles.len() { "✎" } else { "❖" };
            (icon, t.accent, vec![text])
        })
        .collect();
    let (list_area, info_area, lower) = preview_tab_layout(body, rows.len() as u16);
    let lb = titled(t, "登录信息");
    let li = lb.inner(list_area);
    f.render_widget(lb, list_area);
    table(f, app, li, &["样式"], &[(10, 46)], &rows, cursor, "");

    let label_w = 12;
    let kv_line = |k: &str, v: String, c: Color| {
        Line::from(vec![
            Span::styled(
                format!(" {}", pad(tr_str(k).as_str(), label_w)),
                Style::default().fg(t.dim),
            ),
            Span::styled(v, Style::default().fg(c).bold()),
        ])
    };
    let state = match current {
        Some("yuju") => tr("YujuToolBox 风格"),
        Some("simple") => tr("简洁"),
        Some("custom") => tr("自定义文字"),
        Some(_) => tr("yuju 欢迎信息"),
        None => tr("系统默认"),
    };
    let hint = if cursor == styles.len() {
        tr("按 Enter 输入文字，可插入主机名、IP、内存等信息（输入框中有说明）。")
    } else {
        tr("按 Enter 应用。选用 yuju 的欢迎信息时隐藏系统自带的冗长信息，恢复默认时还原。")
    };
    let info = vec![
        kv_line("当前", state.to_string(), t.accent),
        kv_line("显示时机", tr("SSH 登录时（bash 与 zsh）").to_string(), t.fg),
        Line::from(""),
        Line::from(Span::styled(format!(" {hint}"), dim(t))),
    ];
    let ib = titled(t, "当前状态");
    let ii = ib.inner(info_area);
    f.render_widget(ib, info_area);
    f.render_widget(Paragraph::new(cjk_wrap(info, ii.width.max(1) as usize)), ii);

    // 模拟终端：正在应用时显示输出；应用完成后选中刚应用的那一行时显示输出，选中其他行时照常预览
    if let Some(job) = app
        .tab_job()
        .filter(|j| j.status.is_running() || app.login_applied == Some(cursor))
    {
        let inner = draw_terminal_frame(f, app, lower, "执行输出", t.popup_bg);
        if inner.height > 0 {
            draw_output(f, t, Some(job), app.page_state().scroll, inner, "");
        }
        return;
    }
    let term_bg = t.popup_bg;
    let inner = draw_terminal_frame(f, app, lower, "登录预览", term_bg);
    if inner.height == 0 {
        return;
    }
    let mut session = vec![Line::from(vec![
        Span::styled("$ ", Style::default().fg(t.green).bg(term_bg)),
        Span::styled("ssh root@web-01", Style::default().fg(t.fg).bg(term_bg)),
    ])];
    match styles.get(cursor) {
        Some((id, _)) => {
            for l in ops::preview("beauty.motd", id).unwrap_or_default() {
                session.push(seg_line(t, term_bg, &l, None));
            }
        }
        None => {
            let text = custom_text.unwrap_or_else(|| ops::beautify::CUSTOM_EXAMPLE.into());
            session.push(Line::from(""));
            for l in ops::beautify::custom_preview(&text) {
                session.push(Line::from(Span::styled(
                    format!(" {l}"),
                    Style::default().fg(t.accent).bg(term_bg).bold(),
                )));
            }
            session.push(Line::from(""));
        }
    }
    session.push(Line::from(vec![
        Span::styled("root@web-01:~# ", Style::default().fg(t.green).bg(term_bg)),
        Span::styled("█", Style::default().fg(t.accent).bg(term_bg)),
    ]));
    for (i, l) in session.iter().enumerate().take(inner.height as usize) {
        f.buffer_mut().set_line(inner.x, inner.y + i as u16, l, inner.width);
    }
}

/// 「列表 + 当前状态 + 模拟终端预览」类标签页的布局：返回 (列表, 当前状态, 终端)。
fn preview_tab_layout(body: Rect, n: u16) -> (Rect, Rect, Rect) {
    // 上半部分：左边风格列表、右边当前状态；下半部分：模拟终端中的提示符预览（执行后为输出）
    // 屏幕较矮时尽量左右并排，避免当前状态被挤掉
    let stacked = body.width < 64 || (body.width < 80 && body.height >= 16);
    let top_h = if stacked {
        (n + 3 + 6).min(body.height / 2)
    } else {
        (n + 3).max(8).min(body.height / 2)
    };
    // 很矮时（如手机弹出输入法）优先保证风格列表：表头 + 至少 3 项，预览放不下边框时不画
    let mut top_h = top_h.max((n + 3).min(6)).min(body.height);
    if body.height.saturating_sub(top_h) < 3 {
        top_h = body.height;
    }
    let [top, lower] = Layout::vertical([Constraint::Length(top_h), Constraint::Min(0)]).areas(body);
    let (list_area, info_area) = if stacked {
        let [l, r] = Layout::vertical([Constraint::Length((n + 3).min(top.height)), Constraint::Min(0)]).areas(top);
        (l, r)
    } else {
        let [l, r] = Layout::horizontal([Constraint::Length(50.min(top.width / 2)), Constraint::Min(0)]).areas(top);
        (l, r)
    };
    (list_area, info_area, lower)
}

/// 预览片段转成一行：有底色的色块保持原色，直接写在终端背景上的文字按主题调整
/// （浅色主题下把过亮的颜色压暗）；`tail` 为追加在末尾的文字。
fn seg_line(t: &Theme, term_bg: Color, segs: &[ops::Seg], tail: Option<(&str, Color)>) -> Line<'static> {
    let light = t.mode == super::theme::Mode::Light;
    let rgb = |c: u32| Color::Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8);
    let readable = |c: u32| {
        let (r, g, b) = ((c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff);
        let lum = (r * 299 + g * 587 + b * 114) / 1000;
        if light && lum > 150 {
            let k = |x: u32| (x * 55 / 100) as u8;
            Color::Rgb(k(r), k(g), k(b))
        } else {
            rgb(c)
        }
    };
    {
        let mut spans: Vec<Span> = segs
            .iter()
            .map(|s| {
                // 有底色的色块保持原色；直接写在终端背景上的文字按主题调整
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
            })
            .collect();
        if let Some((text, c)) = tail {
            let gap = if segs.last().is_some_and(|s| s.text.ends_with(' ')) {
                ""
            } else {
                " "
            };
            spans.push(Span::styled(format!("{gap}{text}"), Style::default().fg(c).bg(term_bg)));
        }
        Line::from(spans)
    }
}

/// 需要 Nerd Font 的风格的字体说明入口（点击或按 f 打开字体帮助）。
const FONT_HINT: &str = "预览中有方框？点击此处或按 f 查看说明";

// ─── 工具箱 ─────────────────────────────────────────────────────

fn draw_toolbox(f: &mut Frame, app: &App, body: Rect) {
    let t = &app.theme;
    let cursor = app.page_state().cursor;
    let latest = app.latest.lock().expect("lock");
    let current = ops::selfmgmt::VERSION;
    let (latest_text, latest_color, newer) = match (&latest.result, latest.running) {
        (_, true) => (tr("正在查询…").to_string(), t.yellow, false),
        (Some(Ok(tag)), _) if ops::selfmgmt::is_newer(tag, current) => (
            format!("{tag}（{}）", tr("有新版本，选中「更新到最新版」后按 Enter")),
            t.yellow,
            true,
        ),
        (Some(Ok(tag)), _) => (format!("{tag}（{}）", tr("已是最新")), t.green, false),
        (Some(Err(e)), _) => (format!("{}{e}", tr("查询失败：")), t.red, false),
        (None, _) => (tr("选择「检测更新」查询").to_string(), t.off, false),
    };
    drop(latest);
    let exe = ops::self_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "-".into());
    let shortcut = if app.ctx.path(ops::selfmgmt::SHORTCUT).exists() {
        format!("✔ {}{}", tr("已安装："), ops::selfmgmt::SHORTCUT)
    } else {
        format!("✘ {}", tr("未安装（安装后在任意目录输入 yuju 即可打开）"))
    };
    let rows = [
        ("当前版本", format!("v{current}"), Style::default().fg(t.accent).bold()),
        ("最新版本", latest_text, Style::default().fg(latest_color)),
        ("程序位置", exe, Style::default().fg(t.fg)),
        ("快捷命令", shortcut, Style::default().fg(t.fg)),
        (
            "界面语言",
            crate::i18n::lang().label().to_string(),
            Style::default().fg(t.fg),
        ),
    ];
    // 与功能列表相同的布局：左边操作列表，右边工具箱信息与选中操作的说明，下方模拟终端
    let (_, _, detail_w) = side_widths(body);
    let inner_w = detail_w.saturating_sub(4).max(8) as usize;
    // 标签列按最长的译文对齐；路径等较长的内容按宽度折行（续行与内容对齐），不截断
    let label_w = rows.iter().map(|r| display_width(tr(r.0))).max().unwrap_or(8);
    let head_w = label_w + 2;
    let value_w = inner_w.saturating_sub(head_w).max(8);
    let mut info = Vec::new();
    if let Some((id, label)) = TOOLBOX_ACTIONS.get(cursor) {
        info.push(Line::from(Span::styled(
            tr(label).to_string(),
            Style::default().fg(t.accent).bold(),
        )));
        info.extend(cjk_wrap(
            vec![Line::from(Span::styled(
                tr(action_desc(id)).to_string(),
                Style::default().fg(t.fg),
            ))],
            inner_w,
        ));
        info.push(Line::from(""));
    }
    for (label, value, style) in rows {
        for (i, part) in wrap_width(&value, value_w).into_iter().enumerate() {
            let head = if i == 0 {
                format!("{}  ", pad(tr(label), label_w))
            } else {
                " ".repeat(head_w)
            };
            info.push(Line::from(vec![Span::styled(head, dim(t)), Span::styled(part, style)]));
        }
    }
    let rows: Vec<Row> = TOOLBOX_ACTIONS
        .iter()
        .map(|(id, label)| {
            let color = if *id == "update" && newer { t.yellow } else { t.accent };
            ("›", color, vec![tr(label).to_string()])
        })
        .collect();
    let (list_area, detail_area, lower) = side_layout(
        body,
        rows.len() as u16 + 1,
        info.len() as u16 + 2,
        app.tab_job().is_some(),
    );
    let lb = titled(t, &format!("{} · {}", tr("操作"), rows.len()));
    let li = lb.inner(list_area);
    f.render_widget(lb, list_area);
    table(f, app, li, &["操作"], &[(10, 40)], &rows, cursor, "");
    draw_side_detail(f, app, detail_area, "工具箱", info);
    // 预览选中操作将执行的命令（界面语言不执行命令）
    let preview = match TOOLBOX_ACTIONS.get(cursor) {
        Some(("language", _)) | None => None,
        Some((action, _)) => ops::find("tools.yuju").map(|item| (item.plan)(&app.ctx, action)),
    };
    draw_tab_terminal(f, app, lower, preview);
}

/// 工具箱各操作的说明。
fn action_desc(id: &str) -> &'static str {
    match id {
        "check" => "查询 GitHub Releases 上的最新版本，与当前版本比较。",
        "update" => {
            "下载最新版并校验 SHA256，通过后替换当前程序（需要 root）；正在运行的界面不受影响，重新打开即为新版。"
        }
        "install" => "把当前程序复制到 /usr/local/bin/yuju（需要 root），之后在任意目录输入 yuju 即可打开。",
        "uninstall" => "删除 /usr/local/bin/yuju，保留配置文件与执行记录。",
        "language" => "切换界面语言（中文 / English），选择会保存下来，下次打开沿用。",
        _ => "",
    }
}
