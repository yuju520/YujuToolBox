//! 终端界面：初始化/恢复终端、事件循环与前台命令切换。

pub mod app;
mod console;
mod export;
mod keys;
pub mod theme;
pub mod view;
pub mod welcome;
pub mod widgets;

use std::collections::VecDeque;
use std::io::{self, Write};
use std::time::Duration;

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};

use crate::exec::run_foreground_logged;
use app::App;

/// 启动界面。`theme_setting` 为 auto / dark / light；auto 会在进入原始模式后查询终端背景色。
/// 流量图画法（配置 `chart`）为 auto 时一并查询终端类型，在 Termux 中改用柱图。
pub fn run(mut app: App, theme_setting: &str) -> anyhow::Result<()> {
    let mut terminal = ratatui::try_init()?;
    // 界面语言：界面中选过的语言优先，其次是配置文件（明确写了非默认的语言时）；
    // 都没有时为首次使用，弹出语言选择（默认按服务器位置推荐）
    let saved = crate::i18n::load_saved();
    let configured = crate::i18n::Lang::from_code(&app.config.language).filter(|l| *l != crate::i18n::Lang::Zh);
    crate::i18n::set_lang(saved.or(configured).unwrap_or(crate::i18n::Lang::Zh));
    app.start_welcome(saved.is_none() && configured.is_none(), !welcome::accepted());
    let mode = theme::Mode::from_setting(theme_setting);
    let chart = widgets::ChartStyle::from_setting(&app.config.chart);
    let probe = theme::probe(mode.is_none(), chart.is_none());
    app.chart = chart.unwrap_or(if probe.termux {
        widgets::ChartStyle::Bars
    } else {
        widgets::ChartStyle::Dots
    });
    app.theme = theme::Theme::new(mode.unwrap_or_else(|| probe.mode()));
    app.theme.truecolor = theme::supports_truecolor();
    app.start_public_lookup();
    app.prime();
    execute!(io::stdout(), EnableMouseCapture, EnableBracketedPaste)?;
    let result = event_loop(&mut terminal, &mut app);
    let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste);
    drain_input();
    ratatui::restore();
    discard_input();
    app.jobs.cancel_all();
    if app.exec_shell && result.is_ok() {
        // 相当于 exec zsh：用登录 zsh 替换当前进程，新的提示符立即生效（exec 只在失败时返回）
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new("zsh").arg("-l").exec();
        eprintln!("yuju: 无法进入 zsh：{err}");
    }
    result
}

fn event_loop(terminal: &mut DefaultTerminal, app: &mut App) -> anyhow::Result<()> {
    // 合并转义序列时多读到的事件，下一轮先处理
    let mut pending: VecDeque<Event> = VecDeque::new();
    while !app.should_quit {
        app.tick();
        terminal.draw(|f| view::draw(f, app))?;
        let ev = match pending.pop_front() {
            Some(e) => Some(e),
            None if event::poll(Duration::from_millis(200))? => match event::read()? {
                Event::Key(k) if keys::is_bare_esc(&k) => Some(keys::join_escape(k, &mut pending)?),
                e => Some(e),
            },
            None => None,
        };
        if let Some(ev) = ev {
            match ev {
                Event::Key(key) => app.handle_key(key),
                Event::Mouse(m) => app.handle_mouse(m),
                Event::Paste(text) => app.handle_paste(&text),
                // 每次尺寸变化都清屏并完整重绘：拖动窗口时尺寸可能变过去又变回原值，
                // 或者终端自己重排了屏幕内容，只按差异重绘会留下残缺的画面
                Event::Resize(w, h) => terminal.resize(ratatui::layout::Rect::new(0, 0, w, h))?,
                _ => {}
            }
        }
        if let Some(text) = app.clipboard.take() {
            let tmux = std::env::var_os("TMUX").is_some();
            print!("{}", export::osc52(&text, tmux));
            let _ = io::stdout().flush();
        }
        if let Some(action) = app.take_foreground() {
            suspend()?;
            println!("\x1b[1m▶ {}\x1b[0m", action.title);
            // 生成的私钥这里不打印：回到界面后显示在本页的模拟终端中
            let (status, log) = run_foreground_logged(&action.steps, app.privilege(), app.jobs.dry_run);
            print!(
                "\n\x1b[2m{} · {}\x1b[0m",
                status.label(),
                crate::i18n::tr("按回车返回 yuju…")
            );
            wait_enter();
            resume(terminal)?;
            app.finish_foreground(&action, status, log);
        }
    }
    Ok(())
}

/// 等待用户在终端按回车。
fn wait_enter() {
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn suspend() -> io::Result<()> {
    execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste)?;
    drain_input();
    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen, ratatui::crossterm::cursor::Show)?;
    discard_input();
    Ok(())
}

/// 关闭鼠标上报后，仍在原始模式下读掉晚到的事件。
/// 点击按下就会触发退出，而松开事件（`ESC[<0;85;26m`）经 SSH 往往晚几十毫秒才到；
/// 不读掉的话 shell 会吞掉 `ESC[<`，把 `0;85;26m` 留在命令行上。
/// 连续 120ms 没有新输入即结束，最多等 600ms。
fn drain_input() {
    let start = std::time::Instant::now();
    let quiet = Duration::from_millis(120);
    let limit = Duration::from_millis(600);
    while start.elapsed() < limit {
        match event::poll(quiet) {
            Ok(true) => {
                if event::read().is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
}

/// 丢弃终端输入队列里还没读的字节（离开原始模式后才到的残余序列）。
fn discard_input() {
    let _ = nix::sys::termios::tcflush(io::stdin(), nix::sys::termios::FlushArg::TCIFLUSH);
}

fn resume(terminal: &mut DefaultTerminal) -> io::Result<()> {
    use ratatui::crossterm::terminal::{Clear, ClearType};
    enable_raw_mode()?;
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        EnableMouseCapture,
        EnableBracketedPaste,
        Clear(ClearType::All)
    )?;
    // 不使用 Terminal::clear()：它会先查询光标位置，高延迟 SSH 下可能超时导致退出。
    // 重新创建 Terminal（全屏视口不查询光标），空的前一帧缓冲保证下一帧完整重绘。
    *terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(io::stdout()))?;
    Ok(())
}
