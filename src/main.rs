use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    // 恢复 SIGPIPE 默认行为：`yuju tools | head` 时安静退出而不是 panic
    // SAFETY: 程序启动时、尚未创建线程前设置信号处理为默认值。
    unsafe {
        let _ = nix::sys::signal::signal(nix::sys::signal::Signal::SIGPIPE, nix::sys::signal::SigHandler::SigDfl);
    }
    let cli = yuju::cli::Cli::parse();
    match yuju::cli::run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("yuju: {e:#}");
            ExitCode::FAILURE
        }
    }
}
