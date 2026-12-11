//! 执行记录的复制与导出：生成带环境信息的纯文本，经 OSC 52 复制到本地剪贴板，或保存为文件。

use crate::exec::{Job, JobStatus};
use crate::system::Snapshot;

/// OSC 52 一次能复制的上限：多数终端支持约 100KB 的序列，超出时只保留末尾。
const CLIP_MAX: usize = 60_000;

/// 一条执行记录的完整文本：环境信息、任务结果与全部输出。
pub fn job_text(job: &Job, snap: Option<&Snapshot>) -> String {
    use crate::i18n::pick;
    let mut s = String::new();
    let version = env!("YUJU_VERSION");
    s.push_str(&pick(
        format!("YujuToolBox {version} 执行记录\n"),
        format!("YujuToolBox {version} job log\n"),
    ));
    if let Some(sn) = snap {
        s.push_str(&pick(
            format!("系统：{} · 内核 {} · {}\n", sn.os, sn.kernel, sn.arch),
            format!("System: {} · kernel {} · {}\n", sn.os, sn.kernel, sn.arch),
        ));
        if let Some(c) = &sn.container {
            s.push_str(&pick(
                format!("环境：{c} 容器\n"),
                format!("Environment: {c} container\n"),
            ));
        }
    }
    s.push_str(&pick(
        format!("任务：#{} {}\n", job.id, job.title),
        format!("Job: #{} {}\n", job.id, crate::i18n::tr_str(&job.title)),
    ));
    let (start, secs) = (
        crate::ops::report::format_local(job.started_at),
        job.elapsed().as_secs_f64(),
    );
    s.push_str(&pick(
        format!("开始：{start}，用时 {secs:.1}s\n"),
        format!("Started: {start}, took {secs:.1}s\n"),
    ));
    let status = match &job.status {
        JobStatus::Succeeded => pick("成功", "succeeded").to_string(),
        JobStatus::Failed(e) => pick(format!("失败（{e}）"), format!("failed ({e})")),
        JobStatus::Cancelled => pick("已取消", "cancelled").into(),
        JobStatus::Running => pick("运行中（导出时尚未结束）", "running (not finished when exported)").into(),
    };
    s.push_str(&pick(format!("结果：{status}\n"), format!("Result: {status}\n")));
    if job.dropped > 0 {
        s.push_str(&pick(
            format!("（输出较长，最早的 {} 行未保留）\n", job.dropped),
            format!("(long output: the earliest {} lines were not kept)\n", job.dropped),
        ));
    }
    s.push_str(&"─".repeat(40));
    s.push('\n');
    for l in &job.lines {
        // 去掉命令输出中保留的颜色序列
        s.push_str(&crate::exec::plain(l));
        s.push('\n');
    }
    s
}

/// 多条记录合并导出。
pub fn all_text(jobs: &[Job], snap: Option<&Snapshot>) -> String {
    jobs.iter().map(|j| job_text(j, snap)).collect::<Vec<_>>().join("\n\n")
}

/// 超出剪贴板上限时保留开头的环境信息与末尾的输出（失败原因通常在末尾）。
pub fn fit_clipboard(text: &str) -> (String, bool) {
    if text.len() <= CLIP_MAX {
        return (text.to_string(), false);
    }
    let head_end = text.find(&"─".repeat(40)).map_or(0, |i| i + "─".repeat(40).len() + 1);
    let head = &text[..head_end];
    let budget = CLIP_MAX.saturating_sub(head.len() + 256);
    let mut start = text.len() - budget;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let tail = &text[start..];
    let tail = tail.split_once('\n').map_or(tail, |(_, rest)| rest);
    (
        format!("{head}…（前面的输出过长已省略，完整内容请按 s 保存为文件）\n{tail}"),
        true,
    )
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// OSC 52 复制序列；在 tmux 中需要用 DCS 包一层才能传给外层终端。
pub fn osc52(text: &str, tmux: bool) -> String {
    let seq = format!("\x1b]52;c;{}\x07", base64(text.as_bytes()));
    if tmux {
        format!("\x1bPtmux;{}\x1b\\", seq.replace('\x1b', "\x1b\x1b"))
    } else {
        seq
    }
}

/// 保存到 `目录/yuju-logs/文件名`，返回完整路径。
pub fn save(dir: &str, name: &str, text: &str) -> std::io::Result<String> {
    let dir = format!("{}/yuju-logs", dir.trim_end_matches('/'));
    std::fs::create_dir_all(&dir)?;
    let path = format!("{dir}/{name}");
    std::fs::write(&path, text)?;
    Ok(path)
}

/// 文件名中的时间戳 `20261203-231005`。
pub fn stamp() -> String {
    crate::ops::report::format_local(std::time::SystemTime::now())
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            '-' | ':' => None,
            c => Some(c),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_reference() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64("执行".as_bytes()), "5omn6KGM");
        assert_eq!(osc52("hi", false), "\x1b]52;c;aGk=\x07");
        assert!(osc52("hi", true).starts_with("\x1bPtmux;\x1b\x1b]52"));
    }

    #[test]
    fn long_text_keeps_head_and_tail() {
        let head = format!("头部\n{}\n", "─".repeat(40));
        let body: String = (0..20000).map(|i| format!("第 {i} 行\n")).collect();
        let (fit, cut) = fit_clipboard(&format!("{head}{body}"));
        assert!(cut && fit.len() <= CLIP_MAX);
        assert!(fit.starts_with("头部") && fit.ends_with("第 19999 行\n"));
        assert_eq!(fit_clipboard("短").0, "短");
        assert_eq!(stamp().len(), 15);
    }
}
