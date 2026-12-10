//! 界面多语言（i18n）：中文为源语言，其他语言按「中文原文 → 译文」的词典查找，
//! 词典中没有的文字保持中文。
//!
//! 当前语言是全局状态（测试中按线程隔离，避免并行测试互相影响），在界面左下角点击语言
//! 或按 L 切换，选择保存在 `~/.config/yuju/language`。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

mod en;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::Zh, Lang::En];

    /// 显示在界面上的语言名称（用该语言自己的写法）。
    pub fn label(self) -> &'static str {
        match self {
            Lang::Zh => "中文",
            Lang::En => "English",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::Zh => "zh",
            Lang::En => "en",
        }
    }

    pub fn from_code(s: &str) -> Option<Lang> {
        match s.trim().to_ascii_lowercase().as_str() {
            "zh" | "zh_cn" | "zh-cn" | "cn" | "chinese" | "中文" => Some(Lang::Zh),
            "en" | "en_us" | "en-us" | "english" => Some(Lang::En),
            _ => None,
        }
    }

    /// 下一种语言（循环）。
    pub fn next(self) -> Lang {
        let i = Self::ALL.iter().position(|l| *l == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
}

#[cfg(not(test))]
mod state {
    use super::Lang;
    use std::sync::atomic::{AtomicU8, Ordering};
    static LANG: AtomicU8 = AtomicU8::new(0);
    pub fn get() -> Lang {
        if LANG.load(Ordering::Relaxed) == 1 {
            Lang::En
        } else {
            Lang::Zh
        }
    }
    pub fn set(l: Lang) {
        LANG.store(u8::from(l == Lang::En), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod state {
    use super::Lang;
    use std::cell::Cell;
    thread_local! { static LANG: Cell<Lang> = const { Cell::new(Lang::Zh) }; }
    pub fn get() -> Lang {
        LANG.with(Cell::get)
    }
    pub fn set(l: Lang) {
        LANG.with(|c| c.set(l));
    }
}

pub fn lang() -> Lang {
    state::get()
}

pub fn set_lang(l: Lang) {
    state::set(l);
}

fn dict(l: Lang) -> Option<&'static HashMap<&'static str, &'static str>> {
    static EN: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    match l {
        Lang::Zh => None,
        Lang::En => Some(EN.get_or_init(|| en::EN.iter().copied().collect())),
    }
}

/// 翻译固定文字：当前为中文或词典中没有时返回原文。
pub fn tr(s: &'static str) -> &'static str {
    match dict(lang()) {
        Some(d) => d.get(s).copied().unwrap_or(s),
        None => s,
    }
}

/// 翻译运行时生成的文字（整句匹配）。
pub fn tr_str(s: &str) -> String {
    match dict(lang()).and_then(|d| d.get(s)) {
        Some(t) => (*t).to_string(),
        None => s.to_string(),
    }
}

/// 按指定语言翻译（与当前界面语言无关，如语言选择弹窗中的中英对照）。
pub fn tr_to(l: Lang, s: &str) -> String {
    match dict(l).and_then(|d| d.get(s)) {
        Some(t) => (*t).to_string(),
        None => s.to_string(),
    }
}

/// 当前语言是否为中文。
pub fn is_zh() -> bool {
    lang() == Lang::Zh
}

/// 按当前语言二选一（用于带参数的句子）。
pub fn pick<T>(zh: T, en: T) -> T {
    if is_zh() { zh } else { en }
}

fn saved_path() -> Option<PathBuf> {
    crate::config::Config::default_path().map(|p| p.with_file_name("language"))
}

/// 读取保存的语言选择。
pub fn load_saved() -> Option<Lang> {
    Lang::from_code(&std::fs::read_to_string(saved_path()?).ok()?)
}

/// 保存语言选择（失败时忽略，不影响使用）。
pub fn save(l: Lang) {
    if let Some(p) = saved_path() {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, format!("{}\n", l.code()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_fallback() {
        set_lang(Lang::Zh);
        assert_eq!(tr("取消"), "取消");
        set_lang(Lang::En);
        assert_eq!(tr("取消"), "Cancel");
        assert_eq!(tr("没有翻译的文字"), "没有翻译的文字");
        assert_eq!(Lang::Zh.next(), Lang::En);
        assert_eq!(Lang::En.next(), Lang::Zh);
        assert_eq!(Lang::from_code("EN"), Some(Lang::En));
        set_lang(Lang::Zh);
    }

    #[test]
    fn dictionary_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for (k, v) in en::EN {
            assert!(seen.insert(*k), "重复的词条：{k}");
            assert!(!v.is_empty(), "空译文：{k}");
        }
    }

    /// 源码中所有 `tr("…")` 的文字都有英文译文。
    #[test]
    fn every_item_is_translated() {
        use crate::ops::{Category, Input, items_in};
        let d = dict(Lang::En).unwrap();
        let mut missing = Vec::new();
        let mut need = |s: &'static str| {
            if s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) && !d.contains_key(s) && !missing.contains(&s)
            {
                missing.push(s);
            }
        };
        for cat in Category::ALL {
            for item in items_in(cat) {
                need(item.title);
                need(item.summary);
                match &item.input {
                    Input::Text { prompt, hint, .. } => {
                        need(prompt);
                        need(hint);
                    }
                    Input::Choice {
                        prompt,
                        options,
                        custom,
                        pick,
                    } => {
                        need(prompt);
                        options.iter().for_each(|o| need(o.1));
                        if let Some(c) = custom {
                            need(c.prompt);
                            need(c.hint);
                        }
                        if let Some(p) = pick {
                            need(p.prompt);
                        }
                    }
                    Input::Multi { prompt, options } => {
                        need(prompt);
                        options.iter().for_each(|o| need(o.1));
                    }
                    Input::None | Input::Tools => {}
                }
            }
        }
        assert!(missing.is_empty(), "缺少译文：{missing:#?}");
    }

    #[test]
    fn every_tr_literal_is_translated() {
        let d = dict(Lang::En).unwrap();
        let sources = [
            include_str!("../ui/view.rs"),
            include_str!("../ui/console.rs"),
            include_str!("../ui/app.rs"),
            include_str!("../ops/mod.rs"),
        ];
        let mut missing = Vec::new();
        for src in sources {
            let mut rest = src;
            while let Some(i) = rest.find("tr(\"") {
                rest = &rest[i + 4..];
                let Some(end) = rest.find('"') else { break };
                let lit = &rest[..end];
                if !lit.is_empty() && !d.contains_key(lit) && !missing.contains(&lit) {
                    missing.push(lit);
                }
            }
        }
        assert!(missing.is_empty(), "缺少译文：{missing:#?}");
    }
}
