//! 修复分开到达的转义序列。
//!
//! 方向键等按键以 `ESC [ B` 这样的多字节序列发送。网页终端、部分 SSH 客户端或高延迟
//! 线路可能把这几个字节分开送达，终端库会先把单独的 ESC 当作 Esc 键，再把 `[`、`B`
//! 当作普通字符，结果按 ↓ 变成了「返回」。这里在收到单独的 Esc 后稍等片刻，
//! 若后续字符组成已知序列就合并成对应按键。

use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

/// 单独的 Esc 之后等待后续字节的最长时间（每个字节）。
const WAIT: Duration = Duration::from_millis(50);

#[derive(Debug, PartialEq, Eq)]
pub enum Seq {
    /// 已组成完整序列。
    Complete(KeyCode),
    /// 可能是某个序列的前缀，继续等待。
    Partial,
    /// 不是已知序列。
    NoMatch,
}

/// 判断 ESC 之后的字符是否组成已知的按键序列（CSI `ESC [` 与 SS3 `ESC O`）。
pub fn classify(chars: &[char]) -> Seq {
    let arrow = |c: char| match c {
        'A' => Some(KeyCode::Up),
        'B' => Some(KeyCode::Down),
        'C' => Some(KeyCode::Right),
        'D' => Some(KeyCode::Left),
        'H' => Some(KeyCode::Home),
        'F' => Some(KeyCode::End),
        _ => None,
    };
    match chars {
        [] | ['['] | ['O'] => Seq::Partial,
        ['O', c] => arrow(*c).map_or(Seq::NoMatch, Seq::Complete),
        ['[', 'Z'] => Seq::Complete(KeyCode::BackTab),
        ['[', c] if arrow(*c).is_some() => Seq::Complete(arrow(*c).expect("arrow")),
        ['[', d] if d.is_ascii_digit() => Seq::Partial,
        ['[', d, '~'] => match d {
            '1' | '7' => Seq::Complete(KeyCode::Home),
            '2' => Seq::Complete(KeyCode::Insert),
            '3' => Seq::Complete(KeyCode::Delete),
            '4' | '8' => Seq::Complete(KeyCode::End),
            '5' => Seq::Complete(KeyCode::PageUp),
            '6' => Seq::Complete(KeyCode::PageDown),
            _ => Seq::NoMatch,
        },
        _ => Seq::NoMatch,
    }
}

/// 不带修饰键的 Esc（终端库已把完整序列解析好时不会出现这种按键）。
pub fn is_bare_esc(key: &KeyEvent) -> bool {
    key.code == KeyCode::Esc && key.modifiers.is_empty() && key.kind != KeyEventKind::Release
}

/// 普通字符按键（大写字母带 SHIFT）。
fn plain_char(e: &Event) -> Option<char> {
    match e {
        Event::Key(k) if k.kind != KeyEventKind::Release && (k.modifiers - KeyModifiers::SHIFT).is_empty() => {
            match k.code {
                KeyCode::Char(c) => Some(c),
                _ => None,
            }
        }
        _ => None,
    }
}

/// 收到单独的 Esc 后读取后续事件：组成已知序列则返回合并后的按键，
/// 否则返回原来的 Esc，读到的事件放回 `pending` 依次处理。
pub fn join_escape(esc: KeyEvent, pending: &mut VecDeque<Event>) -> io::Result<Event> {
    join_with(esc, pending, || {
        if event::poll(WAIT)? {
            event::read().map(Some)
        } else {
            Ok(None)
        }
    })
}

fn join_with(
    esc: KeyEvent,
    pending: &mut VecDeque<Event>,
    mut next: impl FnMut() -> io::Result<Option<Event>>,
) -> io::Result<Event> {
    let mut chars = Vec::new();
    let mut read = Vec::new();
    while let Some(e) = next()? {
        let c = plain_char(&e);
        read.push(e);
        let Some(c) = c else { break };
        chars.push(c);
        match classify(&chars) {
            Seq::Complete(code) => return Ok(Event::Key(KeyEvent::new(code, KeyModifiers::NONE))),
            Seq::Partial => {}
            Seq::NoMatch => break,
        }
    }
    pending.extend(read);
    Ok(Event::Key(esc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(c: char) -> Event {
        let m = if c.is_ascii_uppercase() {
            KeyModifiers::SHIFT
        } else {
            KeyModifiers::NONE
        };
        Event::Key(KeyEvent::new(KeyCode::Char(c), m))
    }

    fn run(input: Vec<Event>) -> (Event, VecDeque<Event>) {
        let mut it = input.into_iter();
        let mut pending = VecDeque::new();
        let esc = KeyEvent::from(KeyCode::Esc);
        let out = join_with(esc, &mut pending, || Ok(it.next())).unwrap();
        (out, pending)
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn split_sequences_are_joined() {
        assert_eq!(run(vec![ch('['), ch('B')]).0, key(KeyCode::Down));
        assert_eq!(run(vec![ch('O'), ch('A')]).0, key(KeyCode::Up));
        assert_eq!(run(vec![ch('['), ch('5'), ch('~')]).0, key(KeyCode::PageUp));
        assert_eq!(run(vec![ch('['), ch('Z')]).0, key(KeyCode::BackTab));
        let (e, rest) = run(vec![ch('['), ch('C'), ch('j')]);
        assert_eq!(e, key(KeyCode::Right));
        assert!(rest.is_empty(), "后续按键不应被读走");
    }

    #[test]
    fn real_esc_is_kept() {
        let esc = key(KeyCode::Esc);
        // 单独的 Esc：没有后续字节
        let (e, rest) = run(vec![]);
        assert_eq!(e, esc);
        assert!(rest.is_empty());
        // Esc 后紧跟普通按键：Esc 照常处理，按键放回队列
        let (e, rest) = run(vec![ch('q')]);
        assert_eq!(e, esc);
        assert_eq!(rest, VecDeque::from(vec![ch('q')]));
        let (e, rest) = run(vec![ch('['), ch('x')]);
        assert_eq!(e, esc);
        assert_eq!(rest.len(), 2);
        let (e, rest) = run(vec![key(KeyCode::Enter)]);
        assert_eq!(e, esc);
        assert_eq!(rest, VecDeque::from(vec![key(KeyCode::Enter)]));
    }
}
