//! 自绘小部件，外观参考 btop：`■` 进度条、盲文点状折线图，以及兼容性更好的方块柱状图。

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::Span;

use super::theme::Theme;
use super::view::mix;

/// btop 的进度条符号。
const METER: &str = "■";

/// btop 风格进度条：每格都是 `■`。第 i 格代表 round(i×100/宽度)%，
/// 数值达到该比例时按“位置”着渐变色，否则用 meter_bg 暗色。
pub fn meter(t: &Theme, pct: f64, width: usize) -> Vec<Span<'static>> {
    let mut spans = Vec::with_capacity(width.min(64) + 1);
    for i in 1..=width {
        let y = (i as f64 * 100.0 / width as f64).round();
        if pct >= y {
            spans.push(Span::styled(METER, Style::default().fg(t.level(y))));
        } else {
            spans.push(Span::styled(
                METER.repeat(width + 1 - i),
                Style::default().fg(t.meter_bg),
            ));
            break;
        }
    }
    spans
}

/// 流量图的画法。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChartStyle {
    /// 盲文点线：上下行画在同一张图里，最细腻，但多数等宽字体没有盲文字符，要靠系统字体补。
    #[default]
    Dots,
    /// 方块柱图：上下行各占一段。有方块字符的字体比有盲文的多得多，用于 Termux。
    Bars,
}

impl ChartStyle {
    /// 解析配置中的 `chart`；auto（或无法识别的值）返回 `None`，由终端决定。
    pub fn from_setting(setting: &str) -> Option<Self> {
        match setting.trim().to_ascii_lowercase().as_str() {
            "dots" | "点线" => Some(Self::Dots),
            "bars" | "柱图" => Some(Self::Bars),
            _ => None,
        }
    }
}

// ─── 盲文点状折线图 ─────────────────────────────────────────────

/// 盲文字符中 (列, 行) 位置的点对应的位（行自上而下 0–3）。
const DOT: [[u8; 4]; 2] = [[0x01, 0x02, 0x04, 0x40], [0x08, 0x10, 0x20, 0x80]];

/// 一条点状曲线。
pub struct DotSeries<'a> {
    pub data: &'a [f64],
    pub color: Color,
}

/// 多条曲线画在同一张点状折线图里（共用纵轴，不填充线下方），直接写入缓冲区。
///
/// 每个字符宽 2 个点、高 4 个点，每列点一个样本；相邻样本高度不同时在本列补上竖向的点，
/// 连成一条线。一个字符只能有一种颜色：按该格中哪条曲线的点多着色，相同时后面的曲线优先。
pub fn dot_chart(buf: &mut Buffer, area: Rect, series: &[DotSeries], max: f64, scale: Scale) {
    let (w, h) = (area.width as usize, area.height as usize);
    if w == 0 || h == 0 {
        return;
    }
    let max = max.max(f64::EPSILON);
    let rows = h * 4;
    // 每条曲线在每格的点
    let mut bits = vec![vec![0u8; w * h]; series.len()];
    for (si, s) in series.iter().enumerate() {
        let mut prev: Option<usize> = None;
        for (x, v) in window1(s.data, w * 2).into_iter().enumerate() {
            let Some(v) = v else {
                prev = None;
                continue;
            };
            // 自上而下的点行号
            let y = rows - 1 - (scale.ratio(v, max) * (rows - 1) as f64).round() as usize;
            let (lo, hi) = match prev {
                Some(p) => (y.min(p), y.max(p)),
                None => (y, y),
            };
            prev = Some(y);
            for dy in lo..=hi {
                bits[si][(dy / 4) * w + x / 2] |= DOT[x % 2][dy % 4];
            }
        }
    }
    for row in 0..h {
        for col in 0..w {
            let i = row * w + col;
            let all = bits.iter().fold(0u8, |m, b| m | b[i]);
            if all == 0 {
                continue;
            }
            let (_, color) = bits
                .iter()
                .zip(series)
                .filter(|(b, _)| b[i] != 0)
                .map(|(b, s)| (b[i].count_ones(), s.color))
                .fold((0, Color::Reset), |best, c| if c.0 >= best.0 { c } else { best });
            if let Some(cell) = buf.cell_mut((area.x + col as u16, area.y + row as u16)) {
                let ch = char::from_u32(0x2800 + all as u32).unwrap_or(' ');
                cell.set_char(ch).set_fg(color);
            }
        }
    }
}

// ─── 方块柱状图 ─────────────────────────────────────────────────

/// 自下而上填充 1/8–7/8 的方块字符。
const EIGHTHS: [char; 7] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇'];

/// 柱状图：每列一个样本（最右为最新），每格 8 级高度，颜色自下而上变亮；
/// 最矮保留 1/8，空闲时是一条基线。`bg` 为界面背景色。
///
/// 满格用带底色的空格，只有柱顶用到方块字符。柱子一律朝上：朝下要靠前景与背景互换，
/// 用系统字体补字的终端（如 Termux）里字形占不满整格，会露出细线。
pub fn bar_chart(buf: &mut Buffer, area: Rect, data: &[f64], max: f64, color: Color, bg: Color) {
    let h = area.height as usize;
    let max = max.max(f64::EPSILON);
    for (x, v) in window1(data, area.width as usize).into_iter().enumerate() {
        let Some(v) = v else { continue };
        let level = ((v / max).clamp(0.0, 1.0) * (h * 8) as f64).round().max(1.0) as usize;
        for row in 0..h {
            // 自下而上第 row 格填充了八分之几
            let fill = level.saturating_sub(row * 8).min(8);
            if fill == 0 {
                break;
            }
            let shade = if h == 1 {
                1.0
            } else {
                0.78 + 0.22 * row as f64 / (h - 1) as f64
            };
            let c = mix(bg, color, shade);
            let pos = (area.x + x as u16, area.y + (h - 1 - row) as u16);
            if let Some(cell) = buf.cell_mut(pos) {
                match EIGHTHS.get(fill - 1) {
                    Some(ch) => cell.set_char(*ch).set_fg(c),
                    None => cell.set_char(' ').set_bg(c),
                };
            }
        }
    }
}

/// 每列一个样本的窗口（最后 `width` 个，不足时左侧补空）。
fn window1(data: &[f64], width: usize) -> Vec<Option<f64>> {
    let take = data.len().min(width);
    let mut v = vec![None; width - take];
    v.extend(data[data.len() - take..].iter().map(|x| Some(*x)));
    v
}

/// 折线图的纵轴刻度。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scale {
    /// 线性：`0..max`。
    Linear,
    /// 对数：`floor..max`，不大于 `floor` 的值贴底。数值相差很大时小的那条也能看出起伏。
    Log { floor: f64 },
}

impl Scale {
    /// 数值在纵轴上的位置（0..=1）。
    pub fn ratio(self, v: f64, max: f64) -> f64 {
        match self {
            Scale::Linear => (v / max).clamp(0.0, 1.0),
            Scale::Log { floor } => {
                let span = (max / floor).ln();
                if span <= 0.0 {
                    return 0.0;
                }
                ((v.max(floor) / floor).ln() / span).clamp(0.0, 1.0)
            }
        }
    }

    /// 纵轴位置（0..=1）对应的数值。
    pub fn value_at(self, r: f64, max: f64) -> f64 {
        match self {
            Scale::Linear => max * r,
            Scale::Log { floor } => floor * (max / floor).powf(r),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(spans: &[Span]) -> String {
        spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn dot_chart_connects_points() {
        let area = Rect::new(0, 0, 3, 2);
        let mut buf = Buffer::empty(area);
        // 下行：缺 2 个样本 → 0 → 满刻度 → 满 → 0；上行一直为 0
        let rx = [0.0, 10.0, 10.0, 0.0];
        let tx = [0.0; 4];
        let series = [
            DotSeries {
                data: &rx,
                color: Color::Red,
            },
            DotSeries {
                data: &tx,
                color: Color::Green,
            },
        ];
        dot_chart(&mut buf, area, &series, 10.0, Scale::Linear);
        let row = |y: u16| (0..3).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>();
        // 第一格没有样本；第二格从底部竖直连到顶部；第三格顶部一点后竖直落回底部
        assert_eq!(row(0), " ⢸⢹");
        assert_eq!(row(1), " ⣸⣸");
        // 按点多的曲线着色
        assert_eq!(buf[(1, 0)].fg, Color::Red);
        assert_eq!(buf[(2, 1)].fg, Color::Red);
        // 两条线点数相同时后面的曲线优先
        let mut one = Buffer::empty(Rect::new(0, 0, 1, 1));
        let flat = [0.0, 0.0];
        let same = [
            DotSeries {
                data: &flat,
                color: Color::Red,
            },
            DotSeries {
                data: &flat,
                color: Color::Green,
            },
        ];
        dot_chart(&mut one, Rect::new(0, 0, 1, 1), &same, 1.0, Scale::Linear);
        assert_eq!((one[(0, 0)].symbol(), one[(0, 0)].fg), ("⣀", Color::Green));
        // 线下方不填充
        assert_eq!(buf[(1, 1)].bg, Color::Reset);
        // 对数刻度：1K..1M 的中点 32K 在一半高度
        let log = Scale::Log { floor: 1000.0 };
        assert!((log.value_at(0.5, 1e6) - 31_622.8).abs() < 1.0);
        assert_eq!(log.ratio(10.0, 1e6), 0.0);
    }

    #[test]
    fn bar_chart_levels() {
        let (bg, color) = (Color::Rgb(0, 0, 0), Color::Rgb(200, 100, 50));
        let area = Rect::new(0, 0, 5, 2);
        let mut buf = Buffer::empty(area);
        // 缺 1 个样本 → 0 → 1/4 → 满 → 超出最大值
        bar_chart(&mut buf, area, &[0.0, 4.0, 16.0, 99.0], 16.0, color, bg);
        let row = |y: u16| (0..5).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>();
        assert_eq!((row(0).as_str(), row(1).as_str()), ("     ", " ▁▄  "));
        // 没有样本的列不画；满格是带底色的空格，顶行为原色、下面较暗
        assert_eq!(buf[(0, 1)].bg, Color::Reset);
        assert_eq!(buf[(2, 1)].bg, Color::Reset);
        assert_eq!(buf[(3, 0)].bg, color);
        assert_eq!(buf[(3, 1)].bg, mix(bg, color, 0.78));
        assert_eq!(buf[(4, 0)].bg, color);
        // 只有一行时用原色
        let one = Rect::new(0, 0, 1, 1);
        let mut buf = Buffer::empty(one);
        bar_chart(&mut buf, one, &[7.0], 8.0, color, bg);
        assert_eq!((buf[(0, 0)].symbol(), buf[(0, 0)].fg), ("▇", color));
    }

    #[test]
    fn chart_setting() {
        assert_eq!(ChartStyle::from_setting("auto"), None);
        assert_eq!(ChartStyle::from_setting(" Bars "), Some(ChartStyle::Bars));
        assert_eq!(ChartStyle::from_setting("dots"), Some(ChartStyle::Dots));
    }

    #[test]
    fn btop_meter() {
        let t = Theme::dark();
        assert_eq!(text(&meter(&t, 50.0, 10)), "■".repeat(10));
        let m = meter(&t, 50.0, 10);
        // 5 格填充（各自颜色）+ 1 段暗色未填充
        assert_eq!(m.len(), 6);
        assert_eq!(m[5].style.fg, Some(t.meter_bg));
        assert_eq!(m[5].content.chars().count(), 5);
        // 第 1 格代表 10%，取渐变 10% 处颜色；最后一格（100%）为红色
        assert_eq!(m[0].style.fg, Some(t.level(10.0)));
        assert_eq!(meter(&t, 100.0, 4)[3].style.fg, Some(t.red));
        assert_eq!(meter(&t, 0.0, 4).len(), 1);
        assert!(meter(&t, 50.0, 0).is_empty());
    }
}
