//! 大文件扫描：找出指定目录中占用空间最多的文件与子目录。
//!
//! 扫描由 `yuju scan-big` 子命令完成（以 root 运行才能读取所有目录），
//! 结果中对常见的大文件给出处理建议，并记录到 [`CACHE`]；之后可以在「删除扫描到的大文件…」
//! 中勾选删除（只能删除扫描结果中的文件）。

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use super::{Category, Ctx, Input, Item, PickItem, PickSpec, Plan, Risk, TextSpec, parse_size};
use crate::exec::CommandSpec;
use crate::system::human_bytes;

const DEFAULT_MIN: u64 = 100 << 20;
const TOP_FILES: usize = 20;
const TOP_DIRS: usize = 10;
/// 最近一次扫描找到的大文件（每行「字节数<TAB>路径」），供删除时勾选。
pub const CACHE: &str = "/var/cache/yuju/bigfiles.list";

pub fn items() -> Vec<Item> {
    vec![Item {
        id: "sys.bigfiles",
        title: "大文件扫描",
        category: Category::System,
        summary: "找出某个目录中最大的文件和占用最多的子目录，帮助释放磁盘空间。扫描本身只读取、不删除，不会进入其他分区，对日志、Docker、SWAP 等常见大文件给出处理建议；扫描后可选择「删除扫描到的大文件…」勾选删除。",
        input: Input::Choice {
            prompt: "扫描哪个目录",
            options: &[
                ("/", "整个根分区 /"),
                ("/var", "/var（日志、Docker、数据库）"),
                ("/home", "/home（普通用户的文件）"),
                ("/root", "/root（root 用户的文件）"),
                ("/opt", "/opt（第三方软件）"),
                ("delete", "删除扫描到的大文件…"),
            ],
            custom: Some(TextSpec {
                prompt: "扫描目录",
                hint: "填写目录的绝对路径，可在后面加最小文件大小，如 /data 500M（默认只列出 100M 以上的文件）",
                default: |_| "/".into(),
            }),
            pick: Some(PickSpec {
                options: &["delete"],
                prompt: "勾选要删除的文件（删除后无法恢复）",
                items: |c, _| pick_items(c),
                danger: &["delete"],
            }),
        },
        status: |c| {
            if c.root != Path::new("/") {
                return None;
            }
            let (avail, total) = super::report::space("/")?;
            let used = total.saturating_sub(avail);
            Some(format!(
                "已用 {} / 共 {}（{}%），剩余 {}",
                human_bytes(used),
                human_bytes(total),
                used * 100 / total.max(1),
                human_bytes(avail)
            ))
        },
        plan,
    }]
}

/// 解析输入 `目录 [最小大小]`。
pub fn parse_input(input: &str) -> Result<(String, u64), String> {
    let mut parts = input.split_whitespace();
    let dir = parts.next().unwrap_or("/");
    let min = match parts.next() {
        Some(s) => parse_size(s)
            .filter(|v| *v >= 1 << 20)
            .ok_or_else(|| format!("最小文件大小「{s}」无效：写成 50M、1G 这样的形式（至少 1M）"))?,
        None => DEFAULT_MIN,
    };
    if parts.next().is_some() {
        return Err("格式：目录 [最小大小]，如 /data 500M；路径中不能有空格".into());
    }
    if !dir.starts_with('/') {
        return Err(format!("请填写绝对路径（以 / 开头），如 /var/{dir}"));
    }
    let dir = if dir.len() > 1 { dir.trim_end_matches('/') } else { dir };
    if ["/proc", "/sys", "/dev", "/run"]
        .iter()
        .any(|p| dir == *p || dir.starts_with(&format!("{p}/")))
    {
        return Err(format!("{dir} 是系统的虚拟目录，不占用磁盘空间，无需扫描"));
    }
    Ok((dir.to_string(), min))
}

/// 读取上次扫描的结果：(字节数, 路径)。
fn cached(ctx: &Ctx) -> Vec<(u64, String)> {
    ctx.read_priv(CACHE)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (size, path) = l.split_once('\t')?;
            Some((size.parse().ok()?, path.to_string()))
        })
        .collect()
}

/// 删除时的勾选列表：上次扫描结果中仍然存在的文件（路径含逗号的无法作为勾选值，跳过）。
fn pick_items(ctx: &Ctx) -> Result<Vec<PickItem>, String> {
    let items: Vec<PickItem> = cached(ctx)
        .into_iter()
        // 普通用户可能无权查看 root 的目录：无法确认时保留
        .filter(|(_, p)| !p.contains(',') && ctx.path(p).try_exists().unwrap_or(true))
        .map(|(size, p)| (p.clone(), format!("{:>7}  {p}", human_bytes(size))))
        .collect();
    if items.is_empty() {
        return Err("还没有扫描结果（或扫描到的文件都已删除）：先选择一个目录扫描".into());
    }
    Ok(items)
}

/// 正在使用的 SWAP 文件。
fn active_swaps(ctx: &Ctx) -> Vec<String> {
    ctx.read("/proc/swaps")
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next().map(String::from))
        .collect()
}

fn delete_plan(ctx: &Ctx, picked: &str) -> Result<Plan, String> {
    let known: HashSet<String> = cached(ctx).into_iter().map(|(_, p)| p).collect();
    let swaps = active_swaps(ctx);
    let paths: Vec<&str> = picked.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
    if paths.is_empty() {
        return Err("没有勾选任何文件".into());
    }
    for p in &paths {
        if !known.contains(*p) {
            return Err(format!("{p} 不在扫描结果中，只能删除扫描到的文件"));
        }
        if swaps.iter().any(|s| s == p) {
            return Err(format!("{p} 是正在使用的 SWAP 文件，请先在「SWAP 管理」中关闭"));
        }
    }
    let mut p = Plan::new(Risk::Danger);
    let mut args = vec!["-f".to_string(), "--".to_string()];
    args.extend(paths.iter().map(|s| s.to_string()));
    p.run(
        CommandSpec::new("rm", args)
            .root()
            .label(format!("删除 {} 个文件", paths.len())),
    );
    p.note("删除后无法恢复，请确认这些文件不再需要");
    p.note("正在被程序使用的文件（如日志、数据库）删除后，空间要等该程序重启才会释放");
    Ok(p)
}

fn plan(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if let Some(picked) = input.strip_prefix("delete:") {
        return delete_plan(ctx, picked);
    }
    if input == "delete" {
        return Err("请勾选要删除的文件".into());
    }
    let (dir, min) = parse_input(input)?;
    if !ctx.path(&dir).is_dir() {
        return Err(format!("目录 {dir} 不存在"));
    }
    let exe = super::self_exe();
    let mut p = Plan::new(Risk::Safe);
    p.run(
        CommandSpec::new(&exe, ["scan-big".to_string(), dir.clone(), human_bytes(min)])
            .root()
            .label(format!("扫描 {dir} 中 {} 以上的文件", human_bytes(min))),
    );
    p.note("只读取文件信息，不会删除任何文件；文件很多时可能需要几十秒。扫描后可选择「删除扫描到的大文件…」勾选删除");
    Ok(p)
}

/// 扫描结果。
#[derive(Debug, Default)]
pub struct Scan {
    pub files: u64,
    /// 实际占用的磁盘空间（按块计算，与 du 一致）。
    pub total: u64,
    /// 最大的文件：(大小, 修改时间, 路径)，从大到小。
    pub big: Vec<(u64, SystemTime, PathBuf)>,
    /// 一级子目录（或文件）的占用，从大到小。
    pub children: Vec<(u64, PathBuf)>,
    /// 无法读取的目录数。
    pub denied: u64,
    /// 跳过的其他分区挂载点。
    pub mounts: Vec<PathBuf>,
}

/// 扫描目录：不跟随符号链接、不进入其他分区，硬链接只计一次。
pub fn scan(dir: &Path, min: u64) -> std::io::Result<Scan> {
    let root_meta = std::fs::metadata(dir)?;
    let dev = root_meta.dev();
    let mut s = Scan::default();
    let mut heap: BinaryHeap<std::cmp::Reverse<(u64, PathBuf, SystemTime)>> = BinaryHeap::new();
    let mut children: HashMap<PathBuf, u64> = HashMap::new();
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    // (目录, 所属一级子项)
    let mut stack: Vec<(PathBuf, Option<PathBuf>)> = vec![(dir.to_path_buf(), None)];
    while let Some((d, top)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            s.denied += 1;
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            let Ok(m) = e.metadata() else { continue };
            let top = top.clone().unwrap_or_else(|| path.clone());
            if m.is_dir() {
                if m.dev() != dev {
                    // /proc、/sys 等虚拟文件系统不占磁盘，不提示
                    if !["/proc", "/sys", "/dev", "/run"].iter().any(|v| path == Path::new(v)) {
                        s.mounts.push(path);
                    }
                    continue;
                }
                *children.entry(top.clone()).or_default() += m.blocks() * 512;
                stack.push((path, Some(top)));
                continue;
            }
            if m.nlink() > 1 && !seen.insert((m.dev(), m.ino())) {
                continue;
            }
            let used = m.blocks() * 512;
            s.total += used;
            *children.entry(top).or_default() += used;
            if m.is_file() {
                s.files += 1;
                if m.len() >= min {
                    let mtime = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    heap.push(std::cmp::Reverse((m.len(), path, mtime)));
                    if heap.len() > TOP_FILES {
                        heap.pop();
                    }
                }
            }
        }
    }
    s.big = heap
        .into_sorted_vec()
        .into_iter()
        .map(|std::cmp::Reverse((n, p, t))| (n, t, p))
        .collect();
    let mut c: Vec<(u64, PathBuf)> = children.into_iter().map(|(p, n)| (n, p)).collect();
    c.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    s.children = c;
    s.mounts.sort();
    Ok(s)
}

/// 常见大文件的处理建议。
pub fn advice(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    Some(
        if path.starts_with("/var/log/journal/") || path.starts_with("/run/log/journal/") {
            "系统日志，可在「journald 日志」中限制大小"
        } else if path.starts_with("/var/lib/docker/containers/") && name.ends_with("-json.log") {
            "容器日志，可在「Docker 日志限制」中限制"
        } else if path.starts_with("/var/lib/docker/") || path.starts_with("/var/lib/containerd/") {
            "Docker 数据，可用「清理 Docker」释放"
        } else if name == "swapfile" || name == "swap.img" {
            "SWAP 文件，可在「SWAP」中调整大小"
        } else if path.starts_with("/var/cache/apt/")
            || path.starts_with("/var/cache/dnf/")
            || path.starts_with("/var/cache/yum/")
        {
            "软件包缓存，可删除（apt clean / dnf clean all）"
        } else if path.starts_with("/var/log/") || name.ends_with(".log") || name.contains(".log.") {
            "日志文件，可清空：truncate -s 0 <文件>"
        } else if name.starts_with("core.")
            || name == "core"
            || path.starts_with("/var/crash/")
            || path.starts_with("/var/lib/systemd/coredump/")
        {
            "程序崩溃转储，通常可以删除"
        } else if [
            ".tar", ".tar.gz", ".tgz", ".zip", ".gz", ".xz", ".zst", ".7z", ".bak", ".sql",
        ]
        .iter()
        .any(|ext| name.ends_with(ext))
        {
            "压缩包或备份，确认不再需要后可删除"
        } else if [".iso", ".img", ".qcow2"].iter().any(|ext| name.ends_with(ext)) {
            "镜像文件，确认不再需要后可删除"
        } else {
            return None;
        },
    )
}

fn date(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // 公历日期（UTC），算法见 Howard Hinnant 的 civil_from_days
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// 把扫描结果写成易读的几段文字。
pub fn render(dir: &str, min: u64, s: &Scan, secs: f64) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "✔ 扫描完成：{dir} 共 {} 个文件，占用 {}（用时 {secs:.1} 秒）",
        s.files,
        human_bytes(s.total)
    ));
    out.push(String::new());
    out.push("── 占用最多的子目录 ──".into());
    if s.children.is_empty() {
        out.push("  （目录为空）".into());
    }
    let shown: Vec<&(u64, PathBuf)> = s.children.iter().take(TOP_DIRS).collect();
    for (n, p) in &shown {
        let pct = (*n * 100).checked_div(s.total).unwrap_or(0);
        let bar = "█".repeat((pct as usize).div_ceil(10));
        let mark = if p.is_dir() { "/" } else { "" };
        out.push(format!(
            "  {:>7}  {pct:>3}% {bar:<10}  {}{mark}",
            human_bytes(*n),
            p.display()
        ));
    }
    if s.children.len() > TOP_DIRS {
        out.push(format!("  …… 其余 {} 项未列出", s.children.len() - TOP_DIRS));
    }
    out.push(String::new());
    out.push(format!("── 最大的文件（{} 以上）──", human_bytes(min)));
    if s.big.is_empty() {
        out.push(format!("  没有 {} 以上的文件", human_bytes(min)));
    }
    for (n, t, p) in &s.big {
        let path = p.to_string_lossy();
        out.push(format!("  {:>7}  {}  {path}", human_bytes(*n), date(*t)));
        if let Some(a) = advice(&path) {
            out.push(format!("                       ↳ {a}"));
        }
    }
    if s.big.len() == TOP_FILES {
        out.push(format!("  只列出最大的 {TOP_FILES} 个"));
    }
    if !s.mounts.is_empty() || s.denied > 0 {
        out.push(String::new());
    }
    if !s.mounts.is_empty() {
        let list: Vec<String> = s.mounts.iter().take(8).map(|p| p.display().to_string()).collect();
        let more = if s.mounts.len() > 8 { " 等" } else { "" };
        out.push(format!(
            "  其他分区未扫描：{}{more}（可单独选择这些目录扫描）",
            list.join(" ")
        ));
    }
    if s.denied > 0 {
        out.push(format!(
            "! 有 {} 个目录无权读取，结果可能偏小（请用 root 运行）",
            s.denied
        ));
    }
    out
}

/// `yuju scan-big <目录> [最小大小]` 子命令。
pub fn scan_cmd(dir: &str, min: Option<&str>) -> anyhow::Result<()> {
    let input = match min {
        Some(m) => format!("{dir} {m}"),
        None => dir.to_string(),
    };
    let (dir, min) = parse_input(&input).map_err(|e| anyhow::anyhow!(e))?;
    println!("正在扫描 {dir} …");
    let start = Instant::now();
    let s = scan(Path::new(&dir), min).map_err(|e| anyhow::anyhow!("无法读取 {dir}：{e}"))?;
    for line in render(&dir, min, &s, start.elapsed().as_secs_f64()) {
        println!("{line}");
    }
    // 记录结果，供「删除扫描到的大文件…」勾选；非 root 写不进去时不影响扫描
    let list: String = s
        .big
        .iter()
        .map(|(size, _, p)| format!("{size}\t{}\n", p.display()))
        .collect();
    let saved = Path::new(CACHE)
        .parent()
        .map(|d| std::fs::create_dir_all(d).and_then(|_| std::fs::write(CACHE, list)));
    if matches!(saved, Some(Ok(()))) && !s.big.is_empty() {
        println!("ℹ 如需删除，选择「删除扫描到的大文件…」勾选要删除的文件");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testutil::fake_root;
    use super::*;

    #[test]
    fn parse_and_plan() {
        assert_eq!(parse_input("/").unwrap(), ("/".into(), DEFAULT_MIN));
        assert_eq!(parse_input("/data/ 500M").unwrap(), ("/data".into(), 500 << 20));
        assert!(parse_input("data").unwrap_err().contains("绝对路径"));
        assert!(parse_input("/proc/1").unwrap_err().contains("虚拟目录"));
        assert!(parse_input("/data abc").unwrap_err().contains("最小文件大小"));
        let (dir, ctx) = fake_root("bigplan", &[("/srv/a.txt", "x")]);
        let p = plan(&ctx, "/srv 1G").unwrap();
        let t = super::super::testutil::text(&p);
        assert!(t.contains("scan-big /srv 1.0G"), "{t}");
        assert!(plan(&ctx, "/nope").unwrap_err().contains("不存在"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn delete_only_scanned_files() {
        let (_dir, ctx) = fake_root(
            "bigdel",
            &[
                (CACHE, "209715200\t/data/a.iso\n104857600\t/swapfile\n"),
                ("/data/a.iso", "x"),
                ("/swapfile", "x"),
                (
                    "/proc/swaps",
                    "Filename Type Size Used Priority\n/swapfile file 1 0 -2\n",
                ),
            ],
        );
        let items = pick_items(&ctx).unwrap();
        assert_eq!(items.len(), 2);
        assert!(
            items[0].1.contains("200M") && items[0].1.contains("/data/a.iso"),
            "{items:?}"
        );
        let p = plan(&ctx, "delete:/data/a.iso").unwrap();
        assert_eq!(p.risk, Risk::Danger);
        let t = super::super::testutil::text(&p);
        assert!(t.contains("rm -f -- /data/a.iso"), "{t}");
        assert!(plan(&ctx, "delete:/etc/passwd").unwrap_err().contains("不在扫描结果中"));
        assert!(plan(&ctx, "delete:/swapfile").unwrap_err().contains("SWAP"));
        assert!(plan(&ctx, "delete").is_err());
        let (_d2, empty) = fake_root("bigdel2", &[]);
        assert!(pick_items(&empty).unwrap_err().contains("先选择一个目录扫描"));
    }

    #[test]
    fn scan_finds_big_files() {
        let (dir, _) = fake_root("bigscan", &[("/small/a.txt", "hello")]);
        std::fs::create_dir_all(dir.join("var/log")).unwrap();
        std::fs::write(dir.join("var/log/big.log"), vec![1u8; 3 << 20]).unwrap();
        std::fs::write(dir.join("var/backup.tar.gz"), vec![1u8; 2 << 20]).unwrap();
        let s = scan(&dir, 1 << 20).unwrap();
        assert_eq!(s.files, 3);
        assert_eq!(s.big.len(), 2);
        assert!(s.big[0].2.ends_with("var/log/big.log"));
        assert!(s.children[0].1.ends_with("var"));
        let text = render("/x", 1 << 20, &s, 0.1).join("\n");
        assert!(
            text.contains("最大的文件（1.0M 以上）") && text.contains("压缩包或备份"),
            "{text}"
        );
        assert!(
            advice("/var/log/journal/abc/system.journal")
                .unwrap()
                .contains("journald")
        );
        assert!(
            advice("/var/lib/docker/containers/x/x-json.log")
                .unwrap()
                .contains("Docker 日志限制")
        );
        assert_eq!(
            date(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000)),
            "2023-11-14"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
