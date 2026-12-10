//! 密钥管理：查看、删除 authorized_keys 中的公钥。
//!
//! 生成密钥对与导入公钥在 [`super::system`] 中；这里负责解析 authorized_keys
//! （含 `from="…"` 等选项前缀）、计算与 `ssh-keygen -l` 相同的 SHA256 指纹、
//! 从 sshd 日志找出当前连接使用的密钥，以及删除公钥时的安全检查。

use std::net::IpAddr;

use super::report::{info, ok, warn};
use super::system::{PubKey, authorized_keys, parse_pubkey};
use super::{Ctx, Plan, Risk, backup, backup_path, sshd};
use crate::exec::{CommandSpec, Step, native};

/// authorized_keys 中的一行公钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `from="…",no-pty` 等选项，没有时为空。
    pub options: String,
    pub key: PubKey,
    /// `SHA256:…`，与 `ssh-keygen -lf` 输出一致。
    pub fp: String,
    /// 便于阅读的类型，如 `ED25519`、`RSA 4096`。
    pub label: String,
}

impl Entry {
    /// 指纹的简短形式：`SHA256:abcdefgh…wxyz`。
    pub fn short_fp(&self) -> String {
        let body = self.fp.trim_start_matches("SHA256:");
        let n = body.len();
        if n <= 14 {
            return self.fp.clone();
        }
        format!("SHA256:{}…{}", &body[..8], &body[n - 4..])
    }
}

/// 解析 authorized_keys 的全部公钥行，返回 (公钥, 无法识别的非空非注释行数)。
pub fn parse_file(text: &str) -> (Vec<Entry>, usize) {
    let mut keys = Vec::new();
    let mut bad = 0;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match parse_line(t) {
            Some(e) => keys.push(e),
            None => bad += 1,
        }
    }
    (keys, bad)
}

/// 解析一行：可能带选项前缀（选项值可含引号内的空格）。
pub fn parse_line(line: &str) -> Option<Entry> {
    let line = line.trim();
    // 按空白切分，引号内的空白不算分隔
    let mut starts = Vec::new();
    let (mut quoted, mut prev_space) = (false, true);
    for (i, c) in line.char_indices() {
        if c.is_whitespace() && !quoted {
            prev_space = true;
            continue;
        }
        if prev_space {
            starts.push(i);
        }
        prev_space = false;
        if c == '"' {
            quoted = !quoted;
        }
    }
    let at = starts.into_iter().find(|&i| {
        let tok = line[i..].split_whitespace().next().unwrap_or("");
        super::system::KEY_TYPES.contains(&tok)
    })?;
    let key = parse_pubkey(&line[at..]).ok()?;
    let blob = b64_decode(&key.body)?;
    Some(Entry {
        options: line[..at].trim().to_string(),
        fp: fingerprint(&blob),
        label: key_label(&key.kind, &blob),
        key,
    })
}

/// 与 `ssh-keygen -l` 相同的 SHA256 指纹。
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", b64_encode(&sha256(blob)))
}

fn key_label(kind: &str, blob: &[u8]) -> String {
    match kind {
        "ssh-ed25519" => "ED25519".into(),
        "sk-ssh-ed25519@openssh.com" => "ED25519-SK".into(),
        "sk-ecdsa-sha2-nistp256@openssh.com" => "ECDSA-SK".into(),
        "ssh-rsa" => match rsa_bits(blob) {
            Some(b) => format!("RSA {b}"),
            None => "RSA".into(),
        },
        k => match k.strip_prefix("ecdsa-sha2-nistp") {
            Some(bits) => format!("ECDSA {bits}"),
            None => k.to_string(),
        },
    }
}

/// RSA 公钥的模数位数：blob = string 类型, mpint e, mpint n。
fn rsa_bits(blob: &[u8]) -> Option<u32> {
    let mut rest = blob;
    let mut field = || -> Option<&[u8]> {
        let n = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let f = rest.get(4..4 + n)?;
        rest = &rest[4 + n..];
        Some(f)
    };
    field()?;
    field()?;
    let n = field()?;
    let n = &n[n.iter().position(|b| *b != 0)?..];
    Some(n.len() as u32 * 8 - n[0].leading_zeros())
}

// ─── 当前连接使用的密钥 ─────────────────────────────────────────

/// 在 sshd 日志中找当前连接登录时使用的公钥指纹：
/// `Accepted publickey for root from 1.2.3.4 port 51234 ssh2: ED25519 SHA256:…`。
/// 知道客户端端口时精确匹配本次连接，否则取该 IP 最近一次的密钥登录。
pub fn find_login_fp(log: &str, user: &str, ip: IpAddr, port: Option<u16>) -> Option<String> {
    let head = format!("Accepted publickey for {user} from {ip} port ");
    log.lines()
        .rev()
        .filter_map(|l| l.split_once(&head).map(|(_, rest)| rest))
        .find(|rest| {
            let p: Option<u16> = rest.split_whitespace().next().and_then(|p| p.parse().ok());
            port.is_none() || p == port
        })
        .and_then(|rest| rest.split_whitespace().find(|w| w.starts_with("SHA256:")))
        .map(str::to_string)
}

/// 读取 sshd 日志（journald 或 auth.log / secure），找当前连接使用的密钥。
pub fn current_login_fp(ctx: &Ctx) -> Option<String> {
    let ip = ctx.ssh_client?;
    let port = ctx.ssh_client_port;
    let log = if ctx.has("journalctl") {
        super::report::cmd(
            "journalctl",
            &["-q", "--no-pager", "-o", "cat", "-u", "ssh", "-u", "sshd", "-n", "5000"],
        )
        .unwrap_or_default()
    } else {
        String::new()
    };
    find_login_fp(&log, &ctx.user.name, ip, port).or_else(|| {
        ["/var/log/auth.log", "/var/log/secure"]
            .iter()
            .find_map(|f| find_login_fp(&ctx.read_priv(f)?, &ctx.user.name, ip, port))
    })
}

fn password_off(ctx: &Ctx) -> bool {
    sshd::Config::load(ctx)
        .ok()
        .and_then(|c| c.effective("PasswordAuthentication"))
        .is_some_and(|v| v.eq_ignore_ascii_case("no"))
}

// ─── 查看 ───────────────────────────────────────────────────────

/// 公钥列表的输出内容（纯函数，便于测试）。
pub struct Listing<'a> {
    pub user: &'a str,
    pub path: &'a str,
    /// None：文件不存在。
    pub text: Option<&'a str>,
    pub used: Option<&'a str>,
    pub password_off: bool,
    /// 目录与文件权限的问题（sshd 会因此拒绝密钥登录）。
    pub perm_issues: Vec<String>,
}

pub fn listing(l: &Listing) -> Vec<String> {
    let mut out = Vec::new();
    let Some(text) = l.text else {
        out.push(format!("  {} 还没有公钥文件（{}）", l.user, l.path));
        out.push(String::new());
        out.push("! 还没有任何公钥：可以选择「自动生成新的密钥对」或「导入已有公钥」".into());
        return out;
    };
    let (keys, bad) = parse_file(text);
    out.push(format!("  文件：{}", l.path));
    out.push(String::new());
    for (i, e) in keys.iter().enumerate() {
        let comment = if e.key.comment.is_empty() {
            "（无备注）"
        } else {
            &e.key.comment
        };
        let used = if l.used == Some(e.fp.as_str()) {
            "   ← 当前连接正在使用"
        } else {
            ""
        };
        out.push(format!("  {}. {comment}{used}", i + 1));
        out.push(format!("     {}  {}", e.label, e.fp));
        if !e.options.is_empty() {
            out.push(format!("     限制：{}", e.options));
        }
        if e.label.starts_with("RSA ") && e.label[4..].parse::<u32>().is_ok_and(|b| b < 2048) {
            out.push("     ! RSA 长度不足 2048 位，新版 OpenSSH 会拒绝，建议换成 ED25519".into());
        }
    }
    if keys.is_empty() {
        out.push("  （文件中没有公钥）".into());
    }
    out.push(String::new());
    out.push(format!(
        "  密码登录：{}",
        if l.password_off {
            "已关闭，只能用以上密钥登录"
        } else {
            "允许"
        }
    ));
    if bad > 0 {
        out.push(format!(
            "! 有 {bad} 行无法识别（格式错误或复制不完整），sshd 会忽略这些行"
        ));
    }
    for p in &l.perm_issues {
        out.push(format!("! {p}"));
    }
    match keys.len() {
        0 if l.password_off => out.push("✘ 没有任何公钥，而密码登录已关闭：断开后将无法登录！请立即导入公钥".into()),
        0 => out.push("! 还没有任何公钥：可以选择「自动生成新的密钥对」或「导入已有公钥」".into()),
        n => out.push(format!("✔ 用户 {} 共有 {n} 个公钥可以登录", l.user)),
    }
    if l.used.is_none() && !keys.is_empty() {
        out.push("  （未能从 sshd 日志确定当前连接使用的密钥）".into());
    }
    out
}

/// ~/.ssh 与 authorized_keys 的权限检查：属主不对或允许组 / 其他用户写入时，
/// sshd（StrictModes）会拒绝密钥登录。
fn perm_issues(ctx: &Ctx, dir: &str, path: &str) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let mut v = Vec::new();
    for (p, want) in [(dir, "700"), (path, "600")] {
        let Ok(m) = std::fs::metadata(ctx.path(p)) else {
            continue;
        };
        if m.uid() != ctx.user.uid {
            v.push(format!("{p} 的属主不是 {}，sshd 会拒绝密钥登录", ctx.user.name));
        }
        if m.mode() & 0o022 != 0 {
            v.push(format!(
                "{p} 的权限是 {:o}，组或其他用户可写，sshd 会拒绝密钥登录；修复：chmod {want} {p}",
                m.mode() & 0o777
            ));
        }
    }
    v
}

pub fn show(ctx: &Ctx) -> Plan {
    let mut p = Plan::new(Risk::Safe);
    let ctx = ctx.clone();
    let title = format!("公钥列表 · 用户 {}", ctx.user.name);
    p.steps.push(Step::Report(
        title,
        native(move |out| {
            let path = authorized_keys(&ctx);
            let dir = format!("{}/.ssh", ctx.user.home.trim_end_matches('/'));
            let text = ctx.read_priv(&path);
            let used = current_login_fp(&ctx);
            let lines = listing(&Listing {
                user: &ctx.user.name,
                path: &path,
                text: text.as_deref(),
                used: used.as_deref(),
                password_off: password_off(&ctx),
                perm_issues: perm_issues(&ctx, &dir, &path),
            });
            for l in lines {
                out(l);
            }
            Ok(())
        }),
    ));
    p
}

// ─── 删除 ───────────────────────────────────────────────────────

/// 删除弹窗中的勾选项：(指纹, 说明)。
pub fn pick_items(ctx: &Ctx) -> Result<Vec<(String, String)>, String> {
    let path = authorized_keys(ctx);
    let (keys, _) = parse_file(&ctx.read_priv(&path).unwrap_or_default());
    if keys.is_empty() {
        return Err(format!("用户 {} 还没有任何公钥（{path}）", ctx.user.name));
    }
    let used = current_login_fp(ctx);
    Ok(keys
        .iter()
        .map(|e| {
            let comment = if e.key.comment.is_empty() {
                "（无备注）"
            } else {
                &e.key.comment
            };
            let mark = if used.as_deref() == Some(e.fp.as_str()) {
                " ← 当前使用"
            } else {
                ""
            };
            (e.fp.clone(), format!("{comment}  {} {}{mark}", e.label, e.short_fp()))
        })
        .collect())
}

/// 删除指纹为 `fps` 的公钥（authorized_keys 中其余内容原样保留）。
pub fn remove(ctx: &Ctx, fps: &[&str]) -> Result<Plan, String> {
    if fps.is_empty() {
        return Err("请至少勾选一个要删除的公钥".into());
    }
    let path = authorized_keys(ctx);
    let text = ctx.read_priv(&path).ok_or_else(|| format!("没有公钥文件 {path}"))?;
    let mut kept = String::new();
    let mut removed = Vec::new();
    let mut remaining = 0;
    for line in text.lines() {
        match parse_line(line) {
            Some(e) if fps.contains(&e.fp.as_str()) => removed.push(e),
            Some(_) => {
                remaining += 1;
                kept.push_str(line);
                kept.push('\n');
            }
            None => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    if removed.is_empty() {
        return Err("所选公钥已不在文件中（可能已被删除）".into());
    }
    let user = ctx.user.name.clone();
    if remaining == 0 && password_off(ctx) {
        return Err(format!(
            "删除后用户 {user} 将没有任何公钥，而密码登录已关闭，断开后就再也无法登录。请先导入新的公钥，或在「关闭密码登录」中重新允许密码登录"
        ));
    }
    let used = current_login_fp(ctx);
    let removing_used = used.as_deref().is_some_and(|u| removed.iter().any(|e| e.fp == u));
    let mut p = Plan::new(if removing_used || remaining == 0 {
        Risk::Danger
    } else {
        Risk::Change
    });
    for e in &removed {
        let comment = if e.key.comment.is_empty() {
            "（无备注）"
        } else {
            &e.key.comment
        };
        p.say(format!("删除公钥：{comment}  {} {}", e.label, e.fp));
    }
    // 自己管理自己的公钥不需要 root
    let own = |mut c: CommandSpec| {
        if ctx.user_is_self() {
            c.root = false;
        }
        c
    };
    p.run(own(backup(&path)));
    p.run(own(CommandSpec::write_file(&path, kept)).label(format!("写回 {path}（去掉所选公钥）")));
    if removing_used {
        p.note("其中包括当前连接正在使用的密钥：当前连接不会断开，但之后不能再用它登录");
    }
    if remaining == 0 {
        p.note(format!("删除后用户 {user} 没有任何公钥，只能用密码登录"));
    }
    let bak = backup_path(&path);
    let n = removed.len();
    p.report(move |out| {
        ok(out, format!("已删除 {n} 个公钥，用户 {user} 还剩 {remaining} 个"));
        if remaining == 0 {
            warn(out, "现在没有任何公钥，只能用密码登录");
        }
        if removing_used {
            warn(out, "已删除当前连接使用的密钥：断开前请确认还有其他方式可以登录");
        }
        info(out, format!("已备份原文件：{bak}"));
        info(out, format!("误删时恢复：cp -p {bak} {path}"));
        Ok(())
    });
    Ok(p)
}

// ─── 工具函数 ───────────────────────────────────────────────────

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

/// 标准 base64，不带 `=` 填充（与 ssh-keygen 指纹格式一致）。
fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDSLyXX5zxgCGl/Wem6uBiWPJqU6OGmHRYWO+QEz9RoY yuju-dev";

    #[test]
    fn sha256_and_fingerprint_match_ssh_keygen() {
        let hex: String = sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let e = parse_line(ED).unwrap();
        assert_eq!(e.label, "ED25519");
        // 与 ssh-keygen -lf 的输出一致
        assert_eq!(e.fp, "SHA256:gCXl/mBsLhILx9QVmwMdpo42a6umyX9zA8I9xKVxfpA");
        assert_eq!(e.short_fp(), "SHA256:gCXl/mBs…xfpA");
    }

    #[test]
    fn options_prefix_and_bad_lines() {
        let text = format!("# comment\nfrom=\"10.0.0.1,10.0.0.2\",command=\"echo a b\" {ED}\nssh-rsa broken\n\n");
        let (keys, bad) = parse_file(&text);
        assert_eq!(keys.len(), 1);
        assert_eq!(bad, 1);
        assert_eq!(keys[0].options, "from=\"10.0.0.1,10.0.0.2\",command=\"echo a b\"");
        assert_eq!(keys[0].key.comment, "yuju-dev");
    }

    #[test]
    fn login_fingerprint_from_log() {
        let log = "Accepted publickey for root from 1.2.3.4 port 1111 ssh2: ED25519 SHA256:old\n\
                   Accepted password for root from 1.2.3.4 port 2222 ssh2\n\
                   Accepted publickey for root from 1.2.3.4 port 3333 ssh2: RSA SHA256:new\n";
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            find_login_fp(log, "root", ip, Some(1111)).as_deref(),
            Some("SHA256:old")
        );
        assert_eq!(find_login_fp(log, "root", ip, None).as_deref(), Some("SHA256:new"));
        assert_eq!(find_login_fp(log, "admin", ip, None), None);
    }

    #[test]
    fn listing_marks_current_key_and_warns() {
        let e = parse_line(ED).unwrap();
        let text = format!("{ED}\n");
        let out = listing(&Listing {
            user: "root",
            path: "/root/.ssh/authorized_keys",
            text: Some(&text),
            used: Some(&e.fp),
            password_off: true,
            perm_issues: vec![],
        })
        .join("\n");
        assert!(out.contains("1. yuju-dev   ← 当前连接正在使用"), "{out}");
        assert!(out.contains("ED25519  SHA256:"), "{out}");
        assert!(out.contains("✔ 用户 root 共有 1 个公钥"), "{out}");
        let out = listing(&Listing {
            user: "root",
            path: "/root/.ssh/authorized_keys",
            text: Some(""),
            used: None,
            password_off: true,
            perm_issues: vec![],
        })
        .join("\n");
        assert!(out.contains("✘ 没有任何公钥"), "{out}");
    }
}
