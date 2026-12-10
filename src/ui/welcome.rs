//! 首次使用：选择界面语言（默认按服务器位置推荐），再阅读并同意使用须知与免责声明。
//!
//! 语言选择保存在 `~/.config/yuju/language`（见 i18n），同意记录保存在
//! `~/.config/yuju/accepted`；条款有实质修改时提高 TERMS_VERSION，用户需重新同意。

use std::path::PathBuf;

use crate::i18n::Lang;

/// 条款版本：修改条款内容时加 1。
pub const TERMS_VERSION: u32 = 1;

fn accepted_path() -> Option<PathBuf> {
    crate::config::Config::default_path().map(|p| p.with_file_name("accepted"))
}

/// 是否已同意当前版本的条款。
pub fn accepted() -> bool {
    let Some(text) = accepted_path().and_then(|p| std::fs::read_to_string(p).ok()) else {
        return false;
    };
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("terms="))
        .any(|v| v.trim().parse::<u32>().is_ok_and(|v| v >= TERMS_VERSION))
}

/// 记录同意（失败时忽略：下次启动会再询问一次，不影响本次使用）。
pub fn accept() {
    if cfg!(test) {
        return;
    }
    if let Some(p) = accepted_path() {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, format!("terms={TERMS_VERSION}\n"));
    }
}

/// 按服务器出口 IP 所在地推荐的语言：中国大陆、港澳台与新加坡推荐中文，其他地区推荐英文；
/// 还不知道位置时（查询中或已关闭查询）推荐中文。
pub fn recommended(country: Option<&str>) -> Lang {
    match country {
        Some(c) if !matches!(c, "CN" | "HK" | "MO" | "TW" | "SG") => Lang::En,
        _ => Lang::Zh,
    }
}

/// 使用须知与免责声明的正文（按当前语言）。
pub fn terms() -> &'static [&'static str] {
    if crate::i18n::is_zh() { TERMS_ZH } else { TERMS_EN }
}

const TERMS_ZH: &[&str] = &[
    "YujuToolBox 是开源的 Linux 运维工具箱，按「现状」提供，不附带任何明示或暗示的担保。",
    "",
    "1. 风险：许多功能会以 root 权限修改系统（SSH、防火墙、内核参数、软件包、Docker 等），操作不当可能导致服务中断、无法远程登录或数据丢失。",
    "2. 确认：每个操作执行前都会展示完整命令并请求确认，请仔细阅读后再执行；建议先在测试环境中使用，并提前备份重要数据或创建快照。",
    "3. 外部脚本与程序：部分功能会下载并运行第三方的脚本或程序（如测试脚本、Docker 安装脚本、Speedtest），其内容由第三方维护，工具箱无法保证其安全与可用。",
    "4. 合法使用：请仅在您拥有或已获授权管理的服务器上使用，并遵守当地法律法规与服务商的条款。",
    "5. 免责：因使用或无法使用本工具造成的任何直接或间接损失，作者与贡献者不承担责任。",
    "",
    "选择「同意」即表示您已阅读、理解并接受以上条款；不同意将退出工具箱。",
];

const TERMS_EN: &[&str] = &[
    "YujuToolBox is an open-source Linux ops toolbox provided “as is”, without warranty of any kind, express or implied.",
    "",
    "1. Risk: many items change the system as root (SSH, firewall, kernel parameters, packages, Docker…). Mistakes can cause outages, lost remote access or data loss.",
    "2. Confirmation: every operation shows the full commands and asks for confirmation first. Read them carefully; try a test machine first and back up important data or take a snapshot.",
    "3. External scripts and programs: some items download and run third-party scripts or programs (benchmarks, the Docker install script, Speedtest). They are maintained by third parties and the toolbox cannot guarantee their safety or availability.",
    "4. Lawful use: use it only on servers you own or are authorized to manage, and follow local laws and your provider's terms.",
    "5. Disclaimer: the authors and contributors are not liable for any direct or indirect damage arising from the use of, or inability to use, this tool.",
    "",
    "Choosing “Agree” means you have read, understood and accepted these terms; otherwise the toolbox will exit.",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommendation_by_location() {
        assert_eq!(recommended(Some("CN")), Lang::Zh);
        assert_eq!(recommended(Some("HK")), Lang::Zh);
        assert_eq!(recommended(Some("JP")), Lang::En);
        assert_eq!(recommended(Some("US")), Lang::En);
        assert_eq!(recommended(None), Lang::Zh);
        assert_eq!(TERMS_ZH.len(), TERMS_EN.len());
    }
}
