//! 配置文件：`$XDG_CONFIG_HOME/yuju/config.toml`（默认 `~/.config/yuju/config.toml`）。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// 系统概览刷新间隔（毫秒）。
    pub refresh_ms: u64,
    /// 界面主题：auto（自动探测终端背景）| dark | light。
    pub theme: String,
    /// 流量图画法：auto（识别到 Termux 时用柱图，其他终端用点线）| dots（点线）| bars（柱图）。
    pub chart: String,
    /// 界面语言：zh（中文，默认）| en（English）。在界面中切换后保存在 ~/.config/yuju/language，优先于这里。
    pub language: String,
    pub network: NetworkConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetworkConfig {
    /// 启动时查询出口 IP 与运营商（访问 ipinfo.io / ipify）；设为 false 则不联网查询。
    pub lookup_public_ip: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            refresh_ms: 1000,
            theme: "auto".into(),
            chart: "auto".into(),
            language: "zh".into(),
            network: NetworkConfig::default(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self { lookup_public_ip: true }
    }
}

impl Config {
    pub fn default_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("yuju").join("config.toml"))
    }

    /// 读取配置；文件不存在时使用默认值，格式错误则报错。
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let Some(path) = path.map(Path::to_path_buf).or_else(Self::default_path) else {
            return Ok(Self::default());
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).map_err(|e| anyhow::anyhow!("配置文件 {} 有误: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow::anyhow!("无法读取 {}: {e}", path.display())),
        }
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.refresh_ms = cfg.refresh_ms.clamp(250, 10_000);
        Ok(cfg)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_config_uses_defaults() {
        // 旧版本的字段（targets、container）被忽略
        let c = Config::parse("refresh_ms = 50\n[network]\ntargets = [\"x\"]\nlookup_public_ip = false\n[container]\nengine = \"docker\"\n").unwrap();
        assert_eq!(c.refresh_ms, 250);
        assert!(!c.network.lookup_public_ip);
        assert_eq!(c.theme, "auto");
        assert_eq!(c.chart, "auto");
        assert_eq!(Config::parse("chart = \"bars\"").unwrap().chart, "bars");
    }

    #[test]
    fn empty_and_roundtrip() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        let d = Config::default();
        assert_eq!(Config::parse(&d.to_toml()).unwrap(), d);
    }

    #[test]
    fn invalid_config_is_error() {
        assert!(Config::parse("refresh_ms = \"fast\"").is_err());
    }

    #[test]
    fn missing_file_is_default() {
        let c = Config::load(Some(Path::new("/nonexistent/yuju.toml"))).unwrap();
        assert_eq!(c, Config::default());
    }
}
