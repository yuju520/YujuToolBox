//! 包管理器识别与常用工具目录。
//!
//! 常用工具只通过发行版官方软件源安装。

use crate::exec::{CommandSpec, which};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum PackageManager {
    Apt,
    Dnf,
    Yum,
    Pacman,
    Apk,
    Zypper,
}

impl PackageManager {
    pub const ALL: [PackageManager; 6] = [
        PackageManager::Apt,
        PackageManager::Dnf,
        PackageManager::Yum,
        PackageManager::Pacman,
        PackageManager::Apk,
        PackageManager::Zypper,
    ];

    pub fn binary(self) -> &'static str {
        match self {
            PackageManager::Apt => "apt-get",
            PackageManager::Dnf => "dnf",
            PackageManager::Yum => "yum",
            PackageManager::Pacman => "pacman",
            PackageManager::Apk => "apk",
            PackageManager::Zypper => "zypper",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PackageManager::Apt => "apt",
            other => other.binary(),
        }
    }

    pub fn detect() -> Option<Self> {
        Self::detect_with(|b| which(b).is_some())
    }

    pub fn detect_with(has: impl Fn(&str) -> bool) -> Option<Self> {
        Self::ALL.into_iter().find(|pm| has(pm.binary()))
    }

    fn cmd(self, args: &[&str]) -> CommandSpec {
        let spec = CommandSpec::new(self.binary(), args.iter().copied()).root();
        if self == PackageManager::Apt {
            spec.env("DEBIAN_FRONTEND", "noninteractive")
        } else {
            spec
        }
    }

    /// 安装软件包（apt 会先刷新索引，避免新系统索引为空导致失败）。
    pub fn install(self, packages: &[&str]) -> Vec<CommandSpec> {
        let mut out = Vec::new();
        let mut args: Vec<&str> = match self {
            PackageManager::Apt => {
                out.push(self.cmd(&["update"]));
                vec!["install", "-y"]
            }
            PackageManager::Dnf | PackageManager::Yum => vec!["install", "-y"],
            PackageManager::Pacman => vec!["-S", "--needed", "--noconfirm"],
            PackageManager::Apk => vec!["add"],
            PackageManager::Zypper => vec!["--non-interactive", "install"],
        };
        args.extend_from_slice(packages);
        out.push(self.cmd(&args));
        out
    }

    pub fn remove(self, packages: &[&str]) -> Vec<CommandSpec> {
        let mut args: Vec<&str> = match self {
            PackageManager::Apt => vec!["remove", "-y"],
            PackageManager::Dnf | PackageManager::Yum => vec!["remove", "-y"],
            PackageManager::Pacman => vec!["-R", "--noconfirm"],
            PackageManager::Apk => vec!["del"],
            PackageManager::Zypper => vec!["--non-interactive", "remove"],
        };
        args.extend_from_slice(packages);
        vec![self.cmd(&args)]
    }

    /// 刷新索引并升级全部软件包。
    pub fn upgrade(self) -> Vec<CommandSpec> {
        match self {
            PackageManager::Apt => vec![self.cmd(&["update"]), self.cmd(&["upgrade", "-y"])],
            PackageManager::Dnf | PackageManager::Yum => vec![self.cmd(&["upgrade", "-y"])],
            PackageManager::Pacman => vec![self.cmd(&["-Syu", "--noconfirm"])],
            PackageManager::Apk => vec![self.cmd(&["update"]), self.cmd(&["upgrade"])],
            PackageManager::Zypper => vec![self.cmd(&["--non-interactive", "update"])],
        }
    }

    /// 清理无用依赖与下载缓存。
    pub fn clean(self) -> Vec<CommandSpec> {
        match self {
            PackageManager::Apt => vec![self.cmd(&["autoremove", "-y"]), self.cmd(&["clean"])],
            PackageManager::Dnf | PackageManager::Yum => {
                vec![self.cmd(&["autoremove", "-y"]), self.cmd(&["clean", "all"])]
            }
            PackageManager::Pacman => vec![self.cmd(&["-Sc", "--noconfirm"])],
            PackageManager::Apk => vec![self.cmd(&["cache", "clean"])],
            PackageManager::Zypper => vec![self.cmd(&["clean", "--all"])],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Basic,
    Monitor,
    Network,
    Terminal,
    Security,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Basic => "基础",
            Category::Monitor => "监控",
            Category::Network => "网络",
            Category::Terminal => "终端",
            Category::Security => "安全",
        }
    }
}

/// 工具目录中的一项。
#[derive(Debug, Clone)]
pub struct Tool {
    pub id: &'static str,
    pub description: &'static str,
    pub category: Category,
    /// 用于判断是否已安装的可执行文件名。
    pub binary: &'static str,
    /// 各包管理器下的包名；不在表中则与 id 相同；`None` 表示该源中没有。
    pub overrides: &'static [(PackageManager, Option<&'static str>)],
}

impl Tool {
    pub fn package(&self, pm: PackageManager) -> Option<&'static str> {
        match self.overrides.iter().find(|(p, _)| *p == pm) {
            Some((_, pkg)) => *pkg,
            None => Some(self.id),
        }
    }

    pub fn installed(&self) -> bool {
        which(self.binary).is_some()
    }
}

use PackageManager::*;

pub const CATALOG: &[Tool] = &[
    Tool {
        id: "curl",
        description: "HTTP 请求与下载",
        category: Category::Basic,
        binary: "curl",
        overrides: &[],
    },
    Tool {
        id: "wget",
        description: "文件下载",
        category: Category::Basic,
        binary: "wget",
        overrides: &[],
    },
    Tool {
        id: "git",
        description: "版本控制",
        category: Category::Basic,
        binary: "git",
        overrides: &[],
    },
    Tool {
        id: "unzip",
        description: "解压 zip",
        category: Category::Basic,
        binary: "unzip",
        overrides: &[],
    },
    Tool {
        id: "tar",
        description: "打包与解包",
        category: Category::Basic,
        binary: "tar",
        overrides: &[],
    },
    Tool {
        id: "rsync",
        description: "增量同步与备份",
        category: Category::Basic,
        binary: "rsync",
        overrides: &[],
    },
    Tool {
        id: "jq",
        description: "命令行 JSON 处理",
        category: Category::Basic,
        binary: "jq",
        overrides: &[],
    },
    Tool {
        id: "nano",
        description: "简单易用的编辑器",
        category: Category::Terminal,
        binary: "nano",
        overrides: &[],
    },
    Tool {
        id: "vim",
        description: "强大的编辑器",
        category: Category::Terminal,
        binary: "vim",
        overrides: &[],
    },
    Tool {
        id: "tmux",
        description: "终端复用，断线不中断任务",
        category: Category::Terminal,
        binary: "tmux",
        overrides: &[],
    },
    Tool {
        id: "fzf",
        description: "模糊查找文件与历史",
        category: Category::Terminal,
        binary: "fzf",
        overrides: &[],
    },
    Tool {
        id: "zsh",
        description: "增强型 shell",
        category: Category::Terminal,
        binary: "zsh",
        overrides: &[],
    },
    Tool {
        id: "starship",
        description: "跨 shell 的美化提示符",
        category: Category::Terminal,
        binary: "starship",
        overrides: &[(Yum, None), (Dnf, None)],
    },
    Tool {
        id: "htop",
        description: "交互式进程查看",
        category: Category::Monitor,
        binary: "htop",
        overrides: &[],
    },
    Tool {
        id: "btop",
        description: "现代化资源监控",
        category: Category::Monitor,
        binary: "btop",
        overrides: &[(Yum, None)],
    },
    Tool {
        id: "iftop",
        description: "按连接查看实时流量",
        category: Category::Monitor,
        binary: "iftop",
        overrides: &[],
    },
    Tool {
        id: "gdu",
        description: "快速磁盘占用分析",
        category: Category::Monitor,
        binary: "gdu",
        overrides: &[(Yum, None)],
    },
    Tool {
        id: "ncdu",
        description: "磁盘占用分析",
        category: Category::Monitor,
        binary: "ncdu",
        overrides: &[],
    },
    Tool {
        id: "sysstat",
        description: "iostat / sar 性能统计",
        category: Category::Monitor,
        binary: "iostat",
        overrides: &[],
    },
    Tool {
        id: "mtr",
        description: "路由追踪 + 丢包统计",
        category: Category::Network,
        binary: "mtr",
        overrides: &[(Apt, Some("mtr-tiny"))],
    },
    Tool {
        id: "traceroute",
        description: "经典路由追踪",
        category: Category::Network,
        binary: "traceroute",
        overrides: &[],
    },
    Tool {
        id: "dig",
        description: "DNS 查询（dig/nslookup）",
        category: Category::Network,
        binary: "dig",
        overrides: &[
            (Apt, Some("dnsutils")),
            (Dnf, Some("bind-utils")),
            (Yum, Some("bind-utils")),
            (Pacman, Some("bind")),
            (Apk, Some("bind-tools")),
            (Zypper, Some("bind-utils")),
        ],
    },
    Tool {
        id: "iperf3",
        description: "点对点带宽测试",
        category: Category::Network,
        binary: "iperf3",
        overrides: &[],
    },
    Tool {
        id: "speedtest-cli",
        description: "Speedtest 公网测速",
        category: Category::Network,
        binary: "speedtest-cli",
        overrides: &[(Apk, None), (Yum, None)],
    },
    Tool {
        id: "nmap",
        description: "端口扫描",
        category: Category::Network,
        binary: "nmap",
        overrides: &[],
    },
    Tool {
        id: "fail2ban",
        description: "自动封禁暴力破解 IP",
        category: Category::Security,
        binary: "fail2ban-client",
        overrides: &[],
    },
    Tool {
        id: "ufw",
        description: "简单防火墙",
        category: Category::Security,
        binary: "ufw",
        overrides: &[(Yum, None), (Dnf, None)],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(cmds: &[CommandSpec]) -> Vec<String> {
        cmds.iter()
            .map(|c| c.display_with(crate::exec::Privilege::Root))
            .collect()
    }

    #[test]
    fn detection_order() {
        assert_eq!(PackageManager::detect_with(|b| b == "dnf" || b == "yum"), Some(Dnf));
        assert_eq!(PackageManager::detect_with(|b| b == "apk"), Some(Apk));
        assert_eq!(PackageManager::detect_with(|_| false), None);
    }

    #[test]
    fn apt_install_refreshes_index_noninteractively() {
        let cmds = Apt.install(&["curl", "mtr-tiny"]);
        assert_eq!(
            joined(&cmds),
            [
                "env DEBIAN_FRONTEND=noninteractive apt-get update",
                "env DEBIAN_FRONTEND=noninteractive apt-get install -y curl mtr-tiny"
            ]
        );
        assert!(cmds.iter().all(|c| c.root));
    }

    #[test]
    fn other_managers() {
        assert_eq!(joined(&Pacman.install(&["jq"])), ["pacman -S --needed --noconfirm jq"]);
        assert_eq!(joined(&Apk.install(&["jq"])), ["apk add jq"]);
        assert_eq!(
            joined(&Zypper.install(&["jq"])),
            ["zypper --non-interactive install jq"]
        );
        assert_eq!(joined(&Dnf.upgrade()), ["dnf upgrade -y"]);
        assert_eq!(joined(&Yum.clean()), ["yum autoremove -y", "yum clean all"]);
        assert_eq!(joined(&Apk.remove(&["x"])), ["apk del x"]);
    }

    #[test]
    fn package_names_per_manager() {
        let dig = CATALOG.iter().find(|t| t.id == "dig").unwrap();
        assert_eq!(dig.package(Apt), Some("dnsutils"));
        assert_eq!(dig.package(Apk), Some("bind-tools"));
        let st = CATALOG.iter().find(|t| t.id == "starship").unwrap();
        assert_eq!(st.package(Dnf), None);
        assert_eq!(st.package(Apt), Some("starship"));
    }

    #[test]
    fn catalog_ids_unique() {
        let mut ids: Vec<_> = CATALOG.iter().map(|t| t.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CATALOG.len());
    }
}
