//! Docker 管理：容器、Compose 项目、镜像的日常管理，以及安装、卸载、清理、
//! 镜像源、IPv6、日志限制。
//!
//! 所有 daemon.json 的修改都在 Rust 中解析合并（保留已有的其他配置），
//! 写入前备份，`dockerd --validate` 或重启失败时自动还原。
//!
//! 容器、项目与镜像的列表在探测环境时读取一次（[`DockerState`]），勾选列表、
//! 状态徽标与命令预览都基于这份快照；执行完任何任务后会重新读取。

use serde_json::{Map, Value, json};

use super::report::{self, fail, info, ok, warn};
use super::{Category, Ctx, Family, Input, Item, PickSpec, Plan, Risk, backup, enable_now, no_status, restore};
use crate::exec::{CommandSpec, OutputFormat, Privilege};
use crate::pkg::PackageManager;
use crate::system::human_bytes;
use std::sync::{Arc, Mutex};

pub const DAEMON: &str = "/etc/docker/daemon.json";

pub fn items() -> Vec<Item> {
    // 安装、卸载、清理放在最前；日常管理其次；daemon.json 设置在后
    let mut v = setup_items();
    v.extend(manage_items());
    v.extend(config_items());
    v
}

/// 容器、Compose 项目、镜像的日常管理。
fn manage_items() -> Vec<Item> {
    vec![
        Item {
            id: "docker.containers",
            title: "容器管理",
            category: Category::Docker,
            summary: "查看所有容器的状态、端口与 CPU / 内存占用；勾选容器后启动、停止、重启、查看日志或删除。",
            input: Input::Choice {
                prompt: "容器管理",
                options: &[
                    ("list", "查看容器（状态、端口、资源占用）"),
                    ("start", "启动容器…"),
                    ("stop", "停止容器…"),
                    ("restart", "重启容器…"),
                    ("logs", "查看日志（最近 200 行）…"),
                    ("remove", "删除容器…"),
                ],
                custom: None,
                pick: Some(PickSpec {
                    options: &["start", "stop", "restart", "logs", "remove"],
                    prompt: "勾选容器",
                    items: container_picks,
                    danger: &["remove"],
                }),
            },
            status: |c| {
                let d = c.docker.as_ref()?;
                if d.error.is_some() {
                    return Some("无法读取".into());
                }
                let running = d.containers.iter().filter(|x| x.running()).count();
                Some(format!("运行 {running} / 共 {}", d.containers.len()))
            },
            plan: containers,
        },
        Item {
            id: "docker.compose",
            title: "Compose 项目",
            category: Category::Docker,
            summary: "管理用 docker compose 部署的项目：一键拉取新镜像并重建（更新）、启动、重启、停止或查看日志。",
            input: Input::Choice {
                prompt: "Compose 项目",
                options: &[
                    ("list", "查看项目"),
                    ("update", "更新：拉取新镜像并重建…"),
                    ("up", "启动…"),
                    ("restart", "重启…"),
                    ("stop", "停止…"),
                    ("logs", "查看日志（最近 100 行）…"),
                ],
                custom: None,
                pick: Some(PickSpec {
                    options: &["update", "up", "restart", "stop", "logs"],
                    prompt: "勾选项目",
                    items: project_picks,
                    danger: &[],
                }),
            },
            status: |c| {
                let d = c.docker.as_ref()?;
                d.error.is_none().then(|| format!("{} 个项目", d.projects.len()))
            },
            plan: compose,
        },
        Item {
            id: "docker.images",
            title: "镜像管理",
            category: Category::Docker,
            summary: "查看镜像的大小与使用情况，删除不再使用的镜像释放磁盘空间。",
            input: Input::Choice {
                prompt: "镜像管理",
                options: &[("list", "查看镜像与磁盘占用"), ("remove", "删除未使用的镜像…")],
                custom: None,
                pick: Some(PickSpec {
                    options: &["remove"],
                    prompt: "勾选要删除的镜像（只列出没有容器使用的）",
                    items: image_picks,
                    danger: &["remove"],
                }),
            },
            status: |c| {
                let d = c.docker.as_ref()?;
                d.error.is_none().then(|| format!("{} 个镜像", d.images.len()))
            },
            plan: images,
        },
    ]
}

/// 安装、卸载与清理。
fn setup_items() -> Vec<Item> {
    vec![
        Item {
            id: "docker.install",
            title: "安装 Docker",
            category: Category::Docker,
            summary: "使用 Docker 官方安装脚本（get.docker.com）安装 Docker CE 与 compose 插件；出口 IP 在中国大陆时自动使用阿里云镜像。",
            input: Input::Choice {
                prompt: "安装来源",
                options: &[
                    ("auto", "自动（按出口 IP 选择）"),
                    ("official", "Docker 官方源"),
                    ("aliyun", "阿里云镜像（中国大陆服务器）"),
                ],
                custom: None,
                pick: None,
            },
            status: |c| {
                Some(match c.docker_version {
                    Some((a, b)) => format!("{a}.{b}"),
                    None if c.has("docker") => "已安装".into(),
                    None => "未安装".into(),
                })
            },
            plan: install,
        },
        Item {
            id: "docker.uninstall",
            title: "卸载 Docker",
            category: Category::Docker,
            summary: "停止 Docker 并卸载相关软件包；可选择同时删除所有镜像、容器与数据卷。",
            input: Input::Choice {
                prompt: "卸载方式",
                options: &[
                    ("keep", "仅卸载程序，保留 /var/lib/docker 数据"),
                    ("purge", "卸载并删除全部镜像、容器、数据卷与配置"),
                ],
                custom: None,
                pick: None,
            },
            status: no_status,
            plan: uninstall,
        },
        Item {
            id: "docker.clean",
            title: "清理 Docker",
            category: Category::Docker,
            summary: "清理停止的容器、无用网络、悬空镜像与构建缓存，前后显示空间占用。",
            input: Input::Choice {
                prompt: "清理范围",
                options: &[
                    ("basic", "常规：停止的容器、悬空镜像、无用网络、构建缓存"),
                    ("all", "深度：另外删除所有未被容器使用的镜像"),
                    ("volumes", "彻底：另外删除未使用的数据卷（数据不可恢复）"),
                ],
                custom: None,
                pick: None,
            },
            status: no_status,
            plan: clean,
        },
        Item {
            id: "docker.update",
            title: "更新 Docker",
            category: Category::Docker,
            summary: "检查 Docker 软件包（docker-ce、containerd、compose 插件等）是否有新版本，可选择只升级 Docker 相关的软件包；升级时 Docker 会自动重启，设置了重启策略的容器随之恢复。",
            input: Input::Choice {
                prompt: "操作",
                options: &[
                    ("check", "检查更新（刷新软件源后列出可更新的 Docker 软件包）"),
                    ("upgrade", "升级 Docker 相关的软件包"),
                ],
                custom: None,
                pick: None,
            },
            status: update_status,
            plan: update,
        },
    ]
}

/// daemon.json 中的设置：镜像源、IPv6、日志限制。
fn config_items() -> Vec<Item> {
    vec![
        Item {
            id: "docker.mirror",
            title: "更换 Docker 源",
            category: Category::Docker,
            summary: "设置 Docker Hub 镜像加速地址（registry-mirrors），保留 daemon.json 中的其他配置。",
            input: Input::Text {
                prompt: "镜像源地址",
                hint: "https:// 开头，多个用逗号分隔；留空则清除镜像源",
                default: |c| mirrors(c).join(", "),
                example: None,
            },
            status: |c| {
                c.has("docker").then(|| match mirrors(c).len() {
                    0 => "未设置".into(),
                    n => format!("{n} 个"),
                })
            },
            plan: mirror,
        },
        Item {
            id: "docker.ipv6",
            title: "Docker IPv6",
            category: Category::Docker,
            summary: "开启时为默认 bridge 网络分配 IPv6（ULA 地址段 + ip6tables NAT），容器可以通过宿主机的 IPv6 出站；关闭时只从 daemon.json 中移除 IPv6 相关配置，不影响其他配置。",
            input: Input::Choice {
                prompt: "Docker IPv6",
                options: &[("on", "开启 Docker IPv6"), ("off", "关闭 Docker IPv6")],
                custom: None,
                pick: None,
            },
            status: |c| c.has("docker").then(|| ipv6_label(c)),
            plan: |c, input| match input {
                "off" => ipv6_off(c, input),
                _ => ipv6_on(c, input),
            },
        },
        Item {
            id: "docker.logs",
            title: "Docker 日志限制",
            category: Category::Docker,
            summary: "Docker 默认不限制容器日志的大小，长期运行的容器日志可能占满磁盘。这里设置每个容器最多保留几个日志文件、每个多大，写满后自动删除最旧的。",
            input: Input::Text {
                prompt: "单个日志大小,保留个数",
                hint: "如 20m,3 表示每个容器最多 3 个 20MB 的日志文件",
                default: |c| {
                    let m = load(c).unwrap_or_default();
                    let opts = &m.get("log-opts").cloned().unwrap_or(Value::Null);
                    match (opts["max-size"].as_str(), opts["max-file"].as_str()) {
                        (Some(s), Some(f)) => format!("{s},{f}"),
                        _ => "20m,3".into(),
                    }
                },
                example: None,
            },
            status: |c| c.has("docker").then(|| log_limit_status(c)),
            plan: logs,
        },
    ]
}

// ─── 容器、项目、镜像的快照 ─────────────────────────────────────

/// 一个容器（`docker ps -a` 的一行）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// running / exited / paused / created / restarting / dead
    pub state: String,
    /// 原始状态文字，如 `Up 3 days (healthy)`、`Exited (1) 2 hours ago`。
    pub status: String,
    pub ports: String,
    /// 所属 Compose 项目（标签 com.docker.compose.project）。
    pub project: String,
}

impl Container {
    pub fn running(&self) -> bool {
        self.state == "running" || (self.state.is_empty() && self.status.starts_with("Up"))
    }
}

/// 一个 Compose 项目。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Project {
    pub name: String,
    /// 如 `running(2)`、`exited(1)`。
    pub status: String,
    pub config_files: Vec<String>,
}

/// 一个镜像。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Image {
    pub id: String,
    /// `仓库:标签`，无标签时为 `<none>`。
    pub name: String,
    pub size: String,
    pub created: String,
    /// 是否有容器（包括已停止的）在使用。
    pub used: bool,
}

/// Docker 的当前状态（探测环境时读取）。
#[derive(Debug, Clone, Default)]
pub struct DockerState {
    pub containers: Vec<Container>,
    pub projects: Vec<Project>,
    pub images: Vec<Image>,
    /// 可用的 compose 命令：`docker compose`（v2 插件）或 `docker-compose`。
    pub compose: Option<Vec<String>>,
    /// 无法读取的原因（Docker 未运行、没有权限等）。
    pub error: Option<String>,
}

/// 解析 `docker ps -a --format '{{json .}}'`。
pub fn parse_ps(text: &str) -> Vec<Container> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let labels = parse_labels(&s("Labels"));
            Container {
                id: s("ID"),
                name: s("Names").split(',').next().unwrap_or("").to_string(),
                image: s("Image"),
                state: s("State"),
                status: s("Status"),
                ports: s("Ports"),
                project: labels
                    .iter()
                    .find(|(k, _)| k == "com.docker.compose.project")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// 解析 `docker ps` 的 Labels（`k=v,k=v`；值中可能含逗号，如多个配置文件）。
fn parse_labels(s: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for part in s.split(',') {
        match part.split_once('=') {
            Some((k, v)) if !k.contains('/') => out.push((k.to_string(), v.to_string())),
            _ => {
                if let Some(last) = out.last_mut() {
                    last.1.push(',');
                    last.1.push_str(part);
                }
            }
        }
    }
    out
}

/// 解析 `docker compose ls -a --format json`。
pub fn parse_compose_ls(text: &str) -> Vec<Project> {
    serde_json::from_str::<Vec<Value>>(text.trim())
        .unwrap_or_default()
        .iter()
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            Project {
                name: s("Name"),
                status: s("Status"),
                config_files: s("ConfigFiles")
                    .split(',')
                    .map(str::trim)
                    .filter(|f| !f.is_empty())
                    .map(String::from)
                    .collect(),
            }
        })
        .filter(|p| !p.name.is_empty())
        .collect()
}

/// 解析 `docker images --format '{{json .}}'`，并标记被容器使用的镜像。
pub fn parse_images(text: &str, containers: &[Container]) -> Vec<Image> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let (repo, tag, id) = (s("Repository"), s("Tag"), s("ID"));
            let name = if repo == "<none>" {
                "<none>".to_string()
            } else {
                format!("{repo}:{tag}")
            };
            let used = containers.iter().any(|c| {
                c.image == name || (tag == "latest" && c.image == repo) || (!id.is_empty() && c.image.starts_with(&id))
            });
            Image {
                id,
                name,
                size: s("Size"),
                created: s("CreatedSince"),
                used,
            }
        })
        .collect()
}

/// 读取 Docker 的当前状态（需要 root 或 docker 组权限）。
pub fn detect(privilege: Privilege, has_legacy_compose: bool) -> DockerState {
    let run = |args: &[&str]| {
        crate::exec::capture_as(
            &CommandSpec::new("docker", args.iter().copied()).root(),
            privilege,
            std::time::Duration::from_secs(4),
        )
    };
    let containers = match run(&["ps", "-a", "--no-trunc", "--format", "{{json .}}"]) {
        Ok(t) => parse_ps(&t),
        Err(e) => {
            let msg = e.to_string();
            let error = if msg.contains("Cannot connect") || msg.contains("Is the docker daemon running") {
                "Docker 服务没有运行".to_string()
            } else if msg.contains("permission denied") || msg.contains("sudo") {
                "没有权限访问 Docker（需要 root 或 docker 组）".to_string()
            } else {
                format!("无法读取容器列表：{}", msg.lines().next().unwrap_or(""))
            };
            return DockerState {
                error: Some(error),
                ..Default::default()
            };
        }
    };
    let compose = if run(&["compose", "version", "--short"]).is_ok() {
        Some(vec!["docker".to_string(), "compose".to_string()])
    } else if has_legacy_compose {
        Some(vec!["docker-compose".to_string()])
    } else {
        None
    };
    let mut projects = match &compose {
        Some(c) if c.len() == 2 => run(&["compose", "ls", "-a", "--format", "json"])
            .map(|t| parse_compose_ls(&t))
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    // 没有 compose ls 时（旧版 docker-compose），按容器标签整理出项目名
    for c in &containers {
        if !c.project.is_empty() && !projects.iter().any(|p| p.name == c.project) {
            projects.push(Project {
                name: c.project.clone(),
                ..Default::default()
            });
        }
    }
    let images = run(&["images", "--format", "{{json .}}"])
        .map(|t| parse_images(&t, &containers))
        .unwrap_or_default();
    DockerState {
        containers,
        projects,
        images,
        compose,
        error: None,
    }
}

/// 可以管理容器时返回状态快照。
fn docker_state(ctx: &Ctx) -> Result<&DockerState, String> {
    require_docker(ctx)?;
    let d = ctx.docker.as_ref().ok_or("还没有读取到 Docker 状态")?;
    match &d.error {
        Some(e) => Err(e.clone()),
        None => Ok(d),
    }
}

/// 状态文字的中文写法：`Up 3 days (healthy)` → `运行 3 天 · 健康`。
pub fn status_zh(status: &str) -> String {
    let mut s = status.trim().to_string();
    let mut tags = Vec::new();
    for (en, zh) in [
        ("(healthy)", "健康"),
        ("(unhealthy)", "不健康"),
        ("(health: starting)", "检查中"),
        ("(Paused)", "已暂停"),
    ] {
        if s.contains(en) {
            s = s.replace(en, "");
            tags.push(zh);
        }
    }
    let s = s.trim();
    let dur = |t: &str| -> String {
        let t = t.trim().trim_end_matches(" ago");
        let t = t
            .replace("Less than a second", "不到 1 秒")
            .replace("About a minute", "约 1 分钟")
            .replace("About an hour", "约 1 小时")
            .replace("an hour", "1 小时")
            .replace("a minute", "1 分钟");
        let mut out = t.clone();
        for (en, zh) in [
            ("seconds", "秒"),
            ("second", "秒"),
            ("minutes", "分钟"),
            ("minute", "分钟"),
            ("hours", "小时"),
            ("hour", "小时"),
            ("days", "天"),
            ("day", "天"),
            ("weeks", "周"),
            ("week", "周"),
            ("months", "个月"),
            ("month", "个月"),
            ("years", "年"),
            ("year", "年"),
        ] {
            if out.ends_with(en) {
                out = format!("{}{zh}", &out[..out.len() - en.len()]);
                break;
            }
        }
        out
    };
    let main = if let Some(rest) = s.strip_prefix("Up ") {
        format!("运行 {}", dur(rest))
    } else if let Some(rest) = s.strip_prefix("Exited ") {
        // Exited (1) 2 hours ago
        let (code, when) = rest
            .strip_prefix('(')
            .and_then(|r| r.split_once(')'))
            .map(|(c, w)| (c.trim(), w))
            .unwrap_or(("", rest));
        let when = dur(when);
        match code {
            "0" | "" => format!("已停止 · {when}前"),
            c => format!("异常退出（{c}）· {when}前"),
        }
    } else if s.starts_with("Restarting") {
        "反复重启中".to_string()
    } else if s == "Created" {
        "已创建，未启动".to_string()
    } else if s.starts_with("Removal") {
        "删除中".to_string()
    } else if s == "Dead" {
        "已失效".to_string()
    } else {
        s.to_string()
    };
    if tags.is_empty() {
        main
    } else {
        format!("{main} · {}", tags.join(" · "))
    }
}

/// 端口映射的简写：`0.0.0.0:80->80/tcp, :::80->80/tcp` → `80→80`。
pub fn ports_short(ports: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for p in ports.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        // 只暴露未映射的端口（如 80/tcp）不显示
        let Some((host, cont)) = p.split_once("->") else {
            continue;
        };
        let host = host.rsplit(':').next().unwrap_or(host);
        let cont = cont.strip_suffix("/tcp").unwrap_or(cont);
        let host_ip = p.split_once("->").map(|x| x.0).unwrap_or("");
        let local = host_ip.starts_with("127.0.0.1:") || host_ip.starts_with("[::1]:");
        let item = format!("{host}→{cont}{}", if local { "（仅本机）" } else { "" });
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out.join(", ")
}

fn container_picks(ctx: &Ctx, option: &str) -> Result<Vec<super::PickItem>, String> {
    let d = docker_state(ctx)?;
    let list: Vec<&Container> = d
        .containers
        .iter()
        .filter(|c| match option {
            "start" => !c.running(),
            "stop" | "restart" => c.running(),
            _ => true,
        })
        .collect();
    if list.is_empty() {
        return Err(match option {
            "start" => "没有已停止的容器".into(),
            "stop" | "restart" => "没有运行中的容器".into(),
            _ => "还没有任何容器".into(),
        });
    }
    let w = list
        .iter()
        .map(|c| super::display_width(&c.name))
        .max()
        .unwrap_or(0)
        .min(28);
    Ok(list
        .iter()
        .map(|c| {
            let icon = if c.running() { "●" } else { "○" };
            let name = super::pad_display(&c.name, w);
            (
                c.name.clone(),
                format!("{icon} {name}  {}  {}", status_zh(&c.status), c.image),
            )
        })
        .collect())
}

fn project_picks(ctx: &Ctx, option: &str) -> Result<Vec<super::PickItem>, String> {
    let d = docker_state(ctx)?;
    if d.compose.is_none() {
        return Err("没有检测到 docker compose，请先安装 Compose 插件".into());
    }
    let list: Vec<&Project> = d
        .projects
        .iter()
        .filter(|p| match option {
            // 拉取与启动需要配置文件
            "update" | "up" => !p.config_files.is_empty(),
            _ => true,
        })
        .collect();
    if list.is_empty() {
        return Err("没有找到 Compose 项目（用 docker compose up 部署过的项目才会出现在这里）".into());
    }
    let w = list
        .iter()
        .map(|p| super::display_width(&p.name))
        .max()
        .unwrap_or(0)
        .min(24);
    Ok(list
        .iter()
        .map(|p| {
            let n = d.containers.iter().filter(|c| c.project == p.name).count();
            let up = d
                .containers
                .iter()
                .filter(|c| c.project == p.name && c.running())
                .count();
            let file = p.config_files.first().map(String::as_str).unwrap_or("（未知配置文件）");
            (
                p.name.clone(),
                format!("{}  运行 {up}/{n}  {file}", super::pad_display(&p.name, w)),
            )
        })
        .collect())
}

fn image_picks(ctx: &Ctx, _: &str) -> Result<Vec<super::PickItem>, String> {
    let d = docker_state(ctx)?;
    let list: Vec<&Image> = d.images.iter().filter(|i| !i.used).collect();
    if list.is_empty() {
        return Err("没有未使用的镜像，所有镜像都有容器在用".into());
    }
    let w = list
        .iter()
        .map(|i| super::display_width(&i.name))
        .max()
        .unwrap_or(0)
        .min(40);
    Ok(list
        .iter()
        .map(|i| {
            (
                i.id.clone(),
                format!("{}  {:>8}  {}", super::pad_display(&i.name, w), i.size, i.created),
            )
        })
        .collect())
}

/// 把 `动作:名称1,名称2` 拆开，并确认名称都在当前列表中。
fn split_targets<'a>(input: &'a str, known: &[&str]) -> Result<(&'a str, Vec<&'a str>), String> {
    let (action, list) = input.split_once(':').unwrap_or((input, ""));
    let names: Vec<&str> = list.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
    if let Some(bad) = names.iter().find(|n| !known.contains(n)) {
        return Err(format!("找不到 {bad}，列表可能已变化，请重新选择"));
    }
    Ok((action, names))
}

/// 容器列表（带资源占用）的读取命令。
fn list_containers(ctx: &Ctx) -> CommandSpec {
    // Docker 24 起可以直接写 --format json，命令更易读
    let fmt = if ctx.docker_version.is_none_or(|v| v >= (24, 0)) {
        "json"
    } else {
        "'{{json .}}'"
    };
    CommandSpec::shell(&format!(
        "docker ps -a --format {fmt} && echo --- stats --- && docker stats --no-stream --format {fmt}"
    ))
    .root()
    .label("读取容器列表与 CPU / 内存占用")
    .format(OutputFormat::DockerList)
}

fn containers(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let d = docker_state(ctx)?;
    let known: Vec<&str> = d.containers.iter().map(|c| c.name.as_str()).collect();
    let (action, names) = split_targets(input, &known)?;
    if action == "list" || action.is_empty() {
        let mut p = Plan::new(Risk::Safe);
        p.run(list_containers(ctx));
        return Ok(p);
    }
    if names.is_empty() {
        return Err("请先勾选容器".into());
    }
    let mut p = Plan::new(Risk::Change);
    let docker = |args: Vec<&str>| CommandSpec::new("docker", args).root();
    match action {
        "start" | "stop" | "restart" => {
            let mut args = vec![action];
            args.extend(&names);
            p.run(docker(args));
            p.say("当前状态：");
            p.run(list_containers(ctx));
            if action != "start" {
                let compose: Vec<&str> = d
                    .containers
                    .iter()
                    .filter(|c| names.contains(&c.name.as_str()) && !c.project.is_empty())
                    .map(|c| c.name.as_str())
                    .collect();
                if !compose.is_empty() {
                    p.note(format!(
                        "{} 属于 Compose 项目，也可以在「Compose 项目」中整体管理",
                        compose.join("、")
                    ));
                }
            }
            if action == "stop" {
                p.note("设置了 restart: always 的容器在 Docker 重启或开机时仍会自动启动");
            }
        }
        "logs" => {
            p.risk = Risk::Safe;
            for n in &names {
                p.say(format!("── {n} 的最近 200 行日志 ──"));
                p.run(docker(vec!["logs", "--tail", "200", "--timestamps", n]).allow_fail());
            }
        }
        "remove" => {
            p.risk = Risk::Danger;
            let mut args = vec!["rm", "-f"];
            args.extend(&names);
            p.run(docker(args));
            let running: Vec<&str> = d
                .containers
                .iter()
                .filter(|c| names.contains(&c.name.as_str()) && c.running())
                .map(|c| c.name.as_str())
                .collect();
            if !running.is_empty() {
                p.note(format!("{} 正在运行，会先强制停止", running.join("、")));
            }
            p.note("只删除容器本身；数据卷与镜像保留，可在「清理 Docker」或「镜像管理」中删除");
            p.say("当前状态：");
            p.run(list_containers(ctx));
        }
        other => return Err(format!("未知操作 {other}")),
    }
    Ok(p)
}

fn compose(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let d = docker_state(ctx)?;
    let base = d
        .compose
        .clone()
        .ok_or("没有检测到 docker compose，请先安装 Compose 插件")?;
    let known: Vec<&str> = d.projects.iter().map(|p| p.name.as_str()).collect();
    let (action, names) = split_targets(input, &known)?;
    if action == "list" || action.is_empty() {
        let mut p = Plan::new(Risk::Safe);
        if base.len() == 2 {
            p.run(CommandSpec::new("docker", ["compose", "ls", "-a"]).root());
        } else {
            for pr in &d.projects {
                p.say(format!("· {}", pr.name));
            }
        }
        p.run(list_containers(ctx));
        return Ok(p);
    }
    if names.is_empty() {
        return Err("请先勾选项目".into());
    }
    let mut p = Plan::new(if action == "logs" { Risk::Safe } else { Risk::Change });
    for name in &names {
        let pr = d.projects.iter().find(|x| x.name == *name).expect("checked");
        let cmd = |extra: &[&str]| {
            let mut args: Vec<String> = base[1..].to_vec();
            args.extend(["-p".to_string(), pr.name.clone()]);
            for f in &pr.config_files {
                args.extend(["-f".to_string(), f.clone()]);
            }
            args.extend(extra.iter().map(|s| s.to_string()));
            CommandSpec::new(&base[0], args).root()
        };
        match action {
            "update" => {
                p.say(format!("── 更新 {name} ──"));
                p.run(cmd(&["pull"]));
                p.run(cmd(&["up", "-d", "--remove-orphans"]));
            }
            "up" => {
                p.run(cmd(&["up", "-d"]));
            }
            "restart" => {
                p.run(cmd(&["restart"]));
            }
            "stop" => {
                p.run(cmd(&["stop"]));
            }
            "logs" => {
                p.say(format!("── {name} 的最近日志 ──"));
                p.run(cmd(&["logs", "--tail", "100", "--no-color", "--timestamps"]).allow_fail());
            }
            other => return Err(format!("未知操作 {other}")),
        }
    }
    if action != "logs" {
        p.say("当前状态：");
        p.run(list_containers(ctx));
    }
    match action {
        "update" => {
            p.note("只有镜像有新版本的服务会被重建，会有几秒中断；数据卷保留");
            p.note("更新后旧镜像变为未使用，可在「镜像管理」或「清理 Docker」中删除");
        }
        "stop" => {
            p.note("容器保留，之后可以用「启动」恢复");
        }
        _ => {}
    }
    Ok(p)
}

fn images(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let d = docker_state(ctx)?;
    // 只允许删除没有容器使用的镜像
    let known: Vec<&str> = d.images.iter().filter(|i| !i.used).map(|i| i.id.as_str()).collect();
    let (action, ids) = split_targets(input, &known)?;
    let list = || {
        CommandSpec::new(
            "docker",
            [
                "images",
                "--format",
                "table {{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}",
            ],
        )
        .root()
    };
    if action == "list" || action.is_empty() {
        let mut p = Plan::new(Risk::Safe);
        p.run(list().label("镜像列表"));
        p.run(
            CommandSpec::new("docker", ["system", "df"])
                .root()
                .label("磁盘占用汇总"),
        );
        let unused = d.images.iter().filter(|i| !i.used).count();
        if unused > 0 {
            p.note(format!("有 {unused} 个镜像没有容器使用，可选择「删除未使用的镜像」"));
        }
        return Ok(p);
    }
    if ids.is_empty() {
        return Err("请先勾选镜像".into());
    }
    let mut p = Plan::new(Risk::Change);
    let mut args = vec!["rmi"];
    args.extend(&ids);
    p.run(CommandSpec::new("docker", args).root());
    p.run(
        CommandSpec::new("docker", ["system", "df"])
            .root()
            .label("删除后的磁盘占用"),
    );
    p.note("删除后需要时会重新拉取；有多个标签的镜像需要逐个删除标签");
    Ok(p)
}

/// 把 `docker ps` 与 `docker stats` 的 JSON 转换为容器表格。
#[derive(Debug, Default)]
pub struct ContainerTable {
    containers: Vec<Container>,
    /// 名称 → (CPU, 内存)
    stats: Vec<(String, String, String)>,
    in_stats: bool,
    other: Vec<String>,
}

impl crate::exec::LineFormat for ContainerTable {
    fn line(&mut self, raw: &str) -> Vec<String> {
        let t = raw.trim();
        if t == "--- stats ---" {
            self.in_stats = true;
            return Vec::new();
        }
        if !t.starts_with('{') {
            // 错误信息等原样显示
            if !t.is_empty() {
                self.other.push(raw.to_string());
                return vec![raw.to_string()];
            }
            return Vec::new();
        }
        if self.in_stats {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let mem = s("MemUsage").split('/').next().unwrap_or("").trim().to_string();
                self.stats.push((s("Name"), s("CPUPerc"), mem));
            }
        } else {
            self.containers.extend(parse_ps(t));
        }
        Vec::new()
    }

    fn finish(&mut self) -> Vec<String> {
        container_table(&self.containers, &self.stats)
    }
}

/// 容器表格：状态、名称、镜像、端口、CPU、内存，按运行中优先排列。
pub fn container_table(list: &[Container], stats: &[(String, String, String)]) -> Vec<String> {
    let running = list.iter().filter(|c| c.running()).count();
    let mut out = vec![format!("── 容器 · 运行 {running} / 共 {} ──", list.len())];
    if list.is_empty() {
        out.push("  还没有任何容器".into());
        return out;
    }
    let mut sorted: Vec<&Container> = list.iter().collect();
    sorted.sort_by_key(|c| (!c.running(), c.project.clone(), c.name.clone()));
    let rows: Vec<[String; 6]> = sorted
        .iter()
        .map(|c| {
            let st = stats.iter().find(|s| s.0 == c.name);
            [
                format!("{} {}", if c.running() { "●" } else { "○" }, c.name),
                status_zh(&c.status),
                c.image.clone(),
                ports_short(&c.ports),
                st.map(|s| s.1.clone()).unwrap_or_default(),
                st.map(|s| s.2.clone()).unwrap_or_default(),
            ]
        })
        .collect();
    let heads = ["名称", "状态", "镜像", "端口", "CPU", "内存"];
    let caps = [30, 24, 32, 30, 8, 12];
    let widths: Vec<usize> = (0..6)
        .map(|i| {
            rows.iter()
                .map(|r| super::display_width(&r[i]))
                .chain([super::display_width(heads[i])])
                .max()
                .unwrap_or(0)
                .min(caps[i])
        })
        .collect();
    let fmt = |cells: [&str; 6]| {
        let mut l = String::from(" ");
        for (i, c) in cells.iter().enumerate() {
            let c = super::truncate_display(c, widths[i]);
            l.push(' ');
            l.push_str(&super::pad_display(&c, widths[i]));
            l.push(' ');
        }
        l.trim_end().to_string()
    };
    out.push(fmt(heads));
    for r in &rows {
        out.push(fmt([&r[0], &r[1], &r[2], &r[3], &r[4], &r[5]]));
    }
    let bad: Vec<&str> = sorted
        .iter()
        .filter(|c| {
            let z = status_zh(&c.status);
            z.contains("异常退出") || z.contains("不健康") || z.contains("反复重启")
        })
        .map(|c| c.name.as_str())
        .collect();
    if bad.is_empty() {
        out.push(format!("✔ {running} 个容器运行中，没有异常"));
    } else {
        out.push(format!("! {} 状态异常，可选择「查看日志」了解原因", bad.join("、")));
    }
    out
}

// ─── daemon.json ───────────────────────────────────────────────

/// 读取 daemon.json；文件不存在或为空时返回空对象，无权读取或格式错误时报错。
pub fn load(ctx: &Ctx) -> Result<Map<String, Value>, String> {
    let Some(text) = ctx.read_priv(DAEMON) else {
        // 区分「不存在」与「无权读取」：读不到时当成空文件，写回时会丢掉其中的其他设置
        return match ctx.path(DAEMON).try_exists() {
            Ok(false) => Ok(Map::new()),
            _ => Err(format!(
                "无法读取 {DAEMON}，为避免覆盖其中的其他设置已停止：请以 root 运行 yuju"
            )),
        };
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(format!("{DAEMON} 不是 JSON 对象，请先手动修正")),
        Err(e) => Err(format!("{DAEMON} 格式错误（{e}），请先手动修正")),
    }
}

fn mirrors(ctx: &Ctx) -> Vec<String> {
    load(ctx)
        .ok()
        .and_then(|m| m.get("registry-mirrors").cloned())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

fn ipv6_label(ctx: &Ctx) -> String {
    let on = load(ctx).ok().and_then(|m| m.get("ipv6").and_then(Value::as_bool)) == Some(true);
    if on { "已开启" } else { "未开启" }.into()
}

fn require_docker(ctx: &Ctx) -> Result<(), String> {
    if ctx.has("docker") {
        Ok(())
    } else {
        Err("尚未安装 Docker，请先执行「安装 Docker」".into())
    }
}

/// 写入新的 daemon.json：备份 → 写入 → 校验 → 重启，失败时还原并再次重启。
pub fn write_daemon(ctx: &Ctx, p: &mut Plan, old: &Map<String, Value>, new: Map<String, Value>) {
    if *old == new {
        p.say("daemon.json 已是目标配置，无需修改");
        return;
    }
    let existed = ctx.exists(DAEMON);
    let undo = || {
        if existed {
            restore(DAEMON)
        } else {
            CommandSpec::new("rm", ["-f", DAEMON]).root()
        }
    };
    p.run(CommandSpec::new("install", ["-d", "-m", "755", "/etc/docker"]).root());
    if existed {
        p.run(backup(DAEMON));
    }
    let text = serde_json::to_string_pretty(&Value::Object(new)).unwrap_or_default() + "\n";
    if existed {
        let before = serde_json::to_string_pretty(&Value::Object(old.clone())).unwrap_or_default() + "\n";
        p.run(CommandSpec::edit_file(DAEMON, &before, text));
    } else {
        p.run(CommandSpec::write_file(DAEMON, text));
    }
    // dockerd --validate 自 23.0 起提供
    if ctx.has("dockerd") && ctx.docker_version.is_some_and(|v| v >= (23, 0)) {
        p.run(
            CommandSpec::new("dockerd", ["--validate", "--config-file", DAEMON])
                .root()
                .label("校验 daemon.json（失败自动还原）")
                .rollback(vec![undo()]),
        );
    }
    p.run(
        super::service(ctx, "restart", "docker")
            .label("重启 Docker（失败自动还原配置）")
            .rollback(vec![undo(), super::service(ctx, "restart", "docker")]),
    );
    p.note("重启 Docker 会短暂中断正在运行的容器（设置了 restart 策略的容器会自动恢复）");
}

// ─── 安装与卸载 ─────────────────────────────────────────────────

fn install(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    if ctx.has("docker") {
        return Err(match ctx.docker_version {
            Some((a, b)) => format!("Docker 已安装（{a}.{b}）"),
            None => "Docker 已安装".into(),
        });
    }
    let pm = ctx.require_pm()?;
    let cn = ctx.public.as_ref().and_then(|p| p.country.as_deref()) == Some("CN");
    let aliyun = match input {
        "aliyun" => true,
        "official" => false,
        _ => cn,
    };
    let mut p = Plan::new(Risk::Change);
    if input == "auto" || input.is_empty() {
        p.say(if aliyun {
            "出口 IP 位于中国大陆，使用阿里云镜像安装"
        } else {
            "使用 Docker 官方源安装"
        });
    }
    let script_distro = matches!(
        ctx.os_id.as_str(),
        "debian" | "ubuntu" | "raspbian" | "centos" | "rhel" | "fedora" | "sles"
    );
    match ctx.family() {
        Family::Alpine => {
            p.runs(pm.install(&["docker", "docker-cli-compose"]));
        }
        Family::Arch => {
            p.runs(pm.install(&["docker", "docker-compose"]));
        }
        Family::Rhel if !script_distro => {
            // Rocky / AlmaLinux 等：使用 Docker 官方的 CentOS 软件源
            let repo = if aliyun {
                "https://mirrors.aliyun.com/docker-ce/linux/centos/docker-ce.repo"
            } else {
                "https://download.docker.com/linux/centos/docker-ce.repo"
            };
            p.runs(pm.install(&["dnf-plugins-core"]));
            p.run(CommandSpec::new("dnf", ["config-manager", "--add-repo", repo]).root());
            p.runs(pm.install(&[
                "docker-ce",
                "docker-ce-cli",
                "containerd.io",
                "docker-buildx-plugin",
                "docker-compose-plugin",
            ]));
        }
        _ if script_distro => {
            if !ctx.has("curl") {
                p.runs(pm.install(&["curl"]));
            }
            let mirror = if aliyun { "--mirror Aliyun" } else { "" };
            p.run(
                CommandSpec::shell(&super::external_script(true, "https://get.docker.com", "sh", mirror))
                    .root()
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .label(format!(
                        "Docker 官方安装脚本 get.docker.com{}",
                        if aliyun { "（阿里云镜像）" } else { "" }
                    )),
            );
        }
        _ => return Err(format!("暂不支持在 {} 上自动安装 Docker", ctx.os_id)),
    }
    p.runs(enable_now(ctx, "docker"));
    p.report(|out| {
        match report::cmd("docker", &["version", "--format", "{{.Server.Version}}"]) {
            Some(v) => ok(out, format!("Docker {v} 已安装并运行")),
            None if report::service_active("docker") => ok(out, "Docker 已安装并运行"),
            None => {
                fail(out, "Docker 服务没有运行，可运行 systemctl status docker 查看原因");
                return Ok(());
            }
        }
        match report::cmd("docker", &["compose", "version", "--short"]) {
            Some(v) => info(out, format!("Docker Compose {v}（命令：docker compose）")),
            None => warn(out, "没有检测到 Docker Compose 插件"),
        }
        info(out, "已设置开机自启");
        info(out, "试一下：docker run --rm hello-world");
        Ok(())
    });
    if aliyun {
        p.note("阿里云镜像只加速 Docker 软件包本身；拉取镜像慢时可再「更换 Docker 源」");
    }
    Ok(p)
}

const DOCKER_PKGS: &[&str] = &[
    "docker-ce",
    "docker-ce-cli",
    "containerd.io",
    "docker-buildx-plugin",
    "docker-compose-plugin",
    "docker-ce-rootless-extras",
    "docker.io",
    "docker-compose",
    "docker-cli-compose",
    "docker",
    "docker-doc",
    "containerd",
    "runc",
];

/// dpkg 状态文件中已安装的软件包。
pub fn dpkg_installed(status: &str, names: &[&str]) -> Vec<String> {
    status
        .split("\n\n")
        .filter(|rec| rec.lines().any(|l| l == "Status: install ok installed"))
        .filter_map(|rec| rec.lines().find_map(|l| l.strip_prefix("Package: ")))
        .filter(|p| names.contains(p))
        .map(String::from)
        .collect()
}

fn installed_docker_pkgs(ctx: &Ctx, pm: PackageManager) -> Vec<String> {
    match pm {
        PackageManager::Apt => dpkg_installed(&ctx.read("/var/lib/dpkg/status"), DOCKER_PKGS),
        PackageManager::Dnf | PackageManager::Yum => {
            // rpm -q 对未安装的包返回非零，但仍在标准输出逐行说明，只取已安装的名字
            let out = std::process::Command::new("rpm")
                .args(["-q", "--qf", "%{NAME}\\n"])
                .args(DOCKER_PKGS)
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            out.lines()
                .map(str::trim)
                .filter(|l| DOCKER_PKGS.contains(l))
                .map(String::from)
                .collect()
        }
        PackageManager::Apk => vec!["docker".into(), "docker-cli-compose".into()],
        _ => vec!["docker".into(), "docker-compose".into()],
    }
}

fn uninstall(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    let pm = ctx.require_pm()?;
    let pkgs = installed_docker_pkgs(ctx, pm);
    if pkgs.is_empty() && !ctx.has("docker") {
        return Err("未检测到 Docker".into());
    }
    let purge = input == "purge";
    let mut p = Plan::new(if purge { Risk::Danger } else { Risk::Change });
    if ctx.systemd {
        p.run(
            CommandSpec::new(
                "systemctl",
                [
                    "disable",
                    "--now",
                    "docker.socket",
                    "docker.service",
                    "containerd.service",
                ],
            )
            .root()
            .allow_fail(),
        );
    }
    if !pkgs.is_empty() {
        let refs: Vec<&str> = pkgs.iter().map(String::as_str).collect();
        if pm == PackageManager::Apt {
            let mut args = vec!["purge", "-y"];
            args.extend(&refs);
            p.run(
                CommandSpec::new("apt-get", args)
                    .root()
                    .env("DEBIAN_FRONTEND", "noninteractive"),
            );
            p.run(
                CommandSpec::new("apt-get", ["autoremove", "-y"])
                    .root()
                    .env("DEBIAN_FRONTEND", "noninteractive"),
            );
        } else {
            p.runs(pm.remove(&refs));
        }
    }
    if purge {
        p.run(CommandSpec::new("rm", ["-rf", "/var/lib/docker", "/var/lib/containerd", "/etc/docker"]).root());
        p.note("将永久删除所有镜像、容器、数据卷与 Docker 配置，无法恢复");
    } else {
        p.note("镜像与容器数据保留在 /var/lib/docker，重新安装后仍可使用");
    }
    p.report(move |out| {
        if crate::exec::which("docker").is_some() {
            warn(
                out,
                "docker 命令仍然存在，可能是通过其他方式安装的（如 snap 或手动安装）",
            );
        } else {
            ok(out, "Docker 已卸载");
        }
        if purge {
            info(out, "镜像、容器、数据卷与配置已全部删除");
        } else {
            info(out, "镜像与容器数据保留在 /var/lib/docker，重新安装后仍可使用");
        }
        Ok(())
    });
    Ok(p)
}

// ─── 更新 ───────────────────────────────────────────────────────

/// 去掉 Debian 版本号中的 epoch 与打包后缀：`5:27.3.1-1~debian.12~bookworm` → `27.3.1`。
pub fn short_version(v: &str) -> String {
    let v = v.split_once(':').map_or(v, |p| p.1);
    v.split(['-', '~']).next().unwrap_or(v).to_string()
}

/// 解析 `apt-cache policy` 的输出：每个软件包的 (名称, 已安装版本, 候选版本)。
pub fn parse_policy(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String, String)> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            out.extend(cur.take());
            cur = Some((
                line.trim().trim_end_matches(':').to_string(),
                String::new(),
                String::new(),
            ));
        } else if let Some(c) = cur.as_mut() {
            let l = line.trim();
            if let Some(v) = l.strip_prefix("Installed:").or_else(|| l.strip_prefix("已安装：")) {
                c.1 = v.trim().to_string();
            } else if let Some(v) = l.strip_prefix("Candidate:").or_else(|| l.strip_prefix("候选：")) {
                c.2 = v.trim().to_string();
            }
        }
    }
    out.extend(cur);
    out.retain(|(_, i, c)| !i.is_empty() && i != "(none)" && !c.is_empty() && c != "(none)");
    out
}

/// 可升级的软件包：(名称, 当前版本, 新版本)。
fn pending_updates(pkgs: &[String]) -> Vec<(String, String, String)> {
    if pkgs.is_empty() {
        return Vec::new();
    }
    let out = std::process::Command::new("apt-cache")
        .arg("policy")
        .args(pkgs)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    parse_policy(&out).into_iter().filter(|(_, i, c)| i != c).collect()
}

/// 状态：apt 系统根据本地软件源索引判断是否可更新（不联网，刷新索引请执行「检查更新」）。
fn update_status(c: &Ctx) -> Option<String> {
    if !c.has("docker") || c.pm != Some(PackageManager::Apt) || c.root != std::path::Path::new("/") {
        return c.docker_version.map(|(a, b)| format!("{a}.{b}"));
    }
    let pending = pending_updates(&installed_docker_pkgs(c, PackageManager::Apt));
    let main = pending.iter().find(|p| p.0 == "docker-ce").or_else(|| pending.first());
    Some(match main {
        Some((_, i, n)) => format!("{} → {} 可更新", short_version(i), short_version(n)),
        None => "已是最新".into(),
    })
}

fn update(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    let pm = ctx.pm.ok_or("未识别到包管理器")?;
    let pkgs = installed_docker_pkgs(ctx, pm);
    if pkgs.is_empty() {
        return Err("没有找到通过包管理器安装的 Docker 软件包（可能是手动或 snap 安装的）".into());
    }
    let refs: Vec<&str> = pkgs.iter().map(String::as_str).collect();
    let check = input != "upgrade";
    let mut p = Plan::new(if check { Risk::Safe } else { Risk::Change });
    let apt = |args: &[&str]| {
        CommandSpec::new("apt-get", args.iter().copied())
            .root()
            .env("DEBIAN_FRONTEND", "noninteractive")
    };
    match (pm, check) {
        (PackageManager::Apt, _) => {
            p.run(apt(&["update"]).label("刷新软件源"));
            if !check {
                let mut args = vec!["install", "--only-upgrade", "-y"];
                args.extend(&refs);
                p.run(apt(&args));
            }
        }
        (PackageManager::Dnf | PackageManager::Yum, true) => {
            let mut args = vec!["check-update"];
            args.extend(&refs);
            // 有可更新的软件包时返回 100
            p.run(CommandSpec::new(pm.binary(), args).root().allow_fail());
        }
        (PackageManager::Dnf | PackageManager::Yum, false) => {
            let mut args = vec!["upgrade", "-y"];
            args.extend(&refs);
            p.run(CommandSpec::new(pm.binary(), args).root());
        }
        (PackageManager::Apk, _) => {
            p.run(CommandSpec::new("apk", ["update"]).root());
            let mut args = vec!["upgrade"];
            if check {
                args.push("--simulate");
            }
            args.extend(&refs);
            p.run(CommandSpec::new("apk", args).root());
        }
        _ => return Err("当前系统暂不支持单独更新 Docker，可在「系统」中更新全部软件包".into()),
    }
    let pkgs2 = pkgs.clone();
    p.report(move |out| {
        if pm == PackageManager::Apt {
            let pending = pending_updates(&pkgs2);
            if pending.is_empty() {
                ok(
                    out,
                    if check {
                        "Docker 已是最新版本"
                    } else {
                        "Docker 已升级到最新版本"
                    },
                );
            } else {
                let what = if check { "可更新" } else { "仍未升级" };
                for (name, i, n) in &pending {
                    warn(
                        out,
                        format!("{name}  {} → {}  {what}", short_version(i), short_version(n)),
                    );
                }
                if check {
                    info(out, "选择「升级 Docker 相关的软件包」或在控制台按 U 升级");
                }
            }
        } else if check {
            info(out, "可更新的软件包见上方输出；没有列出任何软件包即为最新");
        } else {
            ok(out, "升级完成");
        }
        if let Ok(o) = std::process::Command::new("docker")
            .args(["version", "--format", "{{.Server.Version}}"])
            .stderr(std::process::Stdio::null())
            .output()
        {
            let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !v.is_empty() {
                info(out, format!("当前 Docker 版本 {v}"));
            }
        }
        Ok(())
    });
    if !check {
        p.note("升级时 Docker 服务会重启，运行中的容器会短暂中断（设置了 restart 策略的容器会自动恢复）");
    }
    Ok(p)
}

// ─── 清理 ───────────────────────────────────────────────────────

fn clean(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    let (args, risk): (&[&str], Risk) = match input {
        "all" => (&["system", "prune", "-af"], Risk::Change),
        "volumes" => (&["system", "prune", "-af", "--volumes"], Risk::Danger),
        _ => (&["system", "prune", "-f"], Risk::Change),
    };
    let mut p = Plan::new(risk);
    p.run(
        CommandSpec::new("docker", ["system", "df"])
            .root()
            .label("清理前空间占用"),
    );
    let before = Arc::new(Mutex::new(None));
    let b = before.clone();
    p.snapshot(move || *b.lock().expect("lock") = report::root_space());
    p.run(CommandSpec::new("docker", args.iter().copied()).root());
    let what = match input {
        "all" => "已停止的容器、未使用的网络、所有未被容器使用的镜像、构建缓存",
        "volumes" => "已停止的容器、未使用的网络与数据卷、所有未被容器使用的镜像、构建缓存",
        _ => "已停止的容器、未使用的网络、悬空镜像（无标签）、构建缓存",
    };
    p.report(move |out| {
        let freed = match (*before.lock().expect("lock"), report::root_space()) {
            (Some(a), Some(b)) => b.0.saturating_sub(a.0),
            _ => 0,
        };
        if freed >= 1 << 20 {
            ok(out, format!("共释放 {} 磁盘空间", human_bytes(freed)));
        } else {
            ok(out, "没有可清理的内容，几乎没有释放空间");
        }
        info(out, format!("清理范围：{what}"));
        info(out, "运行中的容器及其镜像不受影响；清理后的占用见上方 docker system df");
        Ok(())
    });
    p.run(
        CommandSpec::new("docker", ["system", "df"])
            .root()
            .label("清理后空间占用"),
    );
    match input {
        "volumes" => {
            p.note("未被任何容器使用的数据卷会被永久删除（包括已停止容器的数据库数据）");
        }
        "all" => {
            p.note("未被容器使用的镜像都会删除，之后需要重新拉取");
        }
        _ => {}
    }
    Ok(p)
}

// ─── 镜像源、IPv6、日志 ─────────────────────────────────────────

pub fn parse_mirrors(input: &str) -> Result<Vec<String>, String> {
    let list: Vec<String> = input
        .split([',', ' ', '\n'])
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for m in &list {
        let ok = (m.starts_with("https://") || m.starts_with("http://"))
            && m.len() > 8
            && !m.chars().any(|c| c.is_whitespace() || "\"'\\".contains(c));
        if !ok {
            return Err(format!("镜像源地址无效：{m}（需以 https:// 或 http:// 开头）"));
        }
    }
    Ok(list)
}

fn mirror(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    let old = load(ctx)?;
    let list = parse_mirrors(input)?;
    let mut new = old.clone();
    if list.is_empty() {
        new.remove("registry-mirrors");
    } else {
        new.insert("registry-mirrors".into(), json!(list));
    }
    let mut p = Plan::new(Risk::Change);
    write_daemon(ctx, &mut p, &old, new);
    let clearing = list.is_empty();
    p.report(move |out| {
        let now = report::cmd("docker", &["info", "--format", "{{json .RegistryConfig.Mirrors}}"])
            .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok());
        match now {
            Some(m) if m.is_empty() && clearing => ok(out, "已清除镜像源，直接从 Docker Hub 拉取镜像"),
            Some(m) if !m.is_empty() => {
                ok(out, format!("Docker 已使用 {} 个镜像源：", m.len()));
                for x in &m {
                    info(out, x);
                }
                info(out, "镜像源只加速 Docker Hub 的镜像");
            }
            Some(_) => fail(out, "Docker 当前没有使用任何镜像源，配置可能没有生效"),
            None => ok(out, "daemon.json 已更新，Docker 已重启"),
        }
        Ok(())
    });
    if !list.is_empty() {
        p.note("镜像源只加速 Docker Hub；国内公共镜像源的可用性经常变化，失效时请更换");
    }
    Ok(p)
}

/// ULA 地址段：只在本机使用，通过 ip6tables NAT 出站，不需要向服务商申请前缀。
pub const IPV6_CIDR: &str = "fd00:d0c:1::/64";

fn ipv6_on(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    if ctx.sysctl("net.ipv6.conf.all.disable_ipv6") == "1" {
        return Err("系统已关闭 IPv6（net.ipv6.conf.all.disable_ipv6=1），请先恢复系统 IPv6".into());
    }
    let old = load(ctx)?;
    let mut new = old.clone();
    new.insert("ipv6".into(), json!(true));
    new.entry("fixed-cidr-v6").or_insert(json!(IPV6_CIDR));
    new.insert("ip6tables".into(), json!(true));
    // 27.0 之前 ip6tables 属于实验特性
    if ctx.docker_version.is_some_and(|v| v < (27, 0)) {
        new.insert("experimental".into(), json!(true));
    }
    let mut p = Plan::new(Risk::Change);
    write_daemon(ctx, &mut p, &old, new);
    p.note("只对默认 bridge 网络生效；已有容器需重建，自定义网络需用 docker network create --ipv6 创建");
    p.report(|out| {
        docker_ipv6_report(out, true);
        Ok(())
    });
    Ok(p)
}

fn ipv6_off(ctx: &Ctx, _: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    let old = load(ctx)?;
    let mut new = old.clone();
    for k in ["ipv6", "fixed-cidr-v6", "ip6tables"] {
        new.remove(k);
    }
    if new == old {
        return Err("daemon.json 中没有 IPv6 配置".into());
    }
    let mut p = Plan::new(Risk::Change);
    write_daemon(ctx, &mut p, &old, new);
    p.report(|out| {
        docker_ipv6_report(out, false);
        Ok(())
    });
    Ok(p)
}

fn docker_ipv6_report(out: report::Out, want: bool) {
    let now = report::cmd(
        "docker",
        &["network", "inspect", "bridge", "--format", "{{.EnableIPv6}}"],
    );
    match (now.as_deref(), want) {
        (Some("true"), true) => {
            ok(
                out,
                format!("默认 bridge 网络已开启 IPv6（{IPV6_CIDR}，通过宿主机 NAT 出站）"),
            );
            info(out, "已有容器需要重建后才能获得 IPv6 地址");
        }
        (Some("false"), false) => ok(out, "已关闭 Docker IPv6，默认 bridge 网络只使用 IPv4"),
        (Some(v), _) => fail(out, format!("默认 bridge 网络的 IPv6 状态为 {v}，与预期不符")),
        (None, _) => ok(out, "daemon.json 已更新，Docker 已重启"),
    }
}

/// Docker 日志大小（如 `20m`）的字节数（k/m/g 按 1024 计算，与 Docker 一致）。
fn docker_size(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    let n = s.chars().take_while(char::is_ascii_digit).count();
    let v: u64 = s[..n].parse().ok()?;
    let unit = match s[n..].trim_end_matches('b') {
        "" => 1,
        "k" => 1 << 10,
        "m" => 1 << 20,
        "g" => 1 << 30,
        _ => return None,
    };
    Some(v * unit)
}

/// 日志限制的通俗说明：每个容器最多占多少空间。
pub fn log_limit_status(ctx: &Ctx) -> String {
    let Ok(m) = load(ctx) else {
        return "daemon.json 格式错误，无法读取".into();
    };
    let driver = m.get("log-driver").and_then(Value::as_str).unwrap_or("json-file");
    let opts = m.get("log-opts").cloned().unwrap_or(Value::Null);
    let size = opts["max-size"].as_str();
    let files: u64 = opts["max-file"].as_str().and_then(|f| f.parse().ok()).unwrap_or(1);
    match (driver, size) {
        (_, Some(s)) => match docker_size(s) {
            Some(b) => format!(
                "已限制：每个容器最多 {files} 个日志文件 × {}，共约 {}（对之后新建的容器生效）",
                human_bytes(b).replace(".0", ""),
                human_bytes(b * files).replace(".0", "")
            ),
            None => format!("已设置 max-size={s}、max-file={files}"),
        },
        ("json-file", None) => "未限制：容器日志会一直增长，可能占满磁盘".into(),
        ("local", None) => "local 日志驱动自带限制：每个容器最多约 100M（5 个文件 × 20M）".into(),
        (d, None) => format!("使用 {d} 日志驱动，日志由它自行管理"),
    }
}

/// 解析 `20m,3`。
pub fn parse_log_limit(input: &str) -> Result<(String, String), String> {
    let (size, count) = input
        .split_once([',', ' ', '×', 'x'])
        .map(|(a, b)| (a.trim().to_ascii_lowercase(), b.trim().to_string()))
        .ok_or("格式为 大小,个数，例如 20m,3")?;
    let num_len = size.chars().take_while(char::is_ascii_digit).count();
    let unit = &size[num_len..];
    if num_len == 0 || !matches!(unit, "k" | "m" | "g") {
        return Err("大小需写成数字加单位 k/m/g，例如 20m".into());
    }
    match count.parse::<u32>() {
        Ok(n) if (1..=100).contains(&n) => Ok((size, n.to_string())),
        _ => Err("保留个数应为 1-100".into()),
    }
}

fn logs(ctx: &Ctx, input: &str) -> Result<Plan, String> {
    require_docker(ctx)?;
    let (size, count) = parse_log_limit(input)?;
    let old = load(ctx)?;
    let mut new = old.clone();
    new.entry("log-driver").or_insert(json!("json-file"));
    let mut opts = new
        .get("log-opts")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    opts.insert("max-size".into(), json!(size));
    opts.insert("max-file".into(), json!(count));
    new.insert("log-opts".into(), Value::Object(opts));
    let mut p = Plan::new(Risk::Change);
    write_daemon(ctx, &mut p, &old, new);
    p.note("只对之后新建的容器生效；已有容器需重建（docker compose up -d --force-recreate）");
    p.report(move |out| {
        ok(
            out,
            format!("已限制容器日志：每个容器最多保留 {count} 个文件，每个不超过 {size}"),
        );
        info(
            out,
            "只对之后新建的容器生效；已有容器需重建：docker compose up -d --force-recreate",
        );
        Ok(())
    });
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{fake_root, text};
    use super::*;

    /// 计划最终写入 daemon.json 的内容。
    fn written(plan: &Plan) -> String {
        plan.commands()
            .find(|c| c.written_path() == Some(DAEMON))
            .and_then(|c| c.stdin.clone())
            .unwrap_or_default()
    }

    fn docker_ctx(name: &str, daemon: Option<&str>) -> (std::path::PathBuf, Ctx) {
        let files: Vec<(&str, &str)> = daemon.map(|d| vec![(DAEMON, d)]).unwrap_or_default();
        let (dir, mut ctx) = fake_root(name, &files);
        ctx.cmds.insert("docker".into());
        ctx.cmds.insert("dockerd".into());
        ctx.docker_version = Some((27, 3));
        (dir, ctx)
    }

    const PS: &str = r#"{"ID":"a1","Names":"web","Image":"nginx:latest","State":"running","Status":"Up 3 days (healthy)","Ports":"0.0.0.0:80->80/tcp, :::80->80/tcp, 127.0.0.1:9000->9000/tcp","Labels":"com.docker.compose.project=site,com.docker.compose.project.config_files=/srv/site/a.yml,/srv/site/b.yml"}
{"ID":"b2","Names":"db","Image":"postgres:16","State":"exited","Status":"Exited (1) 2 hours ago","Ports":"5432/tcp","Labels":"com.docker.compose.project=site"}
{"ID":"c3","Names":"old","Image":"redis:7","State":"exited","Status":"Exited (0) 2 weeks ago","Ports":"","Labels":""}"#;

    fn managed_ctx() -> Ctx {
        let mut ctx = Ctx::fake("/nonexistent");
        ctx.cmds.insert("docker".into());
        let containers = parse_ps(PS);
        let images = parse_images(
            r#"{"Repository":"nginx","Tag":"latest","ID":"i1","Size":"190MB","CreatedSince":"2 weeks ago"}
{"Repository":"redis","Tag":"6","ID":"i2","Size":"110MB","CreatedSince":"5 months ago"}
{"Repository":"<none>","Tag":"<none>","ID":"i3","Size":"80MB","CreatedSince":"1 year ago"}"#,
            &containers,
        );
        ctx.docker = Some(DockerState {
            containers,
            projects: parse_compose_ls(
                r#"[{"Name":"site","Status":"running(1), exited(1)","ConfigFiles":"/srv/site/a.yml,/srv/site/b.yml"}]"#,
            ),
            images,
            compose: Some(vec!["docker".into(), "compose".into()]),
            error: None,
        });
        ctx
    }

    #[test]
    fn docker_snapshot_parsing() {
        let c = parse_ps(PS);
        assert_eq!(c.len(), 3);
        assert_eq!((c[0].name.as_str(), c[0].project.as_str()), ("web", "site"));
        assert!(c[0].running() && !c[1].running());
        assert_eq!(status_zh(&c[0].status), "运行 3 天 · 健康");
        assert_eq!(status_zh(&c[1].status), "异常退出（1）· 2 小时前");
        assert_eq!(status_zh(&c[2].status), "已停止 · 2 周前");
        assert_eq!(status_zh("Up About an hour"), "运行 约 1 小时");
        assert_eq!(status_zh("Created"), "已创建，未启动");
        assert_eq!(ports_short(&c[0].ports), "80→80, 9000→9000（仅本机）");
        assert_eq!(ports_short(&c[1].ports), "");
        let labels = parse_labels("a=1,com.docker.compose.project.config_files=/x/a.yml,/x/b.yml,c=3");
        assert_eq!(labels[1].1, "/x/a.yml,/x/b.yml");
        let ctx = managed_ctx();
        let d = ctx.docker.as_ref().unwrap();
        assert_eq!(d.projects[0].config_files, ["/srv/site/a.yml", "/srv/site/b.yml"]);
        let used: Vec<bool> = d.images.iter().map(|i| i.used).collect();
        assert_eq!(used, [true, false, false]);
    }

    #[test]
    fn container_actions() {
        let ctx = managed_ctx();
        // 启动只列出已停止的容器，停止只列出运行中的
        let names = |opt| -> Vec<String> { container_picks(&ctx, opt).unwrap().into_iter().map(|x| x.0).collect() };
        assert_eq!(names("start"), ["db", "old"]);
        assert_eq!(names("stop"), ["web"]);
        assert_eq!(names("remove").len(), 3);
        assert!(container_picks(&ctx, "stop").unwrap()[0].1.contains("运行 3 天"));
        let t = text(&containers(&ctx, "stop:web").unwrap());
        assert!(t.contains("docker stop web") && t.contains("docker ps -a"), "{t}");
        let p = containers(&ctx, "remove:web,old").unwrap();
        assert_eq!(p.risk, Risk::Danger);
        assert!(text(&p).contains("docker rm -f web old"));
        assert!(p.notes.iter().any(|n| n.contains("web 正在运行")));
        let t = text(&containers(&ctx, "logs:db").unwrap());
        assert!(t.contains("docker logs --tail 200 --timestamps db"));
        assert_eq!(containers(&ctx, "list").unwrap().risk, Risk::Safe);
        // 名称必须在列表中（防止列表变化后误操作）
        assert!(containers(&ctx, "stop:ghost").unwrap_err().contains("ghost"));
        assert!(containers(&ctx, "stop:").is_err());
        // 未运行 Docker 时给出原因
        let mut bad = ctx.clone();
        bad.docker.as_mut().unwrap().error = Some("Docker 服务没有运行".into());
        assert_eq!(containers(&bad, "list").unwrap_err(), "Docker 服务没有运行");
    }

    #[test]
    fn compose_and_image_actions() {
        let ctx = managed_ctx();
        let t = text(&compose(&ctx, "update:site").unwrap());
        assert!(
            t.contains("docker compose -p site -f /srv/site/a.yml -f /srv/site/b.yml pull")
                && t.contains("-f /srv/site/b.yml up -d --remove-orphans"),
            "{t}"
        );
        assert!(project_picks(&ctx, "update").unwrap()[0].1.contains("运行 1/2"));
        assert_eq!(compose(&ctx, "logs:site").unwrap().risk, Risk::Safe);
        let picks: Vec<String> = image_picks(&ctx, "remove").unwrap().into_iter().map(|x| x.0).collect();
        assert_eq!(picks, ["i2", "i3"], "正在使用的 nginx 不能删除");
        assert!(text(&images(&ctx, "remove:i2,i3").unwrap()).contains("docker rmi i2 i3"));
        assert!(images(&ctx, "remove:i1").is_err());
    }

    #[test]
    fn container_table_is_readable() {
        use crate::exec::LineFormat;
        let mut t = ContainerTable::default();
        let mut shown = Vec::new();
        for l in PS.lines() {
            shown.extend(t.line(l));
        }
        shown.extend(t.line("--- stats ---"));
        shown.extend(t.line(r#"{"Name":"web","CPUPerc":"0.12%","MemUsage":"12.5MiB / 1.9GiB"}"#));
        assert!(shown.is_empty());
        let out = t.finish();
        let joined = out.join("\n");
        if std::env::var_os("YUJU_PRINT").is_some() {
            println!("{joined}");
        }
        assert_eq!(out[0], "── 容器 · 运行 1 / 共 3 ──");
        assert!(out[1].contains("名称") && out[1].contains("内存"));
        assert!(
            out[2].contains("● web") && out[2].contains("80→80") && out[2].contains("12.5MiB"),
            "{joined}"
        );
        assert!(joined.contains("! db 状态异常"), "{joined}");
        // 各列按显示宽度对齐
        let col = |l: &str, pat: &str| crate::ops::display_width(&l[..l.find(pat).unwrap()]);
        assert_eq!(col(&out[1], "状态"), col(&out[2], "运行"));
    }

    #[test]
    fn mirror_merges_existing_config() {
        let (dir, ctx) = docker_ctx(
            "mirror",
            Some(r#"{"log-driver": "local", "registry-mirrors": ["https://old"]}"#),
        );
        let plan = mirror(&ctx, "https://a.example.com/, https://b.example.com").unwrap();
        let (t, w) = (text(&plan), written(&plan));
        assert!(w.contains("\"log-driver\": \"local\""), "other keys kept:\n{w}");
        assert!(w.contains("\"https://a.example.com\""));
        assert!(!w.contains("https://old"));
        assert!(t.contains("- ") && t.contains("+ "), "diff shown:\n{t}");
        assert!(t.contains("dockerd --validate"));
        assert!(t.contains("失败时: cp -p /etc/docker/daemon.json.yuju-bak /etc/docker/daemon.json"));
        // 留空清除
        assert!(!written(&mirror(&ctx, "").unwrap()).contains("registry-mirrors"));
        assert!(mirror(&ctx, "ftp://x").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_daemon_json_is_not_treated_as_empty() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, ctx) = docker_ctx("noread", Some(r#"{"log-driver": "local"}"#));
        let path = ctx.path(DAEMON);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // root 可以读取任何文件，此时无从验证
        if !nix::unistd::geteuid().is_root() {
            assert!(load(&ctx).unwrap_err().contains("无法读取"));
            assert!(mirror(&ctx, "https://a.example.com").is_err());
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // 文件不存在时仍按空配置处理
        let (dir2, ctx2) = docker_ctx("nofile", None);
        assert!(load(&ctx2).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn invalid_daemon_json_is_reported() {
        let (dir, ctx) = docker_ctx("badjson", Some("{ not json"));
        assert!(mirror(&ctx, "https://a").unwrap_err().contains("格式错误"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ipv6_toggle_keeps_other_keys() {
        let (dir, mut ctx) = docker_ctx("v6", Some(r#"{"registry-mirrors": ["https://m"]}"#));
        let t = text(&ipv6_on(&ctx, "").unwrap());
        assert!(t.contains("\"ipv6\": true") && t.contains(IPV6_CIDR) && t.contains("https://m"));
        assert!(!t.contains("experimental"));
        ctx.docker_version = Some((24, 0));
        assert!(text(&ipv6_on(&ctx, "").unwrap()).contains("\"experimental\": true"));
        assert!(ipv6_off(&ctx, "").unwrap_err().contains("没有"));
        std::fs::write(
            dir.join("etc/docker/daemon.json"),
            r#"{"ipv6": true, "fixed-cidr-v6": "fd00::/64", "registry-mirrors": ["https://m"]}"#,
        )
        .unwrap();
        let w = written(&ipv6_off(&ctx, "").unwrap());
        assert!(!w.contains("\"ipv6\"") && w.contains("https://m"), "{w}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn log_limits() {
        assert_eq!(parse_log_limit("20m,3"), Ok(("20m".into(), "3".into())));
        assert_eq!(parse_log_limit("100M 5"), Ok(("100m".into(), "5".into())));
        assert!(parse_log_limit("20,3").is_err());
        assert!(parse_log_limit("20m,0").is_err());
        let (dir, ctx) = docker_ctx("logs", None);
        let t = text(&logs(&ctx, "20m,3").unwrap());
        assert!(t.contains("\"max-size\": \"20m\"") && t.contains("\"log-driver\": \"json-file\""));
        // 原本没有 daemon.json 时，失败回滚为删除文件
        assert!(t.contains("失败时: rm -f /etc/docker/daemon.json"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_and_uninstall() {
        let mut ctx = Ctx::fake("/nonexistent");
        let t = text(&install(&ctx, "auto").unwrap());
        assert!(
            t.contains("-o \"$tmp\" https://get.docker.com") && !t.contains("Aliyun"),
            "{t}"
        );
        assert!(t.contains("外部脚本执行失败"), "{t}");
        ctx.public = Some(crate::net::PublicInfo {
            country: Some("CN".into()),
            ..Default::default()
        });
        assert!(text(&install(&ctx, "auto").unwrap()).contains("--mirror Aliyun"));
        assert!(!text(&install(&ctx, "official").unwrap()).contains("Aliyun"));
        ctx.os_id = "rocky".into();
        ctx.pm = Some(PackageManager::Dnf);
        assert!(text(&install(&ctx, "official").unwrap()).contains("download.docker.com/linux/centos"));
        ctx.cmds.insert("docker".into());
        assert!(install(&ctx, "auto").is_err());

        let status = "Package: docker-ce\nStatus: install ok installed\n\nPackage: docker.io\nStatus: deinstall ok config-files\n\nPackage: containerd.io\nStatus: install ok installed\n";
        assert_eq!(dpkg_installed(status, DOCKER_PKGS), ["docker-ce", "containerd.io"]);
        let (dir, mut ctx) = docker_ctx("uninst", None);
        std::fs::create_dir_all(dir.join("var/lib/dpkg")).unwrap();
        std::fs::write(dir.join("var/lib/dpkg/status"), status).unwrap();
        ctx.pm = Some(PackageManager::Apt);
        let keep = uninstall(&ctx, "keep").unwrap();
        assert!(text(&keep).contains("apt-get purge -y docker-ce containerd.io"));
        assert!(!text(&keep).contains("rm -rf"));
        let purge = uninstall(&ctx, "purge").unwrap();
        assert_eq!(purge.risk, Risk::Danger);
        assert!(text(&purge).contains("rm -rf /var/lib/docker"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// dpkg 上次被中断时，卸载前先 dpkg --configure -a（否则 apt 退出码 100）。
    #[test]
    fn interrupted_dpkg_is_repaired_first() {
        let status = "Package: docker-ce\nStatus: install ok installed\n";
        let (dir, mut ctx) = docker_ctx("dpkgfix", None);
        std::fs::create_dir_all(dir.join("var/lib/dpkg/updates")).unwrap();
        std::fs::write(dir.join("var/lib/dpkg/status"), status).unwrap();
        ctx.pm = Some(PackageManager::Apt);
        let item = super::super::find("docker.uninstall").unwrap();
        // 正常状态：不加修复步骤
        let p = item.make_plan(&ctx, "keep").unwrap();
        assert!(!text(&p).contains("dpkg --configure -a"));
        std::fs::write(dir.join("var/lib/dpkg/updates/0000"), "x").unwrap();
        let p = item.make_plan(&ctx, "keep").unwrap();
        let progs: Vec<String> = p
            .commands()
            .map(|c| format!("{} {}", c.program, c.args.join(" ")))
            .collect();
        assert_eq!(
            progs[0],
            "systemctl disable --now docker.socket docker.service containerd.service"
        );
        assert_eq!(progs[1], "dpkg --configure -a", "{progs:?}");
        assert!(progs[2].starts_with("apt-get purge"), "{progs:?}");
        assert_eq!(progs.iter().filter(|c| c.starts_with("dpkg")).count(), 1);
        assert!(
            p.commands()
                .nth(1)
                .unwrap()
                .env
                .contains(&("DEBIAN_FRONTEND".into(), "noninteractive".into()))
        );
        assert!(p.notes.iter().any(|n| n.contains("被中断")));
        // 第三方脚本以非交互方式运行
        let t = text(&super::super::bench::remote_plan(&ctx, "bench.netquality").unwrap());
        assert!(
            t.contains("env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a bash -c"),
            "{t}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn update_policy_parsing() {
        let text = "docker-ce:\n  Installed: 5:27.3.1-1~debian.12~bookworm\n  Candidate: 5:27.4.0-1~debian.12~bookworm\n  Version table:\ncontainerd.io:\n  Installed: 1.7.24-1\n  Candidate: 1.7.24-1\ndocker-ce-rootless-extras:\n  Installed: (none)\n  Candidate: 5:27.4.0-1\n";
        let p = parse_policy(text);
        assert_eq!(p.len(), 2);
        assert_eq!(short_version(&p[0].1), "27.3.1");
        assert_eq!(short_version(&p[0].2), "27.4.0");
        assert_eq!(short_version("1.7.24-1"), "1.7.24");
    }

    #[test]
    fn setup_items_first_and_log_status() {
        let ids: Vec<&str> = items().iter().map(|i| i.id).collect();
        assert_eq!(
            &ids[..4],
            ["docker.install", "docker.uninstall", "docker.clean", "docker.update"]
        );
        let (dir, ctx) = docker_ctx("logstat", Some(r#"{"log-opts": {"max-size": "20m", "max-file": "3"}}"#));
        assert_eq!(
            log_limit_status(&ctx),
            "已限制：每个容器最多 3 个日志文件 × 20M，共约 60M（对之后新建的容器生效）"
        );
        let _ = std::fs::remove_dir_all(dir);
        let (dir, ctx) = docker_ctx("logstat2", None);
        assert!(log_limit_status(&ctx).starts_with("未限制"));
        let _ = std::fs::remove_dir_all(dir);
        let (dir, ctx) = docker_ctx("logstat3", Some(r#"{"log-driver": "local"}"#));
        assert!(log_limit_status(&ctx).contains("100M"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn clean_levels() {
        let (dir, ctx) = docker_ctx("clean", None);
        assert_eq!(clean(&ctx, "volumes").unwrap().risk, Risk::Danger);
        assert!(text(&clean(&ctx, "basic").unwrap()).contains("docker system prune -f"));
        assert!(text(&clean(&ctx, "all").unwrap()).contains("docker system prune -af"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
