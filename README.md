<div align="center">

# 🍒 YujuToolBox

**好看、安全、顺手的 Linux 服务器终端工具箱**

系统设置 · SSH 安全 · 网络调优 · 测速跑分 · Docker · AI 环境检测

[![License](https://img.shields.io/badge/license-GPL--3.0-f472b6)](LICENSE)
![Platform](https://img.shields.io/badge/Linux-x86__64%20%7C%20aarch64-a78bfa?logo=linux&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-1.88%2B-dea584?logo=rust&logoColor=white)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.png">
  <img src="docs/screenshot-light.png" alt="YujuToolBox 界面：选中「SSH 端口」时预览将执行的命令与配置差异">
</picture>

</div>

## ✨ 亮点

- **一屏总览**：顶部常驻主机信息、资源占用、实时流量与进程，btop 风格的进度条与曲线
- **先预览，再执行**：每个操作都先列出将要运行的命令和配置文件差异，确认后才执行，危险操作标红
- **不会把自己锁在门外**：改 SSH 端口时自动放行防火墙，关闭密码登录前先确认密钥可用；关键配置自动备份，校验失败自动回滚
- **适配环境，不假设环境**：自动识别包管理器、init 系统、容器与防火墙，条件不满足时先说明原因，不会执行到一半才失败
- **第三方脚本透明**：测试用的外部脚本先下载再运行，执行前标明来源
- **随处好用**：支持鼠标与触屏，手机窄屏自动重排；深浅主题跟随终端；界面中文 / English 双语

## 🚀 安装

适用于 x86_64 / aarch64 Linux。主要面向 Debian / Ubuntu，RHEL 系（Rocky、Alma、CentOS、Fedora）大部分功能可用。

复制下面一行到服务器上运行，自动识别架构、下载最新版并校验后安装：

```bash
curl -fsSL https://raw.githubusercontent.com/yuju520/YujuToolBox/main/install.sh | sh
```

装好后输入 `yuju` 即可打开（非 root 用户用 `sudo yuju`）。再次运行这行命令即更新到最新版。

> [!TIP]
> 想先看看效果？`yuju --dry-run` 只展示将要执行的命令，不做任何修改。

更新：`sudo yuju update` · 卸载：`sudo yuju uninstall`（保留配置与执行记录）

> [!NOTE]
> 旧的 Shell 版已停止维护，存档在 [shell 分支](https://github.com/yuju520/YujuToolBox/tree/shell)。安装新版会直接替换旧版的 `yuju` 命令。

<details>
<summary>没有 curl、访问 GitHub 困难或想手动安装</summary>

没有 curl 时用 wget：

```bash
wget -qO- https://raw.githubusercontent.com/yuju520/YujuToolBox/main/install.sh | sh
```

访问 GitHub 困难时加上下载代理：

```bash
curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/yuju520/YujuToolBox/main/install.sh | YUJU_GH_PROXY=https://gh-proxy.com/ sh
```

手动安装（可先在 [Releases](https://github.com/yuju520/YujuToolBox/releases) 核对 `.sha256`）：

```bash
url=https://github.com/yuju520/YujuToolBox/releases/latest/download
curl -fLo yuju $url/yuju-$(uname -m)-unknown-linux-musl
chmod +x yuju && sudo ./yuju install
```

</details>

<details>
<summary>从源码构建</summary>

```bash
# 需要 Rust 1.88+ 与 C 链接器（Debian / Ubuntu：apt install build-essential）
cargo build --release
sudo ./target/release/yuju install
```

需要能直接拷到任意 Linux 上运行的静态程序时：

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

</details>

## 🧰 功能

| # | 分类 | 内容 |
|:-:|---|---|
| 1 | **系统** | **设置**：主机名 · 时区 · 时间同步 · 系统更新与清理 · 日志管理 · 大文件扫描<br>**安全**：SSH 密钥 · SSH 端口 · 关闭密码登录 · fail2ban · 防火墙 · 自动安全更新<br>**优化**：系统体检 · TCP 调优 · BBR · SWAP · IPv4 / IPv6 优先级 |
| 2 | **测试** | 带宽测速 · 网络质量 · PING / DNS · TCP 质量 · IP 质量 · 硬件测试 · 硬盘 I/O · NodeQuality |
| 3 | **工具** | 常用工具分五类列出安装状态，勾选后一起安装 |
| 4 | **终端美化** | zsh + Starship 提示符（9 种预设，实时预览）· SSH 登录欢迎信息 |
| 5 | **Docker** | 容器 / Compose / 镜像管理 · 安装与更新 · 镜像源 · IPv6 · 日志限制 |
| 6 | **AI** | 检测 ChatGPT、Claude、Gemini、Grok 的可用性与识别地区<br>安装、更新 Claude Code、Codex CLI、Gemini CLI 等 AI 命令行工具<br>按检测结果调整时区、DNS、IPv6 等环境设置 |
| 7 | **一键优化** | 勾选需要的项目（系统更新、BBR、SWAP、SSH 加固等），按推荐顺序一次完成 |
| 8 | **工具箱** | 检测更新 · 快捷命令 · 界面语言 |
| 9 | **执行记录** | 每次执行的输出（每个任务保留最近 5000 行）、状态与耗时，可复制或保存 |

## ⌨️ 按键

| 按键 | 作用 | 按键 | 作用 |
|---|---|---|---|
| `↑` `↓` | 选择 | `/` | 搜索功能 |
| `Enter` | 进入 / 执行 | `x` | 取消运行中的任务 |
| `←` `→` | 切换标签页 | `T` | 切换深浅主题 |
| `Esc` | 返回 | `L` | 切换中文 / English |
| `1`–`9` | 跳转分类 | `?` · `q` | 帮助 · 退出 |

也可以直接用鼠标或手指操作：单击选择，双击执行，滚轮滚动。

## 💻 命令行

功能也可以在命令行或脚本中调用：

```bash
yuju list                            # 列出全部功能 id 与当前状态
yuju status --json                   # 系统状态与体检结论，有严重问题时退出码为 2
yuju plan sys.ssh_port random        # 只预览将要执行的命令
yuju run sys.swap 2G --yes           # 执行；--yes 跳过确认
yuju run tools.common curl,htop --yes
yuju --dry-run run oneclick          # 演练一键优化，不做修改
```

功能需要的参数作为第二个参数传入，不传则使用默认值。命令行的帮助与输出目前只有中文。

## ⚙️ 配置

配置文件位于 `~/.config/yuju/config.toml`，所有字段都可省略。运行 `yuju config --init` 生成默认配置，完整示例见 [config.example.toml](config.example.toml)。

```toml
refresh_ms = 1000          # 概览刷新间隔（毫秒）
theme = "auto"             # 主题：auto | dark | light
chart = "auto"             # 流量图：auto | dots（点线）| bars（柱图）；显示成奇怪图标时改为 bars
language = "zh"            # 界面语言：zh | en

[network]
lookup_public_ip = true    # 启动时查询出口 IP，用于概览显示和自动选择时区、镜像源
```

| 环境变量 | 作用 |
|---|---|
| `YUJU_THEME` | 临时指定主题，如 `YUJU_THEME=light yuju` |
| `YUJU_GH_PROXY` | `yuju update` 访问 GitHub 困难时使用的代理前缀，如 `https://gh-proxy.com/` |

## 🛠️ 开发

```bash
cargo test                                  # 单元测试 + 集成测试
cargo clippy --all-targets -- -D warnings
cargo run -- --dry-run                      # 在演练模式下试用界面
```

<details>
<summary>发布与版本号</summary>

- 修改 `Cargo.toml` 中的版本号并推送到 `main` 后，CI 测试通过即自动构建 x86_64 / aarch64 静态程序，连同 `.sha256` 校验文件发布到 Releases（`yuju update` 依赖校验文件）；版本号未变时只运行测试，不重复发布
- 版本号即发布日期：`Cargo.toml` 写 `2026.12.7`，显示为 `v2026.12.07`；同一天的第二版写 `2026.12.7-2`，显示为 `v2026.12.07.2`

</details>

<details>
<summary>代码结构</summary>

```
src/
├── cli.rs      命令行与子命令
├── config.rs   配置文件
├── exec.rs     命令执行、提权与后台任务
├── net.rs      网络信息与出口 IP
├── pkg.rs      包管理器与工具目录
├── system/     系统信息采集与体检
├── ops/        各功能的执行计划，每类功能一个模块
├── i18n/       界面多语言
└── ui/         终端界面（Ratatui）
```

</details>

## 🙏 致谢

- 界面基于 [Ratatui](https://github.com/ratatui/ratatui)，进度条风格参考 [btop](https://github.com/aristocratos/btop)
- 提示符使用 [Starship](https://github.com/starship/starship)
- 测试功能调用的第三方脚本：[IPQuality](https://github.com/xykt/IPQuality) · [NetQuality](https://github.com/xykt/NetQuality) · [HardwareQuality](https://github.com/xykt/HardwareQuality) · [NodeQuality](https://github.com/LloydAsp/NodeQuality) · [network-latency-tester](https://github.com/Cd1s/network-latency-tester) · [TcpQuality](https://github.com/ibsgss/TcpQuality) · [Speedtest CLI](https://www.speedtest.net/apps/cli)

## 🔗 友情链接

- [LINUX DO](https://linux.do/)

## 📄 许可

[GPL-3.0](LICENSE)

> [!WARNING]
> yuju 会以 root 权限修改系统配置。请只在自己拥有或已获授权的服务器上使用，执行前仔细查看预览；测试用的外部脚本由第三方维护。作者不对使用造成的任何损失负责。
