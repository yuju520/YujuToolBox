#!/bin/sh
# YujuToolBox 一键安装 / 更新
#
#   curl -fsSL https://raw.githubusercontent.com/yuju520/YujuToolBox/main/install.sh | sh
#
# 从 GitHub Releases 下载本机架构的最新版，用发布的 .sha256 文件校验后，
# 安装到 /usr/local/bin/yuju。已安装时直接替换为最新版，配置与执行记录不受影响。
# 访问 GitHub 困难时可设置下载代理前缀，如 YUJU_GH_PROXY=https://gh-proxy.com/
set -eu

repo=https://github.com/yuju520/YujuToolBox
proxy=${YUJU_GH_PROXY:-}
case $proxy in "" | */) ;; *) proxy="$proxy/" ;; esac

say() { printf '%s\n' "$*"; }
die() {
    printf '✘ %s\n' "$*" >&2
    exit 1
}

[ "$(uname -s)" = Linux ] || die "yuju 只支持 Linux"
case $(uname -m) in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "暂不支持 $(uname -m) 架构，目前只有 x86_64 与 aarch64 的版本" ;;
esac

if [ "$(id -u)" = 0 ]; then
    sudo=""
elif command -v sudo > /dev/null 2>&1; then
    sudo=sudo
else
    die "安装到 /usr/local/bin 需要 root 权限：请切换到 root 后重新运行"
fi

if command -v curl > /dev/null 2>&1; then
    fetch() { curl -fL# --proto =https --proto-redir =https --retry 2 --connect-timeout 15 -o "$2" "$1"; }
elif command -v wget > /dev/null 2>&1; then
    fetch() { wget -q --https-only -O "$2" "$1"; }
else
    die "需要 curl 或 wget：Debian / Ubuntu 可先运行 apt install -y curl"
fi
command -v sha256sum > /dev/null 2>&1 || die "缺少 sha256sum，无法校验下载的程序"

tmp=$(mktemp -d /tmp/yuju-install.XXXXXX) || die "无法创建临时目录"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

asset=yuju-$arch-unknown-linux-musl
url="$proxy$repo/releases/latest/download/$asset"
say "→ 下载 $url"
fetch "$url" "$tmp/yuju" || die "下载失败；访问 GitHub 困难时可设置 YUJU_GH_PROXY 后重试"
fetch "$url.sha256" "$tmp/yuju.sha256" > /dev/null 2>&1 || die "下载校验文件失败，为安全起见已停止"

want=$(cut -d ' ' -f 1 < "$tmp/yuju.sha256")
got=$(sha256sum "$tmp/yuju" | cut -d ' ' -f 1)
[ -n "$want" ] && [ "$want" = "$got" ] || die "SHA256 校验不一致，已停止（期望 $want，实际 $got）"
say "✔ SHA256 校验通过"

chmod 755 "$tmp/yuju"
version=$("$tmp/yuju" --version 2> /dev/null) || die "下载的程序无法在本机运行"
$sudo "$tmp/yuju" install || die "安装失败"

say ""
say "✔ 已安装 $version"
if [ -z "$sudo" ]; then
    say "  输入 yuju 打开工具箱"
else
    say "  输入 sudo yuju 打开工具箱"
fi
