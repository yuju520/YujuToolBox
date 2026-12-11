#!/bin/sh
# 旧一键命令（main/yuju.sh）的迁移提示。
# Shell 版已停止维护并移到 shell 分支；本文件只显示提示，不做任何修改。
cat <<'EOF'

  yuju 工具箱的 Shell 版已停止维护，新版已用 Rust 重写。

  安装新版（x86_64 / aarch64 Linux）：

    url=https://github.com/yuju520/YujuToolBox/releases/latest/download
    curl -fLo yuju $url/yuju-$(uname -m)-unknown-linux-musl
    chmod +x yuju && sudo ./yuju install
    sudo yuju

  如果确实需要使用 Shell 版，可以使用 shell 分支的版本（不再更新）：

    curl -sS -O https://raw.githubusercontent.com/yuju520/YujuToolBox/shell/yuju.sh && chmod +x yuju.sh && ./yuju.sh

  详情：https://github.com/yuju520/YujuToolBox

EOF
exit 1
