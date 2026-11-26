#!/usr/bin/env bash
# 从源码仓库做开发安装（可编辑模式）。普通用户建议使用：
#   uv tool install git+https://github.com/qiyec/dev-env-inspector
set -euo pipefail
cd "$(dirname "$0")"
uv sync
mkdir -p "$HOME/.local/bin"
ln -sf "$PWD/.venv/bin/devi" "$HOME/.local/bin/devi"
echo "installed: $HOME/.local/bin/devi -> $PWD/.venv/bin/devi"
"$PWD/.venv/bin/devi" install-skill --force || true
echo "如有需要，请把 ~/.local/bin 加入 PATH"
