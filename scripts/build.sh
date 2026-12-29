#!/usr/bin/env bash
# 一键验证并编译 Linux / macOS Release 二进制（CLI + Desktop）
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

if ! command -v cargo >/dev/null 2>&1; then
  if [ -n "${CARGO_HOME:-}" ] && [ -x "${CARGO_HOME}/bin/cargo" ]; then
    export PATH="${CARGO_HOME}/bin:${PATH}"
  elif [ -x "${HOME}/.cargo/bin/cargo" ]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
  else
    printf '未检测到 cargo，请先安装 Rust 工具链或配置 CARGO_HOME/PATH。\n' >&2
    exit 1
  fi
fi

printf '[1/4] 检查代码格式 (cargo fmt --check)...\n'
cargo fmt --check

printf '[2/4] 运行单元测试与集成测试...\n'
cargo test

printf '[3/4] 运行 Clippy 静态检查...\n'
cargo clippy --all-targets -- -D warnings

printf '[4/4] 编译 Release 双程序 (phishprobe + phishprobe-desktop)...\n'
cargo build --release

ls -lh target/release/phishprobe target/release/phishprobe-desktop
