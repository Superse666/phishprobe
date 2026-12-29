#!/usr/bin/env bash
# phishprobe Linux / macOS 交互式终端控制台启动器（支持源码目录与 Release 解压包）
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OS_NAME="$(uname -s)"

resolve_data_dirs() {
  local use_local=0
  if [ -f "${PROJECT_ROOT}/Cargo.toml" ] || [ -f "${PROJECT_ROOT}/.portable" ]; then
    use_local=1
  elif [ -w "${PROJECT_ROOT}" ]; then
    use_local=1
  fi

  if [ "${use_local}" -eq 1 ]; then
    CACHE_DIR="${PROJECT_ROOT}/.phishprobe_cache"
    REPORT_DIR="${PROJECT_ROOT}/reports"
  elif [ "${OS_NAME}" = "Darwin" ]; then
    CACHE_DIR="${HOME}/Library/Caches/phishprobe"
    REPORT_DIR="${HOME}/Library/Application Support/phishprobe/reports"
  else
    CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/phishprobe"
    REPORT_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/phishprobe/reports"
  fi
  mkdir -p "${CACHE_DIR}" "${REPORT_DIR}"
}

find_binary() {
  local candidate
  for candidate in "$@"; do
    if [ -n "${candidate}" ] && [ -x "${candidate}" ] && [ -f "${candidate}" ]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

detect_system_proxy() {
  local val
  for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; do
    val="${!name:-}"
    if [ -n "${val}" ]; then
      printf '%s\n' "${val}"
      return 0
    fi
  done

  if [ "${OS_NAME}" = "Darwin" ] && command -v scutil >/dev/null 2>&1; then
    local sc_out https_en https_host https_port http_en http_host http_port
    sc_out="$(scutil --proxy 2>/dev/null || true)"
    https_en="$(printf '%s\n' "${sc_out}" | awk '/HTTPSEnable/ {print $3; exit}')"
    https_host="$(printf '%s\n' "${sc_out}" | awk '/HTTPSProxy/ {print $3; exit}')"
    https_port="$(printf '%s\n' "${sc_out}" | awk '/HTTPSPort/ {print $3; exit}')"
    if [ "${https_en}" = "1" ] && [ -n "${https_host}" ] && [ -n "${https_port}" ]; then
      printf 'http://%s:%s\n' "${https_host}" "${https_port}"
      return 0
    fi
    http_en="$(printf '%s\n' "${sc_out}" | awk '/HTTPEnable/ {print $3; exit}')"
    http_host="$(printf '%s\n' "${sc_out}" | awk '/HTTPProxy/ {print $3; exit}')"
    http_port="$(printf '%s\n' "${sc_out}" | awk '/HTTPPort/ {print $3; exit}')"
    if [ "${http_en}" = "1" ] && [ -n "${http_host}" ] && [ -n "${http_port}" ]; then
      printf 'http://%s:%s\n' "${http_host}" "${http_port}"
      return 0
    fi
  elif [ "${OS_NAME}" = "Linux" ] && command -v gsettings >/dev/null 2>&1; then
    local mode host port
    mode="$(gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || true)"
    if [ "${mode}" = "manual" ]; then
      host="$(gsettings get org.gnome.system.proxy.https host 2>/dev/null | tr -d "'" || true)"
      port="$(gsettings get org.gnome.system.proxy.https port 2>/dev/null || true)"
      if [ -z "${host}" ] || [ "${port}" = "0" ]; then
        host="$(gsettings get org.gnome.system.proxy.http host 2>/dev/null | tr -d "'" || true)"
        port="$(gsettings get org.gnome.system.proxy.http port 2>/dev/null || true)"
      fi
      if [ -n "${host}" ] && [ -n "${port}" ] && [ "${port}" != "0" ]; then
        printf 'http://%s:%s\n' "${host}" "${port}"
        return 0
      fi
    fi
  fi
  return 1
}

open_target() {
  local target="$1"
  if [ "${OS_NAME}" = "Darwin" ] && command -v open >/dev/null 2>&1; then
    open "${target}" >/dev/null 2>&1 &
  elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null 2>&1; then
    xdg-open "${target}" >/dev/null 2>&1 &
  else
    printf '  已生成路径：%s\n' "${target}"
  fi
}

ensure_binaries() {
  EXE_PATH="$(find_binary \
    "${PROJECT_ROOT}/phishprobe" \
    "${SCRIPT_DIR}/phishprobe" \
    "${PROJECT_ROOT}/target/release/phishprobe" \
    "${PROJECT_ROOT}/target/debug/phishprobe" \
    "$(command -v phishprobe 2>/dev/null || true)" || true)"

  DESKTOP_PATH="$(find_binary \
    "${PROJECT_ROOT}/phishprobe-desktop" \
    "${SCRIPT_DIR}/phishprobe-desktop" \
    "${PROJECT_ROOT}/target/release/phishprobe-desktop" \
    "${PROJECT_ROOT}/target/debug/phishprobe-desktop" \
    "$(command -v phishprobe-desktop 2>/dev/null || true)" || true)"

  if [ -n "${EXE_PATH}" ]; then
    return 0
  fi

  if [ ! -f "${PROJECT_ROOT}/Cargo.toml" ]; then
    printf '未找到可执行的 phishprobe 二进制，请确认 Release 解压完整。\n' >&2
    return 1
  fi

  if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "${HOME}/.cargo/bin/cargo" ]; then
      export PATH="${HOME}/.cargo/bin:${PATH}"
    else
      printf '未检测到 cargo，请先安装 Rust 工具链或直接下载预编译 Release 包。\n' >&2
      return 1
    fi
  fi

  printf '正在编译 phishprobe Release 引擎与桌面程序...\n'
  (cd "${PROJECT_ROOT}" && cargo build --release) || return 1

  EXE_PATH="$(find_binary "${PROJECT_ROOT}/target/release/phishprobe" || true)"
  DESKTOP_PATH="$(find_binary "${PROJECT_ROOT}/target/release/phishprobe-desktop" || true)"
  [ -n "${EXE_PATH}" ]
}

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_ACCENT=$'\033[36m'
  C_SAFE=$'\033[32m'
  C_WARN=$'\033[33m'
  C_DANGER=$'\033[31m'
else
  C_RESET='' C_BOLD='' C_DIM='' C_ACCENT='' C_SAFE='' C_WARN='' C_DANGER=''
fi

resolve_data_dirs
if ! ensure_binaries; then
  exit 1
fi

VERSION_TAG="$("${EXE_PATH}" --version 2>/dev/null | awk '{print $2}' | head -n 1)"
VERSION_TAG="v${VERSION_TAG:-0.3.0}"

feed_summary() {
  local feed_file="${CACHE_DIR}/urlhaus_online.txt"
  if [ ! -f "${feed_file}" ]; then
    printf '未初始化 (按 5 拉取)'
    return
  fi
  local count
  count="$(awk '!/^[[:space:]]*$/ && !/^[#!]/ {c++} END {print c+0}' "${feed_file}" 2>/dev/null || echo 0)"
  printf '%s 条' "${count}"
}

report_count() {
  find "${REPORT_DIR}" -maxdepth 1 -type f -name '*.html' 2>/dev/null | wc -l | tr -d ' '
}

render_menu() {
  clear 2>/dev/null || true
  local proxy_url proxy_label feed_text rcnt
  proxy_url="$(detect_system_proxy || true)"
  if [ -n "${proxy_url}" ]; then proxy_label="系统代理"; else proxy_label="直连模式"; fi
  feed_text="$(feed_summary)"
  rcnt="$(report_count)"

  printf '\n'
  printf '  %s%sphishprobe%s  %s%s · 网址安全体检与 OWASP 2025 周边审计引擎%s\n' "${C_ACCENT}" "${C_BOLD}" "${C_RESET}" "${C_DIM}" "${VERSION_TAG}" "${C_RESET}"
  printf '  %s────────────────────────────────────────────────────────────%s\n' "${C_DIM}" "${C_RESET}"
  printf '  %s●%s 内核就绪  │  情报库 %s  │  报告 %s  │  %s\n' "${C_SAFE}" "${C_RESET}" "${feed_text}" "${rcnt}" "${proxy_label}"
  printf '  %s────────────────────────────────────────────────────────────%s\n' "${C_DIM}" "${C_RESET}"
  printf '  %s[1]%s  在线五维体检    %s抗 SSRF + TLS/RDAP + 钓鱼 + OWASP 周边%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[2]%s  离线极速预检    %s零发包微秒级词法、同形字与品牌仿冒%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[3]%s  批量并发扫描    %s导入 .txt 列表并发体检并输出延迟统计%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[4]%s  准确率基准评测  %s运行内置脱敏基准验证 Precision/Recall/SSRF%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[5]%s  更新恶意网址库  %s免 Key 三源聚合 (OpenPhish / URLhaus / Phish)%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[6]%s  启动图形桌面版  %s独立 App 窗口 / 浏览器工作台%s\n' "${C_SAFE}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[7]%s  打开历史报告    %s浏览归档单页 HTML 报告目录%s\n' "${C_ACCENT}" "${C_RESET}" "${C_DIM}" "${C_RESET}"
  printf '  %s[0]%s  退出控制台\n' "${C_DIM}" "${C_RESET}"
  printf '\n'
}

pause_prompt() {
  printf '\n'
  read -r -p '  按回车返回主面板...' _ || true
}

while true; do
  render_menu
  read -r -p "  ${C_ACCENT}▸${C_RESET} 请选择功能 [0-7]: " choice || break

  case "${choice}" in
    1)
      printf '\n  %s提示：在线模式会直接请求目标（对方可见本机出口 IP），高度可疑链接建议先按 2 离线初筛。%s\n' "${C_DIM}" "${C_RESET}"
      read -r -p '  粘贴待检测网址 (q 返回): ' target_url || continue
      [ -z "${target_url}" ] || [ "${target_url}" = "q" ] || [ "${target_url}" = "Q" ] && continue
      ts="$(date +%Y%m%d_%H%M%S)"
      html_file="${REPORT_DIR}/report_${ts}.html"
      "${EXE_PATH}" --cache-dir "${CACHE_DIR}" scan --html "${html_file}" -- "${target_url}"
      [ -f "${html_file}" ] && open_target "${html_file}"
      pause_prompt
      ;;
    2)
      read -r -p '  粘贴待离线检测网址 (q 返回): ' target_url || continue
      [ -z "${target_url}" ] || [ "${target_url}" = "q" ] || [ "${target_url}" = "Q" ] && continue
      ts="$(date +%Y%m%d_%H%M%S)"
      html_file="${REPORT_DIR}/offline_${ts}.html"
      "${EXE_PATH}" --cache-dir "${CACHE_DIR}" scan --offline --html "${html_file}" -- "${target_url}"
      [ -f "${html_file}" ] && open_target "${html_file}"
      pause_prompt
      ;;
    3)
      read -r -p '  输入 .txt 文件路径 (q 返回): ' list_path || continue
      [ -z "${list_path}" ] || [ "${list_path}" = "q" ] || [ "${list_path}" = "Q" ] && continue
      if [ ! -f "${list_path}" ]; then
        printf '  %s找不到文件：%s%s\n' "${C_DANGER}" "${list_path}" "${C_RESET}"
        pause_prompt
        continue
      fi
      read -r -p '  是否使用离线零发包模式? [y/N]: ' mode_ans || true
      ts="$(date +%Y%m%d_%H%M%S)"
      html_file="${REPORT_DIR}/batch_${ts}.html"
      if [ "${mode_ans}" = "y" ] || [ "${mode_ans}" = "Y" ]; then
        "${EXE_PATH}" --cache-dir "${CACHE_DIR}" batch --concurrency 16 --offline --html "${html_file}" -- "${list_path}"
      else
        "${EXE_PATH}" --cache-dir "${CACHE_DIR}" batch --concurrency 16 --html "${html_file}" -- "${list_path}"
      fi
      [ -f "${html_file}" ] && open_target "${html_file}"
      pause_prompt
      ;;
    4)
      "${EXE_PATH}" --cache-dir "${CACHE_DIR}" eval
      pause_prompt
      ;;
    5)
      proxy_url="$(detect_system_proxy || true)"
      if [ -n "${proxy_url}" ]; then
        printf '  %s检测到系统代理：%s%s\n' "${C_DIM}" "${proxy_url}" "${C_RESET}"
        "${EXE_PATH}" --cache-dir "${CACHE_DIR}" update-feeds --proxy "${proxy_url}"
      else
        "${EXE_PATH}" --cache-dir "${CACHE_DIR}" update-feeds
      fi
      pause_prompt
      ;;
    6)
      if [ -n "${DESKTOP_PATH}" ]; then
        "${DESKTOP_PATH}" >/dev/null 2>&1 &
        printf '  %s已启动 phishprobe 独立桌面程序。%s\n' "${C_SAFE}" "${C_RESET}"
      else
        printf '  %s未找到 phishprobe-desktop，启动浏览器工作台...%s\n' "${C_WARN}" "${C_RESET}"
        "${EXE_PATH}" --cache-dir "${CACHE_DIR}" ui --report-dir "${REPORT_DIR}"
      fi
      sleep 1
      ;;
    7)
      open_target "${REPORT_DIR}"
      ;;
    0)
      break
      ;;
    *)
      ;;
  esac
done
