#!/usr/bin/env bash
# 把独立点播 API 部署到自己的 Linux 服务器（在本机运行，借用本机的 SSH 登录）。
#   第一次：RELAY_URL=https://你的网站 scripts/deploy-api.sh 服务器
#   更新：  scripts/deploy-api.sh 服务器
# 可选：HOST（监听地址，默认 127.0.0.1）、PORT（默认 8787）。不传就保留服务器上原来的设置。
set -euo pipefail

target="${1:-}"
if [ -z "$target" ]; then sed -n '2,6s/^# \{0,1\}//p' "$0"; exit 1; fi
cd "$(dirname "$0")/.."

relay_key="${RELAY_KEY:-}"
if [ -n "${RELAY_URL:-}" ] && [ -z "$relay_key" ]; then
  printf '网站上设置的 API_KEY（输入时不显示）：'
  read -rs relay_key
  echo
fi

stage="$(ssh "$target" 'mktemp -d')"
case "$stage" in /tmp/*) ;; *) echo "服务器返回了意外的临时目录：$stage" >&2; exit 1 ;; esac
trap 'ssh "$target" "rm -rf -- $stage"' EXIT

git archive HEAD package.json server-api js/customer_site.js js/hls-ad-filter.js js/search-filter.js js/douban-filter.js scripts/install-api.sh |
  ssh "$target" "tar xf - -C $stage"
# key 走标准输入，不出现在命令行和进程列表里
printf '%s\n' "${RELAY_URL:-}" "$relay_key" "${HOST:-}" "${PORT:-}" |
  ssh "$target" "if [ \$(id -u) = 0 ]; then bash $stage/scripts/install-api.sh; else sudo -n bash $stage/scripts/install-api.sh; fi"
