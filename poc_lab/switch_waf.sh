#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$SCRIPT_DIR/logs"

if [[ "$MODE" != "before" && "$MODE" != "after" && "$MODE" != "stop" ]]; then
  echo "用法：./switch_waf.sh [before | after | stop]"
  exit 1
fi

# 若已有本機 lab nginx 在跑，先優雅停止
if [[ -f "$SCRIPT_DIR/logs/nginx.pid" ]]; then
  nginx -p "$SCRIPT_DIR/" -c "nginx_waf_before.conf" -s quit 2>/dev/null || true
  sleep 0.5
fi

if [[ "$MODE" == "stop" ]]; then
  echo "✅ 已停止本機 Nginx WAF 測試實例。"
  exit 0
fi

CONF="nginx_waf_${MODE}.conf"
nginx -p "$SCRIPT_DIR/" -c "$CONF"

if [[ "$MODE" == "before" ]]; then
  echo "⚠️  已切換為【修補前模式】（127.0.0.1:8080 直接轉發，未啟用 WAF 攔截）"
else
  echo "🛡️  已切換為【修補後模式】（127.0.0.1:8080 已啟用 Nginx WAF 虛擬修補與管理端點封鎖）"
fi
