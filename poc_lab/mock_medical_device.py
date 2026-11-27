#!/usr/bin/env python3
"""
第 17 組專題 - 受控隔離實驗室模擬醫療 IoT 靶機（僅綁定 127.0.0.1 本機）
用途：安全重現「未授權管理端點暴露」弱點，並配合 Nginx WAF 驗證補償性控制攔截效果。
"""
from __future__ import annotations

import json
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
LOG_FILE = LOG_DIR / "device_target.log"

# 模擬醫療輸液幫浦設備狀態（全為假測試資料，不含任何真實病患個資）
DEVICE_STATE = {
    "device_id": "DEV-ICU-002",
    "device_name": "Simulated Infusion Pump X3 (Lab Target)",
    "department": "ICU-LAB-ISOLATED",
    "firmware_version": "1.0.2-legacy",
    "dosage_limit_ml_per_hr": 50,
    "network_mode": "Hospital_VLAN",
    "status": "OPERATIONAL",
}


def write_log(method: str, path: str, code: int, note: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [TARGET 127.0.0.1:9001] {method} {path} -> HTTP {code} | {note}"
    print(line, flush=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


class MockMedicalDeviceHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        # 停用預設 stderr 雜訊，改用上方自訂格式化日誌
        return

    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/status":
            write_log("GET", self.path, 200, "正常臨床狀態心跳查詢")
            self._send_json(200, {
                "device_id": DEVICE_STATE["device_id"],
                "status": DEVICE_STATE["status"],
                "dosage_limit_ml_per_hr": DEVICE_STATE["dosage_limit_ml_per_hr"],
            })
            return

        if self.path == "/api/admin/config":
            write_log("GET", self.path, 200, "WARNING: 未經認證存取設備敏感組態端點！")
            self._send_json(200, {
                "warning": "UNAUTHENTICATED_ADMIN_ACCESS",
                "config": DEVICE_STATE,
            })
            return

        write_log("GET", self.path, 404, "未知路徑")
        self._send_json(404, {"error": "Not Found"})

    def do_POST(self) -> None:
        if self.path == "/api/admin/config":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON"})
                return

            if "dosage_limit_ml_per_hr" in data:
                old_val = DEVICE_STATE["dosage_limit_ml_per_hr"]
                DEVICE_STATE["dosage_limit_ml_per_hr"] = data["dosage_limit_ml_per_hr"]
                write_log(
                    "POST",
                    self.path,
                    200,
                    f"CRITICAL ALERT: 未授權修改給藥上限 {old_val} -> {DEVICE_STATE['dosage_limit_ml_per_hr']} ml/hr！",
                )
                self._send_json(200, {
                    "warning": "UNAUTHENTICATED_CONFIG_MODIFIED",
                    "updated_config": DEVICE_STATE,
                })
                return

            self._send_json(400, {"error": "Missing dosage_limit_ml_per_hr"})
            return

        write_log("POST", self.path, 404, "未知路徑")
        self._send_json(404, {"error": "Not Found"})


if __name__ == "__main__":
    host, port = "127.0.0.1", 9001
    print(f"=== 模擬醫療 IoT 靶機已啟動（僅限本機隔離環境）：http://{host}:{port} ===", flush=True)
    print(f"=== 靶機日誌輸出位置：{LOG_FILE} ===", flush=True)
    server = HTTPServer((host, port), MockMedicalDeviceHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n=== 模擬靶機已安全關閉 ===")
