# 後端 PoC 漏洞證明影片錄製步驟（WSL2 Ubuntu 專用）

## 事前準備（僅需執行一次）
1. 將本資料夾放到 `F:\iot-med-risk\poc_lab`（在 Ubuntu 裡對應路徑為 `/mnt/f/iot-med-risk/poc_lab`）。
2. 打開 Ubuntu 終端機，安裝 Nginx 並賦予腳本執行權限：

```bash
sudo apt update && sudo apt install -y nginx
cd /mnt/f/iot-med-risk/poc_lab
sed -i 's/\r$//' *.sh
chmod +x switch_waf.sh run_poc_verify.sh
```

## 錄影操作流程（建議開兩個並排的 Ubuntu 終端機視窗）

### 1. 啟動本機隔離靶機（終端機 A — 保持開著，畫面會即時跳出紅/白日誌）
```bash
cd /mnt/f/iot-med-risk/poc_lab
python3 mock_medical_device.py
```

### 2. 修補前 PoC 重現（終端機 B）
```bash
cd /mnt/f/iot-med-risk/poc_lab
./switch_waf.sh before
./run_poc_verify.sh
```
- **畫面重點**：測試 2、3 皆回傳 `HTTP 200`，且終端機 A 會跳出 `CRITICAL ALERT: 未授權修改給藥上限 50 -> 250 ml/hr！`。

### 3. 套用 AI 建議的 Nginx WAF 防禦規則並重測（終端機 B）
```bash
./switch_waf.sh after
./run_poc_verify.sh
```
- **畫面重點**：
  - 測試 1（`/status`）維持 `HTTP 200`（證明**臨床監控零干擾**）。
  - 測試 2、3（`/api/admin/config`）立刻變成 `HTTP 403` 並回傳 `BLOCKED_BY_NGINX_WAF`，終端機 A 完全不會再收到惡意請求。
  - 最底下會自動產出 `logs/evidence_sha256.txt` 證據雜湊值。

### 4. 錄完影安全關閉
- 在終端機 B 執行 `./switch_waf.sh stop`
- 在終端機 A 按 `Ctrl + C` 關閉模擬靶機。
