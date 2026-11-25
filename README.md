# IoT 醫療設備資安風險評估系統（第 17 組專題起手專案）

## 快速啟動方式

1. 將本壓縮檔解壓縮到你的專案資料夾（例如 `F:\iot-med-risk`），確保 `backend/`、`frontend/`、`sample_data/` 與你的 `.venv`、`.env` 在同一層。
2. 打開 VS Code 終端機，啟動虛擬環境並啟動 FastAPI 伺服器：

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn backend.main:app --reload
```

3. 打開瀏覽器前往 `http://127.0.0.1:8000` 即可開始使用（免登入即開即用）。

## 核心測試流程
- 點左側 **「1. 載入修改前（Report #1）」**（或自行拖曳上傳 `sample_data/report1_before.csv`）→ 產出臨床加權報表。
- 切到 **「3. 高風險建議與 AI」** → 點「產生 Gemini AI 改善策略」，也可勾選模擬修改後匯出新的 CSV。
- 點左側 **「2. 載入修改後（Report #2）」**（或上傳剛匯出的模擬 CSV）→ 自動跳轉到 **「4. 前後報告比對」**，再點「產生 Gemini AI 比對審查」檢視改善成效。
