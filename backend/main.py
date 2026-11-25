from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend.ai_advisor import generate_ai_comparison, generate_ai_remediation
from backend.risk_engine import REQUIRED_FIELDS, diff_reports, evaluate_dataset

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
SAMPLE_DIR = BASE_DIR / "sample_data"

app = FastAPI(title="IoT 醫療設備資安風險評估系統 API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# 記憶體報告佇列（Report #1 基準報告、Report #2 修補後報告）與操作稽核日誌
STATE: dict[str, Any] = {
    "report_1": None,
    "report_2": None,
    "audit_logs": [],
}


def log_audit(action: str, target: str, status: str = "SUCCESS") -> None:
    STATE["audit_logs"].insert(
        0,
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "action_type": action,
            "target_ref": target,
            "status": status,
        },
    )
    STATE["audit_logs"] = STATE["audit_logs"][:50]


def parse_csv_bytes(raw: bytes) -> list[dict[str, Any]]:
    text = raw.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV 檔案為空或缺少標題列。")
    missing = [f for f in REQUIRED_FIELDS if f not in reader.fieldnames]
    if missing:
        raise HTTPException(status_code=400, detail=f"CSV 缺少必要欄位：{', '.join(missing)}")
    rows = [row for row in reader if any(str(v).strip() for v in row.values())]
    if not rows:
        raise HTTPException(status_code=400, detail="CSV 沒有任何有效設備資料列。")
    return rows


def parse_json_bytes(raw: bytes) -> list[dict[str, Any]]:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"JSON 格式錯誤：{exc}") from exc
    if isinstance(data, dict) and "devices" in data:
        data = data["devices"]
    if not isinstance(data, list) or not data:
        raise HTTPException(status_code=400, detail="JSON 必須為非空的設備陣列。")
    missing = [f for f in REQUIRED_FIELDS if f not in data[0]]
    if missing:
        raise HTTPException(status_code=400, detail=f"JSON 缺少必要欄位：{', '.join(missing)}")
    return data


def store_report(records: list[dict[str, Any]], filename: str, slot: str = "auto") -> dict[str, Any]:
    result = evaluate_dataset(records)
    if slot == "report_1" or (slot == "auto" and STATE["report_1"] is None):
        assigned = "report_1"
    else:
        assigned = "report_2"

    report_obj = {
        "report_id": assigned,
        "slot_label": "Report #1（基準報告）" if assigned == "report_1" else "Report #2（修補後報告）",
        "filename": filename,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        **result,
    }
    STATE[assigned] = report_obj
    log_audit("UPLOAD_REPORT", f"{assigned} ({filename}, {len(records)} 筆)")

    payload: dict[str, Any] = {
        "assigned_slot": assigned,
        "report": report_obj,
        "has_diff": STATE["report_1"] is not None and STATE["report_2"] is not None,
    }
    if payload["has_diff"]:
        payload["diff"] = diff_reports(STATE["report_1"], STATE["report_2"])
    return payload


@app.get("/api/v1/status")
def get_status() -> dict[str, Any]:
    return {
        "has_report_1": STATE["report_1"] is not None,
        "has_report_2": STATE["report_2"] is not None,
        "report_1_meta": (
            {
                "filename": STATE["report_1"]["filename"],
                "created_at": STATE["report_1"]["created_at"],
                "summary": STATE["report_1"]["summary"],
            }
            if STATE["report_1"]
            else None
        ),
        "report_2_meta": (
            {
                "filename": STATE["report_2"]["filename"],
                "created_at": STATE["report_2"]["created_at"],
                "summary": STATE["report_2"]["summary"],
            }
            if STATE["report_2"]
            else None
        ),
        "audit_logs": STATE["audit_logs"][:10],
    }


@app.post("/api/v1/ingest/upload")
async def upload_file(
    file: UploadFile = File(...),
    slot: str = Form("auto"),
) -> dict[str, Any]:
    raw = await file.read()
    name = file.filename or "uploaded.csv"
    lower = name.lower()
    if lower.endswith(".csv"):
        records = parse_csv_bytes(raw)
    elif lower.endswith(".json"):
        records = parse_json_bytes(raw)
    else:
        raise HTTPException(status_code=400, detail="目前核心開發階段支援 .csv 與 .json 設備清單。")
    return store_report(records, name, slot=slot)


@app.post("/api/v1/ingest/sample/{sample_name}")
def load_sample(sample_name: str) -> dict[str, Any]:
    mapping = {
        "before": ("report1_before.csv", "report_1"),
        "after": ("report2_after.csv", "report_2"),
    }
    if sample_name not in mapping:
        raise HTTPException(status_code=404, detail="找不到指定的內建測試集。")
    fname, slot = mapping[sample_name]
    path = SAMPLE_DIR / fname
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"測試檔案不存在：{fname}")
    records = parse_csv_bytes(path.read_bytes())
    return store_report(records, fname, slot=slot)


@app.post("/api/v1/reports/reset")
def reset_reports() -> dict[str, str]:
    STATE["report_1"] = None
    STATE["report_2"] = None
    log_audit("RESET_QUEUE", "report_1 & report_2")
    return {"status": "ok"}


@app.get("/api/v1/reports/{report_id}")
def get_report(report_id: str) -> dict[str, Any]:
    report = STATE.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"尚未建立 {report_id}。")
    return report


@app.get("/api/v1/reports/diff/compare")
def get_diff() -> dict[str, Any]:
    if not STATE["report_1"] or not STATE["report_2"]:
        raise HTTPException(status_code=400, detail="請先匯入 Report #1 與 Report #2 再執行比對。")
    return diff_reports(STATE["report_1"], STATE["report_2"])


@app.get("/api/v1/reports/{report_id}/export")
def export_report_csv(report_id: str) -> StreamingResponse:
    report = STATE.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"尚未建立 {report_id}。")
    buf = io.StringIO()
    fields = [
        "device_id", "device_name", "department", "udi_di", "pkg_name", "cve_id",
        "cvss_base", "network_exposure", "in_kev", "phi", "therapy", "life_support",
        "ota_capable", "is_patched", "clinical_score", "severity_level",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    for d in report["devices"]:
        writer.writerow({k: d.get(k, "") for k in fields})
    log_audit("EXPORT_CSV", report_id)
    return StreamingResponse(
        iter([buf.getvalue().encode("utf-8-sig")]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{report_id}_clinical_risk.csv"'},
    )


@app.post("/api/v1/llm/remediate/{report_id}")
def ai_remediate(report_id: str) -> dict[str, Any]:
    report = STATE.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"尚未建立 {report_id}。")
    try:
        result = generate_ai_remediation(report["remediations"])
        log_audit("AI_REMEDIATION", report_id)
        return result
    except Exception as exc:
        log_audit("AI_REMEDIATION", report_id, status=f"ERROR: {exc}")
        raise HTTPException(status_code=500, detail=f"AI 呼叫失敗：{exc}") from exc


@app.post("/api/v1/llm/compare")
def ai_compare() -> dict[str, Any]:
    if not STATE["report_1"] or not STATE["report_2"]:
        raise HTTPException(status_code=400, detail="請先匯入 Report #1 與 Report #2。")
    diff = diff_reports(STATE["report_1"], STATE["report_2"])
    try:
        result = generate_ai_comparison(diff)
        log_audit("AI_COMPARE", "report_1 vs report_2")
        return result
    except Exception as exc:
        log_audit("AI_COMPARE", "report_1 vs report_2", status=f"ERROR: {exc}")
        raise HTTPException(status_code=500, detail=f"AI 比對分析失敗：{exc}") from exc


# 掛載靜態前端檔案，瀏覽器直接開 http://127.0.0.1:8000 即可使用
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")
