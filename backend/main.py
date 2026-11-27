from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend.ai_advisor import generate_ai_comparison, generate_ai_remediation
from backend.firmware_pipeline import FIRMWARE_JOBS, execute_firmware_batch_pipeline
from backend.risk_engine import REQUIRED_FIELDS, diff_reports, evaluate_dataset

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
SAMPLE_DIR = BASE_DIR / "sample_data"
WORK_DIR = BASE_DIR / "firmware_jobs"
WORK_DIR.mkdir(exist_ok=True)

app = FastAPI(title="IoT 醫療設備資安風險評估系統 API", version="1.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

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


def store_report(
    records: list[dict[str, Any]],
    filename: str,
    slot: str = "auto",
    sbom_path: str | None = None,
) -> dict[str, Any]:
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
        "has_sbom": bool(sbom_path),
        "sbom_path": sbom_path,
        **result,
    }
    STATE[assigned] = report_obj
    log_audit("UPLOAD_REPORT", f"{assigned} ({filename}, {len(records)} 筆)")

    payload: dict[str, Any] = {
        "assigned_slot": assigned,
        "report": {k: v for k, v in report_obj.items() if k != "sbom_path"},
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
                "has_sbom": STATE["report_1"].get("has_sbom", False),
                "summary": STATE["report_1"]["summary"],
            }
            if STATE["report_1"]
            else None
        ),
        "report_2_meta": (
            {
                "filename": STATE["report_2"]["filename"],
                "created_at": STATE["report_2"]["created_at"],
                "has_sbom": STATE["report_2"].get("has_sbom", False),
                "summary": STATE["report_2"]["summary"],
            }
            if STATE["report_2"]
            else None
        ),
        "audit_logs": STATE["audit_logs"][:10],
    }


@app.post("/api/v1/ingest/upload")
async def upload_files(
    background_tasks: BackgroundTasks,
    files: list[UploadFile] = File(...),
    slot: str = Form("auto"),
    device_name: str = Form("醫療 IoT 韌體設備"),
    department: str = Form("ICU 加護病房"),
    network_exposure: str = Form("Hospital_VLAN"),
    phi: int = Form(1),
    therapy: int = Form(1),
    life_support: int = Form(1),
    ota_capable: int = Form(0),
) -> dict[str, Any]:
    if not files:
        raise HTTPException(status_code=400, detail="請至少選擇一個檔案上傳。")

    names = [f.filename or "uploaded" for f in files]
    lowers = [n.lower() for n in names]

    # 若全部為 .bin 韌體檔（單顆或多顆批次上傳）
    if all(n.endswith(".bin") for n in lowers):
        job_id = uuid.uuid4().hex[:12]
        job_dir = WORK_DIR / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        bin_paths: list[Path] = []
        for idx, uf in enumerate(files, start=1):
            raw = await uf.read()
            if len(raw) > 100 * 1024 * 1024:
                raise HTTPException(status_code=400, detail=f"{uf.filename} 超過單檔 100 MB 上限。")
            safe_name = f"{idx:02d}_{Path(uf.filename or f'fw_{idx}.bin').name}"
            p = job_dir / safe_name
            p.write_bytes(raw)
            bin_paths.append(p)

        FIRMWARE_JOBS[job_id] = {
            "job_id": job_id,
            "filename": names[0] if len(names) == 1 else f"批次韌體 ({len(names)} 顆 .bin)",
            "status": "queued",
            "progress": 5,
            "stage": f"已接收 {len(bin_paths)} 顆韌體檔，排程進入 Binwalk 批次拆解管線...",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "result": None,
            "error": None,
        }
        device_meta = {
            "device_id": "",
            "device_name": device_name,
            "department": department,
            "network_exposure": network_exposure,
            "phi": phi,
            "therapy": therapy,
            "life_support": life_support,
            "ota_capable": ota_capable,
        }
        log_audit("FIRMWARE_BATCH_START", f"{len(bin_paths)} 顆 .bin (job={job_id})")
        background_tasks.add_task(
            execute_firmware_batch_pipeline,
            job_id,
            bin_paths,
            job_dir,
            device_meta,
            slot,
            store_report,
        )
        return {"is_async": True, "job_id": job_id, "job": FIRMWARE_JOBS[job_id]}

    # 單檔或多檔 CSV / JSON 合併匯入
    if all(n.endswith(".csv") or n.endswith(".json") for n in lowers):
        all_records: list[dict[str, Any]] = []
        for uf in files:
            raw = await uf.read()
            fname = (uf.filename or "").lower()
            if fname.endswith(".csv"):
                all_records.extend(parse_csv_bytes(raw))
            else:
                all_records.extend(parse_json_bytes(raw))
        display_name = names[0] if len(names) == 1 else f"批次清單 ({len(names)} 檔)"
        return store_report(all_records, display_name, slot=slot)

    raise HTTPException(status_code=400, detail="請勿混搭 .bin 與 .csv/.json；一次批次請選擇同類型檔案。")


@app.get("/api/v1/ingest/jobs/{job_id}")
def get_firmware_job(job_id: str) -> dict[str, Any]:
    job = FIRMWARE_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="找不到指定的韌體拆解任務。")
    return job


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
    return {k: v for k, v in report.items() if k != "sbom_path"}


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


@app.get("/api/v1/reports/{report_id}/sbom")
def export_report_sbom(report_id: str) -> FileResponse:
    report = STATE.get(report_id)
    if not report or not report.get("sbom_path"):
        raise HTTPException(status_code=404, detail="此份報表不是由 .bin 韌體拆解產生，尚無 CycloneDX SBOM。")
    sbom_file = Path(report["sbom_path"])
    if not sbom_file.exists():
        raise HTTPException(status_code=404, detail="找不到 SBOM 檔案。")
    log_audit("EXPORT_SBOM", report_id)
    return FileResponse(sbom_file, media_type="application/json", filename=f"{report_id}_cyclonedx_sbom.json")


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


app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")
