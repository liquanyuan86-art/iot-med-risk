from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

# 背景任務進度表（供前端輪詢即時進度條）
FIRMWARE_JOBS: dict[str, dict[str, Any]] = {}


def win_to_wsl_path(path: Path) -> str:
    """將 Windows 路徑（如 F:\\iot-med-risk\\...）轉為 WSL2 路徑（/mnt/f/iot-med-risk/...）。"""
    resolved = path.resolve()
    if platform.system().lower() != "windows":
        return str(resolved)
    drive = resolved.drive.rstrip(":").lower()
    rel = resolved.as_posix().split(":", 1)[-1].lstrip("/")
    return f"/mnt/{drive}/{rel}"


def run_linux_cmd(bash_cmd: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    """在 Windows 上自動透過 WSL2 Ubuntu 執行 Linux 指令；在 Linux 上直接執行。"""
    if platform.system().lower() == "windows":
        cmd = ["wsl", "-d", "Ubuntu-24.04", "--", "bash", "-lc", bash_cmd]
    else:
        cmd = ["bash", "-lc", bash_cmd]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _extract_cvss_score(match: dict[str, Any]) -> float:
    vuln = match.get("vulnerability", {})
    cvss_list = vuln.get("cvss", []) or []
    best = 0.0
    for item in cvss_list:
        metrics = item.get("metrics", {}) or {}
        score = metrics.get("baseScore")
        if isinstance(score, (int, float)) and float(score) > best:
            best = float(score)
    if best > 0.0:
        return best
    sev_fallback = {
        "Critical": 9.5,
        "High": 7.8,
        "Medium": 5.5,
        "Low": 3.1,
    }
    return sev_fallback.get(str(vuln.get("severity", "")), 5.0)


def parse_grype_to_records(
    grype_json: dict[str, Any],
    device_meta: dict[str, Any],
) -> list[dict[str, Any]]:
    """將 Grype JSON 漏洞結果轉為系統標準設備清單格式，供 ClinicalRiskEngine 運算。"""
    matches = grype_json.get("matches", []) or []
    seen_cves: set[str] = set()
    records: list[dict[str, Any]] = []

    base_id = device_meta.get("device_id") or f"FW-{uuid.uuid4().hex[:6].upper()}"
    device_name = device_meta.get("device_name") or "未命名醫療韌體設備"
    department = device_meta.get("department") or "醫工實驗室"
    exposure = device_meta.get("network_exposure") or "Hospital_VLAN"
    phi = int(device_meta.get("phi", 1))
    therapy = int(device_meta.get("therapy", 1))
    life_support = int(device_meta.get("life_support", 0))
    ota_capable = int(device_meta.get("ota_capable", 0))

    idx = 1
    for m in matches:
        vuln = m.get("vulnerability", {}) or {}
        art = m.get("artifact", {}) or {}
        cve_id = str(vuln.get("id", "")).strip()
        if not cve_id or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)

        pkg_name = f"{art.get('name', 'unknown')} {art.get('version', '')}".strip()
        cvss_base = _extract_cvss_score(m)
        known_exploited = 1 if vuln.get("knownExploited") else 0

        records.append({
            "device_id": f"{base_id}-{idx:03d}",
            "device_name": device_name,
            "department": department,
            "udi_di": device_meta.get("udi_di", ""),
            "pkg_name": pkg_name,
            "cve_id": cve_id,
            "cvss_base": cvss_base,
            "network_exposure": exposure,
            "in_kev": known_exploited,
            "phi": phi,
            "therapy": therapy,
            "life_support": life_support,
            "ota_capable": ota_capable,
            "is_patched": 0,
        })
        idx += 1

    # 若韌體未檢出任何已知 CVE，仍保留一筆 None (0.0) 紀錄
    if not records:
        records.append({
            "device_id": f"{base_id}-000",
            "device_name": device_name,
            "department": department,
            "udi_di": device_meta.get("udi_di", ""),
            "pkg_name": "N/A",
            "cve_id": "NONE-DETECTED",
            "cvss_base": 0.0,
            "network_exposure": exposure,
            "in_kev": 0,
            "phi": phi,
            "therapy": therapy,
            "life_support": life_support,
            "ota_capable": ota_capable,
            "is_patched": 1,
        })

    return records


def execute_firmware_pipeline(
    job_id: str,
    bin_path: Path,
    work_dir: Path,
    device_meta: dict[str, Any],
    slot: str,
    on_complete,
) -> None:
    """
    非同步執行：Binwalk 解包 → Anchore Syft 產出 CycloneDX v1.5 SBOM → Anchore Grype 漏洞比對
    單檔逾時上限 300 秒（依需求規格書 5.1(1)）。
    """
    job = FIRMWARE_JOBS[job_id]
    try:
        extract_dir = work_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        sbom_path = work_dir / "sbom.cdx.json"
        grype_path = work_dir / "grype.json"

        wsl_bin = win_to_wsl_path(bin_path)
        wsl_extract = win_to_wsl_path(extract_dir)
        wsl_sbom = win_to_wsl_path(sbom_path)
        wsl_grype = win_to_wsl_path(grype_path)

        # Stage 1: Binwalk 遞迴解包（加上 -M 展開多層壓縮與 tar）
        job.update(status="running", progress=20, stage="步驟 1/3：Binwalk 遞迴解包韌體檔案系統...")
        res1 = run_linux_cmd(f'binwalk -e -M --directory="{wsl_extract}" "{wsl_bin}"', timeout=180)
        if res1.returncode != 0 and not any(extract_dir.iterdir()):
            raise RuntimeError(f"Binwalk 解包失敗：{res1.stderr.strip() or res1.stdout.strip()}")

        # 自動尋找解包後的 rootfs 目錄（含 var/lib/dpkg/status 或 etc/os-release）
        scan_root = extract_dir
        for marker in ("var/lib/dpkg/status", "etc/os-release"):
            found = list(extract_dir.rglob(marker))
            if found:
                scan_root = found[0].parents[len(Path(marker).parts) - 1]
                break
        wsl_scan_root = win_to_wsl_path(scan_root)

        # Stage 2: Syft 產出 CycloneDX v1.5 SBOM
        job.update(progress=55, stage="步驟 2/3：Anchore Syft 產出 CycloneDX v1.5 SBOM...")
        res2 = run_linux_cmd(f'syft "dir:{wsl_scan_root}" -o "cyclonedx-json@1.5={wsl_sbom}"', timeout=120)
        if res2.returncode != 0 or not sbom_path.exists():
            res2 = run_linux_cmd(f'syft "dir:{wsl_scan_root}" -o "cyclonedx-json={wsl_sbom}"', timeout=120)
            if res2.returncode != 0 or not sbom_path.exists():
                raise RuntimeError(f"Syft SBOM 產出失敗：{res2.stderr.strip() or res2.stdout.strip()}")

        # Stage 3: Grype 比對 NVD / CISA KEV 漏洞庫
        job.update(progress=80, stage="步驟 3/3：Anchore Grype 比對 NVD / KEV 漏洞庫...")
        res3 = run_linux_cmd(f'grype "sbom:{wsl_sbom}" -o json > "{wsl_grype}"', timeout=120)
        if res3.returncode != 0 or not grype_path.exists():
            raise RuntimeError(f"Grype 弱點比對失敗：{res3.stderr.strip() or res3.stdout.strip()}")

        job.update(progress=92, stage="正在套用 MITRE 臨床加權公式與產出報表...")
        grype_data = json.loads(grype_path.read_text(encoding="utf-8", errors="replace"))
        records = parse_grype_to_records(grype_data, device_meta)

        payload = on_complete(records, bin_path.name, slot, str(sbom_path))
        job.update(
            status="completed",
            progress=100,
            stage=f"完成！共識別 {len(records)} 筆弱點紀錄並產出 CycloneDX SBOM。",
            result=payload,
            sbom_path=str(sbom_path),
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
    except subprocess.TimeoutExpired:
        job.update(status="failed", stage="韌體拆解逾時（超過 300 秒上限），請確認檔案大小或格式。", error="TimeoutExpired")
    except Exception as exc:
        job.update(status="failed", stage=f"韌體拆解失敗：{exc}", error=str(exc))
