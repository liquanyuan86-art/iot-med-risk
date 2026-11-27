from __future__ import annotations

import json
import platform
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


def run_linux_cmd(bash_cmd: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    """在 Windows 上自動透過 WSL2 Ubuntu 執行 Linux 指令；在 Linux 上直接執行。"""
    if platform.system().lower() == "windows":
        cmd = ["wsl", "-d", "Ubuntu-24.04", "--", "bash", "-lc", bash_cmd]
    else:
        cmd = ["bash", "-lc", bash_cmd]
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def load_firmware_manifest(extract_dir: Path, fallback_meta: dict[str, Any], bin_name: str) -> dict[str, Any]:
    """自動搜尋並讀取韌體內的 etc/device_manifest.json，保留真實設備 ID 與設備名稱。"""
    merged = dict(fallback_meta)
    # 若沒有 manifest，預設用檔名前綴當設備 ID（避免多顆 .bin 撞名）
    stem = Path(bin_name).stem
    if not merged.get("device_id"):
        merged["device_id"] = stem.split("_")[0].upper() if "_" in stem else stem[:12].upper()

    manifests = list(extract_dir.rglob("device_manifest.json"))
    if not manifests:
        return merged

    try:
        manifest_data = json.loads(manifests[0].read_text(encoding="utf-8", errors="replace"))
        if isinstance(manifest_data, dict):
            for key in (
                "device_id",
                "udi_di",
                "device_name",
                "department",
                "network_exposure",
                "phi",
                "therapy",
                "life_support",
                "ota_capable",
                "is_patched",
            ):
                if key in manifest_data and manifest_data[key] not in (None, ""):
                    merged[key] = manifest_data[key]
    except Exception:
        pass
    return merged


def _extract_cvss_score(match: dict[str, Any]) -> float:
    vuln = match.get("vulnerability", {}) or {}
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
    """
    改法 B：保留全部 CVE 逐條明細，且每筆皆保留乾淨的原始設備 ID（如 DEV-004）
    與真實設備名稱（如 手術室麻醉工作站 (Anesthesia Pro)）。
    """
    matches = grype_json.get("matches", []) or []
    seen_cves: set[str] = set()
    records: list[dict[str, Any]] = []

    device_id = str(device_meta.get("device_id") or f"FW-{uuid.uuid4().hex[:6].upper()}").strip()
    device_name = str(device_meta.get("device_name") or "未命名醫療韌體設備").strip()
    department = str(device_meta.get("department") or "醫工實驗室").strip()
    exposure = str(device_meta.get("network_exposure") or "Hospital_VLAN").strip()
    phi = int(device_meta.get("phi", 1))
    therapy = int(device_meta.get("therapy", 1))
    life_support = int(device_meta.get("life_support", 0))
    ota_capable = int(device_meta.get("ota_capable", 0))
    is_patched = int(device_meta.get("is_patched", 0))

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
            "device_id": device_id,
            "device_name": device_name,
            "department": department,
            "udi_di": str(device_meta.get("udi_di", "")),
            "pkg_name": pkg_name,
            "cve_id": cve_id,
            "cvss_base": cvss_base,
            "network_exposure": exposure,
            "in_kev": known_exploited,
            "phi": phi,
            "therapy": therapy,
            "life_support": life_support,
            "ota_capable": ota_capable,
            "is_patched": is_patched,
        })

    if not records:
        records.append({
            "device_id": device_id,
            "device_name": device_name,
            "department": department,
            "udi_di": str(device_meta.get("udi_di", "")),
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


def _process_single_bin(
    bin_path: Path,
    sub_work_dir: Path,
    fallback_meta: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any], Path]:
    extract_dir = sub_work_dir / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)
    sbom_path = sub_work_dir / "sbom.cdx.json"
    grype_path = sub_work_dir / "grype.json"

    wsl_bin = win_to_wsl_path(bin_path)
    wsl_extract = win_to_wsl_path(extract_dir)
    wsl_sbom = win_to_wsl_path(sbom_path)
    wsl_grype = win_to_wsl_path(grype_path)

    res1 = run_linux_cmd(f'binwalk -e -M -d 2 --directory="{wsl_extract}" "{wsl_bin}"', timeout=90)
    if res1.returncode != 0 and not any(extract_dir.iterdir()):
        raise RuntimeError(f"{bin_path.name} Binwalk 解包失敗：{res1.stderr.strip() or res1.stdout.strip()}")

    resolved_meta = load_firmware_manifest(extract_dir, fallback_meta, bin_path.name)

    scan_root = extract_dir
    for marker in ("var/lib/dpkg/status", "etc/os-release"):
        found = list(extract_dir.rglob(marker))
        if found:
            scan_root = found[0].parents[len(Path(marker).parts) - 1]
            break
    wsl_scan_root = win_to_wsl_path(scan_root)

    res2 = run_linux_cmd(f'syft "dir:{wsl_scan_root}" -o "cyclonedx-json@1.5={wsl_sbom}"', timeout=90)
    if res2.returncode != 0 or not sbom_path.exists():
        res2 = run_linux_cmd(f'syft "dir:{wsl_scan_root}" -o "cyclonedx-json={wsl_sbom}"', timeout=90)
        if res2.returncode != 0 or not sbom_path.exists():
            raise RuntimeError(f"{bin_path.name} Syft SBOM 產出失敗：{res2.stderr.strip() or res2.stdout.strip()}")

    res3 = run_linux_cmd(f'GRYPE_DB_AUTO_UPDATE=false grype "sbom:{wsl_sbom}" -o json > "{wsl_grype}"', timeout=90)
    if res3.returncode != 0 or not grype_path.exists():
        raise RuntimeError(f"{bin_path.name} Grype 弱點比對失敗：{res3.stderr.strip() or res3.stdout.strip()}")

    grype_data = json.loads(grype_path.read_text(encoding="utf-8", errors="replace"))
    records = parse_grype_to_records(grype_data, resolved_meta)
    sbom_data = json.loads(sbom_path.read_text(encoding="utf-8", errors="replace"))
    return records, sbom_data, sbom_path


def execute_firmware_batch_pipeline(
    job_id: str,
    bin_paths: list[Path],
    work_dir: Path,
    device_meta: dict[str, Any],
    slot: str,
    on_complete,
) -> None:
    """
    批次非同步執行多份 .bin 韌體拆解（Binwalk → manifest → Syft → Grype），
    合併所有設備的 CVE 明細並存入同一份 Report #1 或 Report #2。
    """
    job = FIRMWARE_JOBS[job_id]
    try:
        total_files = len(bin_paths)
        all_records: list[dict[str, Any]] = []
        batch_sboms: list[dict[str, Any]] = []
        final_sbom_path = work_dir / "batch_sbom.cdx.json"

        for idx, bin_path in enumerate(bin_paths, start=1):
            base_pct = int(((idx - 1) / total_files) * 88) + 5
            job.update(
                status="running",
                progress=base_pct,
                stage=f"[{idx}/{total_files}] 正在拆解並掃描 {bin_path.name}（Binwalk → Syft → Grype）...",
            )
            sub_dir = work_dir / f"item_{idx:02d}"
            sub_dir.mkdir(parents=True, exist_ok=True)
            recs, sbom_obj, single_sbom_path = _process_single_bin(bin_path, sub_dir, device_meta)
            all_records.extend(recs)
            batch_sboms.append({
                "filename": bin_path.name,
                "device_id": recs[0]["device_id"],
                "device_name": recs[0]["device_name"],
                "sbom": sbom_obj,
            })
            if total_files == 1:
                final_sbom_path = single_sbom_path

        if total_files > 1:
            final_sbom_path.write_text(
                json.dumps(
                    {
                        "batch_generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "total_firmware_files": total_files,
                        "sboms": batch_sboms,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

        job.update(progress=95, stage="正在合併所有設備 CVE 明細並計算 MITRE 臨床風險分數...")
        display_name = bin_paths[0].name if total_files == 1 else f"批次韌體 ({total_files} 顆 .bin)"
        payload = on_complete(all_records, display_name, slot, str(final_sbom_path))
        unique_devs = len({r["device_id"] for r in all_records})

        job.update(
            status="completed",
            progress=100,
            stage=f"完成！共拆解 {total_files} 顆韌體（{unique_devs} 台設備、{len(all_records)} 筆 CVE 明細）。",
            result=payload,
            sbom_path=str(final_sbom_path),
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
    except subprocess.TimeoutExpired:
        job.update(status="failed", stage="韌體拆解逾時，請確認檔案大小或格式。", error="TimeoutExpired")
    except Exception as exc:
        job.update(status="failed", stage=f"韌體拆解失敗：{exc}", error=str(exc))
