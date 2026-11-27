from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
from typing import Any


EXPOSURE_WEIGHTS: dict[str, float] = {
    "Internet_Facing": 1.15,
    "Hospital_VLAN": 1.02,
    "Isolated_AirGap": 0.72,
}

REQUIRED_FIELDS = [
    "device_id",
    "device_name",
    "cve_id",
    "cvss_base",
    "network_exposure",
]


def half_up_1dp(value: float) -> float:
    """依規格書採四捨五入至小數點後第 1 位（Half-up rounding）。"""
    d = Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return float(d)


def to_bool_int(val: Any, default: int = 0) -> int:
    if val is None or str(val).strip() == "":
        return default
    s = str(val).strip().lower()
    if s in {"1", "true", "yes", "y", "是"}:
        return 1
    if s in {"0", "false", "no", "n", "否"}:
        return 0
    try:
        return 1 if float(s) != 0 else 0
    except ValueError:
        return default


def classify_severity(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def calculate_clinical_score(record: dict[str, Any]) -> dict[str, Any]:
    """
    COMP-02 ClinicalRiskEngine
    Clinical Risk Score = min(10.0, CVSS_Base × E × K × C × O)
    若 is_patched == 1，該筆 CVE 風險分數直接歸零（0.0, None）。
    """
    cvss_base = float(record.get("cvss_base", 0.0))
    exposure = str(record.get("network_exposure", "Hospital_VLAN")).strip()
    if exposure not in EXPOSURE_WEIGHTS:
        exposure = "Hospital_VLAN"

    in_kev = to_bool_int(record.get("in_kev"), 0)
    phi = to_bool_int(record.get("phi"), 0)
    therapy = to_bool_int(record.get("therapy"), 0)
    life_support = to_bool_int(record.get("life_support"), 0)
    ota_capable = to_bool_int(record.get("ota_capable"), 0)
    is_patched = to_bool_int(record.get("is_patched"), 0)

    e_factor = EXPOSURE_WEIGHTS[exposure]
    k_factor = 1.08 if in_kev == 1 else 1.00
    c_factor = round(1.0 + 0.06 * phi + 0.12 * therapy + 0.15 * life_support, 4)
    o_factor = 0.92 if ota_capable == 1 else 1.05

    if is_patched == 1 or cvss_base <= 0.0:
        final_score = 0.0
    else:
        raw_score = min(10.0, cvss_base * e_factor * k_factor * c_factor * o_factor)
        final_score = half_up_1dp(raw_score)

    severity = classify_severity(final_score)

    if is_patched == 1 or cvss_base <= 0.0:
        est_airgap_score = 0.0
    else:
        airgap_raw = min(10.0, cvss_base * EXPOSURE_WEIGHTS["Isolated_AirGap"] * k_factor * c_factor * o_factor)
        est_airgap_score = half_up_1dp(airgap_raw)

    enriched = {
        "device_id": str(record["device_id"]).strip(),
        "device_name": str(record["device_name"]).strip(),
        "department": str(record.get("department", "未分類科室")).strip() or "未分類科室",
        "udi_di": str(record.get("udi_di", "")).strip(),
        "pkg_name": str(record.get("pkg_name", "")).strip(),
        "cve_id": str(record["cve_id"]).strip(),
        "cvss_base": half_up_1dp(cvss_base),
        "network_exposure": exposure,
        "in_kev": in_kev,
        "phi": phi,
        "therapy": therapy,
        "life_support": life_support,
        "ota_capable": ota_capable,
        "is_patched": is_patched,
        "factors": {
            "E": e_factor,
            "K": k_factor,
            "C": c_factor,
            "O": o_factor,
        },
        "clinical_score": final_score,
        "severity_level": severity,
        "estimated_airgap_score": est_airgap_score,
        "estimated_patched_score": 0.0,
    }
    enriched["remediation"] = build_remediation_advice(enriched)
    return enriched


def build_remediation_advice(item: dict[str, Any]) -> dict[str, Any] | None:
    """
    COMP-03 RemediationAdvisor
    針對 Critical (>=9.0) 與 High (7.0-8.9) 產出三段式具體修改建議與 MITRE 對照。
    """
    if item["clinical_score"] < 7.0:
        return None

    reasons: list[str] = []
    if item["network_exposure"] == "Internet_Facing":
        reasons.append("設備直接暴露於公網（E=1.15）")
    elif item["network_exposure"] == "Hospital_VLAN":
        reasons.append("位於醫院平面內網（E=1.02），存在橫向移動風險")
    if item["in_kev"] == 1:
        reasons.append("漏洞已列入 CISA KEV 已知遭駭目錄（K=1.08）")
    if item["life_support"] == 1:
        reasons.append("屬於生命維持設備，中斷將危及病患安全")
    if item["therapy"] == 1:
        reasons.append("影響給藥或臨床診斷完整性")
    if item["ota_capable"] == 0:
        reasons.append("不支援遠端 OTA 更新（O=1.05）")

    stage1 = f"{item['device_name']}（{item['cve_id']}，CVSS {item['cvss_base']} → 臨床加權 {item['clinical_score']} / {item['severity_level']}）：" + "、".join(reasons) + "。"

    if item["network_exposure"] == "Internet_Facing":
        stage2 = "立即撤除公網暴露，將設備移入醫療專屬隔離網段（Isolated_AirGap，E 降至 0.72），於邊界防火牆與 Nginx WAF 封鎖非必要管理埠（如 Telnet 23、SSH 22、SMB 445），僅允許白名單閘道通訊。"
    elif item["network_exposure"] == "Hospital_VLAN":
        stage2 = "實施微隔離（Micro-segmentation），將設備自平面內網移至受控隔離 VLAN（Isolated_AirGap），啟用 ACL 限制僅能與指定 HIS/PACS 伺服器通訊，並於前置 WAF 套用虛擬修補規則。"
    else:
        stage2 = "維持實體隔離（Isolated_AirGap）狀態，強化實體埠口鎖定、停用未使用的 USB／UART 維護介面，並透過 SIEM 監控異常閘道存取紀錄。"

    pkg_hint = f"（受影響元件：{item['pkg_name']}）" if item["pkg_name"] else ""
    if item["ota_capable"] == 1:
        stage3 = f"透過已簽章的安全 OTA 通道升級韌體與受影響套件{pkg_hint}至原廠安全版本，修補完成後將 `is_patched` 標記為 1（風險歸零為 0.0）。"
    else:
        stage3 = f"因設備不支援遠端 OTA，請協同醫工於非尖峰時段安排停機維護，以原廠驗證之離線映像檔修補 {item['cve_id']}{pkg_hint}；若受限醫療法規暫無法升級，優先採行階段 2 網路隔離作為補償性控制。"

    mitre_attack = ["T1190 Exploit Public-Facing Application"] if item["network_exposure"] == "Internet_Facing" else ["T1210 Exploitation of Remote Services"]
    if item["in_kev"] == 1:
        mitre_attack.append("T1068 Exploitation for Privilege Escalation")
    mitre_d3fend = [
        "D3-NI Network Isolation",
        "D3-NTA Network Traffic Analysis",
        "D3-SU Software Update",
    ]

    return {
        "stage1_diagnosis": stage1,
        "stage2_network": stage2,
        "stage3_firmware": stage3,
        "estimated_airgap_score": item["estimated_airgap_score"],
        "estimated_airgap_delta": half_up_1dp(item["estimated_airgap_score"] - item["clinical_score"]),
        "estimated_patched_score": 0.0,
        "estimated_patched_delta": half_up_1dp(0.0 - item["clinical_score"]),
        "mitre_attack": mitre_attack,
        "mitre_d3fend": mitre_d3fend,
    }


def evaluate_dataset(records: list[dict[str, Any]]) -> dict[str, Any]:
    """對整批設備／CVE 明細進行臨床加權運算並產出 KPI 摘要與排序明細。"""
    evaluated = [calculate_clinical_score(r) for r in records]
    evaluated.sort(key=lambda x: (-x["clinical_score"], x["device_id"], x["cve_id"]))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
    for item in evaluated:
        counts[item["severity_level"]] += 1

    total = len(evaluated)
    unique_devices = len({x["device_id"] for x in evaluated})
    avg_score = half_up_1dp(sum(x["clinical_score"] for x in evaluated) / total) if total else 0.0
    high_risk_items = [x for x in evaluated if x["clinical_score"] >= 7.0]

    return {
        "summary": {
            "total_devices": total,
            "unique_devices": unique_devices,
            "avg_score": avg_score,
            "counts": counts,
            "high_risk_total": len(high_risk_items),
        },
        "devices": evaluated,
        "remediations": high_risk_items,
    }


def diff_reports(report1: dict[str, Any], report2: dict[str, Any]) -> dict[str, Any]:
    """
    COMP-04 ReportDiffEngine
    以 (device_id, cve_id) 精準配對 Report #1 與 Report #2，支援單台設備含多筆 CVE 明細。
    若同 device_id 在 Report #2 中某筆 CVE 已消失，判定為「已改善（漏洞已消除 → 0.0）」。
    未修改時精準回傳 Delta Score = 0.0。
    """
    map1 = {(d["device_id"], d["cve_id"]): d for d in report1["devices"]}
    map2 = {(d["device_id"], d["cve_id"]): d for d in report2["devices"]}
    dev_ids_1 = {d["device_id"] for d in report1["devices"]}
    dev_ids_2 = {d["device_id"] for d in report2["devices"]}

    all_keys = sorted(set(map1.keys()) | set(map2.keys()))
    diffs: list[dict[str, Any]] = []
    improved = 0
    unchanged = 0
    worsened = 0

    for dev_id, cve_id in all_keys:
        d1 = map1.get((dev_id, cve_id))
        d2 = map2.get((dev_id, cve_id))

        if d1 and not d2:
            if dev_id in dev_ids_2:
                # 同一台設備在 Report #2 仍存在，但該筆 CVE 已消除
                delta = half_up_1dp(0.0 - d1["clinical_score"])
                if delta < 0:
                    improved += 1
                    status = "已改善（漏洞已消除）"
                else:
                    unchanged += 1
                    status = "無差異"
                diffs.append({
                    "device_id": dev_id,
                    "device_name": d1["device_name"],
                    "department": d1["department"],
                    "cve_id": cve_id,
                    "status": status,
                    "score_before": d1["clinical_score"],
                    "score_after": 0.0,
                    "delta_score": delta,
                    "severity_before": d1["severity_level"],
                    "severity_after": "None",
                    "changed_fields": ["韌體／套件升級，該 CVE 已從新報表消除"],
                })
            else:
                diffs.append({
                    "device_id": dev_id,
                    "device_name": d1["device_name"],
                    "department": d1["department"],
                    "cve_id": cve_id,
                    "status": "僅出現於 Report #1",
                    "score_before": d1["clinical_score"],
                    "score_after": None,
                    "delta_score": None,
                    "severity_before": d1["severity_level"],
                    "severity_after": "-",
                    "changed_fields": ["資產清單異動"],
                })
            continue

        if d2 and not d1:
            if dev_id in dev_ids_1 and d2["clinical_score"] > 0:
                worsened += 1
                diffs.append({
                    "device_id": dev_id,
                    "device_name": d2["device_name"],
                    "department": d2["department"],
                    "cve_id": cve_id,
                    "status": "新增弱點",
                    "score_before": 0.0,
                    "score_after": d2["clinical_score"],
                    "delta_score": d2["clinical_score"],
                    "severity_before": "None",
                    "severity_after": d2["severity_level"],
                    "changed_fields": ["新掃描檢出此 CVE"],
                })
            else:
                diffs.append({
                    "device_id": dev_id,
                    "device_name": d2["device_name"],
                    "department": d2["department"],
                    "cve_id": cve_id,
                    "status": "僅出現於 Report #2",
                    "score_before": None,
                    "score_after": d2["clinical_score"],
                    "delta_score": None,
                    "severity_before": "-",
                    "severity_after": d2["severity_level"],
                    "changed_fields": ["資產清單異動"],
                })
            continue

        delta = half_up_1dp(d2["clinical_score"] - d1["clinical_score"])
        changed_fields: list[str] = []
        if d1["network_exposure"] != d2["network_exposure"]:
            changed_fields.append(f"網路暴露：{d1['network_exposure']} → {d2['network_exposure']}")
        if d1["is_patched"] != d2["is_patched"]:
            changed_fields.append(f"修補狀態：{'未修補' if d1['is_patched'] == 0 else '已修補'} → {'已修補' if d2['is_patched'] == 1 else '未修補'}")
        if d1["ota_capable"] != d2["ota_capable"]:
            changed_fields.append(f"OTA 支援：{d1['ota_capable']} → {d2['ota_capable']}")
        if d1["in_kev"] != d2["in_kev"]:
            changed_fields.append(f"CISA KEV：{d1['in_kev']} → {d2['in_kev']}")
        if d1["cvss_base"] != d2["cvss_base"]:
            changed_fields.append(f"CVSS Base：{d1['cvss_base']} → {d2['cvss_base']}")

        if delta < 0:
            status = "已改善"
            improved += 1
        elif delta > 0:
            status = "風險上升"
            worsened += 1
        else:
            status = "無差異"
            unchanged += 1

        diffs.append({
            "device_id": dev_id,
            "device_name": d2["device_name"],
            "department": d2["department"],
            "cve_id": cve_id,
            "status": status,
            "score_before": d1["clinical_score"],
            "score_after": d2["clinical_score"],
            "delta_score": delta,
            "severity_before": d1["severity_level"],
            "severity_after": d2["severity_level"],
            "changed_fields": changed_fields if changed_fields else ["無欄位變更"],
        })

    avg_before = report1["summary"]["avg_score"]
    avg_after = report2["summary"]["avg_score"]
    avg_delta = half_up_1dp(avg_after - avg_before)

    diffs.sort(key=lambda x: (x["delta_score"] if x["delta_score"] is not None else 999, x["device_id"], x["cve_id"]))

    return {
        "summary": {
            "total_compared": len(all_keys),
            "improved_count": improved,
            "unchanged_count": unchanged,
            "worsened_count": worsened,
            "avg_score_before": avg_before,
            "avg_score_after": avg_after,
            "avg_delta_score": avg_delta,
            "is_identical": improved == 0 and worsened == 0 and avg_delta == 0.0,
        },
        "items": diffs,
    }
