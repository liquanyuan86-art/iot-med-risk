from __future__ import annotations

import os
import re
import time
from typing import Any

from dotenv import load_dotenv
from google import genai

load_dotenv()

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_PATTERN = re.compile(r"\b[\w.-]+@[\w.-]+\.\w+\b")


def sanitize_text(text: str) -> str:
    """
    COMP-06 SanitizationGateway（隱私去識別化閘門）
    在資料送往雲端 LLM 前強制遮罩真實內網 IP、電子郵件與可能之個資識別碼。
    """
    masked = IPV4_PATTERN.sub("[MASKED_IP]", text)
    masked = EMAIL_PATTERN.sub("[MASKED_EMAIL]", masked)
    return masked


def _get_client() -> tuple[genai.Client, str]:
    load_dotenv(override=True)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("尚未設定 GEMINI_API_KEY，請確認專案根目錄的 .env 檔案。")
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    return genai.Client(api_key=api_key), model


def _call_with_retry(prompt: str, max_retries: int = 3) -> tuple[str, str]:
    """遇到 503 伺服器暫時尖峰時自動等待重試，提升 Demo 穩定度。"""
    client, model = _get_client()
    last_err: Exception | None = None
    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(model=model, contents=prompt)
            return (response.text or "模型未回傳內容。"), model
        except Exception as exc:
            last_err = exc
            if "503" in str(exc) and attempt < max_retries - 1:
                time.sleep(2 * (attempt + 1))
                continue
            raise
    raise RuntimeError(str(last_err))


def generate_ai_remediation(high_risk_devices: list[dict[str, Any]]) -> dict[str, Any]:
    """呼叫 Gemini Flash Lite 針對高風險設備產出整體改善策略與優先排序建議。"""
    if not high_risk_devices:
        return {"text": "目前報表中沒有 Critical 或 High（7.0 分以上）高風險設備，無需緊急修補。"}

    anonymized_lines = []
    for d in high_risk_devices[:15]:
        anonymized_lines.append(
            f"- 設備類型: {d['device_name']} | 科室: {d['department']} | CVE: {d['cve_id']} "
            f"| CVSS: {d['cvss_base']} | 臨床加權分: {d['clinical_score']} ({d['severity_level']}) "
            f"| 網路暴露: {d['network_exposure']} | KEV: {d['in_kev']} | 生命維持: {d['life_support']} "
            f"| 給藥/診斷: {d['therapy']} | 支援OTA: {d['ota_capable']}"
        )

    prompt = sanitize_text(
        "你是醫院醫療物聯網（IoMT）資安顧問。以下為已去識別化的高風險醫療設備漏洞清單：\n"
        + "\n".join(anonymized_lines)
        + "\n\n請用繁體中文給醫工與院內資安人員一份精簡、可落地的改善行動方案，包含：\n"
        "1. 優先處置順序（Top 3 最急迫風險與原因）\n"
        "2. 網路隔離與補償性控制建議（針對無法立即停機的生命維持設備）\n"
        "3. 韌體／套件修補與驗證建議（說明修補後重新掃描預期能下降的風險幅度）\n"
        "請用條列式回答，語氣專業清楚，不超過 450 字。"
    )

    text, model = _call_with_retry(prompt)
    return {"model": model, "sanitized": True, "text": text}


def generate_ai_comparison(diff_result: dict[str, Any]) -> dict[str, Any]:
    """呼叫 Gemini Flash Lite 比對 Report #1 與 Report #2，評估改善成效與殘餘風險。"""
    summary = diff_result["summary"]
    items = diff_result["items"]

    if summary["is_identical"]:
        return {
            "model": os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"),
            "sanitized": True,
            "text": "兩份報表內容完全一致（0 台設備變動，平均 Delta Score = 0.0），尚未偵測到任何網路隔離或韌體修補改善。建議先依「高風險修改建議」調整設備設定或更新狀態後，再重新匯入 Report #2 進行驗證。",
        }

    lines = []
    for item in items[:20]:
        changes = "、".join(item["changed_fields"])
        lines.append(
            f"- {item['device_id']} ({item['device_name']} / {item['cve_id']}): "
            f"{item['score_before']}({item['severity_before']}) → {item['score_after']}({item['severity_after']}), "
            f"Delta={item['delta_score']}, 狀態={item['status']}, 變更={changes}"
        )

    prompt = sanitize_text(
        "你是醫療資安風險評估審查顧問。以下為同一批醫療 IoT 設備在修改前後（Report #1 vs Report #2）的去識別化比對結果：\n"
        f"總比對台數：{summary['total_compared']}，已改善：{summary['improved_count']}，無差異：{summary['unchanged_count']}，風險上升：{summary['worsened_count']}\n"
        f"全院平均臨床風險分：{summary['avg_score_before']} → {summary['avg_score_after']}（Delta: {summary['avg_delta_score']}）\n\n"
        "逐筆設備變化：\n"
        + "\n".join(lines)
        + "\n\n請用繁體中文撰寫一份「改善成效審查總結」，包含：\n"
        "1. 整體是否達成實質改善（引用平均降分與關鍵高危設備等級變化）\n"
        "2. 最有效的控制措施是什麼（例如完全修補 vs 網路隔離補償控制）\n"
        "3. 尚未處理或仍處於 High / Critical 的殘餘風險與下一步建議\n"
        "請用條列式回答，不超過 450 字。"
    )

    text, model = _call_with_retry(prompt)
    return {"model": model, "sanitized": True, "text": text}
