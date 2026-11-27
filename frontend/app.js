const state = {
  activeReportId: "report_1",
  reports: { report_1: null, report_2: null },
  diff: null,
  chart: null,
  simulatedFixes: {}, // key: `${device_id}__${cve_id}`
};

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
}

async function refreshStatus() {
  const res = await fetch("/api/v1/status");
  const data = await res.json();

  const updateQueue = (elId, meta) => {
    const el = document.getElementById(elId);
    const dot = el.querySelector(".dot");
    const sub = el.querySelector(".queue-sub");
    if (meta) {
      dot.className = "dot dot-ready";
      const u = meta.summary.unique_devices ?? meta.summary.total_devices;
      sub.textContent = `${meta.filename} · ${u} 台 / 均分 ${meta.summary.avg_score}`;
    } else {
      dot.className = "dot dot-idle";
      sub.textContent = "尚未匯入";
    }
  };
  updateQueue("statusR1", data.report_1_meta);
  updateQueue("statusR2", data.report_2_meta);

  const auditEl = document.getElementById("auditList");
  if (data.audit_logs && data.audit_logs.length > 0) {
    auditEl.innerHTML = data.audit_logs
      .map((l) => `<li><strong>${l.action_type}</strong><br/>${l.target_ref} (${l.timestamp.split(" ")[1]})</li>`)
      .join("");
  } else {
    auditEl.innerHTML = `<li class="muted">尚無操作紀錄</li>`;
  }
}

function renderReport(report) {
  if (!report) return;
  document.getElementById("reportTitle").textContent = `${report.slot_label} — 臨床加權風險報表`;
  document.getElementById("reportMeta").textContent = `來源檔案：${report.filename} ｜ 評估時間：${report.created_at}`;
  document.getElementById("btnExportSbom").classList.toggle("hidden", !report.has_sbom);

  const s = report.summary;
  const uniqueDevs = s.unique_devices ?? s.total_devices;
  document.getElementById("kpiTotal").textContent = `${uniqueDevs} 台 / ${s.total_devices} 筆`;
  document.getElementById("kpiCritical").textContent = s.counts.Critical;
  document.getElementById("kpiHigh").textContent = s.counts.High;
  document.getElementById("kpiAvg").textContent = s.avg_score.toFixed(1);

  renderChart(s.counts);
  renderReportTable(report.devices);
  renderRemediations(report.remediations);
}

function renderChart(counts) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById("severityChart");
  if (state.chart) state.chart.destroy();
  state.chart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: ["Critical (9.0-10.0)", "High (7.0-8.9)", "Medium (4.0-6.9)", "Low (0.1-3.9)", "None (0.0)"],
      datasets: [
        {
          label: "CVE 明細數量",
          data: [counts.Critical, counts.High, counts.Medium, counts.Low, counts.None],
          backgroundColor: ["#dc2626", "#ea580c", "#d97706", "#16a34a", "#94a3b8"],
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });
}

function renderReportTable(devices) {
  const kw = document.getElementById("searchInput").value.trim().toLowerCase();
  const sev = document.getElementById("severityFilter").value;
  const filtered = devices.filter((d) => {
    if (sev !== "ALL" && d.severity_level !== sev) return false;
    if (!kw) return true;
    return [d.device_id, d.device_name, d.department, d.cve_id, d.pkg_name].some((v) =>
      String(v || "").toLowerCase().includes(kw)
    );
  });

  const tbody = document.getElementById("reportTableBody");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">查無符合條件的設備或弱點</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map(
      (d) => `
    <tr>
      <td><code>${d.device_id}</code></td>
      <td><strong>${d.device_name}</strong></td>
      <td>${d.department}</td>
      <td><code>${d.cve_id}</code></td>
      <td>${d.network_exposure}</td>
      <td>${d.in_kev ? "⚠️ 是" : "否"}</td>
      <td>${d.cvss_base.toFixed(1)}</td>
      <td><strong>${d.clinical_score.toFixed(1)}</strong></td>
      <td><span class="badge badge-${d.severity_level}">${d.severity_level}</span></td>
      <td>${d.is_patched ? "✅ 已修補" : "未修補"}</td>
    </tr>`
    )
    .join("");
}

function renderRemediations(items) {
  const container = document.getElementById("remediationList");
  if (!items || !items.length) {
    container.innerHTML = `<div class="card empty-cell">🎉 本份報表沒有 Critical 或 High（7.0 分以上）高風險弱點！</div>`;
    return;
  }

  // 為避免上百筆 CVE 造成畫面過長，頁面上預設顯示前 40 筆最高危卡片並註明總數
  const shown = items.slice(0, 40);
  const notice = items.length > 40
    ? `<div class="banner-info">目前共有 <strong>${items.length}</strong> 筆高風險 CVE 明細，下方優先顯示最嚴重的 40 筆（完整明細可於報表頁匯出 CSV）。</div>`
    : "";

  container.innerHTML =
    notice +
    shown
      .map((d) => {
        const r = d.remediation;
        const key = `${d.device_id}__${d.cve_id}`;
        const fix = state.simulatedFixes[key] || "";
        return `
      <div class="rem-card ${d.severity_level === "Critical" ? "is-critical" : ""}">
        <div class="rem-header">
          <div>
            <strong>${d.device_name}</strong> (<code>${d.device_id}</code> · ${d.department} · <code>${d.cve_id}</code>)
            <span class="badge badge-${d.severity_level}">${d.severity_level} ${d.clinical_score.toFixed(1)}</span>
          </div>
          <div class="actions">
            <label style="font-size:13px;">
              模擬處置：
              <select class="select-input sim-select" data-key="${key}">
                <option value="" ${fix === "" ? "selected" : ""}>維持原狀</option>
                <option value="airgap" ${fix === "airgap" ? "selected" : ""}>改為 Isolated_AirGap（預估 → ${r.estimated_airgap_score.toFixed(1)}）</option>
                <option value="patch" ${fix === "patch" ? "selected" : ""}>標記完全修補 Patched（預估 → 0.0）</option>
              </select>
            </label>
          </div>
        </div>
        <div class="rem-grid">
          <div class="rem-stage"><strong>1. 現況高風險診斷</strong>${r.stage1_diagnosis}</div>
          <div class="rem-stage"><strong>2. 網路隔離與防火牆／WAF 更改</strong>${r.stage2_network}</div>
          <div class="rem-stage"><strong>3. 韌體與套件升級步驟</strong>${r.stage3_firmware}</div>
        </div>
        <div class="rem-footer">
          <div class="tag-row">
            ${r.mitre_attack.map((t) => `<span class="mitre-tag">ATT&CK: ${t}</span>`).join("")}
            ${r.mitre_d3fend.map((t) => `<span class="mitre-tag">D3FEND: ${t}</span>`).join("")}
          </div>
          <div>隔離預估降幅：<strong>${r.estimated_airgap_delta.toFixed(1)}</strong> ｜ 修補預估降幅：<strong>${r.estimated_patched_delta.toFixed(1)}</strong></div>
        </div>
      </div>`;
      })
      .join("");

  container.querySelectorAll(".sim-select").forEach((sel) => {
    sel.addEventListener("change", (e) => {
      const key = e.target.dataset.key;
      if (e.target.value) state.simulatedFixes[key] = e.target.value;
      else delete state.simulatedFixes[key];
    });
  });
}

function renderDiff(diff) {
  if (!diff) return;
  state.diff = diff;
  const s = diff.summary;

  document.getElementById("diffIdenticalBanner").classList.toggle("hidden", !s.is_identical);
  document.getElementById("diffTotal").textContent = s.total_compared;
  document.getElementById("diffImproved").textContent = s.improved_count;
  document.getElementById("diffUnchanged").textContent = s.unchanged_count;
  const sign = s.avg_delta_score > 0 ? "+" : "";
  document.getElementById("diffAvgDelta").textContent = `${s.avg_score_before.toFixed(1)} → ${s.avg_score_after.toFixed(1)} (${sign}${s.avg_delta_score.toFixed(1)})`;

  const tbody = document.getElementById("diffTableBody");
  tbody.innerHTML = diff.items
    .map((item) => {
      const deltaClass = item.delta_score < 0 ? "delta-good" : item.delta_score > 0 ? "delta-bad" : "delta-zero";
      const deltaText = item.delta_score === null ? "-" : `${item.delta_score > 0 ? "+" : ""}${item.delta_score.toFixed(1)}`;
      return `
      <tr>
        <td><code>${item.device_id}</code></td>
        <td><strong>${item.device_name}</strong></td>
        <td><code>${item.cve_id}</code></td>
        <td>${item.score_before !== null ? item.score_before.toFixed(1) : "-"} <span class="badge badge-${item.severity_before}">${item.severity_before}</span></td>
        <td>${item.score_after !== null ? item.score_after.toFixed(1) : "-"} <span class="badge badge-${item.severity_after}">${item.severity_after}</span></td>
        <td class="${deltaClass}">${deltaText}</td>
        <td><strong>${item.status}</strong></td>
        <td>${item.changed_fields.join("；")}</td>
      </tr>`;
    })
    .join("");
}

async function handleUploadResponse(payload) {
  const slot = payload.assigned_slot;
  state.reports[slot] = payload.report;
  state.activeReportId = slot;
  document.getElementById("reportSwitch").value = slot;
  renderReport(payload.report);
  await refreshStatus();

  if (payload.has_diff && payload.diff) {
    renderDiff(payload.diff);
    showToast(`已存入 ${payload.report.slot_label}，並自動完成前後報告比對！`);
    switchTab("diff");
  } else {
    const u = payload.report.summary.unique_devices ?? payload.report.summary.total_devices;
    showToast(`已存入 ${payload.report.slot_label}（共 ${u} 台設備、${payload.report.summary.total_devices} 筆 CVE 明細）`);
    switchTab("report");
  }
}

async function pollFirmwareJob(jobId) {
  const box = document.getElementById("fwProgressBox");
  const bar = document.getElementById("fwProgressBar");
  const pct = document.getElementById("fwProgressPct");
  const stage = document.getElementById("fwProgressStage");
  box.classList.remove("hidden");

  const timer = setInterval(async () => {
    try {
      const res = await fetch(`/api/v1/ingest/jobs/${jobId}`);
      const job = await res.json();
      bar.style.width = `${job.progress}%`;
      pct.textContent = `${job.progress}%`;
      stage.textContent = job.stage;

      if (job.status === "completed") {
        clearInterval(timer);
        setTimeout(() => box.classList.add("hidden"), 1200);
        await handleUploadResponse(job.result);
      } else if (job.status === "failed") {
        clearInterval(timer);
        showToast(`韌體拆解失敗：${job.error || job.stage}`);
      }
    } catch (err) {
      clearInterval(timer);
      showToast(`進度查詢異常：${err.message}`);
    }
  }, 1200);
}

async function uploadFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;

  const slot = document.querySelector('input[name="slotMode"]:checked').value;
  const fd = new FormData();
  for (const f of files) {
    fd.append("files", f);
  }
  fd.append("slot", slot);
  fd.append("device_name", document.getElementById("fwDeviceName").value.trim() || "醫療 IoT 韌體設備");
  fd.append("department", document.getElementById("fwDepartment").value.trim() || "ICU 加護病房");
  fd.append("network_exposure", document.getElementById("fwExposure").value);
  fd.append("phi", document.getElementById("fwPhi").checked ? "1" : "0");
  fd.append("therapy", document.getElementById("fwTherapy").checked ? "1" : "0");
  fd.append("life_support", document.getElementById("fwLife").checked ? "1" : "0");
  fd.append("ota_capable", document.getElementById("fwOta").checked ? "1" : "0");

  const res = await fetch("/api/v1/ingest/upload", { method: "POST", body: fd });
  const data = await res.json();
  if (!res.ok) {
    showToast(`上傳失敗：${data.detail || "格式錯誤"}`);
    return;
  }
  if (data.is_async && data.job_id) {
    showToast(`已開始非同步拆解 ${files.length} 顆韌體檔（Binwalk → Syft → Grype）`);
    pollFirmwareJob(data.job_id);
    return;
  }
  await handleUploadResponse(data);
}

function downloadCsv(filename, headers, rows) {
  const escape = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [headers.join(","), ...rows.map((r) => headers.map((h) => escape(r[h])).join(","))];
  const blob = new Blob(["\uFEFF" + lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
}

// Event bindings
document.querySelectorAll(".tab").forEach((btn) =>
  btn.addEventListener("click", () => switchTab(btn.dataset.tab))
);

const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
document.getElementById("btnPickFile").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", (e) => {
  if (e.target.files.length) uploadFiles(e.target.files);
  e.target.value = "";
});
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
});

document.getElementById("btnLoadBefore").addEventListener("click", async () => {
  const res = await fetch("/api/v1/ingest/sample/before", { method: "POST" });
  const data = await res.json();
  if (res.ok) await handleUploadResponse(data);
});

document.getElementById("btnLoadAfter").addEventListener("click", async () => {
  const res = await fetch("/api/v1/ingest/sample/after", { method: "POST" });
  const data = await res.json();
  if (res.ok) await handleUploadResponse(data);
});

document.getElementById("btnReset").addEventListener("click", async () => {
  await fetch("/api/v1/reports/reset", { method: "POST" });
  state.reports = { report_1: null, report_2: null };
  state.diff = null;
  state.simulatedFixes = {};
  document.getElementById("aiRemediationBox").classList.add("hidden");
  document.getElementById("aiCompareBox").classList.add("hidden");
  await refreshStatus();
  showToast("已清空 Report #1 與 Report #2 佇列");
  switchTab("ingest");
});

document.getElementById("reportSwitch").addEventListener("change", (e) => {
  const id = e.target.value;
  if (!state.reports[id]) {
    showToast(`尚未匯入 ${id}`);
    e.target.value = state.activeReportId;
    return;
  }
  state.activeReportId = id;
  renderReport(state.reports[id]);
});

document.getElementById("searchInput").addEventListener("input", () => {
  if (state.reports[state.activeReportId]) renderReportTable(state.reports[state.activeReportId].devices);
});
document.getElementById("severityFilter").addEventListener("change", () => {
  if (state.reports[state.activeReportId]) renderReportTable(state.reports[state.activeReportId].devices);
});

document.getElementById("btnExportCsv").addEventListener("click", () => {
  if (!state.reports[state.activeReportId]) return showToast("尚未載入報表");
  window.location.href = `/api/v1/reports/${state.activeReportId}/export`;
});
document.getElementById("btnExportSbom").addEventListener("click", () => {
  if (!state.reports[state.activeReportId]) return showToast("尚未載入報表");
  window.location.href = `/api/v1/reports/${state.activeReportId}/sbom`;
});
document.getElementById("btnPrintPdf").addEventListener("click", () => window.print());

document.getElementById("btnExportSimulated").addEventListener("click", () => {
  const report = state.reports[state.activeReportId];
  if (!report) return showToast("尚未載入報表");
  const headers = [
    "device_id", "device_name", "department", "udi_di", "pkg_name", "cve_id",
    "cvss_base", "network_exposure", "in_kev", "phi", "therapy", "life_support",
    "ota_capable", "is_patched",
  ];
  const rows = report.devices.map((d) => {
    const copy = { ...d };
    const key = `${d.device_id}__${d.cve_id}`;
    const fix = state.simulatedFixes[key];
    if (fix === "airgap") copy.network_exposure = "Isolated_AirGap";
    if (fix === "patch") copy.is_patched = 1;
    return copy;
  });
  downloadCsv("simulated_report2.csv", headers, rows);
  showToast("已匯出模擬修改後的 CSV，可直接重新上傳為 Report #2 進行比對！");
});

document.getElementById("btnAiRemediate").addEventListener("click", async (e) => {
  const btn = e.target;
  if (!state.reports[state.activeReportId]) return showToast("請先匯入報表");
  btn.disabled = true;
  btn.textContent = "⏳ Gemini 分析中...";
  try {
    const res = await fetch(`/api/v1/llm/remediate/${state.activeReportId}`, { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "API 呼叫失敗");
    document.getElementById("aiRemediationText").textContent = data.text;
    document.getElementById("aiRemediationBox").classList.remove("hidden");
    await refreshStatus();
  } catch (err) {
    showToast(`AI 失敗：${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "✨ 產生 Gemini AI 改善策略";
  }
});

document.getElementById("btnAiCompare").addEventListener("click", async (e) => {
  const btn = e.target;
  if (!state.diff) return showToast("請先匯入 Report #1 與 Report #2");
  btn.disabled = true;
  btn.textContent = "⏳ Gemini 比對審查中...";
  try {
    const res = await fetch("/api/v1/llm/compare", { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "API 呼叫失敗");
    document.getElementById("aiCompareText").textContent = data.text;
    document.getElementById("aiCompareBox").classList.remove("hidden");
    await refreshStatus();
  } catch (err) {
    showToast(`AI 比對失敗：${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "✨ 產生 Gemini AI 比對審查";
  }
});

document.getElementById("btnExportDiff").addEventListener("click", () => {
  if (!state.diff) return showToast("尚未有比對結果");
  const headers = ["device_id", "device_name", "cve_id", "score_before", "severity_before", "score_after", "severity_after", "delta_score", "status", "changed_fields"];
  const rows = state.diff.items.map((x) => ({ ...x, changed_fields: x.changed_fields.join("；") }));
  downloadCsv("report_diff.csv", headers, rows);
});

refreshStatus();
