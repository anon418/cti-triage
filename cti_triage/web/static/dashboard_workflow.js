function setMode(mode) {
  state.mode = mode;
  el("mode-exposure").classList.toggle("selected", mode === "exposure");
  el("mode-ioc").classList.toggle("selected", mode === "ioc");
  el("input-text").placeholder = mode === "exposure"
    ? "증거 JSON/CSV 또는 evidence text를 넣어 주세요."
    : "IoC를 한 줄에 하나씩 넣어 주세요.";
  setMessage(mode === "exposure"
    ? "Exposure Report 모드입니다. evidence와 IoC 파일을 함께 넣어 보고서를 만들 수 있습니다."
    : "IoC Triage 모드입니다. 입력된 IoC를 빠르게 정규화하고 우선순위를 계산합니다.");
}

function loadSample() {
  el("target-domain").value = "example.com";
  el("input-text").value = state.mode === "exposure" ? exposureSample : iocSample;
  clearSelectedFiles();
  setMessage("샘플 입력을 불러왔습니다. 분석 실행을 눌러 결과를 확인해 보세요.", "success");
}

function clearAll() {
  el("input-text").value = "";
  clearSelectedFiles();
  state.lastReport = null;
  state.lastMarkdown = "";
  state.lastExposureRequest = null;
  state.selectedHistoryIds = [];
  state.targetActivity = {
    lastBaselineAt: null,
    lastImportAt: null,
    lastImportSummary: null,
    lastSavedReportAt: null,
    lastHistoryItems: [],
    lastDiffSummary: null,
  };
  updateExposureSummary(null);
  el("report-view").textContent = "아직 생성된 보고서가 없습니다.";
  el("raw-view").textContent = "{}";
  el("evidence-body").innerHTML = "";
  el("baseline-view").textContent = "아직 baseline 결과가 없습니다.";
  el("import-view").textContent = "아직 local import 결과가 없습니다.";
  el("diff-view").textContent = "아직 선택된 diff 결과가 없습니다.";
  el("history-body").innerHTML = '<tr><td colspan="5">아직 history가 없습니다.</td></tr>';
  el("history-status").textContent = "저장 정책: explicit save only";
  el("retention-status").textContent = "retention: -";
  resetBaselineSummary();
  resetImportSummary();
  resetReportSummary();
  resetDiffSummary();
  renderTargetProfile();
  setMessage("입력을 초기화했습니다.");
}

function inferSeedPayload(raw) {
  const value = raw.trim();
  const payload = {
    domain: [],
    ip: [],
    email: [],
    org_name: [],
    brand_name: [],
  };
  if (!value) {
    return payload;
  }
  if (value.includes("@")) {
    payload.email.push(value);
  } else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    payload.ip.push(value);
  } else if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(value)) {
    payload.domain.push(value);
  } else {
    payload.org_name.push(value);
    payload.brand_name.push(value);
  }
  return payload;
}

async function runBaseline() {
  const seed = el("target-domain").value.trim();
  if (!seed) {
    setMessage("Baseline 실행에는 대상 도메인 또는 seed가 필요합니다.", "error");
    return;
  }
  setMessage("Baseline을 생성 중입니다...");
  const res = await fetch("/api/baseline?format=json", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(inferSeedPayload(seed)),
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  const data = await res.json();
  const lines = [
    "# Baseline",
    "",
    `Assertion level: ${data.assertion_level || "-"}`,
    "",
    "## Known scope",
    ...((data.known_scope || []).map((item) => `- ${item.scope_type}: ${item.value} (${item.note})`)),
    "",
    "## Collection gaps",
    ...((data.collection_gaps || []).map((item) => `- ${item.category}: ${item.why_it_matters}`)),
    "",
    "## Recommended channels",
    ...((data.recommended_channels || []).map((item) => `- ${item.name}: ${item.purpose}`)),
    "",
    "## Next steps",
    ...((data.next_steps || []).map((item) => `- ${item}`)),
  ];
  el("baseline-view").textContent = lines.join("\n");
  state.targetActivity.lastBaselineAt = nowIso();
  renderBaselineSummary(data);
  renderTargetProfile();
  setMessage("Baseline 생성이 완료되었습니다.", "success");
}

async function runLocalImport() {
  const root = el("import-root").value.trim();
  if (!root) {
    setMessage("Local import root를 입력해 주세요.", "error");
    return;
  }
  setMessage("Local import summary를 생성 중입니다...");
  const form = new FormData();
  form.append("root", root);
  form.append("max_files", "20");
  const data = await postForm("/api/import/local?format=json", form);
  const lines = [
    "# Local Import Summary",
    "",
    `root: ${data.root}`,
    `supported_files: ${data.supported_files}`,
    `unsupported_files: ${data.unsupported_files}`,
    `total_scored: ${data.total_scored}`,
    `total_noise: ${data.total_noise}`,
    "",
    "## Files",
    ...((data.files || []).map((item) => `- ${item.path}: ${item.status}`)),
    "",
    "## Next steps",
    ...((data.next_steps || []).map((item) => `- ${item}`)),
  ];
  el("import-view").textContent = lines.join("\n");
  state.targetActivity.lastImportAt = nowIso();
  state.targetActivity.lastImportSummary = data;
  renderImportSummary(data);
  renderTargetProfile();
  setMessage("Local import summary가 준비되었습니다.", "success");
}

async function runAnalysis() {
  const target = el("target-domain").value.trim();
  const text = el("input-text").value.trim();
  const evidenceFiles = selectedFiles("evidence-file-input");
  const iocFiles = selectedFiles("ioc-file-input");
  const hasFiles = evidenceFiles.length > 0 || iocFiles.length > 0;

  if (!text && !hasFiles) {
    setMessage("분석할 텍스트나 파일을 넣어 주세요.", "error");
    return;
  }
  if (state.mode === "exposure" && !target) {
    setMessage("Exposure Report에는 대상 도메인 또는 seed가 필요합니다.", "error");
    return;
  }

  setMessage("분석 중입니다...");
  if (state.mode === "exposure") {
    state.lastExposureRequest = {
      target,
      text,
      evidenceFiles,
      iocFiles,
      hasFiles,
    };
    if (hasFiles) {
      await runExposureMultipart(target, text, evidenceFiles, iocFiles);
    } else {
      await runExposureText(target, text);
    }
  } else if (iocFiles.length > 0) {
    await runIocUpload(iocFiles);
  } else {
    await runIocText(text);
  }
  setMessage("분석이 완료되었습니다.", "success");
}

async function runExposureText(target, text) {
  const markdownPayload = await postExposureText(target, text, "markdown");
  const report = await postExposureText(target, text, "json");
  showExposureResult(report, markdownPayload.markdown || "");
}

async function runExposureMultipart(target, text, evidenceFiles, iocFiles) {
  const form = new FormData();
  form.append("target", target);
  if (text) {
    form.append("evidence_text", text);
  }
  for (const file of evidenceFiles) {
    form.append("evidence_files", file);
  }
  for (const file of iocFiles) {
    form.append("ioc_files", file);
  }

  const report = await postForm("/api/exposure/analyze?format=json", form);
  const markdownForm = new FormData();
  markdownForm.append("target", target);
  markdownForm.append("evidence_text", JSON.stringify({ evidence: report.evidence || [] }));
  const markdownPayload = await postForm("/api/exposure/analyze?format=markdown", markdownForm);
  showExposureResult(report, markdownPayload.markdown || "");
}

async function runIocText(text) {
  const res = await fetch("/api/triage?format=json", {
    method: "POST",
    body: text,
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  const data = await res.json();
  showIocResult(data);
}

async function runIocUpload(files) {
  const form = new FormData();
  for (const file of files) {
    form.append("files", file);
  }
  const data = await postForm("/api/triage/upload?format=json", form);
  showIocResult(data);
}

async function postExposureText(target, text, format) {
  const res = await fetch(`/api/exposure?target=${encodeURIComponent(target)}&format=${format}`, {
    method: "POST",
    body: text,
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  return res.json();
}

async function postExposureTextWithSave(target, text, format) {
  const res = await fetch(`/api/exposure?target=${encodeURIComponent(target)}&format=${format}&save=true`, {
    method: "POST",
    body: text,
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  return res.json();
}

async function postForm(url, form) {
  const res = await fetch(url, {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  return res.json();
}

async function saveCurrentReport() {
  if (!state.lastExposureRequest || state.mode !== "exposure") {
    setMessage("먼저 Exposure Report를 생성해 주세요.", "error");
    return;
  }
  const { target, text, evidenceFiles, iocFiles, hasFiles } = state.lastExposureRequest;
  setMessage("현재 report를 저장 중입니다...");
  let payload;
  if (hasFiles) {
    const form = new FormData();
    form.append("target", target);
    if (text) {
      form.append("evidence_text", text);
    }
    for (const file of evidenceFiles || []) {
      form.append("evidence_files", file);
    }
    for (const file of iocFiles || []) {
      form.append("ioc_files", file);
    }
    payload = await postForm("/api/exposure/analyze?format=json&save=true", form);
  } else {
    payload = await postExposureTextWithSave(target, text, "json");
  }
  if (payload.history_id) {
    state.targetActivity.lastSavedReportAt = nowIso();
    setMessage(`Report가 저장되었습니다. history_id=${payload.history_id}`, "success");
    await refreshHistory();
  } else {
    setMessage("저장 응답에 history_id가 없습니다.", "error");
  }
}

async function refreshHistory() {
  const target = el("target-domain").value.trim();
  const query = target ? `?target=${encodeURIComponent(target)}` : "";
  const res = await fetch(`/api/exposure/history${query}`);
  if (!res.ok) {
    throw new Error(await res.text());
  }
  const data = await res.json();
  state.targetActivity.lastHistoryItems = data.items || [];
  renderHistory(data.items || []);
  bindHistoryActions();
  el("history-status").textContent = "저장 정책: explicit save only";
  el("retention-status").textContent = `retention: ${data.retention_days ?? "-"} day(s)`;
  renderTargetProfile();
}

function bindHistoryActions() {
  document.querySelectorAll("[data-history-select]").forEach((node) => {
    node.addEventListener("change", () => {
      const checked = Array.from(document.querySelectorAll("[data-history-select]:checked")).map((item) => item.getAttribute("data-history-select"));
      state.selectedHistoryIds = checked.slice(0, 2);
      if (checked.length > 2) {
        node.checked = false;
        state.selectedHistoryIds = checked.slice(0, 2);
        setMessage("Diff 비교는 두 항목만 선택할 수 있습니다.", "error");
      }
      renderTargetProfile();
    });
  });
  document.querySelectorAll("[data-history-delete]").forEach((node) => {
    node.addEventListener("click", async () => {
      const reportId = node.getAttribute("data-history-delete");
      await deleteHistoryItem(reportId);
    });
  });
}

async function deleteHistoryItem(reportId) {
  const res = await fetch(`/api/exposure/history/${encodeURIComponent(reportId)}`, {
    method: "DELETE",
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  state.selectedHistoryIds = state.selectedHistoryIds.filter((id) => id !== reportId);
  setMessage("선택한 history 항목을 삭제했습니다.", "success");
  await refreshHistory();
}

async function showDiff() {
  if (state.selectedHistoryIds.length !== 2) {
    setMessage("Diff를 보려면 history 두 항목을 선택해 주세요.", "error");
    return;
  }
  const [oldId, newId] = state.selectedHistoryIds;
  const res = await fetch(`/api/exposure/history/${encodeURIComponent(oldId)}/diff/${encodeURIComponent(newId)}`);
  if (!res.ok) {
    throw new Error(await res.text());
  }
  const data = await res.json();
  el("diff-view").textContent = JSON.stringify(data, null, 2);
  state.targetActivity.lastDiffSummary = data.diff || null;
  renderDiffSummary(data);
  renderTargetProfile();
  setMessage("Diff 결과를 불러왔습니다.", "success");
}

async function checkHealth() {
  try {
    const res = await fetch("/health");
    if (!res.ok) {
      throw new Error("health failed");
    }
    el("health-dot").className = "status-dot ok";
    el("health-text").textContent = "API Online";
  } catch {
    el("health-dot").className = "status-dot error";
    el("health-text").textContent = "API Offline";
  }
}
