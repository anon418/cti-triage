function setMessage(text, kind = "") {
  const node = el("message");
  node.textContent = text;
  node.className = `message ${kind}`.trim();
}

function activateTab(tab) {
  for (const name of ["report", "evidence", "raw"]) {
    el(`tab-${name}`).classList.toggle("selected", name === tab);
    el(`${name}-view`).classList.toggle("hidden", name !== tab);
  }
}

function updateExposureSummary(report) {
  const stats = report ? report.stats || {} : {};
  el("metric-evidence").textContent = stats.total_evidence ?? "-";
  el("metric-cred").textContent = stats.credential_leaks ?? "-";
  el("metric-infra").textContent = stats.infra_findings ?? "-";
  el("risk-credentials").textContent = stats.credential_leaks ?? "-";
  el("risk-phishing").textContent = stats.phishing_findings ?? "-";
  el("risk-source").textContent = ((stats.source_code_findings || 0) + (stats.financial_findings || 0)) || "-";
  el("risk-infra").textContent = ((stats.infra_findings || 0) + (stats.session_cookie_findings || 0)) || "-";
  renderActions(stats);
}

function updateIocSummary(data) {
  const stats = data.stats || {};
  el("metric-evidence").textContent = stats.final_count ?? "-";
  el("metric-cred").textContent = "0";
  el("metric-infra").textContent = stats.final_count ?? "-";
  el("risk-credentials").textContent = "0";
  el("risk-phishing").textContent = (data.results || []).filter((i) => (i.tags || []).includes("phishing")).length;
  el("risk-source").textContent = "-";
  el("risk-infra").textContent = stats.final_count ?? "-";
  renderActions({ credential_leaks: 0, phishing_findings: 0, infra_findings: stats.final_count || 0 });
}

function renderEvidence(items) {
  el("evidence-body").innerHTML = items.map((item) => `
    <tr>
      <td>${escapeHtml(item.evidence_type)}</td>
      <td>${escapeHtml(item.affected_identity || item.affected_asset || "-")}</td>
      <td>${escapeHtml(item.source_name || "-")}</td>
      <td>${escapeHtml(String(item.risk_score ?? "-"))}</td>
      <td>${escapeHtml(String(item.confidence ?? "-"))}</td>
    </tr>
  `).join("");
}

function renderIocEvidence(items) {
  el("evidence-body").innerHTML = items.map((item) => `
    <tr>
      <td>${escapeHtml(item.type)}</td>
      <td>${escapeHtml(item.value)}</td>
      <td>${escapeHtml(item.source || "-")}</td>
      <td>${escapeHtml(String(item.score ?? "-"))}</td>
      <td>${escapeHtml(item.severity || "-")}</td>
    </tr>
  `).join("");
}

function renderHistory(items) {
  if (!items.length) {
    el("history-body").innerHTML = '<tr><td colspan="5">아직 history가 없습니다.</td></tr>';
    return;
  }
  const selected = new Set(state.selectedHistoryIds);
  const currentTarget = el("target-domain").value.trim().toLowerCase();
  el("history-body").innerHTML = items.map((item, index) => `
    <tr class="${String(item.target_domain || "").toLowerCase() === currentTarget ? "history-row-current" : ""} ${index === 0 ? "history-row-recent" : ""}">
      <td><input class="history-select" type="checkbox" data-history-select="${escapeHtml(item.id)}" ${selected.has(item.id) ? "checked" : ""}></td>
      <td>${escapeHtml(item.saved_at || "-")}</td>
      <td>${escapeHtml(item.target_domain || "-")}</td>
      <td>${escapeHtml(String(item.evidence_count ?? "-"))}</td>
      <td><button type="button" data-history-delete="${escapeHtml(item.id)}">삭제</button></td>
    </tr>
  `).join("");
}

function renderTargetProfile() {
  const target = el("target-domain").value.trim();
  const targetType = detectTargetType(target);
  const items = state.targetActivity.lastHistoryItems || [];
  const latest = items[0] || null;
  const previous = items[1] || null;
  const diff = state.targetActivity.lastDiffSummary;
  const importSummary = state.targetActivity.lastImportSummary;

  el("target-profile-name").textContent = target || "-";
  el("target-profile-type").textContent = `type: ${targetType}`;
  el("target-profile-baseline-time").textContent = formatTime(state.targetActivity.lastBaselineAt);
  el("target-profile-import-time").textContent = formatTime(state.targetActivity.lastImportAt);
  el("target-profile-saved-time").textContent = formatTime(state.targetActivity.lastSavedReportAt || latest?.saved_at);
  el("target-profile-evidence-count").textContent = latest ? String(latest.evidence_count ?? "-") : "-";
  el("target-profile-history-count").textContent = String(items.length);

  const runTimes = [
    state.targetActivity.lastBaselineAt,
    state.targetActivity.lastImportAt,
    state.targetActivity.lastSavedReportAt,
    latest?.saved_at,
  ].filter(Boolean).sort().reverse();
  el("target-profile-last-run").textContent = formatTime(runTimes[0]);
  el("target-profile-last-run-text").textContent = runTimes.length
    ? "현재 target 기준 최근 baseline/import/save 실행 시각입니다."
    : "아직 이 target에 대한 실행 기록이 없습니다.";
  el("target-profile-history-text").textContent = items.length
    ? `현재 target 기준 저장된 report ${items.length}건을 확인했습니다.`
    : "현재 target 기준 저장된 report가 없습니다.";

  const lines = [];
  if (latest) {
    lines.push(`최근 저장 report는 ${formatTime(latest.saved_at)}에 생성되었고, 근거 ${latest.evidence_count}건을 포함합니다.`);
  } else {
    lines.push("현재 target에 대한 저장 report가 아직 없습니다.");
  }
  if (latest && previous) {
    lines.push(`추천 비교쌍: latest vs previous (${latest.id.slice(0, 8)} / ${previous.id.slice(0, 8)})`);
  } else {
    lines.push("추천 비교쌍을 만들려면 같은 target의 저장 report가 2건 이상 필요합니다.");
  }
  if (diff?.summary) {
    lines.push(`최근 diff 기준 변경: 신규 ${diff.summary.added}, 삭제 ${diff.summary.removed}, 변경 ${diff.summary.changed}`);
  } else {
    lines.push("최근 diff 요약은 아직 없습니다.");
  }
  const action = latest && state.lastReport && state.lastReport.target_domain === latest.target_domain
    ? buildActionItems(state.lastReport.stats || {})[0]
    : (diff?.recommended_actions?.[0] || "우선 조치 요약은 report를 생성하거나 diff를 실행하면 갱신됩니다.");
  lines.push(`우선 조치: ${action}`);
  el("target-profile-status-list").innerHTML = lines.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

  const importLines = [];
  if (importSummary) {
    importLines.push(`current session import root: ${importSummary.root}`);
    importLines.push(`current session 기준 읽은 파일 ${importSummary.supported_files}개, 유효 입력 ${importSummary.total_scored}건입니다.`);
    importLines.push(`current session 기준 제외 또는 추가 확인 항목은 ${(importSummary.unsupported_files || 0) + (importSummary.total_errors || 0)}건입니다.`);
  } else {
    importLines.push("current session 기준 import 실행 기록이 아직 없습니다.");
  }
  el("target-import-status-list").innerHTML = importLines.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

  const governanceLines = [
    "Local-first",
    "External API: Off by default",
    "LLM: Off by default",
    "Save: Explicit only",
    "Local import: Restricted root",
    `Retention: ${el("retention-status").textContent || "retention: -"}`,
  ];
  el("target-governance-list").innerHTML = governanceLines.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

  renderHistoryPairSummary(latest, previous);
}

function renderHistoryPairSummary(latest, previous) {
  const items = state.targetActivity.lastHistoryItems || [];
  const selected = state.selectedHistoryIds || [];
  const selectedItems = selected
    .map((id) => items.find((item) => item.id === id))
    .filter(Boolean);

  if (latest) {
    el("history-latest-badge").textContent = "Latest";
    el("history-latest-badge").className = "status-badge active";
    el("history-latest-label").textContent = formatTime(latest.saved_at);
    el("history-latest-text").textContent = `latest report는 근거 ${latest.evidence_count}건, 대상 ${latest.target_domain} 기준입니다.`;
  } else {
    el("history-latest-badge").textContent = "없음";
    el("history-latest-badge").className = "status-badge empty";
    el("history-latest-label").textContent = "-";
    el("history-latest-text").textContent = "현재 target의 latest report가 아직 없습니다.";
  }

  if (previous) {
    el("history-previous-badge").textContent = "Previous";
    el("history-previous-badge").className = "status-badge active";
    el("history-previous-label").textContent = formatTime(previous.saved_at);
    el("history-previous-text").textContent = `previous report는 근거 ${previous.evidence_count}건으로 비교 후보입니다.`;
  } else {
    el("history-previous-badge").textContent = "없음";
    el("history-previous-badge").className = "status-badge empty";
    el("history-previous-label").textContent = "-";
    el("history-previous-text").textContent = "현재 target의 previous report가 아직 없습니다.";
  }

  if (selectedItems.length === 2) {
    el("history-pair-badge").textContent = "Selected";
    el("history-pair-badge").className = "status-badge active";
    el("history-pair-label").textContent = `${selectedItems[0].id.slice(0, 8)} / ${selectedItems[1].id.slice(0, 8)}`;
    el("history-pair-text").textContent = `selected pair는 ${formatTime(selectedItems[0].saved_at)} 와 ${formatTime(selectedItems[1].saved_at)} 기준입니다.`;
  } else if (selectedItems.length === 1) {
    el("history-pair-badge").textContent = "대기";
    el("history-pair-badge").className = "status-badge";
    el("history-pair-label").textContent = selectedItems[0].id.slice(0, 8);
    el("history-pair-text").textContent = "selected pair를 만들려면 한 항목을 더 선택해 주세요.";
  } else {
    el("history-pair-badge").textContent = "없음";
    el("history-pair-badge").className = "status-badge empty";
    el("history-pair-label").textContent = "-";
    el("history-pair-text").textContent = "selected pair가 아직 선택되지 않았습니다.";
  }
}

function showExposureResult(report, markdown) {
  state.lastReport = report;
  state.lastMarkdown = markdown;
  el("report-view").textContent = markdown;
  el("raw-view").textContent = JSON.stringify(report, null, 2);
  renderEvidence(report.evidence || []);
  updateExposureSummary(report);
  renderReportSummary(report);
  activateTab("report");
}

function showIocResult(data) {
  state.lastReport = data;
  state.lastMarkdown = makeIocSummary(data);
  el("report-view").textContent = state.lastMarkdown;
  el("raw-view").textContent = JSON.stringify(data, null, 2);
  renderIocEvidence(data.results || []);
  updateIocSummary(data);
  activateTab("report");
}

function makeIocSummary(data) {
  const stats = data.stats || {};
  const top = (data.results || []).slice(0, 5);
  const lines = [
    "# IoC Triage 결과",
    "",
    `최종 지표: ${stats.final_count || 0}건`,
    `노이즈 제거: ${stats.noise_filtered || 0}건`,
    `처리 시간: ${stats.processing_time_ms || 0}ms`,
    "",
    "## 우선 확인 항목",
  ];
  if (!top.length) {
    lines.push("- 확인할 결과가 없습니다.");
  } else {
    for (const item of top) {
      lines.push(`- ${item.value} (${item.type}, ${item.severity}, score ${item.score})`);
    }
  }
  return lines.join("\n");
}

function buildActionItems(stats) {
  const actions = [];
  if ((stats.credential_leaks || 0) > 0) {
    actions.push("유출 계정 비밀번호 초기화와 MFA 재검증을 우선 수행합니다.");
  }
  if ((stats.phishing_findings || 0) > 0) {
    actions.push("사칭 도메인 차단 요청과 메일 보안 룰 보강이 필요합니다.");
  }
  if (((stats.source_code_findings || 0) + (stats.financial_findings || 0)) > 0) {
    actions.push("노출 저장소와 민감 정보 범위를 확인하고 토큰을 교체합니다.");
  }
  if (((stats.infra_findings || 0) + (stats.session_cookie_findings || 0)) > 0) {
    actions.push("외부 노출 서비스와 포트를 정리하고 취약 자산을 우선 조치합니다.");
  }
  if (!actions.length) {
    actions.push("아직 근거가 부족합니다. baseline과 local import를 함께 사용해 evidence를 보강해 보세요.");
  }
  return actions;
}

function renderActions(stats) {
  const actions = buildActionItems(stats);
  el("action-list").innerHTML = actions.map((item) => `<li>${escapeHtml(item)}</li>`).join("");
}

function renderBaselineSummary(data) {
  const knownScope = data.known_scope || [];
  const collectionGaps = data.collection_gaps || [];
  const nextSteps = data.next_steps || [];
  el("baseline-scope-count").textContent = String(knownScope.length);
  el("baseline-scope-text").textContent = knownScope.length
    ? `${knownScope[0].value} 포함 ${knownScope.length}개 범위를 현재 보고 기준으로 인식했습니다.`
    : "아직 확인된 범위가 없습니다.";
  el("baseline-gap-count").textContent = String(collectionGaps.length);
  el("baseline-gap-text").textContent = collectionGaps.length
    ? `${collectionGaps[0].category} 등 ${collectionGaps.length}개 영역에서 추가 증거가 필요합니다.`
    : "현재 눈에 띄는 수집 공백이 없습니다.";
  el("baseline-next-count").textContent = String(nextSteps.length);
  el("baseline-next-text").textContent = nextSteps.length
    ? nextSteps[0]
    : "다음 입력이 아직 정리되지 않았습니다.";
}

function renderImportSummary(data) {
  const supported = data.supported_files || 0;
  const valid = data.total_scored || 0;
  const skipped = (data.unsupported_files || 0) + (data.total_errors || 0);
  el("import-read-count").textContent = String(supported);
  el("import-read-text").textContent = supported
    ? `${supported}개 파일을 읽었고, import summary를 만들었습니다.`
    : "아직 읽은 파일이 없습니다.";
  el("import-valid-count").textContent = String(valid);
  el("import-valid-text").textContent = valid
    ? `${valid}개 triage 가능한 입력이 확인되었습니다.`
    : "바로 쓸 수 있는 입력이 아직 없습니다.";
  el("import-skip-count").textContent = String(skipped);
  el("import-skip-text").textContent = skipped
    ? `${skipped}개 항목이 제외되었거나 추가 확인이 필요합니다.`
    : "제외된 항목이 없습니다.";
}

function renderReportSummary(report) {
  const stats = report?.stats || {};
  const riskCount = (stats.credential_leaks || 0) + (stats.phishing_findings || 0) + (stats.infra_findings || 0);
  const actionItems = buildActionItems(stats);
  el("report-risk-count").textContent = String(riskCount || 0);
  el("report-risk-text").textContent = riskCount
    ? `계정, 피싱, 인프라 중 ${riskCount}건의 핵심 위험 신호가 요약되었습니다.`
    : "현재 보고서에서 즉시 강조할 핵심 위험은 많지 않습니다.";
  el("report-action-count").textContent = String(actionItems.length);
  el("report-action-text").textContent = actionItems.length
    ? actionItems[0]
    : "즉시 조치가 아직 없습니다.";
  el("report-evidence-count").textContent = String(stats.total_evidence || 0);
  el("report-evidence-text").textContent = stats.total_evidence
    ? `${stats.total_evidence}건의 근거를 기준으로 현재 결과가 구성되었습니다.`
    : "아직 반영된 근거가 없습니다.";
}

function renderDiffSummary(data) {
  const diff = data.diff || {};
  const summary = diff.summary || {};
  const added = summary.added || 0;
  const removed = summary.removed || 0;
  const changed = summary.changed || 0;
  const total = added + removed + changed;
  const followups = diff.recommended_actions || [];
  el("diff-change-count").textContent = String(total);
  el("diff-change-text").textContent = total
    ? `신규 ${added}, 삭제 ${removed}, 변경 ${changed}건입니다. ${followups[0] || "우선 변경 근거를 확인하세요."}`
    : "아직 비교할 차이가 없습니다.";
}

function resetBaselineSummary() {
  el("baseline-scope-count").textContent = "-";
  el("baseline-scope-text").textContent = "아직 baseline 결과가 없습니다.";
  el("baseline-gap-count").textContent = "-";
  el("baseline-gap-text").textContent = "수집 공백이 여기에 표시됩니다.";
  el("baseline-next-count").textContent = "-";
  el("baseline-next-text").textContent = "추천 입력 채널이 여기에 표시됩니다.";
}

function resetImportSummary() {
  el("import-read-count").textContent = "-";
  el("import-read-text").textContent = "지원된 파일 수가 여기에 표시됩니다.";
  el("import-valid-count").textContent = "-";
  el("import-valid-text").textContent = "triage 가능한 입력 수가 여기에 표시됩니다.";
  el("import-skip-count").textContent = "-";
  el("import-skip-text").textContent = "지원되지 않거나 제외된 항목이 여기에 표시됩니다.";
}

function resetReportSummary() {
  el("report-risk-count").textContent = "-";
  el("report-risk-text").textContent = "핵심 위험 요약이 여기에 표시됩니다.";
  el("report-action-count").textContent = "-";
  el("report-action-text").textContent = "가장 먼저 할 조치가 여기에 표시됩니다.";
  el("report-evidence-count").textContent = "-";
  el("report-evidence-text").textContent = "현재 보고서의 근거 수가 여기에 표시됩니다.";
}

function resetDiffSummary() {
  el("diff-change-count").textContent = "-";
  el("diff-change-text").textContent = "아직 선택된 diff 결과가 없습니다.";
}
