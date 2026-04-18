function handleError(error) {
  setMessage(`작업 실패: ${error.message}`, "error");
}

function bindEvents() {
  el("mode-exposure").addEventListener("click", () => setMode("exposure"));
  el("mode-ioc").addEventListener("click", () => setMode("ioc"));
  el("run-baseline-btn").addEventListener("click", () => runBaseline().catch(handleError));
  el("run-import-btn").addEventListener("click", () => runLocalImport().catch(handleError));
  el("sample-btn").addEventListener("click", loadSample);
  el("clear-btn").addEventListener("click", clearAll);
  el("run-btn").addEventListener("click", () => runAnalysis().catch(handleError));
  el("save-report-btn").addEventListener("click", () => saveCurrentReport().catch(handleError));
  el("refresh-history-btn").addEventListener("click", () => refreshHistory().catch(handleError));
  el("show-diff-btn").addEventListener("click", () => showDiff().catch(handleError));
  el("tab-report").addEventListener("click", () => activateTab("report"));
  el("tab-evidence").addEventListener("click", () => activateTab("evidence"));
  el("tab-raw").addEventListener("click", () => activateTab("raw"));
  el("target-domain").addEventListener("change", () => {
    renderTargetProfile();
    refreshHistory().catch(handleError);
  });
}

bindEvents();
setMode("exposure");
renderTargetProfile();
checkHealth();
refreshHistory().catch(handleError);
