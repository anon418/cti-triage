const state = {
  mode: "exposure",
  lastReport: null,
  lastMarkdown: "",
  lastExposureRequest: null,
  selectedHistoryIds: [],
  targetActivity: {
    lastBaselineAt: null,
    lastImportAt: null,
    lastImportSummary: null,
    lastSavedReportAt: null,
    lastHistoryItems: [],
    lastDiffSummary: null,
  },
};

const exposureSample = JSON.stringify({
  evidence: [
    {
      evidence_type: "credential_leak",
      target_domain: "example.com",
      affected_identity: "admin@example.com",
      secret_type: "password",
      secret_value: "AdminPassword123!",
      source_category: "darkweb",
      source_name: "sample_darkweb_feed",
      observed_at: "2026-04-14T09:00:00+00:00",
      confidence: 0.9,
      tags: ["plaintext_password", "admin"],
    },
    {
      evidence_type: "phishing_domain",
      target_domain: "example.com",
      affected_asset: "examp1e-login.com",
      source_category: "osint",
      source_name: "sample_typosquat_feed",
      observed_at: "2026-04-10T04:00:00+00:00",
      confidence: 0.8,
      tags: ["typosquat", "phishing"],
    },
    {
      evidence_type: "exposed_service",
      target_domain: "example.com",
      affected_asset: "203.0.113.10:3389",
      description: "External scan feed observed an RDP-like service.",
      source_category: "shodan",
      source_name: "sample_infra_feed",
      observed_at: "2026-04-14T10:00:00+00:00",
      confidence: 0.85,
      tags: ["rdp", "external"],
    },
  ],
}, null, 2);

const iocSample = [
  "malware-domain.xyz",
  "hxxps://bad[.]site/payload",
  "CVE-2023-44487",
  "8.8.8.8",
].join("\n");

function el(id) {
  return document.getElementById(id);
}

function selectedFiles(id) {
  return Array.from(el(id).files || []);
}

function clearSelectedFiles() {
  el("evidence-file-input").value = "";
  el("ioc-file-input").value = "";
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function detectTargetType(value) {
  const text = (value || "").trim();
  if (!text) {
    return "unknown";
  }
  if (text.includes("@")) {
    return "email";
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) {
    return "ip";
  }
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(text)) {
    return "domain";
  }
  return "org_or_brand";
}

function nowIso() {
  return new Date().toISOString();
}

function formatTime(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toLocaleString("ko-KR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}
