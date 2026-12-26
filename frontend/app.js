/* AayvuDesk AI — Offline 3-Pane Forensic Workbench Client (Zero CDNs / Localhost Only) */

const state = {
  token: localStorage.getItem("aayvu_token") || "",
  user: null,
  lang: localStorage.getItem("aayvu_lang") || "en",
  cases: [],
  activeCaseId: null,
  evidence: [],
  currentOcrEvidenceId: null,
  autolockSeconds: 1800,
  autolockInterval: null,
};

const I18N = {
  en: {
    brandSub: "Tamil Nadu Police — Cyber Crime Wing • Offline Forensic Workbench",
    roleIO: "IO Mode",
    roleAdmin: "Admin",
    lockApp: "Lock App",
    casesTitle: "Case Files",
    newCase: "+ New",
    intakeTitle: "Read-Only Folder Intake",
    readonlyBadge: "RO • SHA-256",
    scanFolder: "Scan",
    intakeHint: "Files are NEVER auto-ingested. Review SHA-256 inventory and approve manually.",
    noticeTitle: "Section 94 BNSS Notice",
    neverAutoSend: "Never Auto-Sent",
    noticeTelecom: "Telecom Nodal (CDR/IPDR/CAF)",
    noticeBank: "Bank Nodal (Stmt/KYC/Hold)",
    generateNotice: "Generate .docx + Email Draft",
    chatTitle: "Forensic CoWork Chat",
    caseIsolated: "Memory Isolated",
    clearChat: "Clear Case Chat",
    sendBtn: "Analyze",
    chatDisclaimer: "Zero-LLM-Math: All counts & correlations run deterministically in SQL/Python. Findings are verifiable indicators only — never conclusions of guilt.",
    tabInspector: "Evidence Inspector",
    tabAdmin: "Admin Console",
    inspectorEmptyTitle: "Click Any Blue Citation Pill",
    inspectorEmptyDesc: "Inspect the exact source CSV row inside its neighboring context along with the verified full SHA-256 hash.",
    fingerprintsTitle: "Learn-Once Column Fingerprints",
    adminOnlyTitle: "Admin Role Required (HTTP 403)",
    adminOnlyDesc: "Switch to Admin in the top bar to view append-only audit logs, export CSV, verify SHA-256 hash chain, and preview PII-anonymized records.",
    adminStatusTitle: "System Air-Gap & Chain Status",
    verifyChain: "Verify Hash Chain",
    piiPreviewTitle: "PII Anonymization Preview",
    previewPiiBtn: "Preview Redacted Data",
    piiHint: "Masks names, phones, IMEIs, bank accounts, IDs, and IPs for safe offline model updates.",
    auditLogTitle: "Append-Only Audit Logs",
    exportCsv: "Export CSV",
    rbacBlockedTitle: "Backend RBAC Enforcement: Access Denied (HTTP 403)",
    rbacBlockedDesc: "Admin accounts are strictly blocked by FastAPI from case chat, folder parsing, OCR ingestion, raw PII evidence inspection, and Section 94 BNSS notice generation.",
    verify403Btn: "Re-verify Backend 403 Guard",
    lockedTitle: "Session Locked",
    lockedDesc: "Protected by manual lock or 30-minute inactivity policy. Enter password to resume.",
    unlockBtn: "Unlock Session",
    chatPlaceholder: "Ask in English, Tamil, or Tanglish (e.g. '9840911223 night 2 to 4 calls kodu')...",
    chips: [
      { label: "Night Calls 2–4 AM", q: "9840911223 night 2 to 4 calls" },
      { label: "Tanglish Query", q: "9840911223 iravu 2 to 4 yaaruku calls kodu" },
      { label: "Mule Cascades (30m)", q: "Find rapid credit debit mule cascades within 30 minutes" },
      { label: "Call ↔ Bank (15m)", q: "Correlate call to bank transactions within 15 minutes" },
      { label: "Cross-Case Links", q: "Check cross case links shared IMEI account IP" },
      { label: "Next Steps", q: "Suggest next investigative steps" },
      { label: "Legal Advisory", q: "Relevant BNS BNSS BSA IT Act sections for online fraud and bank freeze" },
      { label: "Anti-Fabrication Test", q: "Lookup 9999988888 details" },
    ],
  },
  ta: {
    brandSub: "தமிழ்நாடு காவல்துறை — சைபர் குற்றப் பிரிவு • ஆஃப்லைன் தடயவியல் பணிமேசை",
    roleIO: "புலனாய்வு (IO)",
    roleAdmin: "நிர்வாகம்",
    lockApp: "பூட்டு",
    casesTitle: "வழக்குக் கோப்புகள்",
    newCase: "+ புதியது",
    intakeTitle: "வாசிப்பு-மட்டும் கோப்புறை ஆய்வு",
    readonlyBadge: "RO • SHA-256",
    scanFolder: "ஸ்கேன்",
    intakeHint: "கோப்புகள் தானாகப் பதிவேற்றப்படாது. SHA-256 சரிபார்த்து அதிகாரியாக அங்கீகரிக்கவும்.",
    noticeTitle: "பிரிவு 94 BNSS நோட்டீஸ்",
    neverAutoSend: "தானாக அனுப்பப்படாது",
    noticeTelecom: "தொலைத்தொடர்பு நோடல் (CDR/IPDR/CAF)",
    noticeBank: "வங்கி நோடல் (அறிக்கை/KYC/நிறுத்தம்)",
    generateNotice: ".docx + மின்னஞ்சல் வரைவு உருவாக்கு",
    chatTitle: "தடயவியல் CoWork அரட்டை",
    caseIsolated: "தனிமைப்படுத்தப்பட்ட நினைவகம்",
    clearChat: "அரட்டையை அழி",
    sendBtn: "ஆய்வு செய்",
    chatDisclaimer: "Zero-LLM-Math: அனைத்துக் கணக்கீடுகளும் SQL/Python இல் துல்லியமாகச் செய்யப்படுகின்றன. இவை சரிபார்க்கக்கூடிய குறியீடுகள் மட்டுமே.",
    tabInspector: "ஆதார ஆய்வி",
    tabAdmin: "நிர்வாகப் பலகை",
    inspectorEmptyTitle: "நீல மேற்கோள் பட்டனைக் கிளிக் செய்க",
    inspectorEmptyDesc: "மூல CSV வரியையும் முழுமையான SHA-256 ஹேஷ் மதிப்பையும் உடனடியாகச் சரிபார்க்கவும்.",
    fingerprintsTitle: "நெடுவரிசை அடையாளக் குறியீடுகள்",
    adminOnlyTitle: "நிர்வாக அனுமதி தேவை (HTTP 403)",
    adminOnlyDesc: "தணிக்கைப் பதிவுகள் மற்றும் PII மறைப்பு முன்னோட்டத்தைக் காண நிர்வாகம் (Admin) முறைக்கு மாறவும்.",
    adminStatusTitle: "ஆஃப்லைன் & சங்கிலி நிலை",
    verifyChain: "ஹேஷ் சங்கிலி சரிபார்",
    piiPreviewTitle: "PII மறைப்பு முன்னோட்டம்",
    previewPiiBtn: "மறைக்கப்பட்ட தரவைக் காட்டு",
    piiHint: "ஆஃப்லைன் மாடல் புதுப்பிப்புகளுக்காக பெயர், எண், வங்கி கணக்கு மற்றும் IP மறைக்கப்படும்.",
    auditLogTitle: "மாற்ற முடியாத தணிக்கைப் பதிவுகள்",
    exportCsv: "CSV ஏற்றுமதி",
    rbacBlockedTitle: "பின்தள RBAC பாதுகாப்பு: அனுமதி மறுக்கப்பட்டது (HTTP 403)",
    rbacBlockedDesc: "நிர்வாகக் கணக்குகள் வழக்கு அரட்டை, கோப்புப் பாகுபடுத்தல், OCR மற்றும் நோட்டீஸ் உருவாக்கத்திலிருந்து தடுக்கப்பட்டுள்ளன.",
    verify403Btn: "403 பாதுகாப்பை மீண்டும் சரிபார்",
    lockedTitle: "அமர்வு பூட்டப்பட்டது",
    lockedDesc: "தொடர கடவுச்சொல்லை உள்ளிடவும் (30 நிமிட செயலற்ற பூட்டு).",
    unlockBtn: "திற",
    chatPlaceholder: "தமிழ், Tanglish அல்லது ஆங்கிலத்தில் கேட்கவும் (எ.கா. 'இரவு 2 to 4 அழைப்புகள் காட்டு')...",
    chips: [
      { label: "இரவு அழைப்புகள் 2–4", q: "9840911223 இரவு 2 to 4 அழைப்புகள் காட்டு" },
      { label: "Tanglish சோதனை", q: "9840911223 iravu 2 to 4 yaaruku calls kodu" },
      { label: "Mule Cascade (30 நி)", q: "30 நிமிடங்களில் விரைவான பணப் பரிமாற்றம் mule cascade காட்டு" },
      { label: "அழைப்பு ↔ வங்கி", q: "call bank correlation 15 minutes" },
      { label: "குறுக்கு-வழக்கு இணைப்பு", q: "வேறு வழக்கு தொடர்பு cross case link" },
      { label: "அடுத்த நடவடிக்கை", q: "அடுத்த நடவடிக்கை next steps" },
      { label: "சட்ட ஆலோசனை", q: "சட்டப் பிரிவு BNS BNSS BSA IT Act sections" },
      { label: "கற்பனை-தடுப்பு சோதனை", q: "9999988888 details irukka" },
    ],
  },
};

const $ = (id) => document.getElementById(id);

function showToast(msg, kind = "") {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (kind ? ` ${kind}` : "");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => t.classList.add("hidden"), 3500);
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderMarkdownLite(s) {
  let out = escapeHtml(s);
  out = out.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/_(.+?)_/g, "<em>$1</em>");
  out = out.replace(/`([^`]+)`/g, "<code>$1</code>");
  return out;
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, { ...options, headers });
  if (res.status === 423) {
    $("lockModal").classList.remove("hidden");
    throw new Error("Session locked");
  }
  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const err = new Error(data?.detail || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function applyLanguage() {
  const dict = I18N[state.lang] || I18N.en;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  $("chatInput").placeholder = dict.chatPlaceholder;
  $("langEnBtn").classList.toggle("active", state.lang === "en");
  $("langTaBtn").classList.toggle("active", state.lang === "ta");

  const chips = $("quickChips");
  chips.innerHTML = "";
  dict.chips.forEach((c) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip";
    btn.textContent = c.label;
    btn.addEventListener("click", () => {
      if (!state.activeCaseId) return showToast("Select a case first.", "error");
      $("chatInput").value = c.q;
      sendChatMessage();
    });
    chips.appendChild(btn);
  });
}

function startAutolockCountdown(seconds) {
  state.autolockSeconds = seconds ?? 1800;
  clearInterval(state.autolockInterval);
  const update = () => {
    const m = String(Math.floor(state.autolockSeconds / 60)).padStart(2, "0");
    const s = String(state.autolockSeconds % 60).padStart(2, "0");
    $("autolockTimer").textContent = `${m}:${s}`;
    if (state.autolockSeconds > 0) state.autolockSeconds -= 1;
  };
  update();
  state.autolockInterval = setInterval(update, 1000);
}

// ---------------- AUTH & ROLE SWITCH ----------------

async function loginWith(username, password) {
  const data = await api("/api/auth/login", {
    method: "POST",
    body: { username, password },
  });
  state.token = data.access_token;
  state.user = data.user;
  localStorage.setItem("aayvu_token", data.access_token);
  $("loginModal").classList.add("hidden");
  $("lockModal").classList.add("hidden");
  startAutolockCountdown(data.user.seconds_until_autolock || 1800);
  syncRoleUI();
  showToast(`Signed in as ${data.user.full_name} (${data.user.role})`, "success");
  if (data.user.role === "IO") {
    await loadCases();
    await loadFingerprints();
  } else {
    await probeAdminRbacBlock();
    switchRightTab("admin");
    await loadAdminDashboard();
  }
}

function syncRoleUI() {
  const isAdmin = state.user?.role === "ADMIN";
  $("roleIoBtn").classList.toggle("active", !isAdmin);
  $("roleAdminBtn").classList.toggle("active", isAdmin);
  $("adminBlockOverlay").classList.toggle("hidden", !isAdmin);
  $("quickChips").classList.toggle("hidden", isAdmin);
  $("chatThread").classList.toggle("hidden", isAdmin);
  $("chatForm").classList.toggle("hidden", isAdmin);

  $("adminDeniedNotice").classList.toggle("hidden", isAdmin);
  $("adminControlsWrap").classList.toggle("hidden", !isAdmin);
  if (isAdmin) {
    $("caseList").innerHTML = `<div class="hint-text">Restricted for Admin role (HTTP 403). Switch to IO Mode to access case files.</div>`;
    $("evidenceInventory").innerHTML = `<div class="hint-text">Restricted for Admin role (HTTP 403).</div>`;
    $("noticeHistory").innerHTML = "";
  }
}

async function probeAdminRbacBlock() {
  const box = $("rbacProbeBox");
  const endpoints = [
    ["GET", "/api/cases/1/chat"],
    ["POST", "/api/evidence/1/approve-parse"],
    ["POST", "/api/cases/1/notices"],
  ];
  const lines = [];
  for (const [m, url] of endpoints) {
    try {
      await api(url, { method: m, body: m === "POST" ? { confirmed_by_io: true } : undefined });
      lines.push(`${m} ${url} -> UNEXPECTED 200`);
    } catch (e) {
      lines.push(`${m} ${url} -> HTTP ${e.status}: BLOCKED ✓`);
    }
  }
  box.textContent = lines.join("\n");
}

function switchRightTab(tab) {
  const isAdminTab = tab === "admin";
  $("tabInspector").classList.toggle("active", !isAdminTab);
  $("tabAdmin").classList.toggle("active", isAdminTab);
  $("inspectorView").classList.toggle("hidden", isAdminTab);
  $("adminView").classList.toggle("hidden", !isAdminTab);
  if (isAdminTab && state.user?.role === "ADMIN") {
    loadAdminDashboard();
  }
}

// ---------------- CASES ----------------

async function loadCases() {
  const data = await api("/api/cases");
  state.cases = data.cases || [];
  if (!state.activeCaseId && state.cases.length) {
    state.activeCaseId = state.cases[0].id;
  }
  renderCases();
  if (state.activeCaseId) {
    const active = state.cases.find((c) => c.id === state.activeCaseId);
    if (active) await selectCase(active.id, true);
  }
}

function renderCases() {
  const el = $("caseList");
  el.innerHTML = "";
  state.cases.forEach((c) => {
    const div = document.createElement("div");
    div.className = "case-item" + (c.id === state.activeCaseId ? " active" : "");
    div.innerHTML = `
      <div class="case-num">${escapeHtml(c.case_number)} • ${escapeHtml(c.fir_number || "FIR Pending")}</div>
      <div class="case-title">${escapeHtml(c.title)}</div>
      <div class="case-meta">
        <span>CDR:${c.counts.cdr_rows}</span>
        <span>Bank:${c.counts.bank_rows}</span>
        <span>IPDR:${c.counts.ipdr_rows}</span>
        <span>CAF:${c.counts.caf_rows}</span>
        <span>Chat:${c.counts.chat_messages}</span>
      </div>
    `;
    div.addEventListener("click", () => selectCase(c.id));
    el.appendChild(div);
  });
}

async function selectCase(caseId, silent = false) {
  state.activeCaseId = caseId;
  const c = state.cases.find((x) => x.id === caseId);
  if (!c) return;
  renderCases();
  $("activeCaseTitle").textContent = c.case_number;
  $("activeCaseSubtitle").textContent = `${c.title} • ${c.police_station}`;
  $("folderPathInput").value = c.source_folder || "";
  await Promise.all([loadEvidence(caseId), loadChat(caseId), loadNotices(caseId)]);
  if (!silent) showToast(`Switched to ${c.case_number} (isolated chat memory loaded)`);
}

// ---------------- READ-ONLY FOLDER INTAKE & OCR ----------------

async function loadEvidence(caseId) {
  const data = await api(`/api/cases/${caseId}/evidence`);
  state.evidence = data.evidence || [];
  renderEvidence();
}

function renderEvidence() {
  const el = $("evidenceInventory");
  if (!state.evidence.length) {
    el.innerHTML = `<div class="hint-text">No files scanned yet. Click <b>Scan</b> to inspect the read-only folder & compute SHA-256 hashes.</div>`;
    return;
  }
  el.innerHTML = "";
  state.evidence.forEach((ev) => {
    const row = document.createElement("div");
    row.className = "inv-row";
    const rejBtn = ev.rejected_rows_count > 0
      ? `<button class="btn btn-xs btn-outline rej-btn" data-id="${ev.id}">⚠ ${ev.rejected_rows_count} Rejected</button>`
      : "";
    let actionBtn = "";
    if (ev.can_run_ocr) {
      actionBtn = `<button class="btn btn-xs btn-amber ocr-btn" data-id="${ev.id}">Run Local OCR</button>`;
      if (ev.status === "OCR_REVIEW") {
        actionBtn += ` <button class="btn btn-xs btn-emerald review-ocr-btn" data-id="${ev.id}">Review OCR</button>`;
      }
    } else if (ev.can_approve_parse) {
      actionBtn = `<button class="btn btn-xs btn-emerald parse-btn" data-id="${ev.id}">${ev.status === "PARSED" ? "Re-Parse" : "Approve & Parse"}</button>`;
    }
    row.innerHTML = `
      <div class="inv-top">
        <span class="inv-name">${escapeHtml(ev.source_file)}</span>
        <span class="status-pill status-${escapeHtml(ev.status)}">${escapeHtml(ev.status)}</span>
      </div>
      <div class="inv-hash">
        <span class="type-badge">${escapeHtml(ev.file_type)}</span>
        SHA256: ${escapeHtml(ev.sha256.slice(0, 16))}… (${ev.ingested_rows}/${ev.total_rows || "?"} rows)
      </div>
      <div class="inv-actions">${actionBtn}${rejBtn}</div>
    `;
    el.appendChild(row);
  });

  el.querySelectorAll(".parse-btn").forEach((b) =>
    b.addEventListener("click", () => approveAndParse(Number(b.dataset.id)))
  );
  el.querySelectorAll(".ocr-btn").forEach((b) =>
    b.addEventListener("click", () => runLocalOcr(Number(b.dataset.id)))
  );
  el.querySelectorAll(".review-ocr-btn").forEach((b) => {
    const ev = state.evidence.find((x) => x.id === Number(b.dataset.id));
    if (ev) b.addEventListener("click", () => openOcrModal(ev));
  });
  el.querySelectorAll(".rej-btn").forEach((b) =>
    b.addEventListener("click", () => showRejectedRows(Number(b.dataset.id)))
  );
}

async function scanFolder() {
  if (!state.activeCaseId) return showToast("Select a case first.", "error");
  const folder_path = $("folderPathInput").value.trim();
  const data = await api(`/api/cases/${state.activeCaseId}/scan`, {
    method: "POST",
    body: { folder_path },
  });
  showToast(`Read-only scan complete: ${data.total_supported} supported file(s). Awaiting IO approval.`, "success");
  await loadEvidence(state.activeCaseId);
  await loadCasesCountsOnly();
}

async function loadCasesCountsOnly() {
  const data = await api("/api/cases");
  state.cases = data.cases || [];
  renderCases();
}

async function approveAndParse(evidenceId) {
  const ev = state.evidence.find((x) => x.id === evidenceId);
  if (!ev) return;
  const ok = confirm(
    `HUMAN-IN-THE-LOOP CONFIRMATION\n\nApprove & parse "${ev.source_file}" (${ev.file_type})?\nSHA-256: ${ev.sha256}\nSource file remains strictly READ-ONLY.`
  );
  if (!ok) return;
  const res = await api(`/api/evidence/${evidenceId}/approve-parse`, {
    method: "POST",
    body: { confirmed_by_io: true },
  });
  showToast(
    `Parsed ${res.ingested_rows} rows (${res.rejected_rows_count} rejected) • Fingerprint ${res.fingerprint_reused ? "REUSED" : "LEARNED"}`,
    "success"
  );
  await loadEvidence(state.activeCaseId);
  await loadCasesCountsOnly();
  await loadFingerprints();
}

async function runLocalOcr(evidenceId) {
  showToast("Running offline PyMuPDF Local OCR…");
  const res = await api(`/api/evidence/${evidenceId}/run-ocr`, { method: "POST" });
  await loadEvidence(state.activeCaseId);
  openOcrModalFromResult(res);
}

function openOcrModal(ev) {
  openOcrModalFromResult({
    evidence_id: ev.id,
    source_file: ev.source_file,
    sha256: ev.sha256,
    engine: ev.ocr_engine,
    overall_confidence: ev.ocr_confidence || 0,
    fields: ev.ocr_result?.fields || {},
    confidences: ev.ocr_result?.confidences || {},
    low_confidence_flags: ev.ocr_low_confidence_flags || [],
  });
}

function openOcrModalFromResult(res) {
  state.currentOcrEvidenceId = res.evidence_id;
  $("ocrModalMeta").textContent = `${res.source_file} • Engine: ${res.engine} • Overall Confidence: ${Math.round((res.overall_confidence || 0) * 100)}% • SHA-256: ${res.sha256.slice(0, 16)}…`;
  const flags = res.low_confidence_flags || [];
  const banner = $("ocrFlagsBanner");
  if (flags.length) {
    banner.classList.remove("hidden");
    banner.innerHTML = `<b>⚠ ${flags.length} Low-Confidence Field(s) Flagged for Officer Review:</b><br>` +
      flags.map((f) => `• <code>${escapeHtml(f.field)}</code> (${Math.round(f.confidence * 100)}%): ${escapeHtml(f.reason)}`).join("<br>");
  } else {
    banner.classList.add("hidden");
  }
  const form = $("ocrFieldsForm");
  form.innerHTML = "";
  const fields = res.fields || {};
  const confs = res.confidences || {};
  Object.keys(fields).forEach((k) => {
    const c = confs[k] ?? 0;
    const isLow = c < 0.85;
    const div = document.createElement("div");
    div.className = "ocr-field" + (isLow ? " low-conf" : "");
    div.innerHTML = `
      <label class="label">${escapeHtml(k)} <span class="ocr-conf-tag ${isLow ? "ocr-conf-low" : "ocr-conf-ok"}">(${Math.round(c * 100)}%)</span></label>
      <input class="input input-sm" data-ocr-field="${escapeHtml(k)}" value="${escapeHtml(fields[k] || "")}" />
    `;
    form.appendChild(div);
  });
  $("ocrConfirmCheck").checked = false;
  $("ocrModal").classList.remove("hidden");
}

async function confirmOcrIngest() {
  if (!$("ocrConfirmCheck").checked) return showToast("Check the officer verification box first.", "error");
  const fields = {};
  document.querySelectorAll("[data-ocr-field]").forEach((inp) => {
    fields[inp.dataset.ocrField] = inp.value.trim();
  });
  const res = await api(`/api/evidence/${state.currentOcrEvidenceId}/approve-ocr`, {
    method: "POST",
    body: { confirmed_by_io: true, fields },
  });
  $("ocrModal").classList.add("hidden");
  showToast(`CAF record verified & ingested for ${res.phone_number}`, "success");
  await loadEvidence(state.activeCaseId);
  await loadCasesCountsOnly();
}

async function showRejectedRows(evidenceId) {
  const res = await api(`/api/evidence/${evidenceId}/rejected-rows`);
  $("rejectedModalTitle").textContent = `Rejected Rows — ${res.source_file} (${res.rejected_rows_count})`;
  const body = $("rejectedRowsBody");
  body.innerHTML = res.rejected_rows
    .map(
      (r) => `
      <div class="rej-card">
        <b>Row #${r.row_number}</b> — ${escapeHtml(r.reasons.join("; "))}
        <pre style="margin:4px 0 0;font-size:10px;white-space:pre-wrap;">${escapeHtml(JSON.stringify(r.raw))}</pre>
      </div>`
    )
    .join("");
  $("rejectedModal").classList.remove("hidden");
}

async function loadFingerprints() {
  try {
    const res = await api("/api/fingerprints");
    const fps = res.fingerprints || [];
    const el = $("fingerprintList");
    if (!fps.length) {
      el.innerHTML = `<div class="hint-text">Approve & parse a CSV/Excel file to learn its header fingerprint.</div>`;
      return;
    }
    el.innerHTML = fps
      .map(
        (fp) => `
        <div class="fp-item">
          <div><b>${escapeHtml(fp.provider_hint)} (${escapeHtml(fp.file_type)})</b> • Hits: <b>${fp.hit_count}</b></div>
          <div class="inv-hash">Sig: ${escapeHtml(fp.header_signature)}</div>
        </div>`
      )
      .join("");
  } catch (_e) { /* Ignore when admin */ }
}

// ---------------- BILINGUAL CHAT ----------------

async function loadChat(caseId) {
  const data = await api(`/api/cases/${caseId}/chat`);
  const thread = $("chatThread");
  thread.innerHTML = "";
  const msgs = data.messages || [];
  if (!msgs.length) {
    thread.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🛡️</div>
        <h3>Ready for Deterministic Forensic Analysis</h3>
        <p>Chat memory is strictly isolated to this case. Scan & approve files on the left, then click any Quick-Test chip above.</p>
      </div>
    `;
    return;
  }
  msgs.forEach(appendMessageEl);
  thread.scrollTop = thread.scrollHeight;
}

function buildFindingsTable(findings) {
  if (!findings || !findings.tool) return "";
  if (findings.tool === "get_night_calls" && findings.records?.length) {
    return `<table class="findings-table">
      <thead><tr><th>Time</th><th>A → B</th><th>Dur(s)</th><th>Tower</th></tr></thead>
      <tbody>${findings.records.slice(0, 10).map((r) => `
        <tr><td>${escapeHtml(r.timestamp)}</td><td>${escapeHtml(r.calling_number)} → ${escapeHtml(r.called_number)}</td><td>${r.duration_sec}</td><td>${escapeHtml(r.tower_location)}</td></tr>
      `).join("")}</tbody>
    </table>`;
  }
  if (findings.tool === "find_mule_cascades" && findings.cascades?.length) {
    return findings.cascades.map((c) => `
      <table class="findings-table">
        <thead><tr><th colspan="4">Account ${escapeHtml(c.account_number)} (${escapeHtml(c.bank_name)}) — CR ₹${c.credit_amount.toLocaleString()} → ${c.outflow_percent}% Out in ${c.window_minutes}m</th></tr></thead>
        <tbody>${c.debits.map((d) => `
          <tr><td>+${d.minutes_after_credit}m</td><td>₹${d.amount.toLocaleString()} (${escapeHtml(d.channel)})</td><td>→ ${escapeHtml(d.counterparty_account)}</td><td>${escapeHtml(d.utr_ref)}</td></tr>
        `).join("")}</tbody>
      </table>
    `).join("");
  }
  if (findings.tool === "correlate_call_to_bank" && findings.correlations?.length) {
    return `<table class="findings-table">
      <thead><tr><th>Δ Min</th><th>Call</th><th>Bank Txn</th><th>UTR</th></tr></thead>
      <tbody>${findings.correlations.slice(0, 8).map((m) => `
        <tr><td>${m.delta_minutes}m</td><td>${escapeHtml(m.calling_number)} → ${escapeHtml(m.called_number)}</td><td>${escapeHtml(m.txn_type)} ₹${m.amount.toLocaleString()}</td><td>${escapeHtml(m.utr_ref)}</td></tr>
      `).join("")}</tbody>
    </table>`;
  }
  if (findings.tool === "find_cross_case_links" && findings.links?.length) {
    return `<table class="findings-table">
      <thead><tr><th>Entity</th><th>Value</th><th>Linked Case</th><th>Indicator</th></tr></thead>
      <tbody>${findings.links.map((l) => `
        <tr><td><b>${escapeHtml(l.entity_type)}</b></td><td><code>${escapeHtml(l.entity_value)}</code></td><td>${escapeHtml(l.linked_case_number)}</td><td>${escapeHtml(l.indicator)}</td></tr>
      `).join("")}</tbody>
    </table>`;
  }
  if (findings.tool === "suggest_next_steps" && findings.steps?.length) {
    return `<table class="findings-table">
      <thead><tr><th>Priority</th><th>Recommended Action</th></tr></thead>
      <tbody>${findings.steps.map((s) => `
        <tr><td><b>${escapeHtml(s.priority)}</b></td><td>${escapeHtml(s.action)}<br><span style="color:#64748b;font-size:10px;">${escapeHtml(s.rationale)}</span></td></tr>
      `).join("")}</tbody>
    </table>`;
  }
  if (findings.tool === "get_legal_advisory" && findings.provisions?.length) {
    return `<table class="findings-table">
      <thead><tr><th>Section</th><th>Relevance (Advisory Only)</th></tr></thead>
      <tbody>${findings.provisions.map((p) => `
        <tr><td><b>${escapeHtml(p.section)}</b><br><span style="font-size:10px;color:#64748b;">${escapeHtml(p.title)}</span></td><td>${escapeHtml(p.relevance)}</td></tr>
      `).join("")}</tbody>
    </table>`;
  }
  return "";
}

function appendMessageEl(m) {
  const thread = $("chatThread");
  const empty = thread.querySelector(".empty-state");
  if (empty) empty.remove();

  const wrap = document.createElement("div");
  wrap.className = `msg msg-${m.role}`;
  if (m.role === "user") {
    wrap.innerHTML = `<div class="msg-bubble">${escapeHtml(m.content)}</div>`;
  } else {
    const advBanner = m.is_advisory
      ? `<div class="advisory-banner">⚖ Advisory only — verify with Legal Cell.</div>`
      : "";
    const citationsHtml = (m.citations || []).length
      ? `<div class="citations-row">${m.citations.slice(0, 14).map((c) => `
          <button type="button" class="cite-pill" data-table="${escapeHtml(c.table)}" data-id="${c.record_id}" title="${escapeHtml(c.summary)}">
            ${escapeHtml(c.source_file)} • R${c.row_number} • #${escapeHtml(c.sha256.slice(0, 8))}
          </button>`).join("")}</div>`
      : "";
    const glossaryInfo = (m.matched_glossary_terms || []).length
      ? `<span>Tanglish: ${escapeHtml(m.matched_glossary_terms.join(", "))}</span>`
      : "";
    wrap.innerHTML = `
      <div class="msg-bubble">
        ${advBanner}
        <div>${renderMarkdownLite(m.content)}</div>
        ${buildFindingsTable(m.findings)}
        ${citationsHtml}
      </div>
      <div class="msg-meta">
        <span>Tool: <code>${escapeHtml(m.tool_used || "")}</code></span>
        <span>Citations: ${(m.citations || []).length}</span>
        ${glossaryInfo}
      </div>
    `;
    wrap.querySelectorAll(".cite-pill").forEach((pill) => {
      pill.addEventListener("click", () => inspectCitation(pill.dataset.table, Number(pill.dataset.id)));
    });
  }
  thread.appendChild(wrap);
}

async function sendChatMessage() {
  if (!state.activeCaseId) return showToast("Select a case first.", "error");
  const inp = $("chatInput");
  const text = inp.value.trim();
  if (!text) return;
  inp.value = "";
  appendMessageEl({ role: "user", content: text });
  $("chatThread").scrollTop = $("chatThread").scrollHeight;
  try {
    const res = await api(`/api/cases/${state.activeCaseId}/chat`, {
      method: "POST",
      body: { message: text, language: state.lang },
    });
    appendMessageEl(res.assistant_message);
    $("chatThread").scrollTop = $("chatThread").scrollHeight;
    await loadCasesCountsOnly();
  } catch (e) {
    showToast(e.message, "error");
  }
}

// ---------------- EVIDENCE INSPECTOR ----------------

async function inspectCitation(table, recordId) {
  switchRightTab("inspector");
  const data = await api(`/api/inspect/${table}/${recordId}`);
  $("inspectorEmpty").classList.add("hidden");
  const box = $("inspectorContent");
  box.classList.remove("hidden");

  const kvRows = Object.entries(data.raw_fields || {})
    .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
    .join("");

  const ctxHtml = (data.context_rows || [])
    .map((r) => `
      <div class="ctx-row ${r.is_cited ? "cited" : ""}">
        <b>${r.is_cited ? "▶ CITED " : ""}Row ${r.row_number}:</b> ${escapeHtml(JSON.stringify(r.raw))}
      </div>`)
    .join("");

  box.innerHTML = `
    <div class="card">
      <div class="card-head">
        <h3>${escapeHtml(data.source_file)} (Row ${data.row_number})</h3>
        <span class="type-badge">${escapeHtml(data.file_type)}</span>
      </div>
      <div class="hint-text">Case: <b>${escapeHtml(data.case_number)}</b> • Path: ${escapeHtml(data.file_path)}</div>
      <div class="label">Verified Full SHA-256 Digest</div>
      <div class="sha-box">${escapeHtml(data.sha256)}</div>
      <button class="btn btn-xs btn-outline" id="copyShaBtn" type="button">Copy SHA-256</button>
      <table class="kv-table">${kvRows}</table>
    </div>
    <div class="card mt-12">
      <div class="card-head"><h3>Row Context Window</h3></div>
      ${ctxHtml}
    </div>
  `;
  $("copyShaBtn").addEventListener("click", () => {
    navigator.clipboard.writeText(data.sha256);
    showToast("SHA-256 copied to clipboard", "success");
  });
}

// ---------------- SECTION 94 BNSS NOTICE COMPILER ----------------

async function loadNotices(caseId) {
  const res = await api(`/api/cases/${caseId}/notices`);
  const list = res.notices || [];
  const el = $("noticeHistory");
  if (!list.length) {
    el.innerHTML = "";
    return;
  }
  el.innerHTML = list.slice(0, 4).map((n) => `
    <div class="notice-item">
      <span><b>v${n.version}</b> ${escapeHtml(n.notice_type)} • #${escapeHtml(n.docx_sha256.slice(0, 8))}</span>
      <button class="btn btn-xs btn-outline view-notice-btn" data-id="${n.id}" type="button">View</button>
    </div>
  `).join("");
  el.querySelectorAll(".view-notice-btn").forEach((b) => {
    const notice = list.find((x) => x.id === Number(b.dataset.id));
    if (notice) b.addEventListener("click", () => openNoticeModal(notice));
  });
}

async function generateNotice() {
  if (!state.activeCaseId) return showToast("Select a case first.", "error");
  const res = await api(`/api/cases/${state.activeCaseId}/notices`, {
    method: "POST",
    body: {
      notice_type: $("noticeTypeSelect").value,
      recipient_entity: $("recipientEntityInput").value.trim(),
      recipient_email: $("recipientEmailInput").value.trim(),
      officer_name: $("officerNameInput").value.trim(),
      officer_phone: $("officerPhoneInput").value.trim(),
      date_range: $("dateRangeInput").value.trim(),
    },
  });
  showToast(`Generated ${res.docx_filename} (SHA-256 stamped)`, "success");
  openNoticeModal(res);
  await loadNotices(state.activeCaseId);
}

function openNoticeModal(n) {
  $("noticeModalTitle").textContent = `${n.docx_filename} (v${n.version})`;
  $("noticeModalMeta").textContent = `SHA-256: ${n.docx_sha256}`;
  const mb = $("noticeMissingBanner");
  if ((n.missing_fields || []).length) {
    mb.classList.remove("hidden");
    mb.innerHTML = `<b>⚠ Missing Fields to Complete Before Signing:</b><br>` +
      n.missing_fields.map((m) => `• <code>${escapeHtml(m.field)}</code>: ${escapeHtml(m.prompt)}`).join("<br>");
  } else {
    mb.classList.add("hidden");
  }
  $("noticeEmailPre").textContent = n.email_draft_text || "";
  $("noticeDownloadLink").href = n.download_url;
  $("noticeDownloadLink").onclick = async (e) => {
    e.preventDefault();
    const res = await fetch(n.download_url, { headers: { Authorization: `Bearer ${state.token}` } });
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = n.docx_filename;
    a.click();
  };
  $("noticeModal").classList.remove("hidden");
}

// ---------------- ADMIN CONSOLE ----------------

async function loadAdminDashboard() {
  if (state.user?.role !== "ADMIN") return;
  const [st, logs] = await Promise.all([
    api("/api/admin/system-status"),
    api("/api/admin/audit-logs?limit=40"),
  ]);
  const c = st.aggregate_counts;
  $("adminStatsGrid").innerHTML = `
    <div class="stat-box"><div class="stat-val">${st.audit_chain.chain_valid ? "VALID ✓" : "BROKEN!"}</div><div class="stat-lbl">SHA-256 Audit Chain</div></div>
    <div class="stat-box"><div class="stat-val">${escapeHtml(st.db_backend.toUpperCase())}</div><div class="stat-lbl">Database Backend</div></div>
    <div class="stat-box"><div class="stat-val">${c.cdr_records + c.bank_transactions + c.ipdr_records + c.caf_records}</div><div class="stat-lbl">Total Forensic Rows</div></div>
    <div class="stat-box"><div class="stat-val">${c.audit_entries}</div><div class="stat-lbl">Append-Only Logs</div></div>
  `;
  $("auditLogList").innerHTML = (logs.logs || []).map((l) => `
    <div class="audit-item ${l.status.includes("DENIED") ? "denied" : ""}">
      <div><b>${escapeHtml(l.action)}</b> • <span class="status-pill">${escapeHtml(l.status)}</span></div>
      <div class="inv-hash">${escapeHtml(l.actor_username)} (${escapeHtml(l.actor_role)}) • ${escapeHtml(l.target_ref)}</div>
      <div class="inv-hash">Hash: ${escapeHtml(l.entry_hash)} ← ${escapeHtml(l.prev_hash)}</div>
    </div>
  `).join("");
}

async function previewPiiAnonymization() {
  const data = await api("/api/admin/pii-preview");
  const area = $("piiPreviewArea");
  area.innerHTML = `
    <div class="hint-text"><b>Redacted Preview Ready</b> — CDR:${data.counts.cdr_preview} • Bank:${data.counts.bank_preview} • CAF:${data.counts.caf_preview}</div>
    <pre class="email-pre" style="max-height:220px;font-size:10px;">${escapeHtml(JSON.stringify({
      redaction_policy: data.redaction_policy,
      sample_cdr: data.cdr_records.slice(0, 2),
      sample_bank: data.bank_transactions.slice(0, 2),
      sample_caf: data.caf_records.slice(0, 1),
    }, null, 2))}</pre>
  `;
  showToast("PII-redacted preview loaded (zero reversible PII)", "success");
}

async function exportAuditCsv() {
  const res = await fetch("/api/admin/audit-logs/export", {
    headers: { Authorization: `Bearer ${state.token}` },
  });
  if (!res.ok) return showToast("Export failed", "error");
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "aayvudesk_audit_logs.csv";
  a.click();
  showToast("Exported append-only audit logs CSV", "success");
}

// ---------------- EVENT BINDINGS ----------------

function bindEvents() {
  $("langEnBtn").addEventListener("click", () => {
    state.lang = "en";
    localStorage.setItem("aayvu_lang", "en");
    applyLanguage();
  });
  $("langTaBtn").addEventListener("click", () => {
    state.lang = "ta";
    localStorage.setItem("aayvu_lang", "ta");
    applyLanguage();
  });

  $("roleIoBtn").addEventListener("click", () => {
    $("loginUsername").value = "io_chennai";
    $("loginPassword").value = "";
    $("loginError").classList.add("hidden");
    $("loginModal").classList.remove("hidden");
    $("loginPassword").focus();
  });
  $("roleAdminBtn").addEventListener("click", () => {
    $("loginUsername").value = "admin_wing";
    $("loginPassword").value = "";
    $("loginError").classList.add("hidden");
    $("loginModal").classList.remove("hidden");
    $("loginPassword").focus();
  });

  $("quickIoLogin").addEventListener("click", () => {
    $("loginUsername").value = "io_chennai";
    $("loginPassword").value = "";
    $("loginPassword").focus();
  });
  $("quickAdminLogin").addEventListener("click", () => {
    $("loginUsername").value = "admin_wing";
    $("loginPassword").value = "";
    $("loginPassword").focus();
  });

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("loginError").classList.add("hidden");
    try {
      await loginWith($("loginUsername").value.trim(), $("loginPassword").value);
    } catch (err) {
      $("loginError").textContent = err.message;
      $("loginError").classList.remove("hidden");
    }
  });

  $("lockBtn").addEventListener("click", async () => {
    try { await api("/api/auth/lock", { method: "POST" }); } catch (_e) {}
    $("unlockPassword").value = "";
    $("unlockError").classList.add("hidden");
    $("lockModal").classList.remove("hidden");
  });

  $("unlockForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/unlock", { method: "POST", body: { password: $("unlockPassword").value } });
      $("lockModal").classList.add("hidden");
      startAutolockCountdown(res.user.seconds_until_autolock || 1800);
      showToast("Session unlocked", "success");
    } catch (err) {
      $("unlockError").textContent = err.message;
      $("unlockError").classList.remove("hidden");
    }
  });

  $("scanFolderBtn").addEventListener("click", () => scanFolder().catch((e) => showToast(e.message, "error")));
  $("chatForm").addEventListener("submit", (e) => { e.preventDefault(); sendChatMessage(); });
  $("clearChatBtn").addEventListener("click", async () => {
    if (!state.activeCaseId) return;
    await api(`/api/cases/${state.activeCaseId}/chat`, { method: "DELETE" });
    await loadChat(state.activeCaseId);
    await loadCasesCountsOnly();
    showToast("Cleared chat history for active case only");
  });

  $("tabInspector").addEventListener("click", () => switchRightTab("inspector"));
  $("tabAdmin").addEventListener("click", () => switchRightTab("admin"));
  $("refreshFingerprintsBtn").addEventListener("click", loadFingerprints);
  $("testRbacBtn").addEventListener("click", probeAdminRbacBlock);
  $("verifyChainBtn").addEventListener("click", async () => {
    const r = await api("/api/admin/audit-logs/verify");
    showToast(`Audit Chain: ${r.chain_valid ? "VALID ✓" : "BROKEN!"} (${r.total_entries} entries)`, r.chain_valid ? "success" : "error");
    await loadAdminDashboard();
  });
  $("refreshAuditBtn").addEventListener("click", loadAdminDashboard);
  $("exportAuditCsvBtn").addEventListener("click", exportAuditCsv);
  $("loadPiiPreviewBtn").addEventListener("click", () => previewPiiAnonymization().catch((e) => showToast(e.message, "error")));

  $("generateNoticeBtn").addEventListener("click", () => generateNotice().catch((e) => showToast(e.message, "error")));
  $("copyEmailBtn").addEventListener("click", () => {
    navigator.clipboard.writeText($("noticeEmailPre").textContent);
    showToast("Plain-text email draft copied (manual dispatch only)", "success");
  });

  $("closeOcrModal").addEventListener("click", () => $("ocrModal").classList.add("hidden"));
  $("approveOcrBtn").addEventListener("click", () => confirmOcrIngest().catch((e) => showToast(e.message, "error")));
  $("closeNoticeModal").addEventListener("click", () => $("noticeModal").classList.add("hidden"));
  $("closeRejectedModal").addEventListener("click", () => $("rejectedModal").classList.add("hidden"));

  $("newCaseBtn").addEventListener("click", () => $("newCaseModal").classList.remove("hidden"));
  $("closeNewCaseModal").addEventListener("click", () => $("newCaseModal").classList.add("hidden"));
  $("newCaseForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/cases", {
        method: "POST",
        body: {
          case_number: $("ncNumber").value.trim(),
          title: $("ncTitle").value.trim(),
          fir_number: $("ncFir").value.trim(),
          police_station: $("ncStation").value.trim(),
          district: $("ncDistrict").value.trim(),
          amount_lost_inr: Number($("ncAmount").value || 0),
          source_folder: $("ncFolder").value.trim(),
        },
      });
      $("newCaseModal").classList.add("hidden");
      await loadCases();
      await selectCase(res.case.id);
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

async function init() {
  applyLanguage();
  bindEvents();
  if (state.token) {
    try {
      const me = await api("/api/auth/me");
      state.user = me.user;
      $("loginModal").classList.add("hidden");
      startAutolockCountdown(me.user.seconds_until_autolock || 1800);
      syncRoleUI();
      if (me.user.role === "IO") {
        await loadCases();
        await loadFingerprints();
      } else {
        switchRightTab("admin");
        await probeAdminRbacBlock();
        await loadAdminDashboard();
      }
    } catch (_e) {
      localStorage.removeItem("aayvu_token");
      state.token = "";
      $("loginModal").classList.remove("hidden");
    }
  }
}

document.addEventListener("DOMContentLoaded", init);
