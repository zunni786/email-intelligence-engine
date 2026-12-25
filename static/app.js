(() => {
  "use strict";

  const MAX_BULK_UPLOAD_BYTES = 2 * 1024 * 1024;
  const TERMINAL_JOB_STATUSES = new Set(["completed", "failed", "cancelled"]);
  const ACTIVE_JOB_STATUSES = new Set(["queued", "running"]);
  const ACTIVE_JOB_STORAGE_KEY = "eii.activeJob.v1";
  const JOB_HISTORY_LIMIT = 8;
  const PIPELINE_STAGES = ["crawl", "osint", "gemini", "permute", "verify", "save"];
  const STAGE_LABELS = {
    crawl: "Crawling",
    osint: "OSINT",
    gemini: "Gemini AI",
    permute: "Permuting",
    verify: "SMTP verifying",
    save: "Saving"
  };
  const FETCH_TIMEOUT_MS = 20000;
  const POLL_INTERVAL_MS = 900;
  const HEALTH_INTERVAL_MS = 30000;
  const TAB_ORDER = ["all", "jobs_hr", "decision_makers"];
  const BULK_HEADER_WORDS = new Set([
    "domain", "domains", "domain name", "website", "websites", "url", "urls",
    "company", "company name", "company_name", "name", "notes", "note",
    "description", "industry", "country"
  ]);
  const SOURCE_META = {
    website_crawl: { label: "Website", tone: "" },
    careers_page: { label: "Careers", tone: "" },
    pdf_document: { label: "PDF", tone: " is-pdf" },
    wayback_machine: { label: "Wayback", tone: " is-osint" },
    github_osint: { label: "GitHub OSINT", tone: " is-osint" },
    search_dork: { label: "Search Dork", tone: " is-osint" },
    ai_permutation: { label: "AI Pattern", tone: " is-ai" }
  };
  const GOLD_BADGES = new Set(["CEO", "Founder", "Co-Founder", "President", "Owner"]);

  const state = {
    selectedDomain: null,
    activeTab: "all",
    minScore: 0,
    emailSearch: "",
    domains: [],
    domainSearch: "",
    domainDetail: null,
    detailRequestSeq: 0,
    activeJobId: null,
    activeJobMode: null,
    activeJobDomain: null,
    activeJob: null,
    pollTimer: null,
    pollToken: 0,
    pollFailures: 0,
    logJobId: null,
    logCount: 0,
    bulkJobId: null,
    bulkJobDomains: [],
    bulkJobStatus: null,
    bulkFile: null,
    submitting: false,
    domainSearchTimer: null,
    emailSearchTimer: null,
    healthTimer: null,
    cancelling: false,
    retrying: false,
    geminiTesting: false,
    deletingDomain: false,
    displayedJobId: null,
    jobs: []
  };

  const els = {};

  class ApiError extends Error {
    constructor(message, status = 0) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  function cacheElements() {
    const ids = [
      "healthApiPill", "healthApiText", "healthMongoPill", "healthMongoText",
      "healthGeminiPill", "healthGeminiText", "geminiTestBtn", "geminiTestBtnLabel",
      "geminiTestStatus", "singleScanForm", "domainInput", "quickScanToggle",
      "singleScanBtn", "singleScanBtnLabel", "openBulkBtn", "emptyBulkBtn",
      "domainSearch", "domainList", "domainCount", "errorBanner",
      "errorBannerText", "errorDismissBtn", "jobPanel", "jobKicker", "jobTitle",
      "jobSub", "jobStatusBadge", "cancelJobBtn", "retryFailedBtn",
      "jobProgressTrack", "jobProgressFill", "jobCurrentDomain",
      "jobProgressText", "jobStageDetail", "jobFailedInfo", "pipelineLegend",
      "jobLog", "jobHistoryPanel", "jobHistoryRefreshBtn", "jobHistoryList",
      "emptyState", "resultSection", "resultDomain", "cacheBadge",
      "resultCompany", "freshRescanBtn", "deleteDomainBtn", "metaPattern",
      "metaCatchAll", "statTotal", "statVerified", "statJobs", "statDecision",
      "exportAllBtn", "exportVerifiedBtn", "exportJobsBtn", "bulkExportBar",
      "bulkExportTitle", "bulkExportSub", "bulkExportAllBtn",
      "bulkExportVerifiedBtn", "bulkExportJobsBtn", "tabAll", "tabJobs",
      "tabDecision", "tabCountAll", "tabCountJobs", "tabCountDecision",
      "minScoreFilter", "emailSearch", "emailTablePanel", "emailTableBody",
      "tableStatus", "bulkModal", "bulkCloseBtn", "bulkForm", "bulkError",
      "bulkDomainsText", "bulkDropzone", "bulkFileInput", "bulkFilePickBtn",
      "bulkFileClearBtn", "bulkFileName", "bulkFileHint", "bulkForceRescan",
      "bulkQuickScan", "bulkCount", "bulkCancelBtn", "bulkSubmitBtn",
      "bulkSubmitLabel", "toastRegion"
    ];
    for (const id of ids) {
      els[id] = document.getElementById(id);
    }
    els.tabButtons = Array.from(document.querySelectorAll(".tab"));
    els.tableWrap = els.emailTableBody ? els.emailTableBody.closest(".table-wrap") : null;
    els.pipelineSteps = Array.from(document.querySelectorAll("#pipelineLegend [data-stage]"));
  }

  // -------------------------------------------------------------------------
  // Active job persistence (localStorage)
  // -------------------------------------------------------------------------

  function persistActiveJobRef(jobId, mode, domain, total) {
    try {
      window.localStorage.setItem(ACTIVE_JOB_STORAGE_KEY, JSON.stringify({
        jobId: String(jobId || ""),
        mode: mode || "single",
        domain: domain || null,
        total: Number(total) || 0
      }));
    } catch (error) {
      // Storage may be blocked; resume is a convenience only.
    }
  }

  function clearPersistedActiveJob() {
    try {
      window.localStorage.removeItem(ACTIVE_JOB_STORAGE_KEY);
    } catch (error) {
      // Ignore storage access errors.
    }
  }

  function readPersistedActiveJob() {
    try {
      const raw = window.localStorage.getItem(ACTIVE_JOB_STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed.jobId !== "string" || !parsed.jobId.trim()) {
        clearPersistedActiveJob();
        return null;
      }
      return parsed;
    } catch (error) {
      clearPersistedActiveJob();
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // Formatting and small DOM helpers
  // -------------------------------------------------------------------------

  function clampScore(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return 0;
    return Math.min(100, Math.max(0, Math.round(number)));
  }

  function formatNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? Math.round(number).toLocaleString() : "0";
  }

  function plural(count, singular, pluralForm) {
    return Number(count) === 1 ? singular : pluralForm;
  }

  function formatBytes(bytes) {
    const size = Number(bytes) || 0;
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
    return `${(size / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatDateOnly(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "unknown date";
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return `${year}-${month}-${day}`;
  }

  function formatRelativeTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) return "just now";
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes}m ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    if (days < 7) return `${days}d ago`;
    return formatDateOnly(date);
  }

  function formatErrorDetail(detail, fallback) {
    if (typeof detail === "string" && detail.trim()) return detail.trim();
    if (Array.isArray(detail)) {
      const parts = detail.map((item) => {
        if (!item || typeof item !== "object") return String(item || "");
        const loc = Array.isArray(item.loc)
          ? item.loc.filter((part) => !["body", "query", "path"].includes(String(part))).join(".")
          : "";
        let msg = String(item.msg || "Invalid value.");
        msg = msg.replace(/^Value error,\s*/i, "");
        return loc ? `${loc}: ${msg}` : msg;
      }).filter(Boolean);
      if (parts.length) return parts.join(" ");
    }
    if (detail && typeof detail === "object" && typeof detail.message === "string") {
      return detail.message;
    }
    return fallback;
  }

  function patternLabel(value) {
    const pattern = String(value || "unknown").trim();
    if (!pattern || pattern.toLowerCase() === "unknown") return "Unknown";
    return pattern;
  }

  function sourceMeta(source, sourceUrl) {
    const meta = SOURCE_META[source] || { label: source || "Unknown", tone: "" };
    return {
      label: meta.label,
      tone: meta.tone,
      title: sourceUrl ? `Source URL: ${sourceUrl}` : ""
    };
  }

  function verificationView(record) {
    const verification = (record && record.verification) || {};
    const score = clampScore(verification.authenticity_score);
    let label = String(verification.status_label || "").trim();
    const normalized = label.toLowerCase();
    let variant = "is-invalid";
    if (normalized.includes("invalid") || normalized.includes("deleted")) {
      variant = "is-invalid";
    } else if (normalized.includes("risky") || normalized.includes("catch")) {
      variant = "is-risky";
    } else if (normalized.includes("verified")) {
      variant = "is-verified";
    } else if (normalized.includes("high")) {
      variant = "is-high";
    } else if (score >= 80) {
      variant = "is-verified";
    } else if (score >= 50) {
      variant = "is-high";
    }
    if (!label) {
      if (variant === "is-verified") label = "Verified Active";
      else if (variant === "is-high") label = "High Confidence";
      else if (variant === "is-risky") label = "Risky / Catch-All";
      else label = "Invalid / Deleted";
    }
    return { verification, score, label, variant };
  }

  function scoreClass(score) {
    if (score >= 80) return "score-high";
    if (score >= 50) return "score-mid";
    return "score-low";
  }

  function fullNameFromRecord(record) {
    const full = String(record.full_name || "").trim();
    if (full) return full;
    return [record.first_name, record.last_name]
      .map((part) => String(part || "").trim())
      .filter(Boolean)
      .join(" ");
  }

  function decisionBadgeClass(badge) {
    return GOLD_BADGES.has(badge) ? "badge-gold" : "badge-violet";
  }

  function tabLabel(tab) {
    if (tab === "jobs_hr") return "Jobs & HR emails";
    if (tab === "decision_makers") return "decision maker emails";
    return "emails";
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgIcon(paths, size = 15) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", d);
      svg.appendChild(path);
    }
    return svg;
  }

  // -------------------------------------------------------------------------
  // API client
  // -------------------------------------------------------------------------

  async function apiFetch(path, options = {}) {
    const { timeoutMs = FETCH_TIMEOUT_MS, ...fetchOptions } = options;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(path, {
        credentials: "same-origin",
        ...fetchOptions,
        signal: controller.signal,
        headers: {
          Accept: "application/json",
          ...(fetchOptions.headers || {})
        }
      });
      if (!response.ok) {
        let payload = null;
        try {
          payload = await response.json();
        } catch (error) {
          payload = null;
        }
        const fallback = `Request failed with status ${response.status}.`;
        const message = formatErrorDetail(
          payload && payload.detail !== undefined ? payload.detail : payload && payload.error,
          fallback
        );
        throw new ApiError(message || fallback, response.status);
      }
      return response;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error && error.name === "AbortError") {
        throw new ApiError("The request timed out. Check that the local server is running, then try again.", 0);
      }
      throw new ApiError("Could not reach the local API. Check that the server is running.", 0);
    } finally {
      clearTimeout(timer);
    }
  }

  async function apiJson(path, options = {}) {
    const response = await apiFetch(path, options);
    try {
      return await response.json();
    } catch (error) {
      throw new ApiError("The server returned an unreadable response.", response.status);
    }
  }

  function postJson(path, payload, options = {}) {
    return apiJson(path, {
      ...options,
      method: "POST",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      body: JSON.stringify(payload)
    });
  }

  // -------------------------------------------------------------------------
  // Toast and error banner
  // -------------------------------------------------------------------------

  function showToast(message, tone = "info", duration = 4400) {
    if (!els.toastRegion) return;
    while (els.toastRegion.children.length >= 4) {
      els.toastRegion.firstElementChild.remove();
    }
    const toast = el("div", `toast is-${tone}`, message);
    toast.setAttribute("role", tone === "error" ? "alert" : "status");
    els.toastRegion.appendChild(toast);
    setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, duration);
  }

  function showErrorBanner(message) {
    const text = String(message || "Something went wrong.");
    els.errorBannerText.textContent = text;
    els.errorBanner.classList.remove("hidden");
  }

  function clearErrorBanner() {
    els.errorBanner.classList.add("hidden");
    els.errorBannerText.textContent = "";
  }

  // -------------------------------------------------------------------------
  // Health pills
  // -------------------------------------------------------------------------

  function setHealthPill(pill, textEl, tone, text, title) {
    pill.classList.remove("is-ok", "is-bad", "is-warn");
    if (tone) pill.classList.add(tone);
    textEl.textContent = text;
    pill.title = title || "";
  }

  function updateHealthPills(payload) {
    if (!payload || typeof payload !== "object") {
      setHealthPill(els.healthApiPill, els.healthApiText, "is-bad", "offline", "The local API did not respond.");
      setHealthPill(els.healthMongoPill, els.healthMongoText, "", "unknown", "Waiting for the API.");
      setHealthPill(els.healthGeminiPill, els.healthGeminiText, "", "unknown", "Waiting for the API.");
      return;
    }
    const apiOk = payload.status === "ok";
    setHealthPill(
      els.healthApiPill, els.healthApiText, apiOk ? "is-ok" : "is-warn", "online",
      `Version ${payload.version || "unknown"}`
    );
    const mongoOk = payload.mongodb === "connected";
    setHealthPill(
      els.healthMongoPill, els.healthMongoText, mongoOk ? "is-ok" : "is-bad",
      mongoOk ? "connected" : "disconnected",
      mongoOk ? `Database ${payload.database || ""}` : "Start the local MongoDB service to scan or view cached data."
    );
    const geminiReady = Boolean(payload.gemini_api_key_configured);
    setHealthPill(
      els.healthGeminiPill, els.healthGeminiText, geminiReady ? "is-ok" : "is-warn",
      geminiReady ? "key ready" : "rule fallback",
      geminiReady ? "GEMINI_API_KEY is configured." : "No GEMINI_API_KEY set. Enrichment uses the deterministic rule-based fallback."
    );
  }

  async function refreshHealth() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch("/api/health", {
        headers: { Accept: "application/json" },
        cache: "no-store",
        signal: controller.signal
      });
      let payload = null;
      try {
        payload = await response.json();
      } catch (error) {
        payload = null;
      }
      if (!payload || typeof payload !== "object" || typeof payload.status !== "string") {
        updateHealthPills(null);
        return;
      }
      updateHealthPills(payload);
    } catch (error) {
      updateHealthPills(null);
    } finally {
      clearTimeout(timer);
    }
  }

  // -------------------------------------------------------------------------
  // Domain history sidebar
  // -------------------------------------------------------------------------

  function renderDomainList() {
    const list = els.domainList;
    list.replaceChildren();
    if (!state.domains.length) {
      const query = state.domainSearch.trim();
      list.appendChild(el(
        "p",
        "sidebar-empty",
        query ? `No cached domains match "${query}".` : "No domains scanned yet. Your local scan history will appear here."
      ));
      return;
    }
    for (const item of state.domains) {
      const domain = String(item.domain || "");
      if (!domain) continue;
      const button = el("button", "domain-item");
      button.type = "button";
      button.dataset.domain = domain;
      const active = domain === state.selectedDomain;
      if (active) {
        button.classList.add("is-active");
        button.setAttribute("aria-current", "true");
      }
      const total = Number(item.total_emails) || 0;
      const verified = Number(item.verified_80_plus_count) || 0;
      button.setAttribute(
        "aria-label",
        `${domain}, ${total} ${plural(total, "email", "emails")}, ${verified} verified at 80 percent or higher`
      );

      const avatar = el("span", "domain-avatar", domain.replace(/^www\./, "").charAt(0).toUpperCase() || "?");
      avatar.setAttribute("aria-hidden", "true");
      const main = el("span", "domain-item-main");
      main.appendChild(el("span", "domain-item-name", domain));
      main.appendChild(el(
        "span",
        "domain-item-sub",
        `${total} ${plural(total, "email", "emails")}, ${verified} at 80%+`
      ));
      const side = el("span", "domain-item-side");
      const time = el("span", "domain-item-sub", formatRelativeTime(item.last_scanned_at));
      time.title = item.last_scanned_at ? new Date(item.last_scanned_at).toLocaleString() : "";
      side.appendChild(time);

      button.append(avatar, main, side);
      list.appendChild(button);
    }
  }

  function updateDomainCount(total) {
    els.domainCount.textContent = formatNumber(total);
    els.domainCount.setAttribute(
      "aria-label",
      state.domainSearch.trim()
        ? `${formatNumber(total)} matching cached domains`
        : `${formatNumber(total)} cached domains`
    );
  }

  async function loadDomains() {
    const params = new URLSearchParams();
    if (state.domainSearch.trim()) params.set("search", state.domainSearch.trim());
    params.set("limit", "200");
    try {
      const payload = await apiJson(`/api/domains?${params.toString()}`);
      state.domains = Array.isArray(payload.domains) ? payload.domains : [];
      updateDomainCount(payload.total !== undefined ? payload.total : state.domains.length);
      renderDomainList();
      return true;
    } catch (error) {
      state.domains = [];
      updateDomainCount(0);
      els.domainList.replaceChildren(el("p", "sidebar-empty", "Could not load cached domains. Check the API and MongoDB status above."));
      showErrorBanner(error.message);
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // Tabs and table rendering
  // -------------------------------------------------------------------------

  function syncTabUI() {
    for (const button of els.tabButtons) {
      const active = button.dataset.tab === state.activeTab;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.tabIndex = active ? 0 : -1;
      if (active) els.emailTablePanel.setAttribute("aria-labelledby", button.id);
    }
  }

  function hideTableStatus() {
    els.tableStatus.classList.add("hidden");
    els.tableStatus.classList.remove("is-summary");
    els.tableStatus.replaceChildren();
  }

  function showTableMessage(title, message) {
    if (els.tableWrap) els.tableWrap.classList.add("hidden");
    els.tableStatus.classList.remove("hidden", "is-summary");
    els.tableStatus.replaceChildren();
    const strong = el("strong", "", title);
    els.tableStatus.append(strong, el("span", "", message));
  }

  function showTableSummary(message) {
    if (els.tableWrap) els.tableWrap.classList.remove("hidden");
    els.tableStatus.classList.remove("hidden");
    els.tableStatus.classList.add("is-summary");
    els.tableStatus.replaceChildren(el("span", "", message));
  }

  function showTableLoading() {
    showTableMessage("Loading emails", "Applying the current tab and filters.");
  }

  function syncExportLinks(domain) {
    const encoded = encodeURIComponent(domain);
    const links = [
      [els.exportAllBtn, `/api/export/${encoded}/all`, `${domain}_all_emails.csv`],
      [els.exportVerifiedBtn, `/api/export/${encoded}/verified80`, `${domain}_verified_80plus.csv`],
      [els.exportJobsBtn, `/api/export/${encoded}/jobs-hr`, `${domain}_jobs_hr_emails.csv`]
    ];
    for (const [link, href, filename] of links) {
      link.href = href;
      link.setAttribute("download", filename);
      link.classList.remove("is-disabled");
      link.removeAttribute("aria-disabled");
      link.tabIndex = 0;
    }
  }

  function disableExportLinks() {
    for (const link of [els.exportAllBtn, els.exportVerifiedBtn, els.exportJobsBtn]) {
      link.href = "#";
      link.classList.add("is-disabled");
      link.setAttribute("aria-disabled", "true");
      link.tabIndex = -1;
    }
  }

  function buildCopyButton(email) {
    const button = el("button", "copy-btn");
    button.type = "button";
    button.dataset.copyEmail = email;
    button.title = "Copy email address";
    button.setAttribute("aria-label", `Copy ${email}`);
    button.appendChild(svgIcon([
      "M9 9h10v10H9z",
      "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"
    ], 14));
    return button;
  }

  function buildEmailRow(record) {
    const tr = document.createElement("tr");
    const email = String(record.email || "");

    const emailTd = document.createElement("td");
    const emailCell = el("div", "email-cell");
    emailCell.appendChild(el("span", "email-address", email || "Unknown address"));
    if (email) emailCell.appendChild(buildCopyButton(email));
    emailTd.appendChild(emailCell);
    tr.appendChild(emailTd);

    const personTd = document.createElement("td");
    const name = fullNameFromRecord(record);
    const nameEl = el("div", name ? "person-name" : "person-name person-unknown", name || "No name extracted");
    personTd.appendChild(nameEl);
    const meta = el("div", "person-meta");
    const jobTitle = String(record.job_title || "").trim();
    if (jobTitle) meta.appendChild(el("span", "person-role", jobTitle));
    if (record.is_decision_maker) {
      const badgeText = String(record.decision_maker_badge || "Decision Maker").trim() || "Decision Maker";
      const badge = el("span", `badge ${decisionBadgeClass(badgeText)}`, badgeText);
      badge.title = "Decision maker";
      meta.appendChild(badge);
    }
    if (meta.childNodes.length) personTd.appendChild(meta);
    tr.appendChild(personTd);

    const categoryTd = document.createElement("td");
    const isJobs = Boolean(record.is_jobs_hr);
    const category = el("span", `badge ${isJobs ? "badge-jobs" : "badge-general"}`, isJobs ? "Jobs / HR" : "General");
    const department = String(record.department || "").trim();
    category.title = department ? `Department: ${department}` : (isJobs ? "Jobs / HR category" : "General category");
    categoryTd.appendChild(category);
    tr.appendChild(categoryTd);

    const sourceTd = document.createElement("td");
    const source = sourceMeta(record.source, record.source_url);
    const sourceBadge = el("span", `badge badge-source${source.tone}`, source.label);
    if (source.title) sourceBadge.title = source.title;
    sourceTd.appendChild(sourceBadge);
    tr.appendChild(sourceTd);

    const statusTd = document.createElement("td");
    const view = verificationView(record);
    const statusBadge = el("span", `badge badge-status ${view.variant}`, view.label);
    if (view.verification.smtp_message) {
      statusBadge.title = `SMTP ${view.verification.smtp_status || ""}: ${view.verification.smtp_message}`.trim();
    } else if (view.verification.smtp_status) {
      statusBadge.title = `SMTP status: ${view.verification.smtp_status}`;
    }
    statusTd.appendChild(statusBadge);
    tr.appendChild(statusTd);

    const scoreTd = document.createElement("td");
    scoreTd.className = "score-cell";
    const scoreWrap = el("div", scoreClass(view.score));
    const scoreRow = el("div", "score-row");
    scoreRow.appendChild(el("span", "score-value", `${view.score}%`));
    scoreWrap.appendChild(scoreRow);
    const track = el("div", "score-track");
    track.setAttribute("role", "progressbar");
    track.setAttribute("aria-label", "Authenticity score");
    track.setAttribute("aria-valuemin", "0");
    track.setAttribute("aria-valuemax", "100");
    track.setAttribute("aria-valuenow", String(view.score));
    const fill = el("span", "score-fill");
    fill.style.width = `${view.score}%`;
    track.appendChild(fill);
    scoreWrap.appendChild(track);
    scoreTd.appendChild(scoreWrap);
    tr.appendChild(scoreTd);
    return tr;
  }

  function renderEmails(emails) {
    const tbody = els.emailTableBody;
    tbody.replaceChildren();
    const list = Array.isArray(emails) ? emails : [];
    const hasFilters = state.activeTab !== "all" || state.minScore > 0 || Boolean(state.emailSearch.trim());
    if (!list.length) {
      if (hasFilters) {
        showTableMessage(
          "No emails match these filters",
          "Try another tab, lower the minimum authenticity score, or clear the email search filter."
        );
        return;
      }
      let title = "No emails were found for this domain.";
      let message = "This scan saved no verified records. Try Fresh Re-Scan to run the pipeline again.";
      if (state.activeTab === "jobs_hr") {
        title = "No Jobs & HR emails found.";
        message = "No job, careers, or HR addresses were kept in this scan.";
      } else if (state.activeTab === "decision_makers") {
        title = "No decision makers found.";
        message = "No executive, founder, or department-head contacts were kept in this scan.";
      }
      showTableMessage(title, message);
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const record of list) {
      fragment.appendChild(buildEmailRow(record));
    }
    tbody.appendChild(fragment);
    if (hasFilters) {
      showTableSummary(`Showing ${list.length} ${tabLabel(state.activeTab)} for the current filters.`);
    } else {
      if (els.tableWrap) els.tableWrap.classList.remove("hidden");
      hideTableStatus();
    }
  }

  function renderEmptyHeader(domain, badgeText, companyText) {
    els.emptyState.classList.add("hidden");
    els.resultSection.classList.remove("hidden");
    els.resultDomain.textContent = domain || "—";
    els.cacheBadge.textContent = badgeText;
    els.cacheBadge.removeAttribute("title");
    els.resultCompany.textContent = companyText || "";
    els.metaPattern.textContent = "—";
    els.metaCatchAll.textContent = "—";
    for (const stat of [els.statTotal, els.statVerified, els.statJobs, els.statDecision]) {
      stat.textContent = "—";
    }
    for (const count of [els.tabCountAll, els.tabCountJobs, els.tabCountDecision]) {
      count.textContent = "0";
    }
    disableExportLinks();
  }

  function showEmptyState() {
    state.selectedDomain = null;
    state.domainDetail = null;
    state.detailRequestSeq += 1;
    els.emptyState.classList.remove("hidden");
    els.resultSection.classList.add("hidden");
    renderDomainList();
    syncControls();
  }

  function prepareResultLoading(domain) {
    renderEmptyHeader(domain, "Loading...", "Reading local Smart Cache...");
    showTableLoading();
    syncControls();
  }

  function showScanningPlaceholder(domain) {
    renderEmptyHeader(domain, "Scan in progress", "The pipeline is running. Live results will appear when the job finishes.");
    showTableMessage(
      "Scanning domain...",
      "Crawling, OSINT, enrichment, permutation, and verification are running. Watch the live job panel above for progress."
    );
    syncControls();
  }

  function renderResultUnavailable(domain, message) {
    renderEmptyHeader(domain, "Not cached", message || "No cached result is available for this domain.");
    showTableMessage(
      "No saved emails for this domain",
      "Run Scan Domain or Fresh Re-Scan to build the Smart Cache entry for this domain."
    );
    syncControls();
  }

  function renderDomainDetail(detail) {
    const domainRecord = detail && detail.domain ? detail.domain : {};
    const emails = detail && Array.isArray(detail.emails) ? detail.emails : [];
    const domain = String(domainRecord.domain || state.selectedDomain || "");
    state.domainDetail = detail;

    els.emptyState.classList.add("hidden");
    els.resultSection.classList.remove("hidden");
    els.resultDomain.textContent = domain;
    const cachedDate = formatDateOnly(domainRecord.last_scanned_at);
    els.cacheBadge.textContent = `Cached on ${cachedDate}`;
    els.cacheBadge.title = domainRecord.last_scanned_at
      ? `Last scanned ${new Date(domainRecord.last_scanned_at).toLocaleString()}`
      : "";
    els.resultCompany.textContent = domainRecord.company_name
      ? String(domainRecord.company_name)
      : "Company name not inferred";
    els.metaPattern.textContent = patternLabel(domainRecord.detected_pattern);
    els.metaCatchAll.textContent = domainRecord.is_catch_all ? "Detected" : "Not detected";

    els.statTotal.textContent = formatNumber(domainRecord.total_emails);
    els.statVerified.textContent = formatNumber(domainRecord.verified_80_plus_count);
    els.statJobs.textContent = formatNumber(domainRecord.jobs_hr_count);
    els.statDecision.textContent = formatNumber(domainRecord.decision_makers_count);

    els.tabCountAll.textContent = formatNumber(domainRecord.total_emails);
    els.tabCountJobs.textContent = formatNumber(domainRecord.jobs_hr_count);
    els.tabCountDecision.textContent = formatNumber(domainRecord.decision_makers_count);

    syncExportLinks(domain);
    syncTabUI();
    renderEmails(emails);
    syncControls();
  }

  async function loadDomainDetail({ keepHeader = false } = {}) {
    const domain = state.selectedDomain;
    if (!domain) return;
    const requestSeq = ++state.detailRequestSeq;
    if (keepHeader) showTableLoading();
    else prepareResultLoading(domain);

    const params = new URLSearchParams();
    params.set("tab", state.activeTab);
    if (state.minScore > 0) params.set("min_score", String(state.minScore));
    if (state.emailSearch.trim()) params.set("search", state.emailSearch.trim());

    try {
      const detail = await apiJson(`/api/domains/${encodeURIComponent(domain)}?${params.toString()}`);
      if (requestSeq !== state.detailRequestSeq || domain !== state.selectedDomain) return;
      renderDomainDetail(detail);
    } catch (error) {
      if (requestSeq !== state.detailRequestSeq || domain !== state.selectedDomain) return;
      showErrorBanner(error.message);
      if (error.status === 404) {
        renderResultUnavailable(domain, error.message);
        await loadDomains();
      } else {
        showTableMessage("Could not load emails", error.message);
      }
    }
  }

  async function selectDomain(domain) {
    if (!domain) return;
    clearErrorBanner();
    state.selectedDomain = domain;
    state.domainDetail = null;
    renderDomainList();
    if (!state.activeJobId) els.jobPanel.classList.add("hidden");
    await loadDomainDetail({ keepHeader: false });
  }

  // -------------------------------------------------------------------------
  // Control state and job polling
  // -------------------------------------------------------------------------

  function syncControls() {
    const jobActive = Boolean(state.activeJobId);
    const busy = jobActive || state.submitting;
    els.singleScanBtn.disabled = busy;
    els.openBulkBtn.disabled = busy;
    els.emptyBulkBtn.disabled = busy;
    els.freshRescanBtn.disabled = busy || !state.selectedDomain || state.deletingDomain;
    els.deleteDomainBtn.disabled = busy || !state.selectedDomain || state.deletingDomain;
    els.bulkSubmitBtn.disabled = busy;
    if (els.quickScanToggle) els.quickScanToggle.disabled = busy;
    if (els.geminiTestBtn) els.geminiTestBtn.disabled = state.geminiTesting;

    if (jobActive) els.singleScanBtnLabel.textContent = "Scan in Progress";
    else if (state.submitting) els.singleScanBtnLabel.textContent = "Starting...";
    else els.singleScanBtnLabel.textContent = "Scan Domain";
    els.bulkSubmitLabel.textContent = state.submitting ? "Starting..." : "Queue Bulk Scan";

    const lockedForSubmit = Boolean(state.submitting);
    for (const node of [
      els.bulkCloseBtn, els.bulkCancelBtn, els.bulkDomainsText, els.bulkFilePickBtn,
      els.bulkFileClearBtn, els.bulkForceRescan, els.bulkQuickScan
    ]) {
      if (node) node.disabled = lockedForSubmit;
    }
  }

  function setSubmitting(value) {
    state.submitting = Boolean(value);
    syncControls();
  }

  function hideJobPanel() {
    els.jobPanel.classList.add("hidden");
    state.logJobId = null;
    state.logCount = 0;
  }

  function cancelPolling() {
    state.pollToken += 1;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function logLineTone(line) {
    const text = String(line || "");
    if (text.includes("[ERROR]")) return " is-error";
    if (text.includes("[WARN]")) return " is-warn";
    if (/(Scan started|Job started|Crawling website|Running OSINT|Running quick OSINT|Running Gemini|Generating smart|Verifying \d|Saving enriched|Quick scan mode|Following \d+ HR)/.test(text)) {
      return " is-start";
    }
    if (/(Smart Cache hit|Completed with|Scan saved|Crawl complete|OSINT complete|OSINT finished|Verification complete|Permutation generated|Job finished with status completed)/.test(text)) {
      return " is-success";
    }
    return "";
  }

  function renderJobLogs(jobId, logs) {
    const consoleEl = els.jobLog;
    if (state.logJobId !== jobId || state.logCount > logs.length) {
      consoleEl.replaceChildren();
      state.logJobId = jobId;
      state.logCount = 0;
    }
    if (!logs.length) {
      if (!consoleEl.querySelector(".log-empty")) {
        consoleEl.replaceChildren(el("div", "log-empty", "Waiting for worker logs..."));
      }
      return;
    }
    if (state.logCount === logs.length) return;
    if (state.logCount === 0) consoleEl.replaceChildren();
    const placeholder = consoleEl.querySelector(".log-empty");
    if (placeholder) placeholder.remove();
    const fragment = document.createDocumentFragment();
    for (let index = state.logCount; index < logs.length; index += 1) {
      const text = String(logs[index]);
      fragment.appendChild(el("div", `log-line${logLineTone(text)}`, text));
    }
    consoleEl.appendChild(fragment);
    state.logCount = logs.length;
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function renderJob(job) {
    const total = Math.max(0, Number(job.total_domains) || 0);
    const completed = Math.min(total, Math.max(0, Number(job.completed_domains) || 0));
    const status = String(job.status || "queued").toLowerCase();
    const jobId = String(job.job_id || state.activeJobId || "");
    const rawProgress = Number(job.progress);
    let percent;
    if (Number.isFinite(rawProgress) && rawProgress >= 0) {
      percent = Math.max(0, Math.min(100, Math.round(rawProgress)));
    } else {
      percent = total > 0 ? Math.round((completed / total) * 100) : 0;
    }
    if (status === "running" && percent > 99) percent = 99;
    if (status === "completed") percent = 100;
    els.jobProgressFill.style.transform = `scaleX(${(percent / 100).toFixed(4)})`;
    els.jobProgressTrack.setAttribute("aria-valuenow", String(percent));
    els.jobProgressText.textContent = `${completed} / ${total} ${plural(total, "domain", "domains")} · ${percent}%`;

    let currentText = "Finishing up";
    if (job.current_domain) currentText = String(job.current_domain);
    else if (status === "queued") currentText = "Waiting in queue";
    else if (status === "completed") currentText = "All domains processed";
    else if (status === "failed") currentText = "Job ended with errors";
    else if (status === "cancelled") currentText = "Job cancelled";
    els.jobCurrentDomain.textContent = currentText;

    els.jobStatusBadge.className = `status-badge is-${status}`;
    const statusLabels = {
      queued: "Queued",
      running: "Running",
      completed: "Completed",
      failed: "Failed",
      cancelled: "Cancelled"
    };
    els.jobStatusBadge.textContent = statusLabels[status] || status;

    const mode = job.mode || state.activeJobMode || "single";
    const quickFlag = Boolean(job.quick);
    const cancelPending = status === "running" && Boolean(job.cancel_requested);
    els.jobKicker.textContent = `${mode === "bulk" ? "Bulk queue" : "Single scan"}${quickFlag ? " · Quick scan" : ""}`;
    if (mode === "bulk") {
      if (status === "running") els.jobTitle.textContent = `Bulk scan running: ${completed} of ${total} complete`;
      else if (status === "completed") els.jobTitle.textContent = `Bulk scan complete: ${completed} of ${total} domains`;
      else if (status === "failed") els.jobTitle.textContent = "Bulk scan failed";
      else if (status === "queued") els.jobTitle.textContent = `Bulk scan queued: ${total} ${plural(total, "domain", "domains")}`;
      else els.jobTitle.textContent = "Bulk scan stopped";
      els.jobSub.textContent = `Job ${jobId.slice(0, 8)} processes domains one at a time. Each finished domain is saved to Smart Cache.`;
    } else {
      const domain = Array.isArray(job.domains) && job.domains.length
        ? String(job.domains[0])
        : String(state.activeJobDomain || "");
      if (status === "completed") els.jobTitle.textContent = `${domain} scan complete`;
      else if (status === "failed") els.jobTitle.textContent = `${domain} scan failed`;
      else if (status === "queued") els.jobTitle.textContent = `Queued: ${domain}`;
      else if (status === "running") els.jobTitle.textContent = `Scanning ${domain}`;
      else els.jobTitle.textContent = `${domain} scan stopped`;
      els.jobSub.textContent = `Job ${jobId.slice(0, 8)}. Crawling, OSINT, AI enrichment, permutation, and SMTP verification run in order.`;
    }

    // Pipeline stage legend and detail line
    const stageKey = String(job.stage || "").toLowerCase();
    const stageIndexRaw = Number(job.stage_index);
    const stageIndex = Number.isFinite(stageIndexRaw) && stageIndexRaw > 0
      ? Math.round(stageIndexRaw)
      : (PIPELINE_STAGES.indexOf(stageKey) >= 0 ? PIPELINE_STAGES.indexOf(stageKey) + 1 : 0);
    for (const step of els.pipelineSteps || []) {
      const stepStage = step.dataset.stage || "";
      const index = PIPELINE_STAGES.indexOf(stepStage) + 1;
      step.classList.remove("is-active", "is-done");
      if (status === "completed") {
        step.classList.add("is-done");
      } else if ((status === "running" || status === "failed" || status === "cancelled") && stageIndex > 0) {
        if (index < stageIndex) step.classList.add("is-done");
        else if (index === stageIndex) step.classList.add("is-active");
      }
    }
    const detailParts = [];
    if (cancelPending) {
      detailParts.push("Cancellation requested — stopping after the current step");
    }
    if ((status === "running" || cancelPending) && stageKey && STAGE_LABELS[stageKey]) {
      const stageFraction = Math.max(0, Math.min(1, Number(job.stage_progress) || 0));
      const stageIndexLabel = stageIndex || (PIPELINE_STAGES.indexOf(stageKey) + 1);
      detailParts.push(`Stage ${stageIndexLabel}/6: ${STAGE_LABELS[stageKey]} (${Math.round(stageFraction * 100)}%)`);
    } else if (status === "running") {
      detailParts.push("Starting pipeline stages...");
    } else if (status === "queued") {
      detailParts.push("Waiting for the background worker...");
    } else if (status === "completed") {
      detailParts.push("All 6 pipeline stages finished.");
    } else if (status === "failed") {
      detailParts.push("Scan ended with errors; see the log below.");
    } else if (status === "cancelled") {
      detailParts.push("Scan cancelled before finishing.");
    }
    if (quickFlag) detailParts.push("Quick scan mode (fewer pages/PDFs, GitHub-only OSINT)");
    els.jobStageDetail.textContent = detailParts.join(" · ");
    els.jobStageDetail.classList.toggle("is-active", status === "running" || status === "queued");

    const failedDomains = Array.isArray(job.failed_domains)
      ? job.failed_domains.map((item) => String(item || "").trim()).filter(Boolean)
      : [];
    if (failedDomains.length) {
      els.jobFailedInfo.textContent = `Failed (${failedDomains.length}): ${failedDomains.join(", ")}`;
      els.jobFailedInfo.classList.remove("hidden");
      els.jobFailedInfo.title = `Failed domains: ${failedDomains.join(", ")}`;
    } else {
      els.jobFailedInfo.textContent = "";
      els.jobFailedInfo.classList.add("hidden");
      els.jobFailedInfo.removeAttribute("title");
    }

    const isActiveJob = ACTIVE_JOB_STATUSES.has(status) && jobId === String(state.activeJobId || "");
    els.cancelJobBtn.hidden = !isActiveJob;
    els.cancelJobBtn.disabled = !isActiveJob || state.cancelling || cancelPending;
    els.cancelJobBtn.textContent = state.cancelling || cancelPending ? "Cancelling..." : "Cancel Scan";
    els.cancelJobBtn.classList.toggle("is-cancelling", state.cancelling || cancelPending);

    const canRetry = TERMINAL_JOB_STATUSES.has(status) && failedDomains.length > 0 && !state.activeJobId;
    els.retryFailedBtn.hidden = !canRetry;
    els.retryFailedBtn.disabled = !canRetry || state.retrying;
    els.retryFailedBtn.textContent = state.retrying ? "Queueing..." : `Retry Failed (${failedDomains.length})`;

    if (jobId) markSelectedHistoryJob(jobId);

    const logs = Array.isArray(job.logs) ? job.logs : [];
    renderJobLogs(jobId, logs);
  }

  function startJobPolling(jobId, { mode = "single", domain = null, total = 0, job = null } = {}) {
    cancelPolling();
    const cleanId = String(jobId);
    state.pollFailures = 0;
    state.activeJobId = cleanId;
    state.activeJobMode = mode;
    state.activeJobDomain = domain;
    state.activeJob = job || null;
    state.displayedJobId = cleanId;
    state.cancelling = false;
    state.retrying = false;
    state.logJobId = null;
    state.logCount = 0;
    persistActiveJobRef(cleanId, mode, domain, total || (job ? Number(job.total_domains) || 0 : 0));

    els.jobPanel.classList.remove("hidden");
    if (job) {
      renderJob(job);
    } else {
      els.jobKicker.textContent = mode === "bulk" ? "Bulk queue" : "Single scan";
      if (mode === "bulk") {
        els.jobTitle.textContent = `Bulk scan queued: ${total} ${plural(total, "domain", "domains")}`;
        els.jobSub.textContent = `Job ${cleanId.slice(0, 8)} is starting in the background worker.`;
        els.jobProgressText.textContent = `0 / ${total} ${plural(total, "domain", "domains")} · 0%`;
      } else {
        els.jobTitle.textContent = domain ? `Queued: ${domain}` : "Preparing scan...";
        els.jobSub.textContent = `Job ${cleanId.slice(0, 8)} is starting in the background worker.`;
        els.jobProgressText.textContent = "0 / 1 domain · 0%";
      }
      els.jobStatusBadge.className = "status-badge is-queued";
      els.jobStatusBadge.textContent = "Queued";
      els.jobProgressFill.style.transform = "scaleX(0)";
      els.jobProgressTrack.setAttribute("aria-valuenow", "0");
      els.jobCurrentDomain.textContent = "Waiting in queue";
      els.jobStageDetail.textContent = "Waiting for the background worker...";
      els.jobStageDetail.classList.add("is-active");
      els.jobFailedInfo.textContent = "";
      els.jobFailedInfo.classList.add("hidden");
      els.cancelJobBtn.hidden = false;
      els.cancelJobBtn.disabled = false;
      els.cancelJobBtn.textContent = "Cancel Scan";
      els.retryFailedBtn.hidden = true;
      for (const step of els.pipelineSteps || []) step.classList.remove("is-active", "is-done");
      els.jobLog.replaceChildren(el("div", "log-empty", "Waiting for worker logs..."));
    }
    syncControls();
    markSelectedHistoryJob(cleanId);
    loadRecentJobs();

    const token = ++state.pollToken;
    pollJob(token, cleanId);
  }

  async function pollJob(token, jobId) {
    if (token !== state.pollToken) return;
    let retryDelay = POLL_INTERVAL_MS;
    try {
      const job = await apiJson(`/api/jobs/${encodeURIComponent(jobId)}`, { timeoutMs: 12000 });
      if (token !== state.pollToken) return;
      state.pollFailures = 0;
      state.activeJob = job;
      renderJob(job);
      if (TERMINAL_JOB_STATUSES.has(String(job.status || "").toLowerCase())) {
        await handleJobFinished(job);
        return;
      }
    } catch (error) {
      if (token !== state.pollToken) return;
      state.pollFailures += 1;
      if (state.pollFailures >= 6) {
        cancelPolling();
        const jobShort = String(jobId).slice(0, 8);
        state.activeJobId = null;
        state.activeJobMode = null;
        state.activeJobDomain = null;
        state.cancelling = false;
        state.retrying = false;
        state.pollFailures = 0;
        clearPersistedActiveJob();
        syncControls();
        const message = `Lost contact with the server while tracking job ${jobShort}: ${error.message}`;
        showErrorBanner(message);
        showToast(message, "error", 5600);
        els.cancelJobBtn.hidden = true;
        els.cancelJobBtn.disabled = true;
        els.retryFailedBtn.hidden = true;
        loadRecentJobs();
        return;
      }
      retryDelay = 1600;
    }
    if (token !== state.pollToken) return;
    state.pollTimer = setTimeout(() => {
      pollJob(token, jobId);
    }, retryDelay);
  }

  async function handleJobFinished(job) {
    const jobId = String(job.job_id || state.activeJobId || "");
    const mode = job.mode || state.activeJobMode || "single";
    const status = String(job.status || "").toLowerCase();
    try {
      if (status === "completed") {
        if (mode === "bulk") {
          state.bulkJobId = jobId;
          state.bulkJobDomains = Array.isArray(job.domains) ? job.domains.slice() : [];
          state.bulkJobStatus = status;
          renderBulkExportBar();
          showToast(`Bulk job complete: ${job.completed_domains} of ${job.total_domains} domains processed.`, "success", 5200);
          state.domainSearch = "";
          els.domainSearch.value = "";
          await loadDomains();
          const cached = new Set(state.domains.map((item) => item.domain));
          const target = (Array.isArray(job.domains) ? job.domains : []).find((domain) => cached.has(domain));
          if (target) {
            await selectDomain(target);
          } else {
            showEmptyState();
            showErrorBanner("The bulk job finished, but no completed domain could be loaded from the Smart Cache.");
          }
        } else {
          const target = (Array.isArray(job.domains) && job.domains[0]) || state.selectedDomain;
          showToast(`${target} scan finished. Results are saved in Smart Cache.`, "success");
          state.domainSearch = "";
          els.domainSearch.value = "";
          await loadDomains();
          if (target) {
            state.selectedDomain = target;
            state.domainDetail = null;
            renderDomainList();
            await loadDomainDetail({ keepHeader: false });
          }
        }
      } else if (status === "failed") {
        const target = mode === "bulk"
          ? "the bulk scan"
          : String((Array.isArray(job.domains) && job.domains[0]) || state.selectedDomain || "domain");
        const message = `Scan job failed for ${target}. Check the live job log for the failed stage.`;
        showErrorBanner(message);
        showToast(message, "error", 5600);
        if (mode === "bulk") {
          state.bulkJobId = null;
          state.bulkJobDomains = [];
          state.bulkJobStatus = null;
          renderBulkExportBar();
        } else {
          state.domainSearch = "";
          els.domainSearch.value = "";
          await loadDomains();
          const targetDomain = (Array.isArray(job.domains) && job.domains[0]) || state.selectedDomain;
          if (targetDomain && state.selectedDomain === targetDomain) {
            await loadDomainDetail({ keepHeader: false });
          }
        }
      } else if (status === "cancelled") {
        const message = "The scan job was cancelled before it finished.";
        showToast(message, "info");
        if (mode === "bulk") {
          state.bulkJobId = null;
          state.bulkJobDomains = [];
          state.bulkJobStatus = null;
          renderBulkExportBar();
        }
        await loadDomains();
        if (
          state.selectedDomain
          && state.domains.some((item) => item.domain === state.selectedDomain)
        ) {
          await loadDomainDetail({ keepHeader: true });
        }
      }
    } catch (error) {
      showErrorBanner(error && error.message ? error.message : "Could not finish refreshing the scan result.");
    } finally {
      if (state.activeJobId === jobId) {
        state.activeJobId = null;
        state.activeJobMode = null;
        state.activeJobDomain = null;
        state.pollFailures = 0;
        state.cancelling = false;
        state.retrying = false;
        clearPersistedActiveJob();
        renderJob(job);
        syncControls();
      }
      loadRecentJobs();
    }
  }

  // -------------------------------------------------------------------------
  // Job history, resume, cancel, retry-failed, Gemini test, delete domain
  // -------------------------------------------------------------------------

  function jobDomainSummary(job) {
    const domains = Array.isArray(job.domains)
      ? job.domains.map((item) => String(item || "").trim()).filter(Boolean)
      : [];
    const first = domains[0] || "Unknown domain";
    if (domains.length <= 1) return first;
    return `${first} + ${domains.length - 1} more`;
  }

  function markSelectedHistoryJob(jobId) {
    if (!els.jobHistoryList) return;
    const targetId = String(jobId || "");
    for (const node of els.jobHistoryList.querySelectorAll(".job-history-item")) {
      node.classList.toggle("is-selected", node.dataset.jobId === targetId);
    }
  }

  function renderRecentJobs() {
    const list = els.jobHistoryList;
    if (!list) return;
    list.replaceChildren();
    const jobs = Array.isArray(state.jobs) ? state.jobs : [];
    if (!jobs.length) {
      list.appendChild(el("p", "job-history-empty", "No scan jobs yet. Start a single or bulk scan to see it here."));
      els.jobHistoryPanel.classList.remove("hidden");
      return;
    }
    for (const job of jobs) {
      const jobId = String(job.job_id || "");
      if (!jobId) continue;
      const status = String(job.status || "queued").toLowerCase();
      const mode = String(job.mode || "single").toLowerCase();
      const total = Math.max(0, Number(job.total_domains) || 0);
      const completed = Math.min(total, Math.max(0, Number(job.completed_domains) || 0));
      const failedCount = Array.isArray(job.failed_domains) ? job.failed_domains.length : 0;
      const percent = Math.max(0, Math.min(100, Math.round(Number(job.progress) || 0)));

      const item = el("button", `job-history-item is-${status}`);
      item.type = "button";
      item.dataset.jobId = jobId;
      if (state.displayedJobId === jobId || state.activeJobId === jobId) {
        item.classList.add("is-selected");
      }
      item.setAttribute(
        "aria-label",
        `${mode} job ${jobId.slice(0, 8)}, ${status}, ${completed} of ${total} domains completed`
      );
      item.appendChild(el("span", "job-history-dot"));

      const main = el("span", "job-history-main");
      main.appendChild(el(
        "span",
        "job-history-name",
        `${mode === "bulk" ? "Bulk" : "Single"}${job.quick ? " quick" : ""} · ${jobDomainSummary(job)}`
      ));
      const metaParts = [`${completed}/${total} domains`, `${percent}%`];
      if (failedCount) metaParts.push(`${failedCount} failed`);
      if (job.current_domain && ACTIVE_JOB_STATUSES.has(status)) {
        metaParts.push(String(job.current_domain));
      }
      main.appendChild(el("span", "job-history-meta", metaParts.join(" · ")));
      item.appendChild(main);

      const side = el("span", "job-history-side");
      side.appendChild(el("span", "job-history-status", status));
      const stamp = job.created_at || job.started_at || job.finished_at || "";
      side.appendChild(el("span", "job-history-time", formatRelativeTime(stamp)));
      item.appendChild(side);
      list.appendChild(item);
    }
    els.jobHistoryPanel.classList.remove("hidden");
  }

  async function loadRecentJobs() {
    if (!els.jobHistoryList) return;
    try {
      const payload = await apiJson(`/api/jobs?limit=${JOB_HISTORY_LIMIT}`, { timeoutMs: 12000 });
      state.jobs = payload && Array.isArray(payload.jobs) ? payload.jobs : [];
      renderRecentJobs();
    } catch (error) {
      if (!state.jobs.length) {
        els.jobHistoryPanel.classList.remove("hidden");
        els.jobHistoryList.replaceChildren(el("p", "job-history-empty", "Could not load recent jobs."));
      }
    }
  }

  async function openHistoryJob(jobId) {
    const cleanId = String(jobId || "").trim();
    if (!cleanId) return;
    if (cleanId === String(state.activeJobId || "")) {
      clearErrorBanner();
      els.jobPanel.classList.remove("hidden");
      return;
    }
    if (state.activeJobId) {
      showToast("Wait for the active scan job to finish before opening another job.", "info");
      return;
    }
    try {
      const job = await apiJson(`/api/jobs/${encodeURIComponent(cleanId)}`, { timeoutMs: 12000 });
      const status = String(job.status || "queued").toLowerCase();
      state.displayedJobId = String(job.job_id || cleanId);
      els.jobPanel.classList.remove("hidden");
      if (ACTIVE_JOB_STATUSES.has(status)) {
        const domains = Array.isArray(job.domains) ? job.domains.map(String) : [];
        startJobPolling(String(job.job_id || cleanId), {
          mode: job.mode || "single",
          domain: domains[0] || null,
          total: Number(job.total_domains) || 0,
          job
        });
        return;
      }
      state.logJobId = null;
      state.logCount = 0;
      state.cancelling = false;
      state.retrying = false;
      state.activeJob = job;
      renderJob(job);
      syncControls();
    } catch (error) {
      const message = error && error.message ? error.message : "Could not load the scan job.";
      showToast(message, "error");
      if (error && error.status === 404) {
        state.jobs = state.jobs.filter((item) => String(item.job_id) !== cleanId);
        renderRecentJobs();
      }
    }
  }

  async function restoreActiveJob() {
    const saved = readPersistedActiveJob();
    if (!saved || !saved.jobId) return false;
    try {
      const job = await apiJson(`/api/jobs/${encodeURIComponent(saved.jobId)}`, { timeoutMs: 12000 });
      const status = String(job.status || "").toLowerCase();
      if (!ACTIVE_JOB_STATUSES.has(status)) {
        clearPersistedActiveJob();
        return false;
      }
      const domains = Array.isArray(job.domains) ? job.domains.map(String) : [];
      const mode = job.mode || saved.mode || "single";
      startJobPolling(String(job.job_id || saved.jobId), {
        mode,
        domain: domains[0] || saved.domain || null,
        total: Number(job.total_domains) || Number(saved.total) || domains.length,
        job
      });
      showToast(`Resumed tracking job ${String(job.job_id || saved.jobId).slice(0, 8)}.`, "info", 3600);
      return true;
    } catch (error) {
      if (error && error.status === 404) clearPersistedActiveJob();
      return false;
    }
  }

  async function handleCancelJob() {
    const jobId = state.activeJobId || state.displayedJobId;
    if (!jobId || state.cancelling) return;
    const current = state.activeJob;
    if (current && TERMINAL_JOB_STATUSES.has(String(current.status || "").toLowerCase())) {
      showToast("This scan job has already finished.", "info");
      return;
    }
    state.cancelling = true;
    if (els.cancelJobBtn) {
      els.cancelJobBtn.disabled = true;
      els.cancelJobBtn.textContent = "Cancelling...";
      els.cancelJobBtn.classList.add("is-cancelling");
    }
    try {
      await apiJson(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST", timeoutMs: 12000 });
      showToast(`Cancellation requested for job ${String(jobId).slice(0, 8)}.`, "info", 3600);
      if (state.activeJob) renderJob(state.activeJob);
    } catch (error) {
      if (error && error.status === 409) {
        showToast("This scan job has already finished.", "info");
      } else {
        const message = error && error.message ? error.message : "Could not cancel the scan job.";
        showErrorBanner(message);
        showToast(message, "error");
      }
    } finally {
      state.cancelling = false;
      if (state.activeJob) renderJob(state.activeJob);
      syncControls();
    }
  }

  async function handleRetryFailed() {
    const jobId = state.displayedJobId;
    if (!jobId || state.activeJobId || state.retrying) return;
    state.retrying = true;
    if (els.retryFailedBtn) {
      els.retryFailedBtn.disabled = true;
      els.retryFailedBtn.textContent = "Queueing...";
    }
    let started = false;
    try {
      const response = await apiJson(`/api/jobs/${encodeURIComponent(jobId)}/retry-failed`, {
        method: "POST",
        timeoutMs: 20000
      });
      if (!response || !response.job_id) {
        throw new ApiError("The server did not return a retry job id.", 0);
      }
      clearErrorBanner();
      state.retrying = false;
      started = true;
      const total = Number(response.total_domains)
        || (Array.isArray(response.domains) ? response.domains.length : 0);
      state.bulkJobId = null;
      state.bulkJobDomains = [];
      state.bulkJobStatus = null;
      renderBulkExportBar();
      startJobPolling(String(response.job_id), { mode: "bulk", total });
      showToast(`Retrying ${total} failed ${plural(total, "domain", "domains")} in a new bulk job.`, "success", 5200);
    } catch (error) {
      const message = error && error.message ? error.message : "Could not retry failed domains.";
      showErrorBanner(message);
      showToast(message, "error");
    } finally {
      state.retrying = false;
      if (!started && state.activeJob) renderJob(state.activeJob);
      syncControls();
    }
  }

  async function handleGeminiTest() {
    if (state.geminiTesting) return;
    state.geminiTesting = true;
    els.geminiTestBtnLabel.textContent = "Testing...";
    els.geminiTestStatus.classList.remove("hidden", "is-ok", "is-bad");
    els.geminiTestStatus.textContent = "Contacting Gemini...";
    els.geminiTestStatus.title = "Sending a minimal live Gemini request...";
    syncControls();
    try {
      const result = await apiJson("/api/gemini/test", { method: "POST", timeoutMs: 45000 });
      const ok = Boolean(result && result.ok);
      const model = result && result.model ? String(result.model) : "";
      const latency = result && result.latency_ms !== null && result.latency_ms !== undefined
        ? Number(result.latency_ms)
        : null;
      if (ok) {
        const latencyText = Number.isFinite(latency) ? ` (${Math.round(latency)} ms)` : "";
        const text = `Gemini OK: ${model || "configured model"}${latencyText}`;
        els.geminiTestStatus.textContent = text;
        els.geminiTestStatus.title = String((result && result.message) || text);
        els.geminiTestStatus.classList.add("is-ok");
        setHealthPill(
          els.healthGeminiPill,
          els.healthGeminiText,
          "is-ok",
          "live ok",
          `Live Gemini test passed${model ? ` with ${model}` : ""}${latencyText}.`
        );
        showToast(text, "success", 4800);
      } else {
        const detail = String((result && (result.error || result.message)) || "Gemini test failed.");
        els.geminiTestStatus.textContent = `Gemini failed: ${detail}`;
        els.geminiTestStatus.title = detail;
        els.geminiTestStatus.classList.add("is-bad");
        showToast(`Gemini test failed: ${detail}`, "error", 6400);
      }
    } catch (error) {
      const message = error && error.message ? error.message : "Gemini test request failed.";
      els.geminiTestStatus.textContent = `Gemini failed: ${message}`;
      els.geminiTestStatus.title = message;
      els.geminiTestStatus.classList.add("is-bad");
      showToast(`Gemini test failed: ${message}`, "error", 6400);
    } finally {
      state.geminiTesting = false;
      els.geminiTestBtnLabel.textContent = "Test Gemini";
      syncControls();
    }
  }

  async function handleDeleteDomain() {
    const domain = state.selectedDomain;
    if (!domain || state.deletingDomain) return;
    if (state.activeJobId) {
      showToast("Wait for the active scan job to finish before deleting a domain.", "info");
      return;
    }
    const confirmed = window.confirm(
      `Delete cached results for ${domain}?\n\nThis permanently removes the domain summary and all saved email records for this domain from MongoDB.`
    );
    if (!confirmed) return;
    state.deletingDomain = true;
    syncControls();
    try {
      await apiJson(`/api/domains/${encodeURIComponent(domain)}`, { method: "DELETE", timeoutMs: 15000 });
      clearErrorBanner();
      showToast(`Deleted cached results for ${domain}.`, "success", 4200);
      if (state.bulkJobId) {
        state.bulkJobId = null;
        state.bulkJobDomains = [];
        state.bulkJobStatus = null;
        renderBulkExportBar();
      }
      const deletedIndex = state.domains.findIndex((item) => item.domain === domain);
      state.selectedDomain = null;
      state.domainDetail = null;
      state.detailRequestSeq += 1;
      state.activeTab = "all";
      state.minScore = 0;
      state.emailSearch = "";
      els.minScoreFilter.value = "0";
      els.emailSearch.value = "";
      syncTabUI();
      const loaded = await loadDomains();
      if (loaded && state.domains.length) {
        const nextIndex = deletedIndex >= 0
          ? Math.min(deletedIndex, state.domains.length - 1)
          : 0;
        await selectDomain(state.domains[nextIndex].domain);
      } else {
        showEmptyState();
      }
    } catch (error) {
      const message = error && error.message ? error.message : "Could not delete the domain.";
      showErrorBanner(message);
      showToast(message, "error");
    } finally {
      state.deletingDomain = false;
      syncControls();
    }
  }

  // -------------------------------------------------------------------------
  // Tabs and filters
  // -------------------------------------------------------------------------

  function resetEmailFilters({ refresh = true } = {}) {
    state.activeTab = "all";
    state.minScore = 0;
    state.emailSearch = "";
    els.minScoreFilter.value = "0";
    els.emailSearch.value = "";
    syncTabUI();
    if (refresh && state.selectedDomain && state.domainDetail) {
      loadDomainDetail({ keepHeader: true });
    }
  }

  function setActiveTab(tab) {
    if (!TAB_ORDER.includes(tab) || tab === state.activeTab) return;
    state.activeTab = tab;
    syncTabUI();
    if (state.selectedDomain && state.domainDetail) {
      loadDomainDetail({ keepHeader: true });
    }
  }

  function handleTabKeydown(event) {
    if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)) return;
    if (!els.tabButtons.length) return;
    event.preventDefault();
    const currentIndex = els.tabButtons.indexOf(event.currentTarget);
    if (currentIndex < 0) return;
    let nextIndex = currentIndex;
    if (event.key === "ArrowRight") nextIndex = (currentIndex + 1) % els.tabButtons.length;
    else if (event.key === "ArrowLeft") nextIndex = (currentIndex - 1 + els.tabButtons.length) % els.tabButtons.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = els.tabButtons.length - 1;
    const nextButton = els.tabButtons[nextIndex];
    setActiveTab(nextButton.dataset.tab || "all");
    nextButton.focus();
  }

  function handleEmailSearchInput() {
    clearTimeout(state.emailSearchTimer);
    state.emailSearchTimer = setTimeout(() => {
      state.emailSearch = els.emailSearch.value.trim();
      if (state.selectedDomain && state.domainDetail) {
        loadDomainDetail({ keepHeader: true });
      }
    }, 280);
  }

  // -------------------------------------------------------------------------
  // Scan actions
  // -------------------------------------------------------------------------

  async function handleSingleSubmit(event) {
    event.preventDefault();
    if (state.activeJobId || state.submitting) return;
    const raw = els.domainInput.value.trim();
    if (!raw) {
      showErrorBanner("Enter a company domain or URL to scan.");
      els.domainInput.focus();
      return;
    }
    clearErrorBanner();
    setSubmitting(true);
    try {
      const quick = Boolean(els.quickScanToggle && els.quickScanToggle.checked);
      const response = await postJson("/api/scan/single", { domain: raw, force_rescan: false, quick });
      if (response.cached && response.result) {
        state.bulkJobId = null;
        state.bulkJobDomains = [];
        state.bulkJobStatus = null;
        renderBulkExportBar();
        resetEmailFilters({ refresh: false });
        const domain = String(
          response.domain
          || (response.result.domain && response.result.domain.domain)
          || raw
        );
        state.selectedDomain = domain;
        state.domainDetail = response.result;
        if (!state.activeJobId) hideJobPanel();
        els.domainInput.value = domain;
        renderDomainList();
        renderDomainDetail(response.result);
        syncControls();
        showToast(`Loaded ${domain} from Smart Cache.`, "success");
        loadDomains();
        return;
      }
      if (!response.job_id) {
        throw new ApiError("The server did not return cached results or a job id.", 0);
      }
      state.bulkJobId = null;
      state.bulkJobDomains = [];
      state.bulkJobStatus = null;
      renderBulkExportBar();
      resetEmailFilters({ refresh: false });
      state.selectedDomain = String(response.domain || raw);
      state.domainDetail = null;
      renderDomainList();
      showScanningPlaceholder(state.selectedDomain);
      startJobPolling(String(response.job_id), { mode: "single", domain: state.selectedDomain });
    } catch (error) {
      const message = error && error.message ? error.message : "Could not start the scan.";
      showErrorBanner(message);
      showToast(message, "error");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleFreshRescan() {
    if (!state.selectedDomain || state.activeJobId || state.submitting) return;
    const domain = state.selectedDomain;
    clearErrorBanner();
    setSubmitting(true);
    try {
      const quick = Boolean(els.quickScanToggle && els.quickScanToggle.checked);
      const response = await postJson("/api/scan/single", { domain, force_rescan: true, quick });
      if (!response.job_id) {
        throw new ApiError("The server did not queue a fresh scan job.", 0);
      }
      state.bulkJobId = null;
      state.bulkJobDomains = [];
      state.bulkJobStatus = null;
      renderBulkExportBar();
      state.selectedDomain = String(response.domain || domain);
      renderDomainList();
      startJobPolling(String(response.job_id), { mode: "single", domain: state.selectedDomain });
      showToast(`Fresh re-scan queued for ${state.selectedDomain}. Cached data stays visible until it finishes.`, "info", 5200);
    } catch (error) {
      const message = error && error.message ? error.message : "Could not start the fresh re-scan.";
      showErrorBanner(message);
      showToast(message, "error");
    } finally {
      setSubmitting(false);
    }
  }

  async function copyEmail(email, button) {
    const text = String(email || "").trim();
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "");
        helper.style.position = "fixed";
        helper.style.opacity = "0";
        document.body.appendChild(helper);
        helper.select();
        const copied = document.execCommand("copy");
        helper.remove();
        if (!copied) throw new Error("copy command failed");
      }
      if (button) {
        button.classList.add("is-copied");
        button.title = "Copied";
        button.setAttribute("aria-label", `Copied ${text}`);
        setTimeout(() => {
          if (!button.isConnected) return;
          button.classList.remove("is-copied");
          button.title = "Copy email address";
          button.setAttribute("aria-label", `Copy ${text}`);
        }, 1500);
      }
      showToast(`Copied ${text}`, "success", 2400);
    } catch (error) {
      showToast("Could not copy the email address. Select the address and copy it manually.", "error");
    }
  }

  // -------------------------------------------------------------------------
  // Bulk exports, modal, and events
  // -------------------------------------------------------------------------

  function renderBulkExportBar() {
    if (!state.bulkJobId) {
      els.bulkExportBar.classList.add("hidden");
      return;
    }
    const encoded = encodeURIComponent(state.bulkJobId);
    const short = String(state.bulkJobId).slice(0, 8);
    const links = [
      [els.bulkExportAllBtn, "all"],
      [els.bulkExportVerifiedBtn, "verified80"],
      [els.bulkExportJobsBtn, "jobs-hr"]
    ];
    for (const [link, kind] of links) {
      link.href = `/api/export/job/${encoded}/${kind}`;
    }
    const count = state.bulkJobDomains.length;
    els.bulkExportTitle.textContent = `Bulk job ${short} exports`;
    els.bulkExportSub.textContent = `Download records across the ${count} queued ${plural(count, "domain", "domains")} from this job.`;
    els.bulkExportBar.classList.remove("hidden");
  }

  function showBulkError(message) {
    els.bulkError.textContent = String(message || "Something went wrong.");
    els.bulkError.classList.remove("hidden");
  }

  function clearBulkError() {
    els.bulkError.textContent = "";
    els.bulkError.classList.add("hidden");
  }

  function countPastedEntries(text) {
    const seen = new Set();
    for (const rawLine of String(text || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const cells = line
        .split(/[,;\t]+/)
        .map((cell) => cell.trim().replace(/^["']+|["']+$/g, ""))
        .filter(Boolean);
      if (!cells.length) continue;
      if (BULK_HEADER_WORDS.has(cells[0].toLowerCase())) continue;
      const firstWithDot = cells.find((cell) => cell.includes("."));
      let candidate = (firstWithDot || cells[0]).toLowerCase();
      candidate = candidate
        .replace(/^https?:\/\//, "")
        .replace(/^www\./, "")
        .replace(/\/.*$/, "")
        .replace(/\.$/, "");
      if (candidate) seen.add(candidate);
    }
    return seen.size;
  }

  function updateBulkCount() {
    const pasted = countPastedEntries(els.bulkDomainsText.value);
    const parts = [];
    if (pasted > 0) parts.push(`${pasted} pasted ${plural(pasted, "entry", "entries")}`);
    if (state.bulkFile) parts.push(`file ${state.bulkFile.name}`);
    els.bulkCount.textContent = parts.length ? `${parts.join(" + ")} ready` : "0 domains ready";
  }

  function clearBulkFile() {
    state.bulkFile = null;
    els.bulkFileInput.value = "";
    els.bulkFileName.textContent = "Drop a CSV or TXT file here";
    els.bulkFileHint.textContent = "Maximum 2 MB. CSV only, no Excel workbooks.";
    els.bulkFileClearBtn.classList.add("hidden");
    els.bulkDropzone.classList.remove("is-dragover");
    updateBulkCount();
  }

  function setBulkFile(file) {
    if (!file) {
      clearBulkFile();
      return;
    }
    const name = String(file.name || "upload.txt");
    const dot = name.lastIndexOf(".");
    const suffix = dot >= 0 ? name.slice(dot).toLowerCase() : "";
    if (suffix && suffix !== ".txt" && suffix !== ".csv") {
      showBulkError("Only .txt and .csv files are supported. Excel workbooks are not accepted.");
      els.bulkFileInput.value = "";
      return;
    }
    if (file.size === 0) {
      showBulkError(`"${name}" is empty. Choose a file with at least one domain.`);
      els.bulkFileInput.value = "";
      return;
    }
    if (file.size > MAX_BULK_UPLOAD_BYTES) {
      showBulkError(`"${name}" is ${formatBytes(file.size)}. Files must be 2 MB or smaller.`);
      els.bulkFileInput.value = "";
      return;
    }
    clearBulkError();
    state.bulkFile = file;
    els.bulkFileName.textContent = name;
    els.bulkFileHint.textContent = `${formatBytes(file.size)} selected. It is combined with any pasted domains.`;
    els.bulkFileClearBtn.classList.remove("hidden");
    updateBulkCount();
  }

  function resetBulkForm() {
    els.bulkDomainsText.value = "";
    els.bulkForceRescan.checked = false;
    if (els.bulkQuickScan) els.bulkQuickScan.checked = false;
    clearBulkError();
    clearBulkFile();
    updateBulkCount();
  }

  function openBulkModal() {
    if (state.activeJobId || state.submitting) {
      showToast("Wait for the active scan job to finish before starting another.", "info");
      return;
    }
    clearBulkError();
    updateBulkCount();
    if (typeof els.bulkModal.showModal === "function") {
      if (!els.bulkModal.open) els.bulkModal.showModal();
    } else {
      els.bulkModal.setAttribute("open", "");
    }
    window.setTimeout(() => {
      if (els.bulkModal.open) els.bulkDomainsText.focus();
    }, 30);
  }

  function closeBulkModal() {
    if (state.submitting) return;
    if (els.bulkModal.open && typeof els.bulkModal.close === "function") {
      els.bulkModal.close();
    } else {
      els.bulkModal.removeAttribute("open");
    }
  }

  async function handleBulkSubmit(event) {
    event.preventDefault();
    if (state.activeJobId || state.submitting) {
      showBulkError("Wait for the active scan job to finish before starting another.");
      return;
    }
    const pasted = els.bulkDomainsText.value.trim();
    const file = state.bulkFile;
    if (!pasted && !file) {
      showBulkError("Paste at least one domain or choose a .txt or .csv file.");
      els.bulkDomainsText.focus();
      return;
    }
    clearBulkError();
    setSubmitting(true);

    const formData = new FormData();
    if (pasted) formData.append("domains", els.bulkDomainsText.value);
    if (file) formData.append("file", file, file.name || "domains.txt");
    formData.append("force_rescan", els.bulkForceRescan.checked ? "true" : "false");
    formData.append("quick", els.bulkQuickScan && els.bulkQuickScan.checked ? "true" : "false");

    try {
      const response = await apiJson("/api/scan/bulk", {
        method: "POST",
        body: formData,
        timeoutMs: 30000
      });
      if (!response.job_id) {
        throw new ApiError("The server did not return a job id for the bulk scan.", 0);
      }
      setSubmitting(false);
      closeBulkModal();
      resetBulkForm();
      state.bulkJobId = null;
      state.bulkJobDomains = [];
      state.bulkJobStatus = null;
      renderBulkExportBar();
      state.selectedDomain = null;
      state.domainDetail = null;
      state.detailRequestSeq += 1;
      resetEmailFilters({ refresh: false });
      showEmptyState();
      startJobPolling(String(response.job_id), {
        mode: "bulk",
        total: Number(response.total_domains) || 0
      });
      showToast(
        `Queued ${response.total_domains} ${plural(response.total_domains, "domain", "domains")} for bulk scanning.`,
        "success",
        4800
      );
    } catch (error) {
      showBulkError(error && error.message ? error.message : "Could not queue the bulk scan.");
    } finally {
      setSubmitting(false);
    }
  }

  function initEvents() {
    els.singleScanForm.addEventListener("submit", handleSingleSubmit);
    els.freshRescanBtn.addEventListener("click", handleFreshRescan);
    els.openBulkBtn.addEventListener("click", openBulkModal);
    els.emptyBulkBtn.addEventListener("click", openBulkModal);
    els.cancelJobBtn.addEventListener("click", handleCancelJob);
    els.retryFailedBtn.addEventListener("click", handleRetryFailed);
    els.deleteDomainBtn.addEventListener("click", handleDeleteDomain);
    els.geminiTestBtn.addEventListener("click", handleGeminiTest);
    els.jobHistoryRefreshBtn.addEventListener("click", () => { loadRecentJobs(); });
    els.jobHistoryList.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest(".job-history-item") : null;
      if (!target) return;
      openHistoryJob(target.dataset.jobId || "");
    });

    els.errorDismissBtn.addEventListener("click", clearErrorBanner);

    els.domainList.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest(".domain-item") : null;
      if (!target) return;
      const domain = target.dataset.domain || "";
      if (domain) selectDomain(domain);
    });

    els.domainSearch.addEventListener("input", () => {
      clearTimeout(state.domainSearchTimer);
      state.domainSearchTimer = setTimeout(() => {
        state.domainSearch = els.domainSearch.value.trim();
        loadDomains();
      }, 280);
    });

    for (const button of els.tabButtons) {
      button.addEventListener("click", () => setActiveTab(button.dataset.tab || "all"));
      button.addEventListener("keydown", handleTabKeydown);
    }

    els.minScoreFilter.addEventListener("change", () => {
      const score = Number(els.minScoreFilter.value) || 0;
      state.minScore = Math.min(100, Math.max(0, Math.round(score)));
      if (state.selectedDomain && state.domainDetail) {
        loadDomainDetail({ keepHeader: true });
      }
    });

    els.emailSearch.addEventListener("input", handleEmailSearchInput);
    els.emailSearch.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      clearTimeout(state.emailSearchTimer);
      state.emailSearch = els.emailSearch.value.trim();
      if (state.selectedDomain && state.domainDetail) {
        loadDomainDetail({ keepHeader: true });
      }
    });

    els.emailTableBody.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest("[data-copy-email]") : null;
      if (!target) return;
      copyEmail(target.dataset.copyEmail || "", target);
    });

    els.bulkForm.addEventListener("submit", handleBulkSubmit);
    els.bulkCloseBtn.addEventListener("click", closeBulkModal);
    els.bulkCancelBtn.addEventListener("click", closeBulkModal);
    els.bulkModal.addEventListener("cancel", (event) => {
      if (state.submitting) event.preventDefault();
    });
    els.bulkModal.addEventListener("close", () => {
      clearBulkError();
    });
    els.bulkModal.addEventListener("click", (event) => {
      if (event.target === els.bulkModal) closeBulkModal();
    });
    els.bulkModal.addEventListener("dragover", (event) => event.preventDefault());
    els.bulkModal.addEventListener("drop", (event) => event.preventDefault());

    els.bulkFilePickBtn.addEventListener("click", () => {
      if (!els.bulkFilePickBtn.disabled) els.bulkFileInput.click();
    });
    els.bulkFileInput.addEventListener("change", () => {
      const files = els.bulkFileInput.files;
      if (files && files.length) setBulkFile(files[0]);
    });
    els.bulkFileClearBtn.addEventListener("click", () => {
      if (els.bulkFileClearBtn.disabled) return;
      clearBulkError();
      clearBulkFile();
      els.bulkFilePickBtn.focus();
    });
    els.bulkDomainsText.addEventListener("input", () => {
      clearBulkError();
      updateBulkCount();
    });

    let bulkDragDepth = 0;
    els.bulkDropzone.addEventListener("dragenter", (event) => {
      event.preventDefault();
      bulkDragDepth += 1;
      els.bulkDropzone.classList.add("is-dragover");
    });
    els.bulkDropzone.addEventListener("dragover", (event) => {
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
    });
    els.bulkDropzone.addEventListener("dragleave", (event) => {
      event.preventDefault();
      bulkDragDepth = Math.max(0, bulkDragDepth - 1);
      if (bulkDragDepth === 0) els.bulkDropzone.classList.remove("is-dragover");
    });
    els.bulkDropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      bulkDragDepth = 0;
      els.bulkDropzone.classList.remove("is-dragover");
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length) setBulkFile(files[0]);
    });
  }

  async function init() {
    cacheElements();
    syncTabUI();
    syncControls();
    renderBulkExportBar();
    initEvents();
    refreshHealth();
    await restoreActiveJob();
    const loaded = await loadDomains();
    loadRecentJobs();
    if (loaded && state.domains.length && !state.selectedDomain) {
      await selectDomain(state.domains[0].domain);
    }
    state.healthTimer = setInterval(refreshHealth, HEALTH_INTERVAL_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => { init(); }, { once: true });
  } else {
    init();
  }
})();
