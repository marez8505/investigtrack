/**
 * app.js — InvestiTrack Frontend
 * ================================
 * TEACHABLE MOMENT — why avoid inline scripts?
 *   Our Content-Security-Policy header sets script-src 'self', which means
 *   only scripts served by THIS server are allowed to run. Any inline
 *   <script> tag or onclick="..." attribute is blocked by the browser.
 *   Keeping ALL JavaScript here satisfies the CSP and prevents XSS attacks
 *   from injecting executable code into our investigation pages.
 *
 * TEACHABLE MOMENT — fetch() vs XMLHttpRequest:
 *   fetch() is the modern Promise-based API for HTTP requests. Promises
 *   represent an eventual value — they prevent "callback hell" and make
 *   async code readable with async/await syntax.
 *
 * TEACHABLE MOMENT — CSRF token in AJAX:
 *   Forms embed the CSRF token as a hidden field. AJAX calls must send it
 *   as the X-CSRFToken header instead. We read it from a <meta> tag that
 *   Flask-WTF injects into the base template.
 */

"use strict";

/* ─── CSRF token helper ──────────────────────────────────────── */
const getCsrfToken = () =>
  document.querySelector('meta[name="csrf-token"]')?.content ?? "";

/**
 * Extract the case ID from the current URL path.
 * HIGH-03 fix: all capture mutation API routes now require the owning
 * case_id so the server can verify ownership before acting.
 */
function getPageCaseId() {
  const m = window.location.pathname.match(/\/cases\/(\d+)/);
  return m ? m[1] : null;
}

/**
 * Authenticated fetch — automatically attaches the CSRF token
 * and sets Content-Type to JSON for POST/PATCH/DELETE requests.
 *
 * TEACHABLE MOMENT: Every state-changing request (POST, PATCH, DELETE)
 * must include the CSRF token. GET requests are read-only and safe,
 * so they don't need it.
 */
async function apiFetch(url, options = {}) {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = { ...options.headers };

  if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    headers["X-CSRFToken"] = getCsrfToken();
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(url, { ...options, headers });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error ?? `HTTP ${res.status}`);
  }
  return res.json().catch(() => ({}));
}

/* ─── Toast notification system ─────────────────────────────── */

/**
 * TEACHABLE MOMENT — why toasts instead of alert()?
 *   The browser's built-in alert() blocks the UI thread and looks terrible.
 *   DOM-based toasts are non-blocking, styled consistently, and auto-dismiss.
 *   They're also testable in JS unit tests, whereas alert() cannot be.
 */
const toastContainer = (() => {
  let el = document.getElementById("toast-container");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast-container";
    document.body.appendChild(el);
  }
  return el;
})();

function showToast(message, type = "info", duration = 4000) {
  const icons = { success: "✓", error: "✕", info: "ℹ" };
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<span class="toast-icon">${icons[type] ?? "·"}</span>
                     <span>${escapeHtml(message)}</span>`;
  toastContainer.appendChild(toast);

  // Auto-dismiss
  setTimeout(() => {
    toast.classList.add("toast-out");
    toast.addEventListener("animationend", () => toast.remove(), { once: true });
  }, duration);
}

/* ─── HTML escaping ──────────────────────────────────────────── */
/**
 * TEACHABLE MOMENT — DOM-based XSS:
 *   If you set element.innerHTML = userInput without escaping, an attacker
 *   who controls that input can inject arbitrary HTML and scripts.
 *   Always use escapeHtml() or set textContent (not innerHTML) for user data.
 */
function escapeHtml(str) {
  const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" };
  return String(str).replace(/[&<>"']/g, c => map[c]);
}

/* ─── Modal confirmation ─────────────────────────────────────── */

const confirmModal = document.getElementById("confirm-modal");
const confirmTitle = document.getElementById("confirm-modal-title");
const confirmBody  = document.getElementById("confirm-modal-body");
const confirmOkBtn = document.getElementById("confirm-modal-ok");
const confirmCancelBtn = document.getElementById("confirm-modal-cancel");

let _pendingResolve = null;

function openConfirm(title, body, danger = false) {
  return new Promise((resolve) => {
    _pendingResolve = resolve;
    confirmTitle.textContent = title;
    confirmBody.textContent  = body;
    confirmOkBtn.className   = danger
      ? "btn btn-danger"
      : "btn btn-primary";
    confirmOkBtn.textContent = danger ? "Delete" : "Confirm";
    confirmModal.classList.add("open");
    confirmOkBtn.focus();
  });
}

if (confirmOkBtn) {
  confirmOkBtn.addEventListener("click", () => {
    confirmModal.classList.remove("open");
    _pendingResolve?.(true);
  });
}
if (confirmCancelBtn) {
  confirmCancelBtn.addEventListener("click", () => {
    confirmModal.classList.remove("open");
    _pendingResolve?.(false);
  });
}

/* ─── Clipboard copy ─────────────────────────────────────────── */

/**
 * TEACHABLE MOMENT — Clipboard API:
 *   navigator.clipboard.writeText() is the modern async clipboard API.
 *   It requires a secure context (HTTPS or localhost). Since this tool
 *   only ever runs on localhost, it's always available.
 */
document.addEventListener("click", async (e) => {
  const btn = e.target.closest(".copy-btn");
  if (!btn) return;
  const text = btn.dataset.copy;
  if (!text) return;

  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = "✓";
    setTimeout(() => { btn.textContent = orig; }, 1500);
  } catch {
    showToast("Copy failed — try manually selecting the text.", "error");
  }
});

/* ─── Dismissible flash messages ─────────────────────────────── */

document.querySelectorAll(".flash-close").forEach(btn => {
  btn.addEventListener("click", () => btn.closest(".flash")?.remove());
});

/* ─── Live UTC clock ─────────────────────────────────────────── */

const clockEl = document.getElementById("utc-clock");
if (clockEl) {
  const tick = () => {
    clockEl.textContent = new Date().toUTCString().slice(0, 25) + " UTC";
  };
  tick();
  setInterval(tick, 1000);
}

/* ─── Capture form (AJAX) ────────────────────────────────────── */

/**
 * TEACHABLE MOMENT — progressive enhancement:
 *   The capture form has method="POST" and action="/..." as a fallback.
 *   If JavaScript is disabled, the form still works as a traditional
 *   HTML form submission. JS intercepts it to provide a better UX
 *   (no page reload, inline result row). This is called "progressive
 *   enhancement" — build the basic version first, enhance with JS.
 */
const captureForm = document.getElementById("capture-form");
if (captureForm) {
  const progressBar = document.getElementById("capture-progress");
  const submitBtn   = captureForm.querySelector(".capture-submit");
  const tbody       = document.getElementById("captures-tbody");
  const emptyState  = document.getElementById("captures-empty");
  const countBadge  = document.getElementById("capture-count");

  captureForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const url   = captureForm.elements["url"].value.trim();
    const note  = captureForm.elements["note"]?.value.trim() ?? "";
    const proxy = captureForm.elements["proxy"]?.value.trim() ?? "";
    const rawTags = captureForm.elements["tags"]?.value ?? "";
    const tags  = rawTags.split(",").map(t => t.trim()).filter(Boolean);
    const caseId = captureForm.dataset.caseId;

    if (!url) { showToast("URL is required.", "error"); return; }

    // Disable form + show progress
    submitBtn.setAttribute("aria-busy", "true");
    submitBtn.disabled = true;
    if (progressBar) progressBar.classList.add("active");

    try {
      const data = await apiFetch(`/api/cases/${caseId}/capture`, {
        method: "POST",
        body: JSON.stringify({ url, note, tags, proxy }),
      });

      const cap = data.capture;
      showToast(`Captured: ${cap.title || url}`, "success");

      // Append row to table without a page reload
      if (tbody) {
        if (emptyState) emptyState.style.display = "none";
        const row = buildCaptureRow(cap, caseId);
        tbody.insertAdjacentElement("afterbegin", row);

        // Update count badge
        if (countBadge) {
          const n = parseInt(countBadge.textContent) + 1;
          countBadge.textContent = n;
        }

        // Briefly highlight the new row
        row.style.background = "rgba(88,166,255,.12)";
        setTimeout(() => { row.style.background = ""; }, 1500);
      }

      // Show selector hit toasts
      (cap.selector_hits ?? []).forEach(h => {
        showToast(`Selector hit: "${h.keyword}" — ${h.context}`, "info", 8000);
      });

      captureForm.reset();
    } catch (err) {
      showToast(`Capture failed: ${err.message}`, "error");
    } finally {
      submitBtn.removeAttribute("aria-busy");
      submitBtn.disabled = false;
      if (progressBar) progressBar.classList.remove("active");
    }
  });
}

/* ─── Build a capture table row ──────────────────────────────── */

function buildCaptureRow(cap, caseId) {
  const tr = document.createElement("tr");
  tr.dataset.captureId = cap.capture_id;

  const status = cap.status_code;
  const statusClass = status === 200 ? "status-200" : "status-warn";
  const shortHash   = cap.sha256.slice(0, 12) + "…";
  const tagHtml     = (cap.tags ?? [])
    .map(t => `<span class="tag">${escapeHtml(t)}</span>`).join("");

  tr.innerHTML = `
    <td class="text-muted" style="color:var(--text-3);font-size:.75rem">${cap.capture_id}</td>
    <td>
      <a href="/cases/${caseId}/captures/${cap.capture_id}" class="cap-title">
        ${escapeHtml(cap.title || "(no title)")}
      </a>
      <span class="url-small">${escapeHtml(cap.url)}</span>
    </td>
    <td><span class="${statusClass}">${status}</span></td>
    <td>
      <span class="hash">${shortHash}</span>
      <button class="copy-btn" data-copy="${escapeHtml(cap.sha256)}" title="Copy full hash">⎘</button>
    </td>
    <td><div class="tag-list">${tagHtml}</div></td>
    <td style="color:var(--text-3);font-size:.75rem">${new Date().toISOString().slice(0, 16)}</td>
    <td>
      <div style="display:flex;gap:.3rem;">
        <a href="/cases/${caseId}/captures/${cap.capture_id}" class="btn btn-xs btn-ghost">View</a>
        <a href="/cases/${caseId}/captures/${cap.capture_id}/raw"
           class="btn btn-xs btn-ghost" target="_blank">HTML</a>
        <button class="btn btn-xs btn-danger delete-capture-btn"
                data-capture-id="${cap.capture_id}"
                data-case-id="${caseId}">Del</button>
      </div>
    </td>`;
  return tr;
}

/* ─── Delete capture (AJAX) ──────────────────────────────────── */

document.addEventListener("click", async (e) => {
  const btn = e.target.closest(".delete-capture-btn");
  if (!btn) return;

  const captureId = btn.dataset.captureId;
  const confirmed = await openConfirm(
    "Delete capture",
    "This capture and all its tags will be permanently deleted.",
    true,
  );
  if (!confirmed) return;

  const row = btn.closest("tr");
  row?.classList.add("deleting");

  // HIGH-03 fix: include case_id for ownership verification
  const deleteCaseId = btn.dataset.caseId || getPageCaseId();

  try {
    await apiFetch(`/api/cases/${deleteCaseId}/captures/${captureId}`, { method: "DELETE" });
    row?.remove();
    showToast("Capture deleted.", "success");
    // Update count badge
    const badge = document.getElementById("capture-count");
    if (badge) {
      const n = parseInt(badge.textContent) - 1;
      badge.textContent = Math.max(0, n);
    }
  } catch (err) {
    row?.classList.remove("deleting");
    showToast(`Delete failed: ${err.message}`, "error");
  }
});

/* ─── Delete case (AJAX, then redirect) ─────────────────────── */

document.addEventListener("click", async (e) => {
  const btn = e.target.closest(".delete-case-btn");
  if (!btn) return;

  const caseId   = btn.dataset.caseId;
  const caseName = btn.dataset.caseName ?? "this case";
  const confirmed = await openConfirm(
    `Delete "${caseName}"`,
    "All captures, tags, and selectors in this case will be permanently deleted. This cannot be undone.",
    true,
  );
  if (!confirmed) return;

  btn.disabled = true;
  try {
    await apiFetch(`/api/cases/${caseId}`, { method: "DELETE" });
    showToast(`Case "${caseName}" deleted.`, "success");
    setTimeout(() => { window.location.href = "/"; }, 800);
  } catch (err) {
    btn.disabled = false;
    showToast(`Delete failed: ${err.message}`, "error");
  }
});

/* ─── Add selector (AJAX) ────────────────────────────────────── */

const selectorForm = document.getElementById("selector-form");
if (selectorForm) {
  selectorForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const keyword  = selectorForm.elements["keyword"].value.trim();
    const is_regex = selectorForm.elements["is_regex"]?.checked ?? false;
    const caseId   = selectorForm.dataset.caseId;

    if (!keyword) { showToast("Keyword is required.", "error"); return; }

    try {
      const data = await apiFetch(`/api/cases/${caseId}/selectors`, {
        method: "POST",
        body: JSON.stringify({ keyword, is_regex }),
      });
      showToast(`Selector "${keyword}" added.`, "success");

      // Append tag to selector list
      const list = document.getElementById("selector-list");
      if (list) {
        const chip = document.createElement("span");
        chip.className = is_regex ? "tag regex-tag" : "tag";
        chip.textContent = keyword + (is_regex ? " (regex)" : "");
        list.appendChild(chip);
      }
      selectorForm.reset();
    } catch (err) {
      showToast(`Failed: ${err.message}`, "error");
    }
  });
}

/* ─── Tag removal (detail page) ─────────────────────────────── */

document.addEventListener("click", async (e) => {
  const btn = e.target.closest(".tag-remove");
  if (!btn) return;
  const label     = btn.dataset.label;
  const captureId = btn.dataset.captureId;
  if (!label || !captureId) return;

  try {
    const removeCaseId = btn.dataset.caseId || getPageCaseId();
    await apiFetch(`/api/cases/${removeCaseId}/captures/${captureId}/tags/${encodeURIComponent(label)}`,
                   { method: "DELETE" });
    btn.closest(".tag")?.remove();
    showToast(`Tag "${label}" removed.`, "success");
  } catch (err) {
    showToast(`Failed: ${err.message}`, "error");
  }
});

/* ─── Add tag (detail page, AJAX) ────────────────────────────── */

const addTagForm = document.getElementById("add-tag-form");
if (addTagForm) {
  addTagForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const label     = addTagForm.elements["label"].value.trim();
    const captureId = addTagForm.dataset.captureId;
    if (!label) return;

    try {
      const tagCaseId = addTagForm.dataset.caseId || getPageCaseId();
      await apiFetch(`/api/cases/${tagCaseId}/captures/${captureId}/tags`, {
        method: "POST",
        body: JSON.stringify({ label }),
      });
      const list = document.getElementById("tag-list");
      if (list) {
        const chip = document.createElement("span");
        chip.className = "tag";
        chip.innerHTML = `${escapeHtml(label)}
          <button class="tag-remove" data-label="${escapeHtml(label)}"
                  data-capture-id="${captureId}" title="Remove tag">×</button>`;
        list.appendChild(chip);
      }
      addTagForm.reset();
      showToast(`Tag "${label}" added.`, "success");
    } catch (err) {
      showToast(`Failed: ${err.message}`, "error");
    }
  });
}

/* ─── Save note (AJAX, detail page) ─────────────────────────── */

const saveNoteBtn = document.getElementById("save-note-btn");
if (saveNoteBtn) {
  saveNoteBtn.addEventListener("click", async () => {
    const textarea  = document.getElementById("note-textarea");
    const captureId = saveNoteBtn.dataset.captureId;
    if (!textarea || !captureId) return;

    try {
      const noteCaseId = saveNoteBtn.dataset.caseId || getPageCaseId();
      await apiFetch(`/api/cases/${noteCaseId}/captures/${captureId}/note`, {
        method: "PATCH",
        body: JSON.stringify({ note: textarea.value }),
      });
      showToast("Note saved.", "success");
    } catch (err) {
      showToast(`Failed: ${err.message}`, "error");
    }
  });
}

/* ─── Integrity verify button ────────────────────────────────── */

const verifyBtn = document.getElementById("verify-integrity-btn");
if (verifyBtn) {
  verifyBtn.addEventListener("click", async () => {
    const captureId = verifyBtn.dataset.captureId;
    verifyBtn.disabled = true;
    verifyBtn.textContent = "Verifying…";

    try {
      const verifyCaseId = verifyBtn.dataset.caseId || getPageCaseId();
      const result  = await apiFetch(`/api/cases/${verifyCaseId}/captures/${captureId}/verify`);
      const resultEl = document.getElementById("verify-result");
      if (resultEl) {
        resultEl.className = result.valid ? "badge badge-green" : "badge badge-red";
        resultEl.textContent = result.valid ? "✓ Verified" : "✕ Hash mismatch!";
      }
      showToast(
        result.valid ? "Integrity verified — file is unmodified." : "INTEGRITY FAILURE — hash mismatch!",
        result.valid ? "success" : "error",
        6000,
      );
    } catch (err) {
      showToast(`Verify failed: ${err.message}`, "error");
    } finally {
      verifyBtn.disabled = false;
      verifyBtn.textContent = "Re-verify";
    }
  });
}

/* ─── Live search filter (client-side, instant) ─────────────── */

/**
 * TEACHABLE MOMENT — client-side vs server-side search:
 *   This does an instant DOM-based filter (no network request) for a snappy
 *   feel on small datasets. For large investigations (1000+ captures) you
 *   would want server-side FTS5 search instead, triggered on form submit.
 */
const searchInput = document.getElementById("live-search");
if (searchInput) {
  searchInput.addEventListener("input", () => {
    const q = searchInput.value.toLowerCase();
    document.querySelectorAll(".data-table tbody tr").forEach(row => {
      const text = row.textContent.toLowerCase();
      row.style.display = !q || text.includes(q) ? "" : "none";
    });
  });
}
