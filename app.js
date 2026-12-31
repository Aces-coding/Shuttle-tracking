/* Vohnt — CVG Bus Shuttle Interior Cleaning Tracker (Client App + Pure Helpers) */
(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) {
    module.exports = factory();
  } else {
    root.CVGCore = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_PHOTO_WIDTH = 1200;
  const JPEG_QUALITY = 0.78;
  const MONTHS_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const DAYS_SHORT = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const QUARTER_LABELS = { 1: "Jan–Mar", 2: "Apr–Jun", 3: "Jul–Sep", 4: "Oct–Dec" };

  // ---------------- Security / Escaping Helpers ----------------

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeCsvCell(value) {
    let text = String(value == null ? "" : value);
    if (/^[=+\-@\t\r]/.test(text)) {
      text = "'" + text;
    }
    if (/[",\r\n]/.test(text)) {
      text = '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  // ---------------- DST-Safe Quarter & Week Boundary Math ----------------

  function makeLocalDate(year, monthIndex, day) {
    // Noon local time prevents midnight DST fold/gap shifts.
    return new Date(year, monthIndex, day, 12, 0, 0, 0);
  }

  function getQuarterFromDate(inputDate) {
    const d = inputDate ? new Date(inputDate.getTime()) : new Date();
    const year = d.getFullYear();
    const quarter = Math.floor(d.getMonth() / 3) + 1;
    return { year, quarter, key: `${year}-Q${quarter}` };
  }

  function getQuarterStartDate(year, quarter) {
    const startMonth = (quarter - 1) * 3;
    return makeLocalDate(year, startMonth, 1);
  }

  function parseQuarterKey(quarterKey) {
    const match = /^(\d{4})-Q([1-4])$/.exec(String(quarterKey || ""));
    if (!match) return getQuarterFromDate(new Date());
    const year = Number(match[1]);
    const quarter = Number(match[2]);
    return { year, quarter, key: `${year}-Q${quarter}` };
  }

  function getWeekStart(inputDate) {
    const d = inputDate ? new Date(inputDate.getTime()) : new Date();
    const safe = makeLocalDate(d.getFullYear(), d.getMonth(), d.getDate());
    const dayOfWeek = safe.getDay(); // 0 = Sun, 1 = Mon...
    const diffToMonday = dayOfWeek === 0 ? -6 : 1 - dayOfWeek;
    return makeLocalDate(safe.getFullYear(), safe.getMonth(), safe.getDate() + diffToMonday);
  }

  function addDaysLocal(inputDate, days) {
    return makeLocalDate(inputDate.getFullYear(), inputDate.getMonth(), inputDate.getDate() + days);
  }

  function formatWeekKey(inputDate) {
    const mon = getWeekStart(inputDate);
    return `${mon.getFullYear()}-${pad2(mon.getMonth() + 1)}-${pad2(mon.getDate())}`;
  }

  function parseWeekKey(weekKey) {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(weekKey || ""));
    if (!match) return getWeekStart(new Date());
    return getWeekStart(makeLocalDate(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  }

  function formatWeekRange(weekKey) {
    const mon = parseWeekKey(weekKey);
    const sun = addDaysLocal(mon, 6);
    const monText = `${DAYS_SHORT[mon.getDay()]}, ${MONTHS_SHORT[mon.getMonth()]} ${mon.getDate()}, ${mon.getFullYear()}`;
    const sunText = `${DAYS_SHORT[sun.getDay()]}, ${MONTHS_SHORT[sun.getMonth()]} ${sun.getDate()}, ${sun.getFullYear()}`;
    return `${monText} – ${sunText}`;
  }

  function formatQuarterLabel(quarterKey) {
    const q = parseQuarterKey(quarterKey);
    return `Q${q.quarter} ${q.year} (${QUARTER_LABELS[q.quarter]})`;
  }

  // ---------------- Pure Filtering & CSV Builders ----------------

  function parseBulkPaste(rawText, existingNames) {
    const lines = String(rawText || "").split(/\r?\n/);
    const seen = new Set(
      (existingNames || []).map((n) => String(n || "").trim().toLowerCase()).filter(Boolean)
    );
    const added = [];
    let skippedDuplicate = 0;
    for (const line of lines) {
      const cleaned = line.trim().replace(/\s+/g, " ");
      if (!cleaned) continue;
      const key = cleaned.toLowerCase();
      if (seen.has(key)) {
        skippedDuplicate += 1;
        continue;
      }
      seen.add(key);
      added.push(cleaned);
    }
    return { added, skippedDuplicate };
  }

  function filterShuttles(shuttles, records, quarterKey, filterMode) {
    const mode = filterMode || "all";
    return (shuttles || []).filter((s) => {
      const rec = (records || []).find(
        (r) => r.quarterKey === quarterKey && r.shuttleId === s.id
      );
      const isDone = Boolean(rec && rec.done);
      if (mode === "Longterm") return s.group === "Longterm";
      if (mode === "Employee") return s.group === "Employee";
      if (mode === "done") return isDone;
      if (mode === "pending") return !isDone;
      return true;
    });
  }

  function buildQuarterCsv(quarterKey, shuttles, records, photos) {
    const headers = [
      "Quarter", "Group", "Bus #", "Model", "Year", "License Plate",
      "Priority", "Status", "Completed Date/Time", "Quarter Photos", "Notes & Photo Comments"
    ];
    const rows = [headers.map(sanitizeCsvCell).join(",")];
    let doneCount = 0;
    let photoTotal = 0;

    for (const s of shuttles || []) {
      const rec = (records || []).find(
        (r) => r.quarterKey === quarterKey && r.shuttleId === s.id
      );
      const isDone = Boolean(rec && rec.done);
      if (isDone) doneCount += 1;
      const sPhotos = (photos || []).filter(
        (p) => p.quarterKey === quarterKey && p.shuttleId === s.id
      );
      photoTotal += sPhotos.length;
      const details = [];
      if (s.note) details.push(s.note);
      for (const p of sPhotos) {
        const c = (p.comment || "").trim();
        details.push(c ? `[${p.takenLabel}] ${c}` : `[${p.takenLabel}]`);
      }
      rows.push([
        quarterKey,
        s.group || "",
        s.busNumber || s.name,
        s.model || "",
        s.year || "",
        s.plate || "",
        s.priority || "Lowest",
        isDone ? "Complete" : "Incomplete",
        isDone ? (rec.completedLabel || rec.completedAt || "") : "",
        String(sPhotos.length),
        details.join(" | ")
      ].map(sanitizeCsvCell).join(","));
    }

    const total = (shuttles || []).length;
    rows.push([
      quarterKey, "TOTALS", String(total), "", "", "", "",
      `${doneCount} Complete / ${total - doneCount} Remaining`,
      "", String(photoTotal), ""
    ].map(sanitizeCsvCell).join(","));
    return rows.join("\r\n");
  }

  function buildWeekCsv(quarterKey, weekKey, shuttles, records, photos) {
    const headers = [
      "Quarter", "Week", "Group", "Bus #", "Plate", "Priority",
      "Completed This Week", "Completed Date/Time", "Week Photos", "Photo Comments"
    ];
    const rows = [headers.map(sanitizeCsvCell).join(",")];
    const weekLabel = formatWeekRange(weekKey);
    let doneCount = 0;
    let photoTotal = 0;

    for (const s of shuttles || []) {
      const rec = (records || []).find(
        (r) => r.quarterKey === quarterKey && r.shuttleId === s.id
      );
      const doneThisWeek = Boolean(rec && rec.done && rec.completedWeekKey === weekKey);
      if (doneThisWeek) doneCount += 1;
      const wPhotos = (photos || []).filter(
        (p) => p.quarterKey === quarterKey && p.weekKey === weekKey && p.shuttleId === s.id
      );
      photoTotal += wPhotos.length;
      const comments = wPhotos
        .map((p) => (p.comment ? `[${p.takenLabel}] ${p.comment}` : `[${p.takenLabel}]`))
        .join(" | ");
      rows.push([
        quarterKey, weekLabel, s.group || "", s.busNumber || s.name,
        s.plate || "", s.priority || "Lowest",
        doneThisWeek ? "Yes" : "No",
        doneThisWeek ? (rec.completedLabel || "") : "",
        String(wPhotos.length), comments
      ].map(sanitizeCsvCell).join(","));
    }
    const total = (shuttles || []).length;
    rows.push([
      quarterKey, weekLabel, "TOTALS", String(total), "", "",
      `${doneCount} Done / ${total - doneCount} Remaining`, "",
      String(photoTotal), ""
    ].map(sanitizeCsvCell).join(","));
    return rows.join("\r\n");
  }

  const pureApi = {
    escapeHtml,
    sanitizeCsvCell,
    getQuarterFromDate,
    getQuarterStartDate,
    parseQuarterKey,
    getWeekStart,
    addDaysLocal,
    formatWeekKey,
    parseWeekKey,
    formatWeekRange,
    formatQuarterLabel,
    parseBulkPaste,
    filterShuttles,
    buildQuarterCsv,
    buildWeekCsv
  };

  if (typeof window === "undefined" || typeof document === "undefined") {
    return pureApi;
  }

  // ---------------- Live Browser App Controller ----------------

  const nowQ = getQuarterFromDate(new Date());
  const state = {
    role: null, // "admin" | "viewer"
    selectedYear: nowQ.year,
    selectedQuarter: nowQ.quarter,
    quarterKey: nowQ.key,
    currentWeekKey: formatWeekKey(new Date()),
    weekKey: formatWeekKey(new Date()),
    filter: "all",
    shuttles: [],
    quarterlyRecords: [],
    photos: [],
    quarterTotals: { completed: 0, remaining: 0, totalShuttles: 0, totalPhotos: 0, percentDone: 0 },
    weekTotals: { completed: 0, remaining: 0, totalShuttles: 0, totalPhotos: 0 },
    shareActive: false
  };

  let toastTimer = null;
  let confirmResolver = null;
  const commentTimers = new Map();

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function openModal(id) {
    $(id).classList.remove("hidden");
  }

  function closeModal(id) {
    $(id).classList.add("hidden");
  }

  function showConfirm(title, message, okLabel) {
    $("confirmTitle").textContent = title;
    $("confirmMessage").textContent = message;
    $("confirmOkBtn").textContent = okLabel || "Confirm";
    openModal("confirmModal");
    return new Promise((resolve) => {
      confirmResolver = resolve;
    });
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, Object.assign({ credentials: "same-origin" }, options || {}));
    if (res.status === 401 && url !== "/api/login" && url !== "/api/session") {
      showLoginScreen("Session expired. Please sign in again.");
      throw new Error("Unauthorized");
    }
    return res;
  }

  function showLoginScreen(errorText) {
    state.role = null;
    $("appShell").classList.add("hidden");
    $("loginScreen").classList.remove("hidden");
    $("loginPasswordInput").value = "";
    const errEl = $("loginError");
    if (errorText) {
      errEl.textContent = errorText;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }

  function showAppShell(role) {
    state.role = role;
    $("loginScreen").classList.add("hidden");
    $("appShell").classList.remove("hidden");
    const isAdmin = role === "admin";
    const badge = $("roleBadge");
    badge.textContent = isAdmin ? "Admin" : "Read-Only Viewer";
    badge.classList.toggle("viewer", !isAdmin);
    $("adminPrimaryActions").classList.toggle("hidden", !isAdmin);
    document.querySelectorAll(".admin-only").forEach((el) => {
      el.classList.toggle("hidden", !isAdmin);
    });
  }

  async function loadState() {
    state.quarterKey = `${state.selectedYear}-Q${state.selectedQuarter}`;
    const res = await apiFetch(
      `/api/state?quarter=${encodeURIComponent(state.quarterKey)}&week=${encodeURIComponent(state.weekKey)}`
    );
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Could not load tracker data.");
      return;
    }
    state.shuttles = data.shuttles || [];
    state.quarterlyRecords = data.quarterlyRecords || [];
    state.photos = data.photos || [];
    state.quarterTotals = data.quarterTotals || state.quarterTotals;
    state.weekTotals = data.weekTotals || state.weekTotals;
    state.shareActive = Boolean(data.shareActive);
    render();
  }

  function render() {
    $("yearLabel").textContent = String(state.selectedYear);
    document.querySelectorAll(".quarter-pill").forEach((btn) => {
      btn.classList.toggle("active", Number(btn.dataset.quarter) === state.selectedQuarter);
    });

    $("quarterTitle").textContent = `Quarter Totals (${formatQuarterLabel(state.quarterKey)})`;
    $("qCompleted").textContent = String(state.quarterTotals.completed);
    $("qRemaining").textContent = String(state.quarterTotals.remaining);
    $("qTotal").textContent = String(state.quarterTotals.totalShuttles);
    $("qPhotos").textContent = String(state.quarterTotals.totalPhotos);
    $("quarterPercent").textContent = `${state.quarterTotals.percentDone}%`;
    const fill = $("quarterProgressFill");
    fill.style.width = `${state.quarterTotals.percentDone}%`;
    $("quarterProgressBar").setAttribute("aria-valuenow", String(state.quarterTotals.percentDone));

    $("weekRangeLabel").textContent = formatWeekRange(state.weekKey);
    $("currentWeekBtn").classList.toggle("hidden", state.weekKey === state.currentWeekKey);
    $("wCompleted").textContent = String(state.weekTotals.completed);
    $("wRemaining").textContent = String(state.weekTotals.remaining);
    $("wPhotos").textContent = String(state.weekTotals.totalPhotos);

    const ltCount = state.shuttles.filter((s) => s.group === "Longterm").length;
    const empCount = state.shuttles.filter((s) => s.group === "Employee").length;
    $("countAll").textContent = String(state.shuttles.length);
    $("countLongterm").textContent = String(ltCount);
    $("countEmployee").textContent = String(empCount);
    $("countPending").textContent = String(state.quarterTotals.remaining);
    $("countDone").textContent = String(state.quarterTotals.completed);

    document.querySelectorAll(".filter-tab").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.filter === state.filter);
    });

    const filtered = filterShuttles(
      state.shuttles,
      state.quarterlyRecords,
      state.quarterKey,
      state.filter
    );
    const listEl = $("shuttleList");
    const emptyEl = $("emptyState");
    if (filtered.length === 0) {
      listEl.innerHTML = "";
      emptyEl.classList.remove("hidden");
      if (state.filter === "pending" && state.shuttles.length > 0) {
        $("emptyStateTitle").textContent = "All shuttles are Complete!";
        $("emptyStateText").textContent = `Every shuttle is done for ${state.quarterKey}.`;
      } else if (state.filter === "done") {
        $("emptyStateTitle").textContent = "None completed yet";
        $("emptyStateText").textContent = `No buses marked Complete in ${state.quarterKey} yet.`;
      } else {
        $("emptyStateTitle").textContent = "No shuttles match this filter";
        $("emptyStateText").textContent = "Try switching filter tabs.";
      }
      return;
    }

    emptyEl.classList.add("hidden");
    listEl.innerHTML = filtered.map(renderCardHtml).join("");
  }

  function renderCardHtml(s) {
    const isAdmin = state.role === "admin";
    const rec = state.quarterlyRecords.find(
      (r) => r.quarterKey === state.quarterKey && r.shuttleId === s.id
    );
    const isDone = Boolean(rec && rec.done);
    const sPhotos = state.photos.filter(
      (p) => p.quarterKey === state.quarterKey && p.shuttleId === s.id
    );
    const groupCls = (s.group || "other").toLowerCase();
    const prio = s.priority || "Lowest";
    const prioCls = prio.toLowerCase();
    const inputId = `file_${escapeHtml(s.id)}`;

    const specs = [];
    if (s.model) specs.push(escapeHtml(s.model));
    if (s.year) specs.push(escapeHtml(s.year));
    const specsHtml = specs.length || s.plate
      ? `<p class="bus-specs">${specs.join(" · ")}${s.plate ? ` <span class="bus-plate">Plate: ${escapeHtml(s.plate)}</span>` : ""}</p>`
      : "";

    const priorityHtml = isAdmin
      ? `<div class="priority-row">
          <span>Priority</span>
          <select class="priority-select" data-action="change-priority" data-shuttle-id="${escapeHtml(s.id)}" aria-label="Priority for ${escapeHtml(s.name)}">
            <option value="Lowest"${prio === "Lowest" ? " selected" : ""}>Lowest</option>
            <option value="Alternate"${prio === "Alternate" ? " selected" : ""}>Alternate</option>
            <option value="Highest"${prio === "Highest" ? " selected" : ""}>Highest</option>
          </select>
        </div>`
      : `<div class="priority-row"><span>Priority</span><span class="priority-badge ${prioCls}">${escapeHtml(prio)}</span></div>`;

    const controlsHtml = isAdmin
      ? `<div class="card-controls">
          <button class="toggle-done-btn ${isDone ? "is-done" : ""}" type="button" data-action="toggle-done" data-shuttle-id="${escapeHtml(s.id)}">
            ${isDone ? "↩ Undo / Incomplete" : "✓ Mark Complete"}
          </button>
          <label class="upload-photo-btn" for="${inputId}">
            📷 Upload Photo
            <input id="${inputId}" type="file" accept="image/*" capture="environment" multiple hidden data-shuttle-id="${escapeHtml(s.id)}" class="photo-file-input">
          </label>
        </div>`
      : "";

    const statusHtml = isDone
      ? `<div class="status-line done"><span>✓ Complete (${escapeHtml(state.quarterKey)})</span><span>${escapeHtml(rec.completedLabel || "")}</span></div>`
      : `<div class="status-line pending"><span>● Incomplete (${escapeHtml(state.quarterKey)})</span><span>Not done yet</span></div>`;

    const photosHtml = sPhotos.length === 0 ? "" : `
      <div class="photos-section">
        <div class="photos-header">
          <span>Photos (${sPhotos.length})</span>
          <span>Tap to zoom</span>
        </div>
        <div class="photo-list">
          ${sPhotos.map((p) => `
            <div class="photo-item">
              <div class="photo-top-row">
                <button class="photo-thumb-btn" type="button" data-action="zoom-photo" data-photo-id="${escapeHtml(p.id)}" aria-label="Zoom photo">
                  <img class="photo-thumb" src="${escapeHtml(p.url)}" alt="Shuttle cleaning photo">
                </button>
                <div class="photo-meta">
                  <div>
                    <div class="photo-timestamp">📅 ${escapeHtml(p.takenLabel)}</div>
                    <div class="photo-sub">${p.sizeKB ? `${escapeHtml(p.sizeKB)} KB` : "Saved"}</div>
                  </div>
                  ${isAdmin ? `<button class="btn btn-danger-outline" type="button" data-action="delete-photo" data-photo-id="${escapeHtml(p.id)}">Delete Photo</button>` : ""}
                </div>
              </div>
              <div>
                <div class="comment-label-row">
                  <label for="comment_${escapeHtml(p.id)}">Photo Comment</label>
                  ${isAdmin ? `<span class="save-indicator" id="save_${escapeHtml(p.id)}">${p.comment ? "Saved" : ""}</span>` : ""}
                </div>
                ${isAdmin
                  ? `<textarea id="comment_${escapeHtml(p.id)}" class="photo-comment" data-photo-id="${escapeHtml(p.id)}" placeholder="Add note for this photo..." rows="2">${escapeHtml(p.comment || "")}</textarea>`
                  : `<p class="photo-comment-readonly">${escapeHtml(p.comment || "No comment added.")}</p>`
                }
              </div>
            </div>
          `).join("")}
        </div>
      </div>`;

    return `
      <article class="shuttle-card ${isDone ? "is-done" : ""}" data-shuttle-id="${escapeHtml(s.id)}">
        <div class="card-top">
          <div class="card-title-group">
            <div class="card-title-row">
              <h2 class="shuttle-name">${escapeHtml(s.name)}</h2>
              <span class="group-badge ${groupCls}">${escapeHtml(s.group || "Other")}</span>
            </div>
            ${specsHtml}
            ${s.note ? `<p class="shuttle-note">${escapeHtml(s.note)}</p>` : ""}
          </div>
          ${isAdmin ? `
            <div class="card-meta-actions">
              <button class="mini-btn" type="button" data-action="edit-shuttle" data-shuttle-id="${escapeHtml(s.id)}">Edit</button>
              <button class="mini-btn delete" type="button" data-action="delete-shuttle" data-shuttle-id="${escapeHtml(s.id)}">Del</button>
            </div>` : ""}
        </div>
        ${priorityHtml}
        ${controlsHtml}
        ${statusHtml}
        ${photosHtml}
      </article>
    `;
  }

  // ---------------- Image Compression ----------------

  function compressImageFile(file) {
    return new Promise((resolve, reject) => {
      if (!file || !file.type || !file.type.startsWith("image/")) {
        reject(new Error("Please choose a real photo (JPEG, PNG, or WebP)."));
        return;
      }
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Could not read file."));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error("Could not decode image."));
        img.onload = () => {
          let w = img.naturalWidth || img.width;
          let h = img.naturalHeight || img.height;
          if (w > MAX_PHOTO_WIDTH) {
            h = Math.round((h * MAX_PHOTO_WIDTH) / w);
            w = MAX_PHOTO_WIDTH;
          }
          const canvas = document.createElement("canvas");
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext("2d");
          if (!ctx) {
            resolve(reader.result);
            return;
          }
          ctx.drawImage(img, 0, 0, w, h);
          resolve(canvas.toDataURL("image/jpeg", JPEG_QUALITY));
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  // ---------------- Mutations & Events ----------------

  async function handleLogin(event) {
    event.preventDefault();
    const pw = $("loginPasswordInput").value;
    const errEl = $("loginError");
    errEl.classList.add("hidden");
    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ password: pw })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        errEl.textContent = data.error || "Sign-in failed.";
        errEl.classList.remove("hidden");
        return;
      }
      showAppShell(data.role);
      await loadState();
    } catch (_) {
      errEl.textContent = "Cannot reach server. Check your connection.";
      errEl.classList.remove("hidden");
    }
  }

  async function handleLogout() {
    await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
    showLoginScreen("");
  }

  async function handleToggleDone(shuttleId) {
    const res = await apiFetch("/api/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        quarterKey: state.quarterKey,
        weekKey: state.weekKey,
        shuttleId
      })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Could not update status.");
      return;
    }
    const idx = state.quarterlyRecords.findIndex((r) => r.id === data.record.id);
    if (idx >= 0) state.quarterlyRecords[idx] = data.record;
    else state.quarterlyRecords.push(data.record);
    state.quarterTotals = data.quarterTotals;
    state.weekTotals = data.weekTotals;
    render();
    showToast(data.record.done ? "Marked Complete!" : "Moved back to Incomplete");
  }

  async function handlePriorityChange(shuttleId, priority) {
    const res = await apiFetch(`/api/shuttles/${encodeURIComponent(shuttleId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ priority })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Could not update priority.");
      return;
    }
    const target = state.shuttles.find((s) => s.id === shuttleId);
    if (target) target.priority = priority;
    showToast(`Priority set to ${priority}`);
  }

  async function handlePhotoUpload(shuttleId, files) {
    let added = 0;
    for (const file of Array.from(files || [])) {
      try {
        const dataUrl = await compressImageFile(file);
        const res = await apiFetch("/api/photos", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            quarterKey: state.quarterKey,
            weekKey: state.weekKey,
            shuttleId,
            dataUrl,
            comment: ""
          })
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          showToast(data.error || "Photo rejected by server.");
          continue;
        }
        state.photos.unshift(data.photo);
        added += 1;
      } catch (err) {
        showToast(err.message || "Photo upload failed.");
      }
    }
    if (added > 0) {
      await loadState();
      showToast(added === 1 ? "Photo saved & dated!" : `${added} photos saved & dated!`);
    }
  }

  async function savePhotoComment(photoId, text) {
    const res = await apiFetch(`/api/photos/${encodeURIComponent(photoId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ comment: text })
    });
    const indicator = $(`save_${photoId}`);
    if (res.ok) {
      const p = state.photos.find((x) => x.id === photoId);
      if (p) p.comment = text;
      if (indicator) {
        indicator.textContent = "Saved ✓";
        indicator.classList.remove("saving");
      }
    } else if (indicator) {
      indicator.textContent = "Save failed";
    }
  }

  function scheduleCommentSave(photoId, text) {
    const indicator = $(`save_${photoId}`);
    if (indicator) {
      indicator.textContent = "Saving...";
      indicator.classList.add("saving");
    }
    if (commentTimers.has(photoId)) clearTimeout(commentTimers.get(photoId));
    commentTimers.set(photoId, setTimeout(() => {
      commentTimers.delete(photoId);
      savePhotoComment(photoId, text);
    }, 400));
  }

  function openAddShuttle() {
    $("shuttleModalTitle").textContent = "Add Shuttle";
    $("editShuttleId").value = "";
    $("shuttleNumberInput").value = "";
    $("shuttleGroupInput").value = "Longterm";
    $("shuttleNameInput").value = "";
    $("shuttleModelInput").value = "";
    $("shuttleYearInput").value = "";
    $("shuttlePlateInput").value = "";
    $("shuttlePriorityInput").value = "Lowest";
    $("shuttleNoteInput").value = "";
    openModal("shuttleModal");
  }

  function openEditShuttle(shuttleId) {
    const s = state.shuttles.find((x) => x.id === shuttleId);
    if (!s) return;
    $("shuttleModalTitle").textContent = "Edit Shuttle";
    $("editShuttleId").value = s.id;
    $("shuttleNumberInput").value = s.busNumber || "";
    $("shuttleGroupInput").value = s.group || "Longterm";
    $("shuttleNameInput").value = s.name || "";
    $("shuttleModelInput").value = s.model || "";
    $("shuttleYearInput").value = s.year || "";
    $("shuttlePlateInput").value = s.plate || "";
    $("shuttlePriorityInput").value = s.priority || "Lowest";
    $("shuttleNoteInput").value = s.note || "";
    openModal("shuttleModal");
  }

  async function handleSaveShuttle(event) {
    event.preventDefault();
    const editId = $("editShuttleId").value.trim();
    const payload = {
      busNumber: $("shuttleNumberInput").value.trim(),
      group: $("shuttleGroupInput").value,
      name: $("shuttleNameInput").value.trim(),
      model: $("shuttleModelInput").value.trim(),
      year: $("shuttleYearInput").value.trim(),
      plate: $("shuttlePlateInput").value.trim(),
      priority: $("shuttlePriorityInput").value,
      note: $("shuttleNoteInput").value.trim()
    };
    const url = editId ? `/api/shuttles/${encodeURIComponent(editId)}` : "/api/shuttles";
    const method = editId ? "PATCH" : "POST";
    const res = await apiFetch(url, {
      method,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Could not save shuttle.");
      return;
    }
    closeModal("shuttleModal");
    await loadState();
    showToast(editId ? "Shuttle updated!" : "Shuttle added!");
  }

  async function handleDeleteShuttle(shuttleId) {
    const s = state.shuttles.find((x) => x.id === shuttleId);
    if (!s) return;
    const ok = await showConfirm("Delete Shuttle?", `Remove "${s.name}" from your active fleet?`, "Delete");
    if (!ok) return;
    const res = await apiFetch(`/api/shuttles/${encodeURIComponent(shuttleId)}`, { method: "DELETE" });
    if (res.ok) {
      await loadState();
      showToast("Shuttle removed");
    }
  }

  async function handleDeletePhoto(photoId) {
    const ok = await showConfirm("Delete Photo?", "Remove this photo and its comment permanently?", "Delete Photo");
    if (!ok) return;
    const res = await apiFetch(`/api/photos/${encodeURIComponent(photoId)}`, { method: "DELETE" });
    if (res.ok) {
      await loadState();
      showToast("Photo deleted");
    }
  }

  async function handleBulkSubmit(event) {
    event.preventDefault();
    const text = $("bulkTextarea").value;
    const group = $("bulkGroupSelect").value;
    const mode = document.querySelector('input[name="bulkMode"]:checked').value;
    if (mode === "replace") {
      const ok = await showConfirm("Replace Fleet?", "Replace the active shuttle list with the pasted lines?", "Replace");
      if (!ok) return;
    }
    const res = await apiFetch("/api/shuttles/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, mode, group })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Bulk paste failed.");
      return;
    }
    $("bulkTextarea").value = "";
    closeModal("bulkModal");
    await loadState();
    showToast(`Added ${data.addedCount} shuttle(s)`);
  }

  function downloadText(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function handleShareModalOpen() {
    $("shareStatusBox").textContent = state.shareActive
      ? "A read-only share link is currently ACTIVE. Creating a new link revokes the old one."
      : "No active share link yet.";
    $("revokeShareBtn").classList.toggle("hidden", !state.shareActive);
    $("shareLinkWrap").classList.add("hidden");
    openModal("shareModal");
  }

  async function handleCreateShare() {
    const res = await apiFetch("/api/share", { method: "POST" });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "Could not create share link.");
      return;
    }
    const fullUrl = `${window.location.origin}${data.sharePath}`;
    $("shareLinkInput").value = fullUrl;
    $("shareLinkWrap").classList.remove("hidden");
    $("shareStatusBox").textContent = "Active read-only share link created! Copy it below.";
    $("revokeShareBtn").classList.remove("hidden");
    state.shareActive = true;
    showToast("Share link created!");
  }

  async function handleRevokeShare() {
    const ok = await showConfirm("Revoke Share Link?", "Anyone currently using the old link will be logged out immediately.", "Revoke");
    if (!ok) return;
    const res = await apiFetch("/api/share", { method: "DELETE" });
    if (res.ok) {
      state.shareActive = false;
      $("shareLinkWrap").classList.add("hidden");
      $("revokeShareBtn").classList.add("hidden");
      $("shareStatusBox").textContent = "Share link revoked. No active share link.";
      showToast("Share link revoked!");
    }
  }

  async function handleImportBackup(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const ok = await showConfirm("Import Backup?", "Restore this backup on the server? Existing records will be replaced.", "Restore");
      if (!ok) return;
      const res = await apiFetch("/api/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed)
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast(data.error || "Import failed.");
        return;
      }
      await loadState();
      showToast(data.message || "Backup restored!");
    } catch (_) {
      showToast("Invalid JSON backup file.");
    }
  }

  function wireEvents() {
    $("loginForm").addEventListener("submit", handleLogin);
    $("logoutBtn").addEventListener("click", handleLogout);

    $("prevYearBtn").addEventListener("click", () => {
      state.selectedYear -= 1;
      state.weekKey = formatWeekKey(getQuarterStartDate(state.selectedYear, state.selectedQuarter));
      loadState();
    });
    $("nextYearBtn").addEventListener("click", () => {
      state.selectedYear += 1;
      state.weekKey = formatWeekKey(getQuarterStartDate(state.selectedYear, state.selectedQuarter));
      loadState();
    });
    document.querySelectorAll(".quarter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.selectedQuarter = Number(pill.dataset.quarter);
        state.weekKey = formatWeekKey(getQuarterStartDate(state.selectedYear, state.selectedQuarter));
        loadState();
      });
    });

    $("prevWeekBtn").addEventListener("click", () => {
      const prev = addDaysLocal(parseWeekKey(state.weekKey), -7);
      const q = getQuarterFromDate(prev);
      state.selectedYear = q.year;
      state.selectedQuarter = q.quarter;
      state.weekKey = formatWeekKey(prev);
      loadState();
    });
    $("nextWeekBtn").addEventListener("click", () => {
      const next = addDaysLocal(parseWeekKey(state.weekKey), 7);
      const q = getQuarterFromDate(next);
      state.selectedYear = q.year;
      state.selectedQuarter = q.quarter;
      state.weekKey = formatWeekKey(next);
      loadState();
    });
    $("currentWeekBtn").addEventListener("click", () => {
      const q = getQuarterFromDate(new Date());
      state.selectedYear = q.year;
      state.selectedQuarter = q.quarter;
      state.weekKey = state.currentWeekKey;
      loadState();
    });

    $("addShuttleBtn").addEventListener("click", openAddShuttle);
    $("bulkPasteBtn").addEventListener("click", () => openModal("bulkModal"));
    $("shareModalBtn").addEventListener("click", handleShareModalOpen);
    $("createShareBtn").addEventListener("click", handleCreateShare);
    $("revokeShareBtn").addEventListener("click", handleRevokeShare);
    $("copyShareLinkBtn").addEventListener("click", () => {
      const val = $("shareLinkInput").value;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(() => showToast("Link copied!"));
      } else {
        $("shareLinkInput").select();
        document.execCommand("copy");
        showToast("Link copied!");
      }
    });

    $("exportQuarterCsvBtn").addEventListener("click", () => {
      const csv = buildQuarterCsv(state.quarterKey, state.shuttles, state.quarterlyRecords, state.photos);
      downloadText(`cvg_vohnt_${state.quarterKey}.csv`, csv, "text/csv;charset=utf-8");
      showToast("Quarter CSV exported!");
    });
    $("exportWeekCsvBtn").addEventListener("click", () => {
      const csv = buildWeekCsv(state.quarterKey, state.weekKey, state.shuttles, state.quarterlyRecords, state.photos);
      downloadText(`cvg_vohnt_week_${state.weekKey}.csv`, csv, "text/csv;charset=utf-8");
      showToast("Week CSV exported!");
    });
    $("exportJsonBtn").addEventListener("click", () => {
      window.location.href = "/api/export/json";
    });
    $("importFileInput").addEventListener("change", handleImportBackup);

    $("shuttleForm").addEventListener("submit", handleSaveShuttle);
    $("bulkForm").addEventListener("submit", handleBulkSubmit);

    document.querySelectorAll(".filter-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.filter = tab.dataset.filter;
        render();
      });
    });

    $("confirmCancelBtn").addEventListener("click", () => {
      closeModal("confirmModal");
      if (confirmResolver) confirmResolver(false);
      confirmResolver = null;
    });
    $("confirmOkBtn").addEventListener("click", () => {
      closeModal("confirmModal");
      if (confirmResolver) confirmResolver(true);
      confirmResolver = null;
    });
    document.querySelectorAll("[data-close]").forEach((el) => {
      el.addEventListener("click", () => closeModal(el.dataset.close));
    });

    const listEl = $("shuttleList");
    listEl.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-action]");
      if (!btn) return;
      const action = btn.dataset.action;
      if (action === "toggle-done") handleToggleDone(btn.dataset.shuttleId);
      else if (action === "edit-shuttle") openEditShuttle(btn.dataset.shuttleId);
      else if (action === "delete-shuttle") handleDeleteShuttle(btn.dataset.shuttleId);
      else if (action === "delete-photo") handleDeletePhoto(btn.dataset.photoId);
      else if (action === "zoom-photo") {
        const photo = state.photos.find((p) => p.id === btn.dataset.photoId);
        if (!photo) return;
        const s = state.shuttles.find((x) => x.id === photo.shuttleId);
        $("lightboxImg").src = photo.url;
        $("lightboxTitle").textContent = s ? s.name : "Shuttle Photo";
        $("lightboxTimestamp").textContent = `Uploaded: ${photo.takenLabel}`;
        $("lightboxComment").textContent = photo.comment || "No comment added.";
        openModal("lightboxModal");
      }
    });

    listEl.addEventListener("change", (event) => {
      if (event.target.classList.contains("photo-file-input")) {
        handlePhotoUpload(event.target.dataset.shuttleId, event.target.files);
        event.target.value = "";
      } else if (event.target.dataset.action === "change-priority") {
        handlePriorityChange(event.target.dataset.shuttleId, event.target.value);
      }
    });

    listEl.addEventListener("input", (event) => {
      if (event.target.classList.contains("photo-comment")) {
        scheduleCommentSave(event.target.dataset.photoId, event.target.value);
      }
    });

    listEl.addEventListener("blur", (event) => {
      if (event.target.classList.contains("photo-comment")) {
        const id = event.target.dataset.photoId;
        if (commentTimers.has(id)) {
          clearTimeout(commentTimers.get(id));
          commentTimers.delete(id);
        }
        savePhotoComment(id, event.target.value);
      }
    }, true);
  }

  async function boot() {
    wireEvents();
    try {
      const res = await fetch("/api/session", { credentials: "same-origin" });
      const data = await res.json();
      if (res.ok && data.authenticated) {
        showAppShell(data.role);
        await loadState();
      } else {
        showLoginScreen("");
      }
    } catch (_) {
      showLoginScreen("Unable to reach server.");
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
  return pureApi;
});
