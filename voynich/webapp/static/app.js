/* Voynich Decipherment Workbench — frontend. Vanilla JS, polling API. */
"use strict";

const capabilityKey = "voynich.local-capability.v1";
let localCapability = null;
const launchFragment = new URLSearchParams(window.location.hash.slice(1));
const launchCapability = launchFragment.get("cap");
if (window.location.hash) {
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}
try {
  if (launchCapability !== null) {
    sessionStorage.removeItem(capabilityKey);
    if (/^[0-9a-f]{64}$/.test(launchCapability)) {
      sessionStorage.setItem(capabilityKey, launchCapability);
    }
  }
  localCapability = sessionStorage.getItem(capabilityKey);
} catch {
  localCapability = launchCapability;
}
if (!/^[0-9a-f]{64}$/.test(localCapability || "")) localCapability = null;

function showApiError(error) {
  const pill = document.querySelector("#data-pill");
  if (pill) {
    pill.className = "pill bad";
    pill.textContent = error instanceof Error ? error.message : String(error);
  }
}

async function apiFetch(resource, options = {}) {
  const url = new URL(resource, window.location.href);
  if (url.origin !== window.location.origin || !url.pathname.startsWith("/api/")) {
    throw new Error("unsupported workbench request");
  }
  if (!localCapability) {
    throw new Error("Open this window from the current workbench launch.");
  }
  const headers = new Headers(options.headers);
  headers.set("X-Voynich-Capability", localCapability);
  const response = await window.fetch(url, {
    ...options, headers, credentials: "omit", mode: "same-origin",
    redirect: "error", cache: "no-store",
  });
  if (response.status === 401) {
    localCapability = null;
    try { sessionStorage.removeItem(capabilityKey); } catch {}
    throw new Error("This launch is no longer authorized. Open the current workbench window.");
  }
  if (!response.ok) {
    const message = await response.json().catch(() => ({}));
    throw new Error(message.error || ("Request failed (" + response.status + ")."));
  }
  return response;
}

window.addEventListener("unhandledrejection", (event) => {
  showApiError(event.reason);
  event.preventDefault();
});

const $ = (sel) => document.querySelector(sel);

let openRunId = null;
let detailTimer = null;

/* ---------- tabs ---------- */
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tabpane").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $("#tab-" + btn.dataset.tab).classList.add("active");
  });
});

/* ---------- data status ---------- */
async function refreshData() {
  const st = await apiFetch("/api/data/status").then((r) => r.json());
  renderDatasetVersions(st.datasets || {});
  const pill = $("#data-pill");
  if (st.ready) {
    pill.textContent = "data ready";
    pill.className = "pill ok";
  } else if (st.download && st.download.status === "running") {
    pill.textContent = "downloading data…";
    pill.className = "pill";
  } else {
    pill.textContent = "data missing — see Data tab";
    pill.className = "pill bad";
  }
  const list = $("#data-list");
  const items = [["Voynich interlinear transcription", st.voynich]];
  for (const [lang, ok] of Object.entries(st.references)) {
    items.push(["Reference corpus: " + lang, ok]);
  }
  list.innerHTML = items
    .map(([name, ok]) => `<li class="${ok ? "ok" : "missing"}">${escapeHtml(name)}</li>`)
    .join("");
  if (st.download && st.download.status === "error") {
    list.innerHTML += `<li class="missing">Download error: ${escapeHtml(st.download.error)}</li>`;
  }
}

$("#download-data").addEventListener("click", async () => {
  await apiFetch("/api/data/download", { method: "POST" });
  const poll = setInterval(async () => {
    await refreshData();
    const st = await apiFetch("/api/data/status").then((r) => r.json());
    if (st.download.status !== "running") clearInterval(poll);
  }, 1500);
});

/* ---------- starting runs ---------- */
function formConfig(form) {
  const cfg = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") {
      cfg[el.name] = el.checked;
    } else {
      cfg[el.name] = el.value === "" ? null : el.value;
    }
  }
  return cfg;
}

async function startRun(kind, form) {
  const resp = await apiFetch("/api/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ kind, config: formConfig(form) }),
  });
  const body = await resp.json();
  if (!resp.ok) {
    alert(body.error || "failed to start run");
    return;
  }
  await refreshRuns();
  openDetail(body.id);
}

$("#start-solve").addEventListener("click", () => startRun("solve", $("#solve-form")));
$("#start-sweep").addEventListener("click", () => startRun("sweep", $("#solve-form")));
$("#start-bench").addEventListener("click", () => startRun("benchmark", $("#bench-form")));
$("#start-diag").addEventListener("click", () => startRun("diagnostics", $("#diag-form")));

/* ---------- run list ---------- */
function describeRun(r) {
  const c = r.config || {};
  if (r.kind === "solve") {
    return `solve · Currier ${c.currier_language || "?"} vs ${c.reference} · ${c.hypothesis} · ${c.iterations}×${c.restarts}`;
  }
  if (r.kind === "sweep") {
    const n = (c.references || []).length || "all";
    return `sweep · Currier ${c.currier_language || "?"} · ${c.hypothesis} · ${n} languages · ${c.iterations}×${c.restarts}`;
  }
  if (r.kind === "diagnostics") {
    return `diagnostics · Currier ${c.currier_language || "?"} · self-citation window ${c.window}`;
  }
  return `benchmark · ${c.reference} · ${c.mode || "substitution"} · ${c.cipher_chars} chars · ${c.iterations}×${c.restarts}`;
}

async function refreshRuns() {
  const runs = await apiFetch("/api/runs").then((r) => r.json());
  const list = $("#runs-list");
  if (!runs.length) {
    list.innerHTML = '<p class="hint">No runs yet.</p>';
    return;
  }
  list.innerHTML = runs
    .sort((a, b) => String(b.started).localeCompare(String(a.started)) || b.id - a.id)
    .map((r) => {
      const p = r.progress || {};
      const pct = p.total_iterations
        ? Math.round(
            (100 * ((p.restart || 0) * p.total_iterations + p.iteration)) /
              (p.total_iterations * (p.restarts || 1))
          )
        : 0;
      const prog = r.status === "running" ? ` · ${pct}%` : "";
      return `<div class="runrow" data-id="${r.id}">
        <div><b>#${r.id}</b> ${escapeHtml(describeRun(r))}
          <div class="meta">${escapeHtml(new Date(r.started).toLocaleTimeString())}${r.error ? " · " + escapeHtml(r.error) : ""}</div>
        </div>
        <span class="status ${["running", "done", "stopped", "error", "cancelled", "interrupted"].includes(r.status) ? r.status : ""}">${escapeHtml(r.status)}${prog}</span>
      </div>`;
    })
    .join("");
  list.querySelectorAll(".runrow").forEach((row) => {
    row.addEventListener("click", () => openDetail(parseInt(row.dataset.id, 10)));
  });
}

/* ---------- run detail ---------- */
function openDetail(id) {
  openRunId = id;
  $("#run-detail").classList.remove("hidden");
  if (detailTimer) clearInterval(detailTimer);
  pollDetail();
  detailTimer = setInterval(pollDetail, 1000);
  $("#run-detail").scrollIntoView({ behavior: "smooth" });
}

$("#close-detail").addEventListener("click", () => {
  openRunId = null;
  $("#run-detail").classList.add("hidden");
  if (detailTimer) clearInterval(detailTimer);
});

$("#stop-run").addEventListener("click", () => {
  if (openRunId) apiFetch(`/api/runs/${openRunId}/stop`, { method: "POST" });
});

async function pollDetail() {
  if (openRunId === null) return;
  const r = await apiFetch(`/api/runs/${openRunId}`).then((x) => x.json());
  $("#detail-title").textContent = `Run #${r.id} — ${describeRun(r)} [${r.status}]`;
  $("#stop-run").classList.toggle("hidden", r.status !== "running");

  const p = r.progress || {};
  if (p.total_iterations) {
    let total = p.total_iterations * (p.restarts || 1);
    let done = (p.restart || 0) * p.total_iterations + p.iteration;
    let prefix = "";
    if (p.n_langs) {
      done += (p.lang_index || 0) * total;
      total *= p.n_langs;
      prefix = `language ${(p.lang_index || 0) + 1}/${p.n_langs} (${p.language}) · `;
    }
    const phase = p.phase === "polishing" ? " · polishing key" : "";
    $("#bar-fill").style.width = `${(100 * done) / total}%`;
    $("#progress-text").textContent =
      prefix +
      `restart ${(p.restart || 0) + 1}/${p.restarts} · iteration ${p.iteration.toLocaleString()}/${p.total_iterations.toLocaleString()}` +
      ` · T=${(p.temperature || 0).toExponential(2)} · best score ${(p.best_score || 0).toFixed(4)}${phase}`;
  }
  drawChart(r.history || []);
  renderResult(r);
  if (r.status !== "running" && detailTimer) {
    clearInterval(detailTimer);
    detailTimer = null;
    refreshRuns();
  }
}

/* ---------- chart ---------- */
function drawChart(hist) {
  const cv = $("#chart");
  const ctx = cv.getContext("2d");
  ctx.clearRect(0, 0, cv.width, cv.height);
  if (hist.length < 2) return;
  let xmin = Infinity, xmax = -Infinity, ymin = Infinity, ymax = -Infinity;
  for (const [x, y] of hist) {
    xmin = Math.min(xmin, x); xmax = Math.max(xmax, x);
    ymin = Math.min(ymin, y); ymax = Math.max(ymax, y);
  }
  const pad = 44, W = cv.width, H = cv.height;
  const X = (x) => pad + ((x - xmin) / (xmax - xmin || 1)) * (W - pad - 12);
  const Y = (y) => H - 26 - ((y - ymin) / (ymax - ymin || 1)) * (H - 26 - 12);

  ctx.strokeStyle = "#cdbb93";
  ctx.fillStyle = "#6e5c40";
  ctx.font = "11px Georgia";
  for (let i = 0; i <= 4; i++) {
    const yv = ymin + ((ymax - ymin) * i) / 4;
    const ypix = Y(yv);
    ctx.beginPath(); ctx.moveTo(pad, ypix); ctx.lineTo(W - 12, ypix); ctx.stroke();
    ctx.fillText(yv.toFixed(3), 4, ypix + 4);
  }
  ctx.fillText("best score (bits) vs iteration", pad, H - 8);

  ctx.strokeStyle = "#8a3324";
  ctx.lineWidth = 1.6;
  ctx.beginPath();
  hist.forEach((h, i) => {
    if (i === 0) ctx.moveTo(X(h[0]), Y(h[1]));
    else ctx.lineTo(X(h[0]), Y(h[1]));
  });
  ctx.stroke();
  ctx.lineWidth = 1;
}

/* ---------- result rendering ---------- */
function scoreBoxes(items) {
  return `<div class="scores">${items
    .map(([l, v]) => `<div class="scorebox"><div class="v">${escapeHtml(v)}</div><div class="l">${escapeHtml(l)}</div></div>`)
    .join("")}</div>`;
}

function renderResult(r) {
  const el = $("#detail-body");
  if (r.status === "error") {
    el.innerHTML = `<div class="verdict">Run failed: ${escapeHtml(r.error)}</div>`;
    return;
  }
  const res = r.result;
  if (!res) { el.innerHTML = ""; return; }

  if (r.kind === "diagnostics") {
    const showdown = res.showdown
      ? `<h3>Model showdown: static lexicon vs copy-and-mutate (held-out)</h3>
         <div class="verdict">${escapeHtml(res.showdown_verdict || "")}</div>
         <table><tr><th>corpus</th><th>static bits/word</th><th>autocopy bits/word</th>
         <th>advantage</th><th>fitted &rho;</th></tr>${res.showdown
           .map(
             (row) =>
               `<tr><td>${escapeHtml(row.corpus)}</td>
                <td class="num">${row.static_bits_per_word.toFixed(3)}</td>
                <td class="num">${row.autocopy_bits_per_word.toFixed(3)}</td>
                <td class="num"><b>${row.autocopy_advantage_bits.toFixed(3)}</b></td>
                <td class="num">${row.rho.toFixed(2)}</td></tr>`
           )
           .join("")}</table>`
      : "";
    el.innerHTML =
      `<div class="verdict">${escapeHtml(res.verdict)}</div>` +
      `<table><tr><th>corpus</th><th>words</th><th>near-dup rate (&le;1 edit)</th>
       <th>exact-repeat rate</th><th>shuffled rate</th><th>locality excess</th></tr>${res.rows
         .map(
           (row) =>
             `<tr><td>${escapeHtml(row.corpus)}</td>
              <td class="num">${row.n_words.toLocaleString()}</td>
              <td class="num">${(row.near_rate * 100).toFixed(1)}%</td>
              <td class="num">${(row.exact_rate * 100).toFixed(1)}%</td>
              <td class="num">${(row.shuffled_near_rate * 100).toFixed(1)}%</td>
              <td class="num"><b>${(row.locality_excess * 100).toFixed(1)} pts</b></td></tr>`
         )
         .join("")}</table>` +
      showdown +
      (res.saved_to ? `<p class="hint">Saved to ${escapeHtml(res.saved_to)}</p>` : "");
    return;
  }

  if (r.kind === "sweep") {
    const best = res.table[0] || {};
    el.innerHTML =
      `<div class="verdict">${escapeHtml(res.note)}</div>` +
      `<h3>Ranked results (${res.table.length} languages)</h3>
       <table><tr><th>#</th><th>reference</th><th>family</th><th>gap closed</th>
       <th>dict matches</th><th>held-out</th><th>floor</th><th>ceiling</th><th>decoded sample</th></tr>${res.table
         .map(
           (row, i) =>
             `<tr><td class="num">${i + 1}</td><td>${escapeHtml(row.label)}</td>
              <td>${escapeHtml(row.family)}</td>
              <td class="num"><b>${(row.gap_closed * 100).toFixed(1)}%</b></td>
              <td class="num">${(row.word_match_rate * 100).toFixed(1)}%</td>
              <td class="num">${row.test_heldout.toFixed(3)}</td>
              <td class="num">${row.random_key_floor.toFixed(3)}</td>
              <td class="num">${row.reference_ceiling.toFixed(3)}</td>
              <td class="mono">${escapeHtml(row.sample)}</td></tr>`
         )
         .join("")}</table>` +
      (res.saved_to ? `<p class="hint">Saved to ${escapeHtml(res.saved_to)}</p>` : "");
    return;
  }

  if (r.kind === "benchmark") {
    el.innerHTML =
      scoreBoxes([
        ["letters recovered", (res.accuracy * 100).toFixed(1) + "%"],
        ["solver score", res.best_score.toFixed(4)],
        ["true-key score", res.true_key_score.toFixed(4)],
        ["random-key floor", res.random_key_score_mean.toFixed(4)],
        ["elapsed", res.elapsed_sec.toFixed(1) + "s"],
      ]) +
      `<div class="verdict">${
        res.accuracy > 0.95
          ? "The annealer recovered the cipher — the machinery works on solvable problems."
          : res.accuracy > 0.7
          ? "Partial recovery; raise iterations/restarts or cipher length."
          : "Recovery failed — increase iterations, restarts or cipher length."
      }</div>` +
      `<h3>Decoded vs truth (first 300 chars)</h3>
       <div class="sampletext mono">${escapeHtml(res.decoded_preview)}</div>
       <details><summary>plaintext</summary>
       <div class="sampletext mono">${escapeHtml(res.plaintext_preview)}</div></details>`;
    return;
  }

  const s = res.scores;
  const lockNote =
    res.locking && res.locking.length > 1
      ? `<p class="hint">Crib locking: ${res.locking
          .map((l) => `round ${l.round + 1} locked ${l.locked_tokens} tokens`)
          .join(" · ")}</p>`
      : "";
  el.innerHTML =
    scoreBoxes([
      ["held-out score", s.test_heldout.toFixed(4)],
      ["train best", s.train_best.toFixed(4)],
      ["random-key floor", s.random_key_floor.toFixed(4)],
      ["language ceiling", s.reference_ceiling.toFixed(4)],
      ["gap closed", (s.gap_closed * 100).toFixed(1) + "%"],
      ["dict word matches", (s.word_match_rate * 100).toFixed(1) + "%"],
    ]) +
    lockNote +
    `<div class="verdict">${escapeHtml(res.verdict)}</div>` +
    ((res.code_table || []).length
      ? `<h3>Recovered codebook (${res.code_table.length} entries)</h3>
         <div class="keygrid">${res.code_table
           .map(
             (row) =>
               `<div class="keycell">${escapeHtml(row.voynich_word)} &rarr; <b>${escapeHtml(row.plaintext_word)}</b></div>`
           )
           .join("")}</div>`
      : "") +
    `<h3>Decoded held-out sample</h3>
     <table><tr><th>folio.line</th><th>decoded</th></tr>${(res.decoded_sample || [])
       .map((d) => `<tr><td class="mono">${escapeHtml(d.ref)}</td><td class="mono">${escapeHtml(d.text)}</td></tr>`)
       .join("")}</table>` +
    `<details><summary>Best key (${(res.key || []).length} tokens)</summary>
     <div class="keygrid">${(res.key || [])
       .map((k) => {
         const states = Object.entries(k).filter(([n]) => n !== "token");
         const letters = states.map(([n, v]) => (states.length > 1 ? `${n.slice(0, 1)}:${v}` : v)).join(" ");
         return `<div class="keycell">${escapeHtml(k.token)} &rarr; <b>${escapeHtml(letters)}</b></div>`;
       })
       .join("")}</div></details>` +
    (res.saved_to ? `<p class="hint">Saved to ${escapeHtml(res.saved_to)}</p>` : "");
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}


/* ---------- retained versions and experiment custody ---------- */
const MAX_EXPERIMENT_BYTES = 128 * 1024 * 1024;
let datasetVersionIdentity = null;
let custodyBusy = false;

function custodyMessage(value) {
  $("#custody-message").textContent = value;
}

async function custodyAction(action) {
  if (custodyBusy) throw new Error("Another custody operation is active.");
  custodyBusy = true;
  const buttons = ["#export-run", "#finalize-run", "#archive-run", "#restore-experiment", "#restore-archive", "#import-private-corpus"];
  buttons.forEach(id => { const button = $(id); if (button) button.disabled = true; });
  try { return await action(); }
  catch (error) { custodyMessage(error.message); throw error; }
  finally {
    custodyBusy = false;
    buttons.forEach(id => { const button = $(id); if (button) button.disabled = false; });
  }
}

function archivePlan() {
  const form = $("#archive-plan-form");
  if (!form.reportValidity()) throw new Error("Complete the approved archive plan fields.");
  const plan = formConfig(form);
  if (!/^[0-9a-f]{64}$/.test(plan.sha256 || "") || !/^[0-9a-f]{128}$/.test(plan.sha512 || "")) {
    throw new Error("The archive plan digests are invalid.");
  }
  return plan;
}

function renderDatasetVersions(datasets) {
  const identity = JSON.stringify(datasets);
  if (identity === datasetVersionIdentity) return;
  datasetVersionIdentity = identity;
  const container = $("#dataset-versions");
  container.replaceChildren();
  for (const [key, record] of Object.entries(datasets)) {
    const versions = record.versions || [];
    if (!versions.length) continue;
    const row = document.createElement("div");
    row.className = "grid";
    const label = document.createElement("label");
    label.textContent = key + " · " + (record.selected?.trust || "unselected");
    const select = document.createElement("select");
    for (const version of versions) {
      const option = document.createElement("option");
      option.value = version.version_id;
      option.textContent = version.version_id.slice(0, 16) + " · " + version.derived.bytes.toLocaleString() + " bytes";
      option.selected = record.selected?.version_id === version.version_id;
      select.append(option);
    }
    label.append(select);
    const use = document.createElement("button");
    use.textContent = "Use selected version";
    use.addEventListener("click", () => custodyAction(async () => {
      const authoritative = $("#corpus-authenticated").checked;
      const packet = $("#corpus-attestation").value.trim();
      if (authoritative && !packet) throw new Error("Select the authority packet for this corpus version.");
      const result = await apiFetch("/api/data/" + encodeURIComponent(key) + "/select", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version_id: select.value, authoritative, attestation_path: authoritative ? packet : null }),
      }).then(response => response.json());
      custodyMessage(key + " selected as " + result.trust + " · " + result.version_id);
      await refreshData();
    }));
    row.append(label, use);
    container.append(row);
  }
}

$("#import-private-corpus").addEventListener("click", () => custodyAction(async () => {
  const form = $("#private-corpus-form");
  if (!form.reportValidity()) return;
  const files = Array.from(form.elements.sources.files);
  if (!files.length || files.length > 16 ||
      files.some(file => file.size > 32 * 1024 * 1024) ||
      files.reduce((sum, file) => sum + file.size, 0) > MAX_EXPERIMENT_BYTES) {
    throw new Error("Select up to 16 files, at most 32 MiB each and 128 MiB in total.");
  }
  const body = new FormData();
  body.set("key", form.elements.key.value);
  body.set("already_normalized", String(form.elements.already_normalized.checked));
  body.set("custody_plan", "{}");
  for (const file of files) body.append("sources", file, file.name);
  const identity = await apiFetch("/api/data/import", { method: "POST", body }).then(response => response.json());
  form.elements.sources.value = "";
  custodyMessage("Private version retained: " + identity.version_id + ". Select it explicitly for new runs.");
  await refreshData();
}));

$("#export-run").addEventListener("click", () => custodyAction(async () => {
  if (openRunId === null) return;
  const response = await apiFetch("/api/runs/" + openRunId + "/export");
  const bytes = await response.blob();
  if (bytes.size > MAX_EXPERIMENT_BYTES) throw new Error("The experiment exceeds the export limit.");
  const url = URL.createObjectURL(bytes);
  const link = document.createElement("a");
  link.href = url;
  link.download = "voynich-run-" + openRunId + ".zip";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
  custodyMessage("Experiment export requested. This portable copy contains the retained input and result bytes.");
}));

$("#restore-experiment").addEventListener("click", () => $("#restore-experiment-file").click());
$("#restore-experiment-file").addEventListener("change", event => custodyAction(async () => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > MAX_EXPERIMENT_BYTES) throw new Error("The experiment exceeds the restore limit.");
  const restored = await apiFetch("/api/runs/restore", {
    method: "POST", headers: { "Content-Type": "application/zip" }, body: file,
  }).then(response => response.json());
  event.target.value = "";
  custodyMessage("Restored run #" + restored.id + " · original status " + restored.status + " · " + restored.custody);
  await refreshRuns();
  openDetail(restored.id);
}));

$("#finalize-run").addEventListener("click", () => custodyAction(async () => {
  if (openRunId === null) return;
  const result = await apiFetch("/api/runs/" + openRunId + "/finalize", { method: "POST" }).then(response => response.json());
  custodyMessage("Authenticated checkpoint: " + result.manifest_sha512 + ". Authentication does not establish scientific correctness.");
  await pollDetail();
}));

$("#archive-run").addEventListener("click", () => custodyAction(async () => {
  if (openRunId === null) return;
  await apiFetch("/api/runs/" + openRunId + "/archive", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(archivePlan()),
  });
  custodyMessage("Encrypted archive retained under the selected custody plan.");
}));

$("#restore-archive").addEventListener("click", () => custodyAction(async () => {
  const result = await apiFetch("/api/runs/restore-archive", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(archivePlan()),
  }).then(response => response.json());
  custodyMessage("Restored encrypted run #" + result.id + " · original status " + result.status);
  await refreshRuns();
  openDetail(result.id);
}));

/* ---------- boot ---------- */
if (localCapability) {
  refreshData();
  refreshRuns();
  setInterval(() => { if (localCapability) refreshRuns(); }, 3000);
  setInterval(() => { if (localCapability) refreshData(); }, 10000);
} else {
  showApiError("Open this window from the current workbench launch.");
}
