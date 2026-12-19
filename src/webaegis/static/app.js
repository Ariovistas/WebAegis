// WebAegis web UI. Plain DOM, no build step. Every value from the API is written with
// textContent (never innerHTML), so finding titles and paths cannot inject markup.
"use strict";

const SEVS = ["critical", "high", "medium", "low", "info"];
const S = { session: null, meta: null, csrf: null };

// --- tiny DOM helper -------------------------------------------------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);
// Native replaceChildren() would print "null" for a skipped section, so filter first.
const fill = (el, ...kids) => el.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
const pill = (text, cls) => h("span", { class: "pill " + (cls || "") }, text);
const sev = (s) => pill(s, "sev-" + s);
const when = (t) => (t ? new Date(t).toLocaleString() : "");
const short = (id) => (id || "").slice(0, 16);
const can = (perm) => S.session && S.session.permissions.includes(perm);

function toast(msg, bad) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

// --- API -------------------------------------------------------------------------------------
async function api(path, opts = {}) {
  const headers = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (opts.method && opts.method !== "GET" && S.csrf) headers["X-CSRF-Token"] = S.csrf;
  const res = await fetch("/api/v1" + path, {
    method: opts.method || "GET", headers, credentials: "same-origin",
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && !opts.quiet) { showLogin(); throw new Error("Please sign in again."); }
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    let detail = data && (data.detail?.message || data.detail || data.message);
    if (Array.isArray(detail)) detail = detail.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join("; ");
    throw new Error(typeof detail === "string" ? detail : `Request failed (${res.status})`);
  }
  return data;
}
async function all(path) {
  const items = [];
  let cursor = null;
  do {
    const page = await api(path + (path.includes("?") ? "&" : "?") + "limit=200" + (cursor ? "&cursor=" + cursor : ""));
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor && items.length < 5000);
  return items;
}

// --- session ---------------------------------------------------------------------------------
function showLogin() {
  S.session = null;
  $("login").hidden = false;
  $("view").hidden = $("nav").hidden = $("who").hidden = true;
  $("drawer").hidden = true;
  $("login-user").focus();
}

async function startSession(sess) {
  S.session = sess;
  S.csrf = sess.csrf_token;
  $("login").hidden = true;
  $("view").hidden = $("nav").hidden = $("who").hidden = false;
  $("who-name").textContent = sess.username;
  $("who-role").textContent = sess.role;
  for (const a of document.querySelectorAll("#nav a[data-perm]")) a.hidden = !can(a.dataset.perm);
  S.meta = await api("/meta");
  $("version").textContent = "v" + S.meta.version;
  route();
}

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("login-error").textContent = "";
  try {
    const sess = await api("/auth/login", { method: "POST", quiet: true,
      body: { username: $("login-user").value, password: $("login-pass").value } });
    $("login-pass").value = "";
    await startSession(sess);
  } catch (e) { $("login-error").textContent = e.message; }
});
$("logout").addEventListener("click", async () => {
  try { await api("/auth/logout", { method: "POST" }); } catch (_) { /* already gone */ }
  showLogin();
});
$("drawer-close").addEventListener("click", () => ($("drawer").hidden = true));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("drawer").hidden = true; });

// --- router ----------------------------------------------------------------------------------
const ROUTES = {
  "": viewOverview, runs: viewRuns, run: viewRun, compare: viewCompare, comparison: viewComparison,
  exceptions: viewExceptions, policy: viewPolicy, exports: viewExports, audit: viewAudit, admin: viewAdmin,
};
let polling = null;
async function route() {
  if (!S.session) return;
  clearTimeout(polling);
  const [name, arg] = location.hash.replace(/^#\/?/, "").split("/");
  for (const a of document.querySelectorAll("#nav a")) a.classList.toggle("active", a.dataset.route === (name || ""));
  const view = $("view");
  fill(view, h("p", { class: "muted" }, "Loading…"));
  try { await (ROUTES[name] || viewOverview)(view, arg && decodeURIComponent(arg)); }
  catch (e) { fill(view, h("div", { class: "card error" }, e.message)); }
}
window.addEventListener("hashchange", route);

// --- shared pieces ---------------------------------------------------------------------------
function sevBar(counts) {
  const total = SEVS.reduce((n, s) => n + (counts[s] || 0), 0);
  const bar = h("div", { class: "sevbar", title: SEVS.map((s) => `${s}: ${counts[s] || 0}`).join(", ") });
  for (const s of SEVS) {
    if (!counts[s]) continue;
    const seg = h("span", { class: "s-" + s });
    seg.style.width = (100 * counts[s] / total) + "%";
    bar.append(seg);
  }
  return h("div", { class: "row" }, bar, h("span", { class: "muted" }, total + (total === 1 ? " finding" : " findings")));
}
function table(headers, rows) {
  return h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))),
    h("tbody", {}, rows)));
}
function runLink(r) {
  return h("a", { href: "#/run/" + r.id }, r.snapshot_label || short(r.id));
}

// --- overview --------------------------------------------------------------------------------
async function viewOverview(view) {
  const [stats, projects, runs] = await Promise.all([api("/stats"), api("/projects"), all("/runs")]);
  const runCount = Object.values(stats.runs).reduce((a, b) => a + b, 0);
  const tiles = [["Projects", stats.projects], ["Runs", runCount], ["Findings tracked", stats.findings],
    ["Active exceptions", stats.exceptions], ["Audit events", stats.audit_events]];
  fill(view, 
    h("div", { class: "spread" }, h("div", {}, h("h1", {}, "Overview"),
      h("p", { class: "muted" }, `Schema v${stats.schema_version}, workers run ${stats.isolation} isolated.`)),
      h("a", { href: "#/runs" }, h("button", { type: "button" }, "New run"))),
    h("div", { class: "grid cols4" }, tiles.map(([l, n]) => h("div", { class: "card stat" },
      h("div", { class: "n" }, n), h("div", { class: "l" }, l)))),
    h("h2", {}, "Projects"),
    h("div", { class: "grid cols2" }, projects.map((p) => h("div", { class: "card" },
      h("div", { class: "spread" }, h("strong", {}, p.name), pill(p.open_findings + " open")),
      h("p", { class: "muted" }, p.description || "No description"),
      h("p", {}, `${p.runs} runs. `, p.latest_run ? h("a", { href: "#/run/" + p.latest_run }, "Latest run") : "No runs yet")))),
    h("h2", {}, "Recent runs"),
    runsTable(runs.slice(0, 8)));
}
function runsTable(runs) {
  if (!runs.length) return h("p", { class: "empty" }, "No runs yet. Start one from Runs, or run `webaegis demo`.");
  return table(["Snapshot", "Profile", "Status", "Findings", "Started"], runs.map((r) =>
    h("tr", { class: "click", onclick: () => (location.hash = "#/run/" + r.id) },
      h("td", {}, runLink(r), h("div", { class: "muted mono" }, short(r.id))), h("td", {}, r.profile),
      h("td", {}, pill(r.status, "st-" + r.status)), h("td", {}, sevBar(r.findings_by_severity)),
      h("td", {}, when(r.created_at)))));
}

// --- runs ------------------------------------------------------------------------------------
async function viewRuns(view) {
  const [runs, projects, snaps] = await Promise.all([all("/runs"), api("/projects"), api("/snapshots")]);
  const proj = h("select", { id: "nr-project" }, projects.map((p) => h("option", { value: p.name }, p.name)));
  const root = h("input", { id: "nr-root", placeholder: "/path/inside/an/approved/scope", required: true });
  const label = h("input", { id: "nr-label", placeholder: "optional label", maxlength: 60 });
  const profile = h("select", { id: "nr-profile" }, S.meta.profiles && Object.keys(S.meta.profiles).map((p) =>
    h("option", { value: p, title: S.meta.profile_descriptions?.[p] || "" }, p)));
  const err = h("p", { class: "error" });
  const form = h("form", { class: "card", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const snap = await api("/snapshots", { method: "POST", body: { root: root.value, label: label.value || null, project: proj.value } });
      const run = await api("/runs", { method: "POST", body: { snapshot_id: snap.id, profile: profile.value } });
      toast(`Snapshot of ${snap.files} files queued for analysis`);
      location.hash = "#/run/" + run.id;
    } catch (x) { err.textContent = x.message; }
  } },
  h("h2", {}, "Start a run"),
  h("p", { class: "muted" }, "The folder is copied into an immutable snapshot first. It must be inside a scope an admin approved."),
  h("div", { class: "row" }, h("label", {}, "Project", proj), h("label", {}, "Folder", root), h("label", {}, "Label", label),
    h("label", {}, "Profile", profile), h("button", { type: "submit", disabled: !can("run.create") }, "Snapshot and analyze")), err);
  const rerun = snaps.filter((s) => !s.source_purged_at).slice(-8).reverse();
  fill(view, h("h1", {}, "Runs"), form,
    rerun.length ? h("div", { class: "card" }, h("h3", {}, "Re-run a snapshot"), h("div", { class: "row" },
      rerun.map((s) => h("button", { class: "ghost", type: "button", onclick: async () => {
        try { const r = await api("/runs", { method: "POST", body: { snapshot_id: s.id, profile: profile.value } });
          location.hash = "#/run/" + r.id; } catch (x) { toast(x.message, true); }
      } }, s.label || short(s.id))))) : null,
    h("h2", {}, "All runs"), runsTable(runs));
}

async function viewRun(view, id) {
  const run = await api("/runs/" + id);
  const live = run.status === "QUEUED" || run.status === "RUNNING";
  const head = h("div", { class: "spread" },
    h("div", {}, h("h1", {}, run.snapshot_label || run.id),
      h("div", { class: "muted mono" }, `${run.id} · profile ${run.profile} · by ${run.actor} · ${when(run.created_at)}`)),
    h("div", { class: "row" }, pill(run.status, "st-" + run.status),
      live && can("run.cancel") ? h("button", { class: "danger", type: "button", onclick: async () => {
        await api(`/runs/${id}/cancel`, { method: "POST" }); route(); } }, "Cancel") : null));
  if (run.status_reason) head.append(h("p", { class: "muted" }, run.status_reason));
  const done = run.progress.filter((p) => ["ok", "failed", "crashed", "timeout", "canceled"].includes(p.status)).length;
  const bar = h("div", { class: "bar" }, h("span", {}));
  bar.firstChild.style.width = (100 * done / Math.max(1, run.progress.length)) + "%";
  const progress = h("div", { class: "card" }, h("h3", {}, "Checks"), bar,
    table(["Check", "Attempt", "Status", "Isolation"], run.progress.map((p) => h("tr", {},
      h("td", {}, p.adapter), h("td", {}, p.attempt_no || "-"), h("td", {}, p.status + (p.exit_detail ? ` (${p.exit_detail})` : "")),
      h("td", {}, p.isolation || "")))));
  if (live) {
    fill(view, head, progress);
    polling = setTimeout(route, 1200);
    return;
  }
  const [gates, cov] = await Promise.all([api(`/runs/${id}/gates`), api(`/runs/${id}/coverage`)]);
  const gateBox = h("div", { class: "card" }, h("h3", {}, "Policy gate"));
  const renderGate = (g) => {
    fill(gateBox, h("h3", {}, "Policy gate"));
    if (!g) { gateBox.append(h("p", { class: "muted" }, "Not evaluated yet.")); }
    else {
      gateBox.append(h("div", { class: "row" }, pill(g.verdict, "verdict v-" + g.verdict),
        h("span", { class: "muted" }, g.evaluated_at ? when(g.evaluated_at) : `exit code ${g.exit_code}`)),
      h("ul", { class: "reasons" }, (g.reasons || []).slice(0, 12).map((r) =>
        h("li", {}, pill(r.verdict, "v-" + r.verdict), " ", r.detail))));
    }
    if (can("gate.evaluate")) gateBox.append(h("button", { type: "button", class: "ghost", onclick: async () => {
      try { renderGate(await api("/gates", { method: "POST", body: { run_id: id } })); } catch (x) { toast(x.message, true); }
    } }, "Evaluate with current policy"));
  };
  renderGate(gates[0]);
  const covBox = h("div", { class: "card" }, h("h3", {}, "Coverage"), table(["Check", "Result", "Files", "Notes"],
    cov.summary.map((c) => h("tr", {}, h("td", {}, c.adapter), h("td", {}, pill(c.state, "cv-" + c.state)),
      h("td", {}, c.assets), h("td", { class: "muted" }, c.notes.join("; "))))));
  const exportBox = can("export.create") ? h("div", { class: "card" }, h("h3", {}, "Export"), h("div", { class: "row" },
    S.meta.export_formats.map((f) => h("button", { class: "ghost", type: "button", onclick: async () => {
      try { const x = await api(`/runs/${id}/exports`, { method: "POST", body: { format: f } });
        toast(`${f.toUpperCase()} export ready`); window.location = `/api/v1/exports/${x.id}/download`; }
      catch (e) { toast(e.message, true); }
    } }, f.toUpperCase())))) : null;
  fill(view, head, h("div", { class: "grid cols2" }, gateBox, covBox), progress, exportBox,
    h("h2", {}, "Findings"), await findingsPanel(id));
}

async function findingsPanel(runId) {
  const box = h("div", {});
  const f = { severity: h("select", {}, h("option", { value: "" }, "any severity"), SEVS.map((s) => h("option", { value: s }, s + " and above"))),
    state: h("select", {}, h("option", { value: "" }, "any state"), S.meta.states.map((s) => h("option", { value: s }, s))),
    adapter: h("select", {}, h("option", { value: "" }, "any check"), ["static", "secrets", "dependencies", "openapi", "headers", "passive"].map((a) => h("option", { value: a }, a))),
    q: h("input", { placeholder: "search title or path", maxlength: 100 }) };
  const list = h("div", {});
  async function load() {
    const qs = new URLSearchParams(Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]).filter(([, v]) => v)));
    const page = await api(`/runs/${runId}/findings?limit=500&` + qs);
    if (!page.items.length) { fill(list, h("p", { class: "empty" }, "No findings match.")); return; }
    fill(list, table(["Severity", "Finding", "Location", "Check", "State"], page.items.map((x) =>
      h("tr", { class: "click", onclick: () => openFinding(x.id) },
        h("td", {}, sev(x.severity)), h("td", {}, x.title, h("div", { class: "muted mono" }, x.rule_id)),
        h("td", { class: "mono" }, x.location), h("td", {}, x.adapter),
        h("td", {}, pill(x.state + (x.suppressed ? "" : x.state === "accepted_risk" || x.state === "false_positive" ? " (expired)" : "")))))));
  }
  for (const el of Object.values(f)) el.addEventListener(el.tagName === "INPUT" ? "input" : "change", load);
  box.append(h("div", { class: "row card" }, Object.values(f)), list);
  await load();
  return box;
}

// --- finding drawer --------------------------------------------------------------------------
const NEXT = { open: ["confirmed", "false_positive", "accepted_risk", "fix_proposed"],
  confirmed: ["false_positive", "accepted_risk", "fix_proposed", "open"],
  fix_proposed: ["verified_resolved", "confirmed", "open"], verified_resolved: ["open"],
  false_positive: ["open"], accepted_risk: ["open"] };
const NEED_EXPIRY = ["false_positive", "accepted_risk"];

async function openFinding(id) {
  const f = await api("/findings/" + id);
  const body = $("drawer-body");
  const choices = (NEXT[f.state] || []).filter((s) => can(s === "verified_resolved" ? "triage.verify" :
    NEED_EXPIRY.includes(s) ? "triage.suppress" : "triage.basic"));
  const state = h("select", {}, choices.map((s) => h("option", { value: s }, s)));
  const reason = h("textarea", { maxlength: 500, placeholder: "Why? This is kept in the audit log." });
  const expires = h("input", { type: "date" });
  const comparison = h("input", { placeholder: "comparison id (for verified_resolved)" });
  const err = h("p", { class: "error" });
  const sync = () => { expires.parentElement.hidden = !NEED_EXPIRY.includes(state.value);
    comparison.parentElement.hidden = state.value !== "verified_resolved"; };
  state.addEventListener("change", sync);
  const form = choices.length ? h("form", { class: "card", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      await api(`/findings/${id}/decisions`, { method: "POST", body: { state: state.value, reason: reason.value,
        expected_revision: f.revision, expires_at: expires.value ? expires.value + "T23:59:59Z" : null,
        comparison_id: comparison.value || null } });
      toast("Decision recorded"); openFinding(id);
    } catch (x) { err.textContent = x.message; }
  } }, h("h3", {}, "Record a decision"), h("label", {}, "New state", state), h("label", {}, "Reason", reason),
  h("label", {}, "Exception expires (max 365 days)", expires), h("label", {}, "Comparison", comparison),
  h("button", { type: "submit" }, "Save decision"), err) : h("p", { class: "muted" }, `Your role (${S.session.role}) cannot change this finding's state.`);
  fill(body, 
    h("div", { class: "row" }, sev(f.severity), pill(f.state), pill(f.confidence + " confidence")),
    h("h2", {}, f.title),
    h("p", {}, f.message || ""),
    h("dl", { class: "kv" },
      h("dt", {}, "Rule"), h("dd", { class: "mono" }, f.rule_id),
      h("dt", {}, "Check"), h("dd", {}, f.adapter),
      h("dt", {}, "Location"), h("dd", { class: "mono" }, f.location),
      f.cwe ? [h("dt", {}, "CWE"), h("dd", {}, f.cwe)] : null,
      h("dt", {}, "Fix"), h("dd", {}, f.remediation || "See the rule catalog."),
      h("dt", {}, "Evidence digest"), h("dd", { class: "mono" }, short(f.evidence_digest) + "…"),
      h("dt", {}, "Seen in"), h("dd", {}, f.seen_in_runs.map((r) => h("a", { href: "#/run/" + r }, short(r) + " ")))),
    f.meta && Object.keys(f.meta).length ? h("pre", {}, JSON.stringify(f.meta, null, 2)) : null,
    f.associations.length ? [h("h3", {}, "Possible moves"), h("ul", {}, f.associations.map((a) => h("li", {},
      `${a.kind} (${a.confidence}): ${a.state}`)))] : null,
    form,
    h("h3", {}, "History"),
    f.history.length ? h("ul", { class: "timeline" }, f.history.map((d) => h("li", {},
      h("strong", {}, d.state), ` by ${d.actor} (${d.role}), ${when(d.created_at)}`,
      h("div", { class: "muted" }, d.reason), d.expires_at ? h("div", { class: "muted" }, "until " + when(d.expires_at)) : null)))
      : h("p", { class: "muted" }, "No decisions yet."));
  sync();
  $("drawer").hidden = false;
}

// --- compare ---------------------------------------------------------------------------------
async function viewCompare(view) {
  const runs = (await all("/runs")).filter((r) => r.status === "COMPLETE" || r.status === "PARTIAL");
  const opt = () => runs.map((r) => h("option", { value: r.id }, `${r.snapshot_label} · ${r.profile} · ${short(r.id)}`));
  const base = h("select", {}, opt()), cand = h("select", {}, opt());
  if (runs.length > 1) cand.selectedIndex = 0, base.selectedIndex = 1;
  const err = h("p", { class: "error" });
  fill(view, h("h1", {}, "Compare runs"),
    h("p", { class: "muted" }, "A finding only counts as resolved when the candidate run fully checked the same file with the same checks and advisory data."),
    h("form", { class: "card row", onsubmit: async (e) => {
      e.preventDefault();
      try { const c = await api("/comparisons", { method: "POST", body: { baseline_run: base.value, candidate_run: cand.value } });
        location.hash = "#/comparison/" + c.id; } catch (x) { err.textContent = x.message; }
    } }, h("label", {}, "Baseline", base), h("label", {}, "Candidate", cand), h("button", { type: "submit" }, "Compare"), err));
}

async function viewComparison(view, id) {
  const c = await api("/comparisons/" + id);
  const section = (title, ids, note) => h("div", { class: "card" }, h("h3", {}, `${title} (${ids.length})`),
    ids.length ? table(["Severity", "Rule", "Location", note ? "Why" : ""], ids.map((fid) => {
      const d = c.details[fid] || {};
      return h("tr", { class: "click", onclick: () => openFinding(fid) }, h("td", {}, sev(d.severity)),
        h("td", { class: "mono" }, d.rule_id), h("td", { class: "mono" }, d.location),
        h("td", { class: "muted" }, note ? c.indeterminate_reasons[fid] || "" : ""));
    })) : h("p", { class: "muted" }, "None."));
  fill(view, h("h1", {}, "Comparison"),
    h("p", { class: "muted mono" }, `${c.id}: `, h("a", { href: "#/run/" + c.baseline }, short(c.baseline)), " → ",
      h("a", { href: "#/run/" + c.candidate }, short(c.candidate))),
    c.compatible ? null : h("div", { class: "card error" }, "These runs are not comparable: " + c.problems.join(", ")),
    h("div", { class: "grid cols4" }, [["New", c.new], ["Persistent", c.persistent], ["Resolved", c.candidate_resolved],
      ["Undecided", c.indeterminate]].map(([l, ids]) => h("div", { class: "card stat" }, h("div", { class: "n" }, ids.length), h("div", { class: "l" }, l)))),
    section("Resolved in candidate", c.candidate_resolved), section("New in candidate", c.new),
    section("Cannot tell yet", c.indeterminate, true),
    c.associations.length ? h("div", { class: "card" }, h("h3", {}, "Possible moves for a reviewer"),
      table(["Kind", "Confidence", "State", ""], c.associations.map((a) => h("tr", {}, h("td", {}, a.kind),
        h("td", {}, a.confidence), h("td", {}, a.state),
        h("td", {}, a.state === "proposed" && can("association.decide") ? [
          h("button", { type: "button", onclick: () => decideAssoc(a.id, true) }, "Same issue"), " ",
          h("button", { type: "button", class: "ghost", onclick: () => decideAssoc(a.id, false) }, "Different")] : ""))))) : null,
    h("p", { class: "muted" }, "Use this comparison id when marking a finding verified_resolved: ", h("code", {}, c.id)));
}
async function decideAssoc(id, accept) {
  try { await api(`/associations/${id}/decision`, { method: "POST", body: { accept } }); route(); }
  catch (x) { toast(x.message, true); }
}

// --- exceptions, policy ----------------------------------------------------------------------
async function viewExceptions(view) {
  const rows = await api("/exceptions");
  fill(view, h("h1", {}, "Exceptions"),
    h("p", { class: "muted" }, "False positives and accepted risks. Each one expires; after that the finding blocks the gate again."),
    rows.length ? table(["Severity", "Finding", "State", "Expires", "Left"], rows.map((f) =>
      h("tr", { class: "click", onclick: () => openFinding(f.id) }, h("td", {}, sev(f.severity)),
        h("td", {}, f.title, h("div", { class: "muted mono" }, f.location)), h("td", {}, pill(f.state)),
        h("td", {}, when(f.exception_expires_at)), h("td", {}, f.expired ? pill("expired", "v-FAIL") : `${f.days_left} days`))))
      : h("p", { class: "empty" }, "No exceptions."));
}

async function viewPolicy(view) {
  const p = await api("/policy");
  const editor = h("textarea", { class: "mono", rows: 16 });
  editor.value = JSON.stringify(p.policy, null, 2);
  editor.style.minHeight = "280px";
  const err = h("p", { class: "error" });
  fill(view, h("h1", {}, "Policy"),
    h("p", { class: "muted" }, "The gate is ERROR, then INCOMPLETE, then FAIL, then PASS. Missing coverage never turns into a pass."),
    h("div", { class: "grid cols2" },
      h("div", { class: "card" }, h("h3", {}, `Current revision ${p.revision ? short(p.revision) : "(default)"}`), editor,
        can("policy.update") ? h("button", { type: "button", onclick: async () => {
          err.textContent = "";
          try { await api("/policy", { method: "PUT", body: JSON.parse(editor.value) }); toast("Policy saved"); route(); }
          catch (x) { err.textContent = x.message; }
        } }, "Save new revision") : h("p", { class: "muted" }, "Only an admin can change the policy."), err),
      h("div", { class: "card" }, h("h3", {}, "History"), p.history.length ? table(["Revision", "By", "When"],
        p.history.map((r) => h("tr", {}, h("td", { class: "mono" }, short(r.id)), h("td", {}, r.created_by), h("td", {}, when(r.created_at)))))
        : h("p", { class: "muted" }, "Using the built-in default."))));
}

// --- exports, audit, admin -------------------------------------------------------------------
async function viewExports(view) {
  const rows = await api("/exports");
  fill(view, h("h1", {}, "Exports"),
    h("p", { class: "muted" }, "Every export is stored once by its SHA-256 and checked again on download."),
    rows.length ? table(["Run", "Format", "Size", "By", "When", ""], rows.map((x) => h("tr", {},
      h("td", {}, h("a", { href: "#/run/" + x.run_id }, short(x.run_id))), h("td", {}, x.format.toUpperCase()),
      h("td", {}, (x.size / 1024).toFixed(1) + " KB"), h("td", {}, x.created_by), h("td", {}, when(x.created_at)),
      h("td", {}, h("a", { href: `/api/v1/exports/${x.id}/download` }, "Download")))))
      : h("p", { class: "empty" }, "No exports yet. Open a run and pick a format."));
}

async function viewAudit(view) {
  const [check, events] = await Promise.all([api("/audit/verify"), api("/audit?limit=200")]);
  fill(view, h("h1", {}, "Audit log"),
    h("div", { class: "card row" }, pill(check.ok ? "chain intact" : "chain broken", check.ok ? "v-PASS" : "v-FAIL"),
      h("span", {}, `${check.events} events`), h("span", { class: "muted mono" }, "head " + short(check.head?.hash || ""))),
    table(["#", "When", "Who", "Action", "Entity"], events.map((e) => h("tr", {}, h("td", {}, e.seq),
      h("td", {}, when(e.ts)), h("td", {}, e.actor), h("td", { class: "mono" }, e.action), h("td", { class: "mono" }, e.entity || "")))));
}

async function viewAdmin(view) {
  const [users, scopes, projects] = await Promise.all([api("/users"), api("/scopes"), api("/projects")]);
  const u = { username: h("input", { required: true, maxlength: 40 }),
    role: h("select", {}, ["operator", "reviewer", "admin"].map((r) => h("option", { value: r }, r))),
    password: h("input", { type: "password", required: true, minlength: 12, autocomplete: "new-password" }) };
  const sc = { project: h("select", {}, projects.map((p) => h("option", { value: p.name }, p.name))),
    root: h("input", { required: true, placeholder: "/absolute/folder" }), purpose: h("input", { required: true }),
    days: h("input", { type: "number", min: 1, max: 365, value: 30 }) };
  const err = h("p", { class: "error" });
  const post = (path, body) => async (e) => {
    e.preventDefault(); err.textContent = "";
    try { await api(path, { method: "POST", body: body() }); toast("Saved"); route(); } catch (x) { err.textContent = x.message; }
  };
  fill(view, h("h1", {}, "Admin"), err,
    h("div", { class: "grid cols2" },
      h("div", { class: "card" }, h("h3", {}, "Users"), table(["User", "Role", "Status", ""], users.map((x) => h("tr", {},
        h("td", {}, x.username), h("td", {}, x.role), h("td", {}, x.disabled_at ? "disabled" : "active"),
        h("td", {}, !x.disabled_at && x.username !== S.session.username ? h("button", { class: "ghost", type: "button",
          onclick: async () => { try { await api(`/users/${x.username}/disable`, { method: "POST" }); route(); } catch (y) { toast(y.message, true); } } }, "Disable") : "")))),
        h("form", { class: "row", onsubmit: post("/users", () => ({ username: u.username.value, role: u.role.value, password: u.password.value })) },
          h("label", {}, "Username", u.username), h("label", {}, "Role", u.role), h("label", {}, "Password", u.password),
          h("button", { type: "submit" }, "Add user"))),
      h("div", { class: "card" }, h("h3", {}, "Approved scopes"), table(["Project", "Folder", "Purpose", "Expires", ""],
        scopes.map((s) => h("tr", {}, h("td", {}, projects.find((p) => p.id === s.project_id)?.name || ""),
          h("td", { class: "mono" }, s.root_name), h("td", {}, s.purpose), h("td", {}, s.active ? when(s.expires_at) : "inactive"),
          h("td", {}, s.active ? h("button", { class: "ghost", type: "button", onclick: async () => {
            try { await api(`/scopes/${s.id}/revoke`, { method: "POST" }); route(); } catch (y) { toast(y.message, true); } } }, "Revoke") : "")))),
        h("form", { class: "row", onsubmit: post("/scopes", () => ({ project: sc.project.value, root: sc.root.value, purpose: sc.purpose.value, days: Number(sc.days.value) })) },
          h("label", {}, "Project", sc.project), h("label", {}, "Folder", sc.root), h("label", {}, "Purpose", sc.purpose),
          h("label", {}, "Days", sc.days), h("button", { type: "submit" }, "Approve scope")))));
}

// --- boot ------------------------------------------------------------------------------------
(async () => {
  try { await startSession(await api("/auth/session", { quiet: true })); } catch (_) { showLogin(); }
})();
