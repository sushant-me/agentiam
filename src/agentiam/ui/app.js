const state = {
  adminToken: null,
  status: null,
  tokens: [],
};

const $ = (id) => document.getElementById(id);

function setConnected(on) {
  $("conn-dot").classList.toggle("on", on);
  $("conn-label").textContent = on ? "connected" : "not connected";
}

function toast(message) {
  const node = $("toast");
  node.textContent = message;
  node.hidden = false;
  clearTimeout(node._timer);
  node._timer = setTimeout(() => { node.hidden = true; }, 2600);
}

async function readError(response) {
  let data = {};
  try { data = await response.json(); } catch (_) { /* keep generic message */ }
  const error = new Error(data.detail || `HTTP ${response.status}`);
  error.denied = data.denied || "request_failed";
  error.status = response.status;
  throw error;
}

async function api(path, { method = "GET", body, token, admin = false } = {}) {
  const headers = {};
  if (admin && state.adminToken) headers["X-AgentIAM-Admin"] = state.adminToken;
  if (token) headers["X-AgentIAM-Token"] = token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) await readError(response);
  return response.json();
}

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text === undefined || text === null ? "" : String(text);
  if (className) td.className = className;
  return td;
}

function showResult(target, kind, title, rows, body) {
  const node = $(target);
  node.className = `result ${kind}`;
  node.replaceChildren();
  const heading = document.createElement("h4");
  heading.textContent = title;
  node.appendChild(heading);
  if (rows) {
    const dl = document.createElement("dl");
    for (const [label, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value === undefined || value === null ? "" : String(value);
      dl.append(dt, dd);
    }
    node.appendChild(dl);
  }
  if (body !== undefined && body !== null) {
    const pre = document.createElement("pre");
    pre.textContent = typeof body === "string" ? body : JSON.stringify(body, null, 2);
    node.appendChild(pre);
  }
}

function showDenial(target, error) {
  showResult(target, "deny", `Denied: ${error.denied}`, [
    ["HTTP status", error.status],
    ["Detail", error.message],
  ]);
}

function shortJti(jti) {
  if (!jti) return "-";
  return jti.length > 16 ? `${jti.slice(0, 10)}…${jti.slice(-4)}` : jti;
}

function tokenOptions(select, filter = () => true, selected = null) {
  select.replaceChildren();
  for (const token of state.tokens) {
    if (!filter(token)) continue;
    const option = document.createElement("option");
    option.value = token.id;
    option.textContent = `${token.label} · depth ${token.data.depth} · ${shortJti(token.data.jti)}`;
    select.appendChild(option);
  }
  if (selected && state.tokens.some((token) => token.id === selected)) {
    select.value = selected;
  }
}

function syncTokenSelects(preferred) {
  tokenOptions($("delegate-parent"), (token) => token.data.depth < 5, preferred);
  tokenOptions($("call-token"), () => true, preferred);
  tokenOptions($("revoke-token"), () => true, preferred);
  renderSession();
  renderDelegateScopes();
}

function addToken(label, data) {
  const id = `t${++state.counter}`;
  state.tokens.push({ id, label, wire: data.token, data });
  syncTokenSelects(id);
  renderSession();
  return id;
}

state.counter = 0;

function renderSession() {
  const list = $("session-summary");
  list.replaceChildren();
  if (!state.tokens.length) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.textContent = "No tokens minted in this browser session.";
    list.appendChild(empty);
    return;
  }
  for (const token of state.tokens) {
    const item = document.createElement("div");
    item.className = "session-item";
    const left = document.createElement("span");
    left.textContent = `${token.label} · depth ${token.data.depth}`;
    const right = document.createElement("span");
    right.className = "mono";
    right.textContent = shortJti(token.data.jti);
    item.append(left, right);
    list.appendChild(item);
  }
}

function renderScopes() {
  const body = $("scopes-body");
  body.replaceChildren();
  for (const scope of state.status?.scopes || []) {
    const tr = document.createElement("tr");
    tr.append(
      cell(scope.name, "mono"),
      cell(scope.origin),
      cell(scope.methods.join(", ")),
      cell(scope.path_regex, "mono small"),
    );
    body.appendChild(tr);
  }
  const callScope = $("call-scope");
  callScope.replaceChildren();
  for (const scope of state.status?.scopes || []) {
    const option = document.createElement("option");
    option.value = scope.name;
    option.textContent = scope.name;
    callScope.appendChild(option);
  }
  const demo = (state.status?.scopes || []).find((scope) => scope.name === "demo:echo:read");
  if (demo) callScope.value = demo.name;
  renderMintScopes();
}

function preferredScope() {
  const names = (state.status?.scopes || []).map((scope) => scope.name);
  if (names.includes("demo:echo:read")) return "demo:echo:read";
  return names[0] || null;
}

function renderMintScopes() {
  const container = $("mint-scopes");
  container.replaceChildren();
  const preferred = preferredScope();
  for (const scope of state.status?.scopes || []) {
    const label = document.createElement("label");
    label.className = "check";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = scope.name;
    input.checked = scope.name === preferred;
    const text = document.createElement("span");
    text.textContent = scope.name;
    label.append(input, text);
    container.appendChild(label);
  }
}

function renderDelegateScopes() {
  const container = $("delegate-scopes");
  if (!container) return;
  const parentId = $("delegate-parent").value;
  const parent = state.tokens.find((token) => token.id === parentId);
  const parentScopes = new Set(parent?.data?.scopes || []);
  const preferred = parentScopes.has("demo:echo:read") ? "demo:echo:read" : (parent?.data?.scopes?.[0] || null);
  container.replaceChildren();
  for (const scope of state.status?.scopes || []) {
    const label = document.createElement("label");
    label.className = "check";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = scope.name;
    input.checked = scope.name === preferred;
    const text = document.createElement("span");
    text.textContent = scope.name;
    if (parent && !parentScopes.has(scope.name)) {
      const tag = document.createElement("span");
      tag.className = "not-parent";
      tag.textContent = " (not in parent)";
      text.appendChild(tag);
    }
    label.append(input, text);
    container.appendChild(label);
  }
}

function checkedScopes(containerId) {
  return Array.from($(containerId).querySelectorAll("input[type=checkbox]:checked")).map((input) => input.value);
}

async function loadStatus() {
  state.status = await api("/v1/ui/status", { admin: true });
  $("stat-domain").textContent = state.status.trust_domain;
  $("stat-scopes").textContent = String(state.status.scopes.length);
  $("stat-events").textContent = String(state.status.audit_events);
  $("stat-kid").textContent = state.status.active_kid;
  $("stat-bind").textContent = state.status.bind;
  $("stat-head").textContent = state.status.audit_head;
  renderScopes();
  renderSession();
  renderDelegateScopes();
}

async function loadAudit() {
  const data = await api("/v1/ui/audit?limit=50", { admin: true });
  $("audit-head").textContent = data.head;
  const body = $("audit-body");
  body.replaceChildren();
  for (const event of data.events) {
    const tr = document.createElement("tr");
    const time = new Date(event.timestamp * 1000).toLocaleTimeString();
    const actor = event.sub || event.owner || event.detail?.endpoint || "-";
    const verdict = document.createElement("span");
    verdict.className = `pill ${event.verdict === "ALLOW" ? "allow" : "deny"}`;
    verdict.textContent = event.verdict;
    const verdictCell = document.createElement("td");
    verdictCell.appendChild(verdict);
    tr.append(
      cell(event.seq),
      cell(time),
      cell(event.event, "mono small"),
      verdictCell,
      cell(actor),
      cell(event.scope || "-"),
      cell(event.code || "-", "mono small"),
    );
    body.appendChild(tr);
  }
}

function switchView(name) {
  document.querySelectorAll(".view").forEach((view) => { view.hidden = true; });
  document.querySelectorAll(".tab").forEach((tab) => { tab.classList.toggle("active", tab.dataset.view === name); });
  const target = $(`view-${name}`);
  if (target) target.hidden = false;
  if (name === "delegate") renderDelegateScopes();
  if (name === "audit") loadAudit().catch((error) => toast(error.message));
  if (name === "scopes" || name === "overview") loadStatus().catch((error) => toast(error.message));
}

async function connect(event) {
  event.preventDefault();
  $("login-error").textContent = "";
  state.adminToken = $("admin-token").value;
  try {
    await loadStatus();
    $("login-view").hidden = true;
    $("app-view").hidden = false;
    setConnected(true);
    await loadAudit();
    toast("Connected to the broker");
  } catch (error) {
    setConnected(false);
    $("login-error").textContent = `${error.denied}: ${error.message}`;
    state.adminToken = null;
  }
}

async function mint(event) {
  event.preventDefault();
  const scopes = checkedScopes("mint-scopes");
  const constraints = {};
  const repo = $("mint-repo").value.trim();
  const maximum = Number($("mint-max").value);
  if (repo) constraints.repo = repo;
  if (Number.isInteger(maximum) && maximum > 0) constraints.max_requests = maximum;
  const payload = {
    sub: $("mint-sub").value.trim(),
    owner: $("mint-owner").value.trim(),
    model_id: $("mint-model").value.trim(),
    system_prompt_sha256: $("mint-prompt").value.trim(),
    mcp_lock_sha256: $("mint-lock").value.trim(),
    scopes,
    constraints,
    ttl_seconds: Number($("mint-ttl").value),
  };
  try {
    const data = await api("/v1/mint", { method: "POST", admin: true, body: payload });
    addToken("root", data);
    showResult("mint-result", "ok", "Root workload token minted", [
      ["jti", data.jti],
      ["depth", data.depth],
      ["scopes", data.scopes.join(", ")],
      ["constraints", JSON.stringify(data.constraints)],
      ["expires in", `${Math.max(0, data.exp - Math.floor(Date.now() / 1000))}s`],
    ]);
    await loadStatus();
    await loadAudit();
    toast("MINT event sealed; token stored in this session");
  } catch (error) {
    showDenial("mint-result", error);
  }
}

async function delegate(event) {
  event.preventDefault();
  const parent = state.tokens.find((token) => token.id === $("delegate-parent").value);
  if (!parent) { toast("Mint a root token first"); return; }
  const constraints = {};
  const repo = $("delegate-repo").value.trim();
  const maximum = Number($("delegate-max").value);
  if (repo) constraints.repo = repo;
  if (Number.isInteger(maximum) && maximum > 0) constraints.max_requests = maximum;
  const payload = {
    sub: $("delegate-sub").value.trim(),
    model_id: $("delegate-model").value.trim(),
    system_prompt_sha256: $("delegate-prompt").value.trim(),
    scopes: checkedScopes("delegate-scopes"),
    constraints,
    ttl_seconds: Number($("delegate-ttl").value),
  };
  try {
    const data = await api("/v1/delegate", { method: "POST", body: payload, token: parent.wire });
    addToken("child", data);
    showResult("delegate-result", "ok", "Child token minted", [
      ["jti", data.jti],
      ["parent", data.parent_jti],
      ["depth", data.depth],
      ["lineage", data.lineage.join(" → ")],
      ["scopes", data.scopes.join(", ")],
      ["expires in", `${Math.max(0, data.exp - Math.floor(Date.now() / 1000))}s`],
    ]);
    await loadStatus();
    await loadAudit();
    toast("DELEGATE event sealed");
  } catch (error) {
    showDenial("delegate-result", error);
    loadAudit().catch(() => {});
  }
}

async function callBoundary(event) {
  event.preventDefault();
  const token = state.tokens.find((item) => item.id === $("call-token").value);
  if (!token) { toast("Mint a token first"); return; }
  const scope = $("call-scope").value;
  const path = $("call-path").value.trim();
  const query = $("call-query").value.trim();
  const method = $("call-method").value;
  const body = $("call-body").value.trim();
  const url = `/proxy/${scope}${path}${query ? `?${query}` : ""}`;
  const headers = { "X-AgentIAM-Token": token.wire };
  if (method === "POST") headers["Content-Type"] = "application/json";
  try {
    const response = await fetch(url, {
      method,
      headers,
      body: method === "POST" ? body || "{}" : undefined,
    });
    const text = await response.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch (_) { parsed = text; }
    const ok = response.ok;
    const title = ok ? `Upstream answered ${response.status}` : `Denied: ${parsed?.denied || response.status}`;
    const rows = ok
      ? [["HTTP", response.status], ["Token", shortJti(token.data.jti)]]
      : [["HTTP", response.status], ["Code", parsed?.denied || "unknown"], ["Detail", parsed?.detail || text]];
    showResult("call-result", ok ? "ok" : "deny", title, rows, parsed);
    await loadAudit();
  } catch (error) {
    showDenial("call-result", error);
  }
}

async function revoke(event) {
  event.preventDefault();
  const token = state.tokens.find((item) => item.id === $("revoke-token").value);
  if (!token) { toast("Mint a token first"); return; }
  try {
    const data = await api("/v1/revoke", {
      method: "POST",
      admin: true,
      body: { jti: token.data.jti, reason: $("revoke-reason").value.trim(), actor: "console" },
    });
    showResult("revoke-result", "ok", "Lineage revoked", [
      ["jti", data.jti],
      ["revoked", data.revoked],
      ["newly inserted", data.newly_inserted],
      ["expires at", data.expires_at],
    ]);
    await loadStatus();
    await loadAudit();
    toast("REVOKE sealed; descendants now fail closed");
  } catch (error) {
    showDenial("revoke-result", error);
  }
}

function wire() {
  $("login-form").addEventListener("submit", connect);
  $("mint-form").addEventListener("submit", mint);
  $("delegate-form").addEventListener("submit", delegate);
  $("call-form").addEventListener("submit", callBoundary);
  $("revoke-form").addEventListener("submit", revoke);
  $("refresh-status").addEventListener("click", () => loadStatus().then(() => toast("Status refreshed")).catch((error) => toast(error.message)));
  $("refresh-scopes").addEventListener("click", () => loadStatus().catch((error) => toast(error.message)));
  $("refresh-audit").addEventListener("click", () => loadAudit().then(() => toast("Audit refreshed")).catch((error) => toast(error.message)));
  $("delegate-parent").addEventListener("change", renderDelegateScopes);
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => switchView(tab.dataset.view));
  });
}

document.addEventListener("DOMContentLoaded", wire);
