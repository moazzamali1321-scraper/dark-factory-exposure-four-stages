"""The operations dashboard (stage 2 "Dashboard"): one self-contained page.

`GET /dashboard` needs no token and loads nothing from any other host. The page's one style
and one script are inline and allowed by their SHA-256 hashes under `default-src 'none'`, so
nothing else can run or load. The script keeps the ops token in memory only and sends it only
in the `Authorization` header of same-origin reads of `/summary` and `/exposures`. Every value
from the API is shown with `textContent`; no HTML is ever built from strings.
"""
from __future__ import annotations

import base64
import hashlib

STYLE = """
:root { color-scheme: light dark; --line: #8884; --muted: #777; --accent: #2b6cb0;
        --bad: #b42318; --warn: #b54708; --ok: #067647; }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header { padding: 16px 24px; border-bottom: 1px solid var(--line); }
header h1 { margin: 0; font-size: 20px; }
header p { margin: 2px 0 0; color: var(--muted); }
main { padding: 16px 24px 40px; max-width: 1100px; }
.hidden { display: none !important; }
.access { display: flex; flex-wrap: wrap; gap: 8px; align-items: end; }
.access label { display: flex; flex-direction: column; gap: 4px; font-weight: 600; }
.access input { min-width: 260px; padding: 8px 10px; font: inherit; border: 1px solid var(--line);
                border-radius: 6px; }
button, select { font: inherit; padding: 8px 14px; border-radius: 6px; border: 1px solid var(--line);
                 cursor: pointer; }
button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
button:disabled { opacity: .55; cursor: default; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.message { margin: 12px 0 0; padding: 10px 12px; border-radius: 6px; }
.error { border: 1px solid var(--bad); color: var(--bad); }
.status { color: var(--muted); padding-left: 0; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px;
         margin: 20px 0; }
.card { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
.card .label { color: var(--muted); font-size: 13px; }
.card .value { font-size: 26px; font-weight: 700; font-variant-numeric: tabular-nums; }
.toolbar { display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
           justify-content: space-between; margin: 8px 0; }
.toolbar label { display: flex; gap: 8px; align-items: center; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
table { border-collapse: collapse; width: 100%; min-width: 560px; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); }
th { font-size: 13px; color: var(--muted); }
td.num { font-variant-numeric: tabular-nums; }
.state { font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid; }
.state-exploited { color: var(--bad); }
.state-overdue { color: var(--warn); }
.state-open { color: var(--ok); }
.empty { color: var(--muted); padding: 12px; margin: 0; }
@media (max-width: 640px) {
  header, main { padding-left: 12px; padding-right: 12px; }
  .access input { min-width: 0; width: 100%; }
  .access label { flex: 1 1 100%; }
}
"""

SCRIPT = """
(function () {
  "use strict";
  var ECOSYSTEMS = ["plain", "wren", "heron", "crane"];
  var SUMMARY = [["day", "summary-day"], ["open_exposures", "summary-open-exposures"],
                 ["overdue", "summary-overdue"], ["exploited_open", "summary-exploited-open"],
                 ["risk", "summary-risk"]];
  var byId = function (id) { return document.getElementById(id); };
  var tokenInput = byId("token"), openButton = byId("open"), refreshButton = byId("refresh");
  var errorBox = byId("error"), statusBox = byId("status"), fleet = byId("fleet");
  var filter = byId("ecosystem"), rows = byId("rows"), empty = byId("empty");
  var token = null;        // the ops token, in memory only
  var opened = false;      // whether an open has succeeded
  var latest = 0;          // the newest load; answers to older loads are dropped

  function integer(value) { return String(value); }

  function clearFleet() {
    fleet.classList.add("hidden");
    SUMMARY.forEach(function (pair) { byId(pair[1]).textContent = ""; });
    rows.replaceChildren();
    empty.classList.add("hidden");
  }

  function showError() {
    clearFleet();
    opened = false;
    refreshButton.disabled = true;
    statusBox.classList.add("hidden");
    errorBox.textContent = "That token is not the operations token.";
    errorBox.classList.remove("hidden");
  }

  function showFailure(text) {
    clearFleet();
    errorBox.classList.add("hidden");
    statusBox.textContent = text;
    statusBox.classList.remove("hidden");
  }

  function cell(row, testid, text, extraClass) {
    var td = document.createElement("td");
    td.setAttribute("data-testid", testid);
    td.textContent = text;
    if (extraClass) { td.className = extraClass; }
    row.appendChild(td);
    return td;
  }

  function stateOf(exposure) {
    if (exposure.exploited) { return "exploited"; }
    if (exposure.overdue) { return "overdue"; }
    return "open";
  }

  function renderRows(exposures) {
    var made = exposures.map(function (e) {
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      cell(tr, id + "-deployment", e.deployment_id);
      cell(tr, id + "-advisory", e.advisory_id);
      cell(tr, id + "-package", e.ecosystem + " " + e.package);
      cell(tr, id + "-version", e.version);
      cell(tr, id + "-due", integer(e.fix_by), "num");
      var td = document.createElement("td");
      var badge = document.createElement("span");
      var state = stateOf(e);
      badge.setAttribute("data-testid", id + "-state");
      badge.className = "state state-" + state;
      badge.textContent = state;
      td.appendChild(badge);
      tr.appendChild(td);
      return tr;
    });
    rows.replaceChildren.apply(rows, made);
    empty.classList.toggle("hidden", made.length !== 0);
  }

  function read(path) {
    return fetch(path, {method: "GET", headers: {"Authorization": "Bearer " + token},
                        credentials: "omit", cache: "no-store", redirect: "error"})
      .then(function (response) {
        if (response.status === 401 || response.status === 403) {
          throw {refused: true};
        }
        if (!response.ok) { throw {status: response.status}; }
        return response.json();
      });
  }

  function exposuresPath() {
    var chosen = filter.value;
    var path = "/exposures?limit=50";
    if (ECOSYSTEMS.indexOf(chosen) !== -1) {
      path += "&ecosystem=" + encodeURIComponent(chosen);
    }
    return path;
  }

  function busy(on) {
    openButton.disabled = on;
    refreshButton.disabled = on || !opened;
    filter.disabled = on;
    if (on) {
      statusBox.textContent = "Loading\\u2026";
      statusBox.classList.remove("hidden");
    }
  }

  function load(withSummary) {
    var mine = ++latest;
    busy(true);
    var reads = [withSummary ? read("/summary") : Promise.resolve(null), read(exposuresPath())];
    Promise.all(reads).then(function (answers) {
      if (mine !== latest) { return; }
      var summary = answers[0], list = answers[1];
      if (summary) {
        SUMMARY.forEach(function (pair) {
          byId(pair[1]).textContent = integer(summary[pair[0]]);
        });
      }
      renderRows(list.exposures);
      opened = true;
      errorBox.classList.add("hidden");
      statusBox.classList.add("hidden");
      fleet.classList.remove("hidden");
    }, function (failure) {
      if (mine !== latest) { return; }
      if (failure && failure.refused) {
        showError();
      } else {
        showFailure("Could not load the fleet" +
                    (failure && failure.status ? " (status " + failure.status + ")." : "."));
      }
    }).then(function () {
      if (mine === latest) { busy(false); }
    });
  }

  function open() {
    token = tokenInput.value;
    load(true);
  }

  openButton.addEventListener("click", open);
  refreshButton.addEventListener("click", function () {
    if (!opened) { return; }
    token = tokenInput.value;
    load(true);
  });
  tokenInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") { event.preventDefault(); open(); }
  });
  filter.addEventListener("change", function () {
    if (opened) { load(false); }
  });
}());
"""

BODY = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Exposure: operations dashboard</title>
<link rel="icon" href="data:,">
<style>{style}</style>
</head>
<body>
<header>
  <h1>Exposure</h1>
  <p>Open exposures across the fleet, for the operations team.</p>
</header>
<main>
  <section class="access" aria-label="Access">
    <label for="token">Operations token
      <input id="token" data-testid="dashboard-token" type="password" autocomplete="off"
             spellcheck="false" autocapitalize="off">
    </label>
    <button id="open" type="button" class="primary" data-testid="dashboard-open">Open</button>
    <button id="refresh" type="button" data-testid="dashboard-refresh" disabled>Refresh</button>
  </section>
  <p id="error" class="message error hidden" role="alert" data-testid="dashboard-error"></p>
  <p id="status" class="message status hidden" aria-live="polite"></p>
  <div id="fleet" class="hidden">
    <section class="cards" aria-label="Summary">
      <div class="card"><div class="label">Day</div>
        <div class="value" data-testid="summary-day" id="summary-day"></div></div>
      <div class="card"><div class="label">Open exposures</div>
        <div class="value" data-testid="summary-open-exposures" id="summary-open-exposures"></div></div>
      <div class="card"><div class="label">Overdue</div>
        <div class="value" data-testid="summary-overdue" id="summary-overdue"></div></div>
      <div class="card"><div class="label">Exploited and open</div>
        <div class="value" data-testid="summary-exploited-open" id="summary-exploited-open"></div></div>
      <div class="card"><div class="label">Risk</div>
        <div class="value" data-testid="summary-risk" id="summary-risk"></div></div>
    </section>
    <section aria-label="Exposures">
      <div class="toolbar">
        <h2>Exposures <small>(first 50)</small></h2>
        <label for="ecosystem">Ecosystem
          <select id="ecosystem" data-testid="exposures-ecosystem">
            <option value="">Every ecosystem</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </label>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th scope="col">Deployment</th><th scope="col">Advisory</th>
            <th scope="col">Package</th><th scope="col">Version</th>
            <th scope="col">Fix by</th><th scope="col">State</th></tr></thead>
          <tbody id="rows" data-testid="exposures"></tbody>
        </table>
        <p id="empty" class="empty hidden">No open exposures.</p>
      </div>
    </section>
  </div>
</main>
<script>{script}</script>
</body>
</html>
"""


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() \
        + "'"


PAGE = BODY.replace("{style}", STYLE).replace("{script}", SCRIPT).encode("utf-8")

HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": (
        f"default-src 'none'; script-src {_hash(SCRIPT)}; style-src {_hash(STYLE)}; "
        "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
