"""The operations dashboard (stage 2 "Dashboard"): one self-contained page.

`GET /dashboard` needs no token and loads nothing from any other host. The page's one style
and one script are inline and allowed by their SHA-256 hashes under `default-src 'none'`, so
nothing else can run or load. The script keeps the ops token in memory only and sends it only
in the `Authorization` header of same-origin reads of `/summary`, `/exposures` and
`/deployments/{id}`; `/health` is read without it. Every value from the API is shown with
`textContent` or as an SVG attribute; no HTML is ever built from strings.

Every panel is built from what the API returns, nothing else:
- the five cards are `GET /summary`;
- the table is the first 50 rows of `GET /exposures` in the chosen ecosystem;
- the charts, the deployment cards and the upgrade queue are built from every open exposure,
  read page by page (`limit=500`, then `after`) until `has_more` is false. If a page fails,
  each of those panels says it is partial;
- an exposure's band is `fix_by - opened_day`, which the spec sets from the advisory's
  severity: 7 days for 90 or more, 30 for 70 to 89, 90 for 40 to 69 and 180 below 40;
- `accepted_until` (stage 4 rows only) is used when a row carries it.
"""
from __future__ import annotations

import base64
import hashlib

STYLE = """
:root { color-scheme: dark; --bg: #0b1220; --panel: #111a2e; --panel-2: #16213a;
        --line: #24314d; --text: #e6ecf7; --muted: #9aa8c2; --blue: #3b82f6;
        --purple: #8b5cf6; --bad: #f87171; --warn: #fbbf24; --ok: #4ade80;
        --b7: #f87171; --b30: #fb923c; --b90: #fbbf24; --b180: #60a5fa; --bother: #9aa8c2;
        --side: 240px; }
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body { margin: 0; background: var(--bg); color: var(--text);
       font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
a { color: inherit; }
.hidden { display: none !important; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0);
           white-space: nowrap; }
:focus-visible { outline: 3px solid var(--blue); outline-offset: 2px; }
svg { display: block; }
.icon { width: 20px; height: 20px; flex: none; fill: none; stroke: currentColor;
        stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }

.app { display: grid; grid-template-columns: var(--side) minmax(0, 1fr); min-height: 100vh; }
.sidebar { position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column;
           gap: 16px; padding: 20px 14px; background: #0a1020; border-right: 1px solid var(--line); }
.brand { display: flex; gap: 10px; align-items: center; padding: 0 6px; }
.brand .icon { width: 34px; height: 34px; color: var(--purple); }
.brand strong { display: block; font-size: 16px; }
.brand span { color: var(--muted); font-size: 12px; }
.nav { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; }
.nav a { display: flex; gap: 12px; align-items: center; padding: 9px 12px; border-radius: 8px;
         color: var(--muted); text-decoration: none; }
.nav a:hover { background: var(--panel-2); color: var(--text); }
.nav a.current { background: linear-gradient(90deg, #1d4ed8, #4338ca); color: #fff; }
.side-foot { margin-top: auto; display: flex; flex-direction: column; gap: 10px; }
.chip-box { border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px;
            background: var(--panel); font-size: 12px; color: var(--muted); }
.chip-box strong { display: block; color: var(--text); font-size: 13px; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px;
       background: var(--muted); }
.dot.up { background: var(--ok); }
.dot.down { background: var(--bad); }

.main { min-width: 0; padding: 20px 28px 48px; }
.topbar { display: flex; flex-wrap: wrap; gap: 16px; align-items: center;
          justify-content: space-between; }
.title h1 { margin: 0; font-size: 24px; }
.title p { margin: 2px 0 0; color: var(--muted); }
.menu { display: none; }
.access { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.access label { display: flex; flex-direction: column; gap: 4px; font-size: 12px;
                color: var(--muted); }
.access input { width: 260px; padding: 9px 12px; font: inherit; color: var(--text);
                background: var(--panel); border: 1px solid var(--line); border-radius: 8px; }
button, select { font: inherit; color: var(--text); background: var(--panel-2);
                 border: 1px solid var(--line); border-radius: 8px; padding: 9px 14px;
                 cursor: pointer; }
button.primary { background: linear-gradient(90deg, var(--blue), var(--purple));
                 border-color: transparent; color: #fff; font-weight: 600; }
button:disabled, select:disabled { opacity: .5; cursor: default; }
.day-chip { align-self: flex-end; padding: 9px 12px; border: 1px solid var(--line);
            border-radius: 8px; background: var(--panel); color: var(--muted); }
.day-chip strong { color: var(--text); font-variant-numeric: tabular-nums; }
.message { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; }
.error { border: 1px solid var(--bad); color: var(--bad); background: #2a1220; }
.status { color: var(--muted); border: 1px solid var(--line); background: var(--panel); }

.cards { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 14px;
         margin: 20px 0 14px; }
.card, .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; }
.card { display: flex; gap: 12px; align-items: center; padding: 14px 16px; }
.card .badge { display: grid; place-items: center; width: 44px; height: 44px; flex: none;
               border-radius: 50%; background: var(--panel-2); }
.card.k-day .badge { color: var(--blue); }
.card.k-open .badge { color: var(--bad); }
.card.k-overdue .badge { color: var(--warn); }
.card.k-exploited .badge { color: var(--purple); }
.card.k-risk .badge { color: var(--ok); }
.card .label { color: var(--muted); font-size: 12px; }
.card .value { font-size: 26px; font-weight: 700; font-variant-numeric: tabular-nums;
               overflow-wrap: anywhere; }
.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.grid2 { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 14px;
         margin-top: 14px; }
.panel { padding: 16px 18px; min-width: 0; }
.panel h2 { margin: 0 0 12px; font-size: 16px; display: flex; gap: 8px; align-items: baseline;
            flex-wrap: wrap; }
.panel h2 small { color: var(--muted); font-weight: 400; font-size: 12px; }
.partial { color: var(--warn); font-size: 12px; font-weight: 600; }
.loading { opacity: .55; }
.note { color: var(--muted); font-size: 12px; margin: 10px 0 0; }
.empty { color: var(--muted); padding: 12px 0; margin: 0; }

.donut-wrap { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }
.donut { width: 150px; height: 150px; }
.donut .track { fill: none; stroke: var(--panel-2); stroke-width: 16; }
.donut .arc { fill: none; stroke-width: 16; }
.donut .total { fill: var(--text); font-size: 22px; font-weight: 700; text-anchor: middle; }
.donut .sub { fill: var(--muted); font-size: 9px; text-anchor: middle; }
.legend { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column;
          gap: 8px; flex: 1; min-width: 220px; }
.legend li { display: flex; gap: 8px; align-items: center; }
.legend .swatch { width: 10px; height: 10px; border-radius: 3px; flex: none; }
.legend .what { flex: 1; color: var(--muted); }
.legend .count { font-variant-numeric: tabular-nums; font-weight: 600; }
.b-7 { stroke: var(--b7); background: var(--b7); fill: var(--b7); }
.b-30 { stroke: var(--b30); background: var(--b30); fill: var(--b30); }
.b-90 { stroke: var(--b90); background: var(--b90); fill: var(--b90); }
.b-180 { stroke: var(--b180); background: var(--b180); fill: var(--b180); }
.b-other { stroke: var(--bother); background: var(--bother); fill: var(--bother); }

.bars { width: 100%; height: 170px; }
.bars .bar { fill: url(#bar-fill); }
.bars .bar.overdue { fill: var(--warn); }
.bars .bar.accepted { fill: var(--muted); }
.bars .axis { stroke: var(--line); }
.bars text { fill: var(--muted); font-size: 10px; text-anchor: middle; }
.bars text.v { fill: var(--text); font-weight: 600; }

.eco { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 12px; }
.eco li { display: grid; grid-template-columns: 64px minmax(0, 1fr) auto; gap: 10px;
          align-items: center; }
.eco .name { color: var(--muted); }
.eco svg { width: 100%; height: 10px; }
.eco .track { fill: var(--panel-2); }
.eco .fill { fill: url(#eco-fill); }
.eco .count { font-weight: 600; font-variant-numeric: tabular-nums; min-width: 3ch;
              text-align: right; }

.deps { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
.dep { border: 1px solid var(--line); border-left: 4px solid var(--ok); border-radius: 10px;
       padding: 10px 12px; background: var(--panel-2); min-width: 0; }
.dep.worst-overdue { border-left-color: var(--warn); }
.dep.worst-exploited { border-left-color: var(--bad); }
.dep .id { font-weight: 600; overflow-wrap: anywhere; }
.dep .meta { color: var(--muted); font-size: 12px; }
.dep .counts { display: flex; gap: 10px; margin-top: 6px; font-size: 12px; flex-wrap: wrap; }
.dep .counts b { font-variant-numeric: tabular-nums; }
.queue { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.queue li { border-bottom: 1px solid var(--line); padding-bottom: 8px; }
.queue .top { display: flex; justify-content: space-between; gap: 8px; }
.queue .what { font-weight: 600; overflow-wrap: anywhere; }
.queue .sub { color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }

.toolbar { display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
           justify-content: space-between; margin-bottom: 10px; }
.toolbar h2 { margin: 0; }
.toolbar label { display: flex; gap: 8px; align-items: center; color: var(--muted); }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; min-width: 760px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); }
th { font-size: 12px; color: var(--muted); font-weight: 600; background: var(--panel-2); }
td.num { font-variant-numeric: tabular-nums; }
.state { font-weight: 600; font-size: 12px; padding: 2px 10px; border-radius: 999px;
         border: 1px solid; }
.state-exploited { color: var(--bad); background: #3a1520; }
.state-overdue { color: var(--warn); background: #3a2a10; }
.state-open { color: var(--ok); background: #10301f; }
.band { font-size: 12px; padding: 2px 8px; border-radius: 6px; background: var(--panel-2);
        white-space: nowrap; }

@media (max-width: 1199px) {
  :root { --side: 64px; }
  .sidebar { padding: 20px 8px; align-items: center; }
  .brand div, .nav .text, .side-foot { display: none; }
  .nav a { justify-content: center; padding: 10px; }
  .cards { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .grid3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid2 { grid-template-columns: minmax(0, 1fr); }
  .deps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 767px) {
  .app { grid-template-columns: minmax(0, 1fr); }
  .sidebar { position: fixed; inset: 0 auto 0 0; width: 260px; z-index: 10; align-items: stretch;
             padding: 20px 14px; transform: translateX(-100%); visibility: hidden;
             transition: transform .2s, visibility 0s .2s; }
  .sidebar.open { transform: none; visibility: visible; transition: transform .2s; }
  .brand div, .nav .text, .side-foot { display: revert; }
  .side-foot { display: flex; }
  .nav a { justify-content: flex-start; padding: 9px 12px; }
  .menu { display: inline-flex; }
  .main { padding: 14px 14px 40px; }
  .topbar { align-items: flex-start; }
  .access, .access label { width: 100%; }
  .access input { width: 100%; }
  .cards, .grid3, .deps { grid-template-columns: minmax(0, 1fr); }
}
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  .sidebar { transition: none; }
}
"""

SCRIPT = """
(function () {
  "use strict";
  var ECOSYSTEMS = ["plain", "wren", "heron", "crane"];
  var SUMMARY = [["day", "summary-day"], ["open_exposures", "summary-open-exposures"],
                 ["overdue", "summary-overdue"], ["exploited_open", "summary-exploited-open"],
                 ["risk", "summary-risk"]];
  // the spec's fix-by days per severity band, and their labels
  var BANDS = [["7", "Fix in 7 days", "severity 90\\u2013100"],
               ["30", "Fix in 30 days", "severity 70\\u201389"],
               ["90", "Fix in 90 days", "severity 40\\u201369"],
               ["180", "Fix in 180 days", "severity 0\\u201339"],
               ["other", "Other", "fix-by not on the spec's scale"]];
  var DUE = [["overdue", "Overdue"], ["accepted", "Accepted"], ["7", "0\\u20137 d"],
             ["30", "8\\u201330 d"], ["90", "31\\u201390 d"], ["later", "> 90 d"]];
  var PAGE = 500, CARDS = 8, QUEUE = 8;
  var byId = function (id) { return document.getElementById(id); };
  var SVG = byId("svg-defs").namespaceURI;
  var tokenInput = byId("token"), openButton = byId("open"), refreshButton = byId("refresh");
  var errorBox = byId("error"), statusBox = byId("status"), fleet = byId("fleet");
  var filter = byId("ecosystem"), rows = byId("rows"), empty = byId("empty");
  var dayChip = byId("day-chip"), scope = byId("scope");
  var PANELS = ["severity", "outlook", "ecosystems", "deployments", "queue"];
  var token = null;        // the ops token, in memory only
  var opened = false;      // whether an open has succeeded
  var latest = 0;          // the newest summary/table load; older answers are dropped
  var pass = 0;            // the newest read of every exposure; older pages are dropped
  var started = 0;         // when the newest open or refresh began (ms)

  function integer(value) { return String(value); }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }

  function svg(tag, attrs) {
    var node = document.createElementNS(SVG, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }

  function testid(node, id) { node.setAttribute("data-testid", id); return node; }

  // ---- whole-fleet panels ----------------------------------------------------------

  function setPanels(loading) {
    PANELS.forEach(function (name) {
      byId("panel-" + name).classList.toggle("loading", loading);
    });
  }

  function setPartial(on) {
    PANELS.forEach(function (name) { byId("partial-" + name).classList.toggle("hidden", !on); });
  }

  function clearPanels() {
    ["severity-legend", "severity-arcs", "outlook-bars", "eco-list", "deps", "queue"]
      .forEach(function (id) { byId(id).replaceChildren(); });
    ["severity-total", "deps-more"].forEach(function (id) { byId(id).textContent = ""; });
    setPartial(false);
    scope.textContent = "";
    fleet.removeAttribute("data-drawn-ms");
  }

  function bandOf(row) {
    var days = row.fix_by - row.opened_day;
    return [7, 30, 90, 180].indexOf(days) === -1 ? "other" : String(days);
  }

  function dueOf(row, day) {
    if (row.overdue) { return "overdue"; }
    if (row.accepted_until !== undefined && row.accepted_until !== null) { return "accepted"; }
    var left = row.fix_by - day;
    if (left <= 7) { return "7"; }
    if (left <= 30) { return "30"; }
    if (left <= 90) { return "90"; }
    return "later";
  }

  function drawSeverity(list) {
    var counts = {}, total = list.length;
    BANDS.forEach(function (b) { counts[b[0]] = 0; });
    list.forEach(function (row) { counts[bandOf(row)] += 1; });
    var arcs = byId("severity-arcs"), legend = byId("severity-legend");
    var circumference = 2 * Math.PI * 48, offset = 0, said = [];
    BANDS.forEach(function (b) {
      var n = counts[b[0]];
      if (b[0] === "other" && n === 0) { return; }
      if (n > 0) {
        var length = circumference * n / total;
        arcs.appendChild(svg("circle", {"class": "arc b-" + b[0], cx: 60, cy: 60, r: 48,
          "stroke-dasharray": length + " " + (circumference - length),
          "stroke-dashoffset": -offset, transform: "rotate(-90 60 60)"}));
        offset += length;
      }
      var li = el("li");
      li.appendChild(el("span", "swatch b-" + b[0]));
      var what = el("span", "what", b[1] + " ");
      what.appendChild(el("small", "", "(" + b[2] + ")"));
      li.appendChild(what);
      var share = total ? Math.round(100 * n / total) : 0;
      li.appendChild(testid(el("span", "count", integer(n)), "fleet-band-" + b[0]));
      li.appendChild(el("span", "what", share + "%"));
      legend.appendChild(li);
      said.push(b[1] + ": " + n);
    });
    byId("severity-total").textContent = integer(total);
    byId("severity-chart").setAttribute("aria-label",
      "Open exposures by fix-by band. " + said.join(", ") + ".");
  }

  function drawOutlook(list, day) {
    var counts = {}, box = byId("outlook-bars"), shown = [];
    DUE.forEach(function (d) { counts[d[0]] = 0; });
    list.forEach(function (row) { counts[dueOf(row, day)] += 1; });
    DUE.forEach(function (d) { if (d[0] !== "accepted" || counts.accepted > 0) { shown.push(d); } });
    var max = Math.max.apply(null, shown.map(function (d) { return counts[d[0]]; }).concat([1]));
    var width = 300 / shown.length, said = [];
    box.appendChild(svg("line", {"class": "axis", x1: 0, y1: 140, x2: 300, y2: 140}));
    shown.forEach(function (d, i) {
      var n = counts[d[0]], h = Math.round(110 * n / max), x = i * width + width * 0.2;
      box.appendChild(svg("rect", {"class": "bar " + d[0], x: x, y: 140 - h,
        width: width * 0.6, height: h, rx: 3}));
      var value = testid(svg("text", {"class": "v", x: x + width * 0.3, y: 134 - h}),
                         "fleet-due-" + d[0]);
      value.textContent = integer(n);
      box.appendChild(value);
      var label = svg("text", {x: x + width * 0.3, y: 156});
      label.textContent = d[1];
      box.appendChild(label);
      said.push(d[1] + ": " + n);
    });
    byId("outlook-chart").setAttribute("aria-label",
      "Open exposures by days until fix-by, from day " + day + ". " + said.join(", ") + ".");
  }

  function drawEcosystems(list) {
    var counts = {}, box = byId("eco-list");
    ECOSYSTEMS.forEach(function (e) { counts[e] = 0; });
    list.forEach(function (row) {
      if (counts[row.ecosystem] !== undefined) { counts[row.ecosystem] += 1; }
    });
    var max = Math.max.apply(null, ECOSYSTEMS.map(function (e) { return counts[e]; }).concat([1]));
    ECOSYSTEMS.forEach(function (e) {
      var li = el("li");
      li.appendChild(el("span", "name", e));
      var bar = svg("svg", {viewBox: "0 0 100 10", preserveAspectRatio: "none",
                            "aria-hidden": "true"});
      bar.appendChild(svg("rect", {"class": "track", x: 0, y: 0, width: 100, height: 10, rx: 5}));
      var w = counts[e] ? Math.max(2, 100 * counts[e] / max) : 0;
      bar.appendChild(svg("rect", {"class": "fill", x: 0, y: 0, width: w, height: 10, rx: 5}));
      li.appendChild(bar);
      li.appendChild(testid(el("span", "count", integer(counts[e])), "fleet-eco-" + e));
      box.appendChild(li);
    });
  }

  function groupDeployments(list) {
    var by = {};
    list.forEach(function (row) {
      var d = by[row.deployment_id] || (by[row.deployment_id] = {id: row.deployment_id,
        open: 0, overdue: 0, exploited: 0, accepted: 0});
      d.open += 1;
      if (row.overdue) { d.overdue += 1; }
      if (row.exploited) { d.exploited += 1; }
      if (row.accepted_until !== undefined && row.accepted_until !== null) { d.accepted += 1; }
    });
    return Object.keys(by).map(function (k) { return by[k]; }).sort(function (a, b) {
      return (b.exploited - a.exploited) || (b.overdue - a.overdue) || (b.open - a.open) ||
        (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    });
  }

  function drawDeployments(groups, details) {
    var box = byId("deps");
    groups.slice(0, CARDS).forEach(function (g, i) {
      var worst = g.exploited ? "exploited" : g.overdue ? "overdue" : "open";
      var card = testid(el("div", "dep worst-" + worst), "fleet-deployment-" + g.id);
      card.appendChild(el("div", "id", g.id));
      var info = details[i];
      var meta = el("div", "meta");
      if (info) {
        meta.textContent = "team " + info.team_id + " \\u00b7 criticality ";
        meta.appendChild(testid(el("b", "", integer(info.criticality)),
                                "fleet-deployment-" + g.id + "-criticality"));
      } else {
        meta.textContent = "details unavailable";
      }
      card.appendChild(meta);
      var counts = el("div", "counts");
      [["open", "open"], ["overdue", "overdue"], ["exploited", "exploited"],
       ["accepted", "accepted"]].forEach(function (c) {
        if (c[0] === "accepted" && !g.accepted) { return; }
        var span = el("span", "", c[1] + " ");
        span.appendChild(testid(el("b", "", integer(g[c[0]])),
                                "fleet-deployment-" + g.id + "-" + c[0]));
        counts.appendChild(span);
      });
      card.appendChild(counts);
      box.appendChild(card);
    });
    var more = groups.length - Math.min(groups.length, CARDS);
    byId("deps-more").textContent = groups.length === 0 ? "No deployment has an open exposure." :
      (more > 0 ? "and " + more + " more deployments with open exposures. " : "") +
      "Deployments with no open exposure are not listed: the API has no list of deployments.";
  }

  function drawQueue(list) {
    var box = byId("queue");
    var sorted = list.slice().sort(function (a, b) {
      var aa = a.accepted_until !== undefined && a.accepted_until !== null ? 1 : 0;
      var bb = b.accepted_until !== undefined && b.accepted_until !== null ? 1 : 0;
      return (aa - bb) || (a.fix_by - b.fix_by) || ((b.exploited ? 1 : 0) - (a.exploited ? 1 : 0)) ||
        (a.deployment_id < b.deployment_id ? -1 : a.deployment_id > b.deployment_id ? 1 : 0) ||
        (a.advisory_id < b.advisory_id ? -1 : a.advisory_id > b.advisory_id ? 1 : 0);
    });
    sorted.slice(0, QUEUE).forEach(function (row) {
      var li = testid(el("li"), "fleet-queue-" + row.deployment_id + "/" + row.advisory_id);
      var top = el("div", "top");
      top.appendChild(el("span", "what", row.deployment_id + " \\u00b7 " + row.advisory_id));
      var state = row.exploited ? "exploited" : row.overdue ? "overdue" : "open";
      top.appendChild(el("span", "state state-" + state, state));
      li.appendChild(top);
      var sub = row.ecosystem + " " + row.package + " " + row.version + " \\u00b7 fix by day " +
        integer(row.fix_by);
      if (row.accepted_until !== undefined && row.accepted_until !== null) {
        sub += " \\u00b7 accepted until day " + integer(row.accepted_until);
      }
      li.appendChild(el("div", "sub", sub));
      box.appendChild(li);
    });
    if (!sorted.length) { box.appendChild(el("li", "empty", "No open exposures.")); }
  }

  function drawAll(list, day, total, complete, details, groups) {
    clearPanels();
    drawSeverity(list);
    drawOutlook(list, day);
    drawEcosystems(list);
    drawDeployments(groups, details);
    drawQueue(list);
    setPartial(!complete);
    scope.textContent = complete ? "Charts cover all " + list.length + " open exposures." :
      "Partial: charts cover " + list.length + " of " + total + " open exposures.";
    setPanels(false);
  }

  function readAll(mine, total) {
    var list = [];
    function next(after) {
      var path = "/exposures?limit=" + PAGE +
        (after ? "&after=" + encodeURIComponent(after) : "");
      return read(path).then(function (page) {
        if (mine !== pass) { return null; }
        list = list.concat(page.exposures);
        scope.textContent = "Loading " + list.length + " of " + total + " exposures\\u2026";
        if (!page.has_more) { return {list: list, complete: true}; }
        if (!page.exposures.length) { return {list: list, complete: false}; }
        var last = page.exposures[page.exposures.length - 1];
        return next(last.deployment_id + "/" + last.advisory_id);
      }, function (failure) {
        if (failure && failure.refused) { throw failure; }
        return mine === pass ? {list: list, complete: false} : null;
      });
    }
    return next(null);
  }

  function loadFleet(summary) {
    var mine = ++pass;
    fleet.removeAttribute("data-drawn-ms");
    setPanels(true);
    readAll(mine, summary.open_exposures).then(function (got) {
      if (!got || mine !== pass) { return null; }
      var groups = groupDeployments(got.list);
      var reads = groups.slice(0, CARDS).map(function (g) {
        return read("/deployments/" + encodeURIComponent(g.id)).then(function (answer) {
          return answer.deployment;
        }, function (failure) {
          if (failure && failure.refused) { throw failure; }
          return null;
        });
      });
      return Promise.all(reads).then(function (details) {
        if (mine !== pass) { return; }
        drawAll(got.list, summary.day, summary.open_exposures, got.complete, details, groups);
        fleet.setAttribute("data-drawn-ms", String(Math.round(performance.now() - started)));
      });
    }).catch(function (failure) {
      if (mine !== pass) { return; }
      if (failure && failure.refused) { showError(); }
    });
  }

  // ---- the spec's part: summary, table, token, states ------------------------------

  function clearFleet() {
    pass += 1;
    fleet.classList.add("hidden");
    dayChip.classList.add("hidden");
    scope.classList.add("hidden");
    SUMMARY.forEach(function (pair) { byId(pair[1]).textContent = ""; });
    byId("day-value").textContent = "";
    rows.replaceChildren();
    empty.classList.add("hidden");
    clearPanels();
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

  function cell(row, id, text, extraClass) {
    var td = document.createElement("td");
    td.setAttribute("data-testid", id);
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
      var extra = "fleet-row-" + e.deployment_id + "/" + e.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      cell(tr, id + "-deployment", e.deployment_id);
      cell(tr, id + "-advisory", e.advisory_id);
      cell(tr, id + "-package", e.ecosystem + " " + e.package);
      cell(tr, id + "-version", e.version);
      cell(tr, extra + "-opened", integer(e.opened_day), "num");
      cell(tr, id + "-due", integer(e.fix_by), "num");
      var band = bandOf(e);
      var bandCell = document.createElement("td");
      var tag = el("span", "band", band === "other" ? "other" : band + " d");
      tag.setAttribute("data-testid", extra + "-band");
      bandCell.appendChild(tag);
      tr.appendChild(bandCell);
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
    if (withSummary) { fleet.removeAttribute("data-drawn-ms"); }
    busy(true);
    var reads = [withSummary ? read("/summary") : Promise.resolve(null), read(exposuresPath())];
    Promise.all(reads).then(function (answers) {
      if (mine !== latest) { return; }
      var summary = answers[0], list = answers[1];
      if (summary) {
        SUMMARY.forEach(function (pair) {
          byId(pair[1]).textContent = integer(summary[pair[0]]);
        });
        byId("day-value").textContent = integer(summary.day);
      }
      renderRows(list.exposures);
      opened = true;
      errorBox.classList.add("hidden");
      statusBox.classList.add("hidden");
      fleet.classList.remove("hidden");
      dayChip.classList.remove("hidden");
      scope.classList.remove("hidden");
      if (summary) { loadFleet(summary); }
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
    started = performance.now();
    load(true);
  }

  openButton.addEventListener("click", open);
  refreshButton.addEventListener("click", function () {
    if (!opened) { return; }
    token = tokenInput.value;
    started = performance.now();
    load(true);
  });
  tokenInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") { event.preventDefault(); open(); }
  });
  filter.addEventListener("change", function () {
    if (opened) { load(false); }
  });

  // ---- the service's health (no token) ---------------------------------------------

  function health() {
    var dot = byId("health-dot"), text = byId("health-text");
    fetch("/health", {method: "GET", credentials: "omit", cache: "no-store", redirect: "error"})
      .then(function (response) { return response.status === 200; }, function () { return false; })
      .then(function (up) {
        dot.className = "dot " + (up ? "up" : "down");
        text.textContent = up ? "Service ready" : "Service not answering";
      });
  }
  health();

  // ---- navigation ------------------------------------------------------------------

  var sidebar = byId("sidebar"), menu = byId("menu");
  function setDrawer(on) {
    sidebar.classList.toggle("open", on);
    menu.setAttribute("aria-expanded", on ? "true" : "false");
  }
  menu.addEventListener("click", function () {
    var on = !sidebar.classList.contains("open");
    setDrawer(on);
    if (on) { sidebar.querySelector("a").focus(); }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && sidebar.classList.contains("open")) {
      setDrawer(false);
      menu.focus();
    }
  });
  var links = Array.prototype.slice.call(document.querySelectorAll(".nav a"));
  links.forEach(function (a) {
    a.addEventListener("click", function () { setDrawer(false); });
  });
  if ("IntersectionObserver" in window) {
    var watcher = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) { return; }
        links.forEach(function (a) {
          var on = a.getAttribute("href") === "#" + entry.target.id;
          a.classList.toggle("current", on);
          if (on) { a.setAttribute("aria-current", "true"); } else { a.removeAttribute("aria-current"); }
        });
      });
    }, {rootMargin: "-20% 0px -70% 0px"});
    links.forEach(function (a) {
      var target = byId(a.getAttribute("href").slice(1));
      if (target) { watcher.observe(target); }
    });
  }
}());
"""

ICONS = {
    "logo": '<path d="M3 20h18M5 20V10l4 3V8l4 3V6l4 3v11"/>',
    "overview": '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
    "severity": '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4m0 4h0"/>',
    "outlook": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4m8-4v4"/>',
    "ecosystems": '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
    "deployments": '<rect x="3" y="4" width="18" height="6" rx="1"/>'
                   '<rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h0M7 17h0"/>',
    "queue": '<path d="M4 17l6-6 4 4 6-7"/><path d="M14 8h6v6"/>',
    "exposures": '<path d="M4 6h16M4 12h16M4 18h10"/>',
    "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "day": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18"/>',
    "open": '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/>',
    "overdue": '<path d="M12 3l10 18H2z"/><path d="M12 10v5m0 3h0"/>',
    "exploited": '<circle cx="12" cy="13" r="6"/><path d="M12 7V3m-6 8H2m20 0h-4M7 19l-2 2m14-2 2 2"/>',
    "risk": '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5M3 17l9 5 9-5"/>',
}


def _icon(name: str) -> str:
    return f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


NAV = [("overview", "Overview"), ("severity", "Severity"), ("outlook", "Due dates"),
       ("ecosystems", "Ecosystems"), ("deployments", "Deployments"), ("queue", "Upgrade queue"),
       ("exposures", "Exposures")]

CARDS = [("day", "k-day", "Day", "summary-day"),
         ("open", "k-open", "Open exposures", "summary-open-exposures"),
         ("overdue", "k-overdue", "Overdue", "summary-overdue"),
         ("exploited", "k-exploited", "Exploited and open", "summary-exploited-open"),
         ("risk", "k-risk", "Risk", "summary-risk")]


def _nav() -> str:
    return "\n".join(
        f'      <li><a href="#{key}" aria-label="{label}" title="{label}">{_icon(key)}'
        f'<span class="text">{label}</span></a></li>' for key, label in NAV)


def _cards() -> str:
    return "\n".join(
        f'      <div class="card {cls}"><div class="badge">{_icon(icon)}</div><div>'
        f'<div class="label">{label}</div>'
        f'<div class="value" data-testid="{tid}" id="{tid}"></div></div></div>'
        for icon, cls, label, tid in CARDS)


def _partial(name: str) -> str:
    return f'<span class="partial hidden" id="partial-{name}" data-testid="fleet-partial-{name}">(partial)</span>'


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
<svg id="svg-defs" width="0" height="0" aria-hidden="true" focusable="false">
  <defs>
    <linearGradient id="bar-fill" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#60a5fa"/><stop offset="1" stop-color="#1d4ed8"/>
    </linearGradient>
    <linearGradient id="eco-fill" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#8b5cf6"/><stop offset="1" stop-color="#3b82f6"/>
    </linearGradient>
  </defs>
</svg>
<div class="app">
  <aside class="sidebar" id="sidebar" aria-label="Navigation">
    <div class="brand">{logo}<div><strong>Exposure</strong><span>Operations</span></div></div>
    <nav aria-label="Sections"><ul class="nav">
{nav}
    </ul></nav>
    <div class="side-foot">
      <div class="chip-box" id="scope-box"><strong>Data scope</strong>
        <span id="scope" class="hidden" data-testid="fleet-scope" aria-live="polite"></span></div>
      <div class="chip-box"><strong>Service</strong>
        <span><span id="health-dot" class="dot"></span><span id="health-text"
          data-testid="service-health">Checking&hellip;</span></span></div>
    </div>
  </aside>
  <div class="main">
    <header class="topbar">
      <button id="menu" type="button" class="menu" aria-controls="sidebar" aria-expanded="false"
              aria-label="Menu">{menu}</button>
      <div class="title">
        <h1>Overview</h1>
        <p>Open exposures, due dates and deployments across the fleet.</p>
      </div>
      <div class="access" role="group" aria-label="Access">
        <span id="day-chip" class="day-chip hidden" data-testid="fleet-day">Day
          <strong id="day-value"></strong></span>
        <label for="token">Operations token
          <input id="token" data-testid="dashboard-token" type="password" autocomplete="off"
                 spellcheck="false" autocapitalize="off">
        </label>
        <button id="open" type="button" class="primary" data-testid="dashboard-open">Open</button>
        <button id="refresh" type="button" data-testid="dashboard-refresh" disabled>Refresh</button>
      </div>
    </header>
    <p id="error" class="message error hidden" role="alert" data-testid="dashboard-error"></p>
    <p id="status" class="message status hidden" aria-live="polite"></p>
    <div id="fleet" class="hidden">
      <section class="cards" id="overview" aria-label="Summary">
{cards}
      </section>
      <div class="grid3">
        <section class="panel" id="severity" aria-labelledby="severity-h">
          <div id="panel-severity">
          <h2 id="severity-h">Open exposures by fix-by band {partial_severity}</h2>
          <div class="donut-wrap">
            <svg class="donut" id="severity-chart" viewBox="0 0 120 120" role="img"
                 aria-label="Open exposures by fix-by band">
              <circle class="track" cx="60" cy="60" r="48"/>
              <g id="severity-arcs"></g>
              <text class="total" x="60" y="64" id="severity-total"
                    data-testid="fleet-band-total"></text>
              <text class="sub" x="60" y="78">open</text>
            </svg>
            <ul class="legend" id="severity-legend"></ul>
          </div>
          <p class="note">Bands are the spec's fix-by deadlines, read as fix_by minus opened_day.</p>
          </div>
        </section>
        <section class="panel" id="outlook" aria-labelledby="outlook-h">
          <div id="panel-outlook">
          <h2 id="outlook-h">Due-date outlook {partial_outlook}</h2>
          <svg class="bars" id="outlook-chart" viewBox="0 0 300 160" role="img"
               aria-label="Open exposures by days until fix-by"><g id="outlook-bars"></g></svg>
          <p class="note">Days from today until each open exposure's fix-by.</p>
          </div>
        </section>
        <section class="panel" id="ecosystems" aria-labelledby="eco-h">
          <div id="panel-ecosystems">
          <h2 id="eco-h">Open exposures by ecosystem {partial_ecosystems}</h2>
          <ul class="eco" id="eco-list"></ul>
          </div>
        </section>
      </div>
      <div class="grid2">
        <section class="panel" id="deployments" aria-labelledby="deps-h">
          <div id="panel-deployments">
          <h2 id="deps-h">Deployment security status <small>most exposed first</small>
            {partial_deployments}</h2>
          <div class="deps" id="deps" data-testid="fleet-deployments"></div>
          <p class="note" id="deps-more" data-testid="fleet-deployments-more"></p>
          </div>
        </section>
        <section class="panel" id="queue-section" aria-labelledby="queue-h">
          <div id="panel-queue">
          <h2 id="queue-h">Upgrade queue <small>due soonest</small> {partial_queue}</h2>
          <ul class="queue" id="queue" data-testid="fleet-queue"></ul>
          <p class="note">Plans are made with POST /plans; this page only reads.</p>
          </div>
        </section>
      </div>
      <section class="panel" id="exposures" aria-label="Exposures">
        <div class="toolbar">
          <h2>Open exposures <small>(first 50)</small></h2>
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
              <th scope="col">Opened</th><th scope="col">Fix by</th>
              <th scope="col">Band</th><th scope="col">State</th></tr></thead>
            <tbody id="rows" data-testid="exposures"></tbody>
          </table>
          <p id="empty" class="empty hidden">No open exposures.</p>
        </div>
      </section>
    </div>
  </div>
</div>
<script>{script}</script>
</body>
</html>
"""


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() \
        + "'"


def _page() -> str:
    page = BODY
    for key, value in {"{logo}": _icon("logo"), "{menu}": _icon("menu"), "{nav}": _nav(),
                       "{cards}": _cards()}.items():
        page = page.replace(key, value)
    for name in ("severity", "outlook", "ecosystems", "deployments", "queue"):
        page = page.replace("{partial_" + name + "}", _partial(name))
    return page.replace("{style}", STYLE).replace("{script}", SCRIPT)


PAGE = _page().encode("utf-8")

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
