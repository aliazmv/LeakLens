// LeakLens dashboard frontend. Owner: Ali Azimzada (UX, Dashboard & Documentation)
// Report content (file names, authors, snippets) comes from scanned repositories and is
// UNTRUSTED: everything is rendered with textContent / createElement, never innerHTML.
(function () {
  "use strict";
  var SEVERITIES = ["critical", "high", "medium", "low"];
  var state = { report: "", severities: new Set(SEVERITIES), exposure: "", category: "", q: "", selected: null };
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k === "class") node.className = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function api(path) {
    return fetch(path, { headers: { Accept: "application/json" } }).then(function (r) {
      if (!r.ok) throw new Error(path + " -> " + r.status);
      return r.json();
    });
  }
  function qs(params) {
    var parts = [];
    Object.keys(params).forEach(function (k) {
      var v = params[k];
      (Array.isArray(v) ? v : [v]).forEach(function (x) { if (x !== "" && x != null) parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(x)); });
    });
    return parts.length ? "?" + parts.join("&") : "";
  }
  function sevDot(s) { return el("span", { class: "sev-dot " + s, "aria-hidden": "true" }); }
  function sevChip(s) { return el("span", { class: "chip" }, [sevDot(s), s]); }
  function short(s, n) { return (s || "").slice(0, n || 8); }
  function fmtDate(s) { return s ? s.slice(0, 10) : "-"; }

  // ---------------------------------------------------------------- tooltip
  var tip = $("tooltip");
  function bindTip(node, text) {
    node.addEventListener("mousemove", function (e) {
      tip.textContent = text; tip.hidden = false;
      tip.style.left = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8) + "px";
      tip.style.top = (e.clientY + 14) + "px";
    });
    node.addEventListener("mouseleave", function () { tip.hidden = true; });
  }

  // ---------------------------------------------------------------- cards + charts
  function card(label, value, sub, dotClass) {
    return el("div", { class: "card" }, [
      el("div", { class: "label" }, [dotClass ? el("span", { class: "dot sev-dot " + dotClass, "aria-hidden": "true" }) : null, label]),
      el("div", { class: "value", text: String(value) }),
      sub ? el("div", { class: "sub", text: sub }) : null
    ]);
  }
  function renderCards(o) {
    var c = $("cards"); clear(c);
    c.appendChild(card("Repositories", o.repos, o.commits_scanned + " commits scanned"));
    c.appendChild(card("Findings", o.total));
    SEVERITIES.forEach(function (s) { c.appendChild(card(s, o.by_severity[s] || 0, null, s)); });
    c.appendChild(card("Active (HEAD)", o.active, "exploitable now"));
    c.appendChild(card("Archived", o.archived, "history only"));
    if (o.breached || o.verified_live) c.appendChild(card("Breached / live", o.breached + " / " + o.verified_live));
  }
  function renderSeverityChart(o) {
    var box = $("sev-chart"); clear(box);
    var max = Math.max.apply(null, SEVERITIES.map(function (s) { return o.by_severity[s] || 0; }).concat([1]));
    SEVERITIES.forEach(function (s) {
      var split = o.severity_by_exposure[s] || { active: 0, archived: 0 };
      var total = split.active + split.archived;
      var track = el("div", { class: "track" });
      [["active", split.active], ["archived", split.archived]].forEach(function (pair) {
        if (!pair[1]) return;
        var seg = el("div", { class: "seg " + pair[0] });
        seg.style.width = (100 * pair[1] / max) + "%";
        bindTip(seg, s + " / " + pair[0] + ": " + pair[1]);
        track.appendChild(seg);
      });
      box.appendChild(el("div", { class: "hbar" }, [
        el("div", { class: "name" }, [sevDot(s), s]), track, el("div", { class: "val", text: String(total) })
      ]));
    });
  }
  function renderCategoryChart(o) {
    var box = $("cat-chart"); clear(box);
    var entries = Object.keys(o.by_category).map(function (k) { return [k, o.by_category[k]]; });
    if (!entries.length) { box.appendChild(el("p", { class: "muted", text: "No findings." })); return; }
    var max = entries[0][1];
    entries.forEach(function (e) {
      var track = el("div", { class: "track" });
      var seg = el("div", { class: "seg single" });
      seg.style.width = (100 * e[1] / max) + "%";
      bindTip(seg, e[0] + ": " + e[1]);
      track.appendChild(seg);
      box.appendChild(el("div", { class: "hbar" }, [el("div", { class: "name", text: e[0], title: e[0] }), track, el("div", { class: "val", text: String(e[1]) })]));
    });
    var sel = $("f-category"), current = sel.value; clear(sel);
    sel.appendChild(el("option", { value: "", text: "All categories" }));
    entries.forEach(function (e) { sel.appendChild(el("option", { value: e[0], text: e[0] })); });
    sel.value = current;
  }

  // ---------------------------------------------------------------- repositories
  function renderRepos(reports) {
    var tb = $("repo-table").querySelector("tbody"); clear(tb);
    var select = $("report-select"), current = select.value; clear(select);
    select.appendChild(el("option", { value: "", text: "All repositories" }));
    reports.forEach(function (r) {
      select.appendChild(el("option", { value: r.id, text: r.repo }));
      var s = r.summary, b = s.by_severity;
      var tr = el("tr", { tabindex: "0" }, [
        el("td", { text: r.repo }), el("td", { class: "num", text: String(s.total) }),
        el("td", { class: "num", text: String(b.critical || 0) }), el("td", { class: "num", text: String(b.high || 0) }),
        el("td", { class: "num", text: String(s.active) }), el("td", { class: "num", text: String(s.archived) }),
        el("td", { class: "num", text: String(r.commits_scanned) }), el("td", { text: fmtDate(r.scanned_at) })
      ]);
      if (r.id === state.report) tr.className = "selected";
      var pick = function () { state.report = state.report === r.id ? "" : r.id; select.value = state.report; refresh(); };
      tr.addEventListener("click", pick);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") pick(); });
      tb.appendChild(tr);
    });
    select.value = current;
  }

  // ---------------------------------------------------------------- findings
  function renderFindings(data) {
    var tb = $("finding-table").querySelector("tbody"); clear(tb);
    $("f-count").textContent = data.findings.length + " of " + data.total + " shown";
    $("no-findings").hidden = data.findings.length !== 0;
    data.findings.forEach(function (f) {
      var tr = el("tr", { tabindex: "0", "aria-selected": "false" }, [
        el("td", {}, [sevChip(f.severity)]),
        el("td", { text: f.rule_id }),
        el("td", { text: f.repo }),
        el("td", { class: "mono loc", text: f.file + ":" + f.line }),
        el("td", {}, [el("span", { class: "exp " + f.exposure_status, text: f.exposure_status })]),
        el("td", { class: "mono", text: f.secret_masked }),
        el("td", { class: "mono", text: short(f.commit_sha) }),
        el("td", { text: f.confidence_label })
      ]);
      var open = function () {
        Array.prototype.forEach.call(tb.children, function (r) { r.className = ""; r.setAttribute("aria-selected", "false"); });
        tr.className = "selected"; tr.setAttribute("aria-selected", "true");
        renderDetail(f);
      };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      tb.appendChild(tr);
    });
  }
  function renderDetail(f) {
    var d = $("detail"); clear(d);
    d.appendChild(el("h3", { text: f.rule_name }));
    d.appendChild(el("div", {}, [sevChip(f.severity), " ", el("span", { class: "exp " + f.exposure_status, text: f.exposure_status })]));
    d.appendChild(el("h4", { text: "Impact" }));
    d.appendChild(el("p", { class: "small", text: f.impact }));
    var dl = el("dl");
    [["Repository", f.repo], ["Location", f.file + ":" + f.line], ["Secret", f.secret_masked],
     ["Introduced", short(f.first_seen_commit, 12) + " by " + (f.author || "?") + " on " + fmtDate(f.first_seen_date)],
     ["Last seen", short(f.last_seen_commit, 12) + " (" + fmtDate(f.last_seen_date) + ")"],
     ["Radius", f.impact_radius.commits + " commit(s), " + f.impact_radius.authors + " author(s), " + f.impact_radius.days_exposed + " day(s)"],
     ["In HEAD at", (f.head_locations || []).join(", ") || "-"],
     ["Confidence", f.confidence.toFixed(2) + " (" + f.confidence_label + ")"],
     ["Breach", f.breach_status], ["Verified", f.verification]
    ].forEach(function (kv) { dl.appendChild(el("dt", { text: kv[0] })); dl.appendChild(el("dd", { text: kv[1] })); });
    d.appendChild(dl);
    if (f.snippet) d.appendChild(el("pre", { text: f.snippet }));
    d.appendChild(el("h4", { text: "Remediation: " + (f.remediation_title || "") }));
    var ol = el("ol");
    (f.remediation || []).forEach(function (s) { ol.appendChild(el("li", { text: s })); });
    d.appendChild(ol);
    api("/api/remediation/" + encodeURIComponent(f.remediation_key)).then(function (g) {
      if (!g.references || !g.references.length) return;
      d.appendChild(el("h4", { text: "References" }));
      var ul = el("ul");
      g.references.forEach(function (u) {
        if (!/^https:\/\//.test(u)) return;
        ul.appendChild(el("li", {}, [el("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: u })]));
      });
      d.appendChild(ul);
    }).catch(function () {});
  }

  // ---------------------------------------------------------------- wiring
  function refresh() {
    var p = qs({ report: state.report });
    Promise.all([api("/api/reports"), api("/api/overview" + p)]).then(function (res) {
      renderRepos(res[0]); renderCards(res[1]); renderSeverityChart(res[1]); renderCategoryChart(res[1]);
    }).catch(showError);
    loadFindings();
  }
  function loadFindings() {
    api("/api/findings" + qs({ report: state.report, severity: Array.from(state.severities), exposure: state.exposure,
      category: state.category, q: state.q })).then(renderFindings).catch(showError);
  }
  function showError(err) {
    var c = $("cards"); clear(c);
    c.appendChild(el("div", { class: "card" }, [el("div", { class: "label", text: "Error" }), el("div", { class: "sub", text: String(err) })]));
  }
  var chips = $("sev-chips");
  SEVERITIES.forEach(function (s) {
    var b = el("button", { class: "chip", "aria-pressed": "true", type: "button" }, [sevDot(s), s]);
    b.addEventListener("click", function () {
      if (state.severities.has(s)) state.severities.delete(s); else state.severities.add(s);
      b.setAttribute("aria-pressed", String(state.severities.has(s)));
      if (!state.severities.size) { state.severities = new Set(SEVERITIES); Array.prototype.forEach.call(chips.children, function (c) { c.setAttribute("aria-pressed", "true"); }); }
      loadFindings();
    });
    chips.appendChild(b);
  });
  $("report-select").addEventListener("change", function (e) { state.report = e.target.value; refresh(); });
  $("f-exposure").addEventListener("change", function (e) { state.exposure = e.target.value; loadFindings(); });
  $("f-category").addEventListener("change", function (e) { state.category = e.target.value; loadFindings(); });
  var t = null;
  $("f-q").addEventListener("input", function (e) { clearTimeout(t); t = setTimeout(function () { state.q = e.target.value; loadFindings(); }, 200); });
  api("/api/health").then(function (h) { $("version").textContent = h.version; }).catch(function () {});
  refresh();
})();
