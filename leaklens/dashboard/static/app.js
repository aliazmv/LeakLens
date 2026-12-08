// LeakLens dashboard frontend. Owner: Ali Azimzada (UX, Dashboard & Documentation)
// Report content (file names, authors, snippets) comes from scanned repositories and is
// UNTRUSTED: everything is rendered with textContent / createElement(NS), never innerHTML.
(function () {
  "use strict";
  var SEVERITIES = ["critical", "high", "medium", "low"];
  var SVGNS = "http://www.w3.org/2000/svg";
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var state = { report: "", severities: new Set(SEVERITIES), exposure: "", category: "", baselined: "", q: "", overview: null };
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k === "class") node.className = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) {
      if (c !== null && c !== undefined) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }
  function svg(tag, attrs) {
    var node = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k]; else node.setAttribute(k, attrs[k]);
    });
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
      (Array.isArray(v) ? v : [v]).forEach(function (x) {
        if (x !== "" && x != null) parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(x));
      });
    });
    return parts.length ? "?" + parts.join("&") : "";
  }
  function fmt(n) { return Number(n || 0).toLocaleString("en-US"); }
  function short(s, n) { return (s || "").slice(0, n || 8); }
  function fmtDate(s) {
    if (!s) return "-";
    var d = new Date(s);
    return isNaN(d) ? s.slice(0, 10) : d.getDate() + " " + MONTHS[d.getMonth()] + " " + d.getFullYear();
  }
  function monthYear(s) {
    if (!s) return "-";
    var d = new Date(s);
    return isNaN(d) ? s.slice(0, 7) : MONTHS[d.getMonth()] + " " + d.getFullYear();
  }
  function plural(n, word) { return fmt(n) + " " + word + (n === 1 ? "" : "s"); }
  function dot(cls) { return el("span", { class: "dot " + cls, "aria-hidden": "true" }); }
  function sevPill(s) { return el("span", { class: "pill" }, [dot(s), s]); }
  function expPill(e) { return el("span", { class: "pill" }, [dot(e), e]); }

  // ---------------------------------------------------------------- theme
  var root = document.documentElement;
  function storedTheme() { try { return localStorage.getItem("leaklens-theme"); } catch (e) { return null; } }
  function applyTheme(t) {
    root.setAttribute("data-theme", t);
    $("theme-toggle").setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme");
  }
  var urlTheme = (location.search.match(/[?&]theme=(light|dark)/) || [])[1];  // ?theme=light for projectors
  applyTheme(urlTheme || storedTheme() || (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  $("theme-toggle").addEventListener("click", function () {
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("leaklens-theme", next); } catch (e) { /* private mode */ }
  });

  // ---------------------------------------------------------------- tooltip
  var tip = $("tooltip");
  function bindTip(node, text) {
    function show(x, y) {
      tip.textContent = text; tip.hidden = false;
      tip.style.left = Math.min(x + 14, window.innerWidth - tip.offsetWidth - 8) + "px";
      tip.style.top = Math.min(y + 16, window.innerHeight - tip.offsetHeight - 8) + "px";
    }
    node.addEventListener("mousemove", function (e) { show(e.clientX, e.clientY); });
    node.addEventListener("mouseleave", function () { tip.hidden = true; });
    node.addEventListener("focus", function () { var r = node.getBoundingClientRect(); show(r.left, r.top); });
    node.addEventListener("blur", function () { tip.hidden = true; });
  }

  // ---------------------------------------------------------------- hero + tiles
  function tile(label, value, sub, dotCls, alert) {
    return el("div", { class: "tile" + (alert ? " alert" : "") }, [
      el("div", { class: "label" }, [dotCls ? dot(dotCls) : null, label]),
      el("div", { class: "value", text: value }),
      sub ? el("div", { class: "sub", text: sub }) : null
    ]);
  }
  function renderHero(o) {
    $("hero-total").textContent = fmt(o.total);
    $("hero-sub").textContent = plural(o.unique_secrets, "unique secret") + " · " +
      plural(o.repos, "repository").replace("repositorys", "repositories") + " · " +
      plural(o.commits_scanned, "commit") + " scanned";
    var t = $("tiles"); clear(t);
    var crit = o.by_severity.critical || 0;
    t.appendChild(tile("Need action now", fmt(o.needs_action), "high or critical, still in the code", "critical pulse", o.needs_action > 0));
    t.appendChild(tile("Critical", fmt(crit), "highest severity", "critical"));
    t.appendChild(tile("Active", fmt(o.active), "in the current code (HEAD)", "active"));
    t.appendChild(tile("Archived", fmt(o.archived), "deleted, still in history", "archived"));
    var days = o.max_days_exposed || 0;
    t.appendChild(tile("Longest active exposure", days >= 365 ? (days / 365.25).toFixed(1) + " yrs" : days ? fmt(days) + " d" : "-",
      days ? fmt(days) + " days since the first commit" : "no active findings", null));
    // Only when a baseline is in use: without one every finding is new, and two extra
    // tiles would just repeat "Findings" and "0".
    if (o.baselined) {
      t.appendChild(tile("New", fmt(o.new), "not in the baseline", null));
      t.appendChild(tile("Baselined", fmt(o.baselined), "reviewed, accepted risk", "baselined"));
    }
  }

  // ---------------------------------------------------------------- severity x exposure
  function renderSeverity(o) {
    var box = $("sev-chart"); clear(box);
    var max = Math.max.apply(null, SEVERITIES.map(function (s) { return o.by_severity[s] || 0; }).concat([1]));
    SEVERITIES.forEach(function (s) {
      var split = o.severity_by_exposure[s] || { active: 0, archived: 0 };
      var total = split.active + split.archived;
      var track = el("div", { class: "track" });
      [["active", split.active], ["archived", split.archived]].forEach(function (p) {
        if (!p[1]) return;
        var seg = el("div", { class: "seg " + p[0], tabindex: "0" });
        seg.style.width = (100 * p[1] / max) + "%";
        bindTip(seg, s + " · " + p[0] + ": " + p[1] + "\n" + Math.round(100 * p[1] / total) + "% of " + s);
        track.appendChild(seg);
      });
      box.appendChild(el("div", { class: "hbar" }, [
        el("div", { class: "name" }, [dot(s), el("span", { text: s.charAt(0).toUpperCase() + s.slice(1) })]),
        track, el("div", { class: "val", text: fmt(total) })
      ]));
    });
  }

  // ---------------------------------------------------------------- secret types
  function renderTypes(o) {
    var box = $("type-chart"); clear(box);
    var rows = o.top_types || [];
    if (!rows.length) { box.appendChild(el("p", { class: "hint", text: "No findings." })); return; }
    var max = rows[0].count;
    rows.forEach(function (r) {
      var track = el("div", { class: "track" });
      var seg = el("div", { class: "seg series", tabindex: "0" });
      seg.style.width = (100 * r.count / max) + "%";
      bindTip(seg, r.name + "\n" + plural(r.count, "finding") + " (rule " + r.rule_id + ")");
      track.appendChild(seg);
      box.appendChild(el("div", { class: "hbar" }, [
        el("div", { class: "name", title: r.name }, [el("span", { text: r.name })]),
        track, el("div", { class: "val", text: fmt(r.count) })
      ]));
    });
    var sel = $("f-category"), current = sel.value; clear(sel);
    sel.appendChild(el("option", { value: "", text: "All categories" }));
    Object.keys(o.by_category).forEach(function (c) { sel.appendChild(el("option", { value: c, text: c })); });
    sel.value = current;
  }

  // ---------------------------------------------------------------- timeline (SVG columns)
  function niceStep(max, ticks) {
    var raw = Math.max(max, 1) / ticks, p = Math.pow(10, Math.floor(Math.log10(raw)));
    var m = raw / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
  }
  function periodLabel(period, gran) {
    if (gran !== "month") return period;
    var parts = period.split("-");
    return MONTHS[Number(parts[1]) - 1] + " '" + parts[0].slice(2);
  }
  function renderTimeline(o) {
    var box = $("timeline-chart"); clear(box);
    var tl = o.timeline || { buckets: [] }, b = tl.buckets;
    $("timeline-hint").textContent = "First commit of each leaked secret, per " + (tl.granularity || "month") + ".";
    if (!b.length) { box.appendChild(el("p", { class: "hint", text: "No dated findings." })); return; }
    var W = Math.max(box.clientWidth, 280), H = 220, L = 34, R = 6, T = 10, B = 26;
    var iw = W - L - R, ih = H - T - B;
    var max = Math.max.apply(null, b.map(function (x) { return x.active + x.archived; }).concat([1]));
    var step = niceStep(max, 4), top = Math.ceil(max / step) * step;
    var s = svg("svg", { viewBox: "0 0 " + W + " " + H, width: W, height: H });
    for (var v = 0; v <= top; v += step) {
      var y = T + ih - ih * v / top;
      s.appendChild(svg("line", { x1: L, x2: W - R, y1: y, y2: y, class: v === 0 ? "baseline" : "gridline" }));
      s.appendChild(svg("text", { x: L - 8, y: y + 4, "text-anchor": "end", class: "tick", text: fmt(v) }));
    }
    var slot = iw / b.length, bw = Math.max(3, Math.min(24, slot * 0.62));
    var every = Math.max(1, Math.ceil(44 / slot));
    b.forEach(function (x, i) {
      var cx = L + slot * i + slot / 2, x0 = cx - bw / 2, yBase = T + ih;
      var hA = ih * x.active / top, hR = ih * x.archived / top;
      var gap = x.active && x.archived ? 2 : 0;
      if (x.active) s.appendChild(colRect(x0, yBase - hA, bw, hA, !x.archived, "c-active"));
      if (x.archived) s.appendChild(colRect(x0, yBase - hA - gap - hR, bw, hR, true, "c-archived"));
      if (i % every === 0) {
        s.appendChild(svg("text", { x: cx, y: H - 8, "text-anchor": "middle", class: "tick", text: periodLabel(x.period, tl.granularity) }));
      }
      var hit = svg("rect", { x: L + slot * i, y: T, width: slot, height: ih, class: "hit", tabindex: "0" });
      bindTip(hit, periodLabel(x.period, tl.granularity) + "\nActive: " + x.active + "\nArchived: " + x.archived +
        "\nTotal: " + (x.active + x.archived));
      s.appendChild(hit);
    });
    box.appendChild(s);
  }
  function colRect(x, y, w, h, roundTop, cls) {
    // square at the baseline, 4px rounded data end (top) for the topmost segment
    var r = roundTop ? Math.min(4, w / 2, h) : 0;
    var d = "M" + x + "," + (y + h) + "V" + (y + r) + (r ? "Q" + x + "," + y + " " + (x + r) + "," + y : "") +
      "H" + (x + w - r) + (r ? "Q" + (x + w) + "," + y + " " + (x + w) + "," + (y + r) : "") + "V" + (y + h) + "Z";
    return svg("path", { d: d, class: cls });
  }

  // ---------------------------------------------------------------- repositories
  function renderRepos(reports) {
    var tb = $("repo-table").querySelector("tbody"); clear(tb);
    var select = $("report-select"), current = select.value; clear(select);
    select.appendChild(el("option", { value: "", text: "All repositories" }));
    reports.forEach(function (r) {
      select.appendChild(el("option", { value: r.id, text: r.repo }));
      var sm = r.summary, b = sm.by_severity, mix = el("div", { class: "mix", tabindex: "0" });
      var parts = [];
      SEVERITIES.forEach(function (s) {
        var n = b[s] || 0;
        if (!n) return;
        var part = el("span", { class: "sev-" + s }); part.style.flexGrow = String(n); part.style.flexBasis = "0";
        mix.appendChild(part); parts.push(s + ": " + n);
      });
      bindTip(mix, r.repo + "\n" + (parts.join("\n") || "no findings"));
      var tr = el("tr", { tabindex: "0" }, [
        el("td", { text: r.repo }), el("td", {}, [mix]), el("td", { class: "num", text: fmt(sm.total) }),
        el("td", { class: "num", text: fmt(sm.active) }), el("td", { class: "num", text: fmt(sm.archived) })
      ]);
      if (r.id === state.report) tr.className = "selected";
      var pick = function () { state.report = state.report === r.id ? "" : r.id; select.value = state.report; refresh(); };
      tr.addEventListener("click", pick);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") pick(); });
      tb.appendChild(tr);
    });
    select.value = state.report || current;
  }

  // ---------------------------------------------------------------- findings
  function renderFindings(data) {
    var tb = $("finding-table").querySelector("tbody"); clear(tb);
    $("f-count").textContent = fmt(data.findings.length) + " of " + fmt(data.total) + " shown";
    $("no-findings").hidden = data.findings.length !== 0;
    data.findings.forEach(function (f, i) {
      var tr = el("tr", { tabindex: "0", "aria-selected": "false" }, [
        el("td", {}, [sevPill(f.severity)]),
        el("td", {}, [el("div", { class: "type-cell" }, [el("span", { text: f.rule_name }), el("small", { text: f.repo })])]),
        el("td", { class: "mono loc", title: f.file + ":" + f.line, text: f.file + ":" + f.line }),
        el("td", {}, [expPill(f.exposure_status), f.baselined ? el("span", { class: "pill base", text: "baselined" }) : null]),
        el("td", { class: "mono", text: f.secret_masked }),
        el("td", { class: "date", text: monthYear(f.first_seen_date || f.commit_date) })
      ]);
      var open = function () {
        Array.prototype.forEach.call(tb.children, function (r) { r.className = ""; r.setAttribute("aria-selected", "false"); });
        tr.className = "selected"; tr.setAttribute("aria-selected", "true");
        renderDetail(f);
      };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      tb.appendChild(tr);
      if (i === 0 && window.innerWidth > 1100) open();
    });
    if (!data.findings.length) {
      var d = $("detail"); clear(d);
      d.appendChild(el("div", { class: "detail-empty" }, [el("p", { text: "No finding selected." })]));
    }
  }
  function step(nodeCls, title, sub) {
    return el("li", {}, [el("span", { class: "node " + nodeCls, "aria-hidden": "true" }), el("b", { text: title }), el("span", { text: sub })]);
  }
  function renderDetail(f) {
    var d = $("detail"); clear(d);
    var r = f.impact_radius || {}, active = f.exposure_status === "active";
    d.appendChild(el("div", {}, [sevPill(f.severity), " ", expPill(f.exposure_status),
      f.baselined ? el("span", { class: "pill base", text: "baselined" }) : null]));
    d.appendChild(el("h3", { text: f.rule_name }));
    d.appendChild(el("p", { class: "where", text: f.repo + " › " + f.file + ":" + f.line }));
    d.appendChild(el("div", { class: "facts" }, [
      el("div", { class: "fact" }, [el("b", { text: fmt(r.days_exposed) }), el("span", { text: "days exposed" })]),
      el("div", { class: "fact" }, [el("b", { text: fmt(r.commits) }), el("span", { text: "commits" })]),
      el("div", { class: "fact" }, [el("b", { text: fmt(r.authors) }), el("span", { text: "authors" })])
    ]));

    d.appendChild(el("h4", { text: "Lifecycle" }));
    var life = el("ol", { class: "life" });
    life.appendChild(step("done", "Committed " + fmtDate(f.first_seen_date || f.commit_date),
      "by " + (f.author || "unknown") + " in " + short(f.first_seen_commit || f.commit_sha, 10)));
    if (r.commits > 1 || r.files > 1) {
      life.appendChild(step("done", "Spread", plural(r.commits, "commit") + ", " + plural(r.files, "file") + ", " + plural(r.authors, "author")));
    }
    if (f.last_seen_commit && f.last_seen_commit !== f.first_seen_commit) {
      life.appendChild(step("done", "Last added " + fmtDate(f.last_seen_date), "in " + short(f.last_seen_commit, 10)));
    }
    if (f.breach_status === "found" || f.account_breach_status === "found") {
      var bits = [];
      if (f.breach_status === "found") bits.push("password seen " + (f.breach_count ? fmt(f.breach_count) + "x" : "") + " in breach dumps");
      if (f.account_breach_status === "found") bits.push((f.breached_accounts || []).join(", ") + " in " + plural((f.account_breaches || []).length, "breach"));
      life.appendChild(step("now-active", "Found in breaches", bits.join("; ")));
    }
    var refs = f.active_refs || [], onlyRefs = active && r.in_head === false && refs.length > 0;
    life.appendChild(onlyRefs
      ? step("now-active", "Today: removed from HEAD, still on " + refs.length + (refs.length === 1 ? " branch" : " branches"),
        (f.ref_locations || []).join(", ") || refs.join(", "))
      : active
      ? step("now-active", "Today: still in the code", (f.head_locations || []).join(", ") || f.file)
      : step("now-archived", "Today: deleted from the code", "still recoverable with git log / any clone or fork"));
    life.appendChild(step("next", "Next: " + (f.remediation_title || "rotate the secret"), "rotate first, then clean up"));
    d.appendChild(life);
    d.appendChild(el("div", { class: "callout " + f.exposure_status, text: onlyRefs
      ? "Deleted from HEAD, but " + refs.join(", ") + " still contains it: anyone who checks out, merges or deploys that branch can use it."
      : active
      ? "Anyone who can read the current code can use this secret right now."
      : "Deleting it was not enough: the value is still in every clone. Rotate it." }));
    if (f.baselined) {
      d.appendChild(el("div", { class: "callout baselined", text:
        "Accepted in the baseline: reviewed, so it no longer fails the policy gate. That is a triage decision, not a fix - the credential still exists and must be rotated." }));
    }

    d.appendChild(el("h4", { text: "Secret (masked)" }));
    d.appendChild(el("p", { class: "mono", text: f.secret_masked + "   · confidence " + f.confidence.toFixed(2) + " (" + f.confidence_label + ")" }));
    if (f.snippet) d.appendChild(el("pre", { text: f.snippet }));
    if (f.impact) { d.appendChild(el("h4", { text: "Impact" })); d.appendChild(el("p", { text: f.impact })); }
    if (f.breach_reasons && f.breach_reasons.length) {
      d.appendChild(el("h4", { text: "Breach intelligence" }));
      var ul = el("ul");
      f.breach_reasons.forEach(function (s) { ul.appendChild(el("li", { text: s })); });
      d.appendChild(ul);
    }
    d.appendChild(el("h4", { text: "What to do" }));
    var ol = el("ol");
    (f.remediation || []).forEach(function (s) { ol.appendChild(el("li", { text: s })); });
    d.appendChild(ol);
    api("/api/remediation/" + encodeURIComponent(f.remediation_key)).then(function (g) {
      var refs = (g.references || []).filter(function (u) { return /^https:\/\//.test(u); });
      if (!refs.length) return;
      d.appendChild(el("h4", { text: "References" }));
      var ul = el("ul");
      refs.forEach(function (u) { ul.appendChild(el("li", {}, [el("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: u })])); });
      d.appendChild(ul);
    }).catch(function () {});
  }

  // ---------------------------------------------------------------- scan from the browser
  // The server never sends DefectDojo keys or alert tokens: only whether they are configured.
  var scan = { config: null, timer: null };
  var CHANNEL_LABELS = { telegram: "Telegram alert", slack: "Slack alert", discord: "Discord alert", webhook: "Webhook alert" };
  var STEP_ICON = { done: "✓", failed: "!", skipped: "–" };
  var STATE_WORD = { pending: "waiting", running: "working…", done: "done", failed: "failed", skipped: "skipped" };
  function getPref(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function setPref(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } }
  function post(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-LeakLens": "scan" },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : "HTTP " + r.status);
        return data;
      });
    });
  }
  function option(id, label, sub, enabled) {
    var input = el("input", { type: "checkbox", id: id });
    input.disabled = !enabled;
    input.checked = enabled && getPref("leaklens-" + id) !== "0";
    input.addEventListener("change", function () { setPref("leaklens-" + id, input.checked ? "1" : "0"); });
    return el("label", { class: "opt" + (enabled ? "" : " off"), for: id }, [
      input, el("span", { class: "switch", "aria-hidden": "true" }),
      el("span", { class: "opt-text" }, [el("b", { text: label }), el("small", { text: sub })])
    ]);
  }
  function setupScan(cfg) {
    scan.config = cfg;
    if (!cfg || !cfg.enabled) return;
    $("scan-panel").hidden = false;
    var opts = $("scan-opts"); clear(opts);
    opts.appendChild(option("opt-defectdojo", "Send to DefectDojo",
      cfg.defectdojo ? cfg.defectdojo_url.replace(/^https?:\/\//, "") : "not configured (DD_URL, DD_API_KEY)", cfg.defectdojo));
    var channels = ["telegram"].concat(cfg.channels.filter(function (c) { return c !== "telegram"; }));
    channels.forEach(function (c) {
      var on = cfg.channels.indexOf(c) >= 0;
      opts.appendChild(option("opt-" + c, CHANNEL_LABELS[c] || c, on ? "configured" : "not configured", on));
    });
    var last = getPref("leaklens-last-target");
    if (last) $("scan-target").value = last;
  }
  function scanMessage(text) {
    var m = $("scan-msg");
    m.textContent = text || ""; m.hidden = !text;
  }
  function setBusy(busy) {
    $("scan-btn").disabled = busy; $("scan-target").disabled = busy;
    $("scan-btn").textContent = busy ? "Scanning…" : "Scan";
    Array.prototype.forEach.call($("scan-opts").querySelectorAll("input"), function (i) {
      if (!i.closest(".off")) i.disabled = busy;
    });
  }
  function renderJob(job) {
    $("scan-progress").hidden = false;
    var ol = $("scan-steps"); clear(ol);
    job.steps.forEach(function (s) {
      ol.appendChild(el("li", { class: "st " + s.state }, [
        el("span", { class: "st-node", "aria-hidden": "true", text: STEP_ICON[s.state] || "" }),
        el("span", { class: "st-text" }, [el("b", { text: s.label }), el("small", { text: s.detail || STATE_WORD[s.state] || s.state })])
      ]));
    });
    var box = $("scan-result"); clear(box);
    if (job.status === "running") {
      box.appendChild(el("p", { class: "hint", text: job.target + " · " + job.elapsed + " s" }));
      return;
    }
    if (job.status === "failed" || !job.result) {
      box.appendChild(el("div", { class: "callout active", text: "Scan failed: " + (job.error || "unknown error") }));
      return;
    }
    var r = job.result, b = r.by_severity || {};
    box.appendChild(el("div", { class: "res-head" }, [
      el("b", { class: "res-repo", text: r.repo }),
      el("span", { class: "res-total", text: plural(r.total, "finding") + " · " + plural(r.unique, "unique secret") }),
      el("span", { class: "pill", title: r.gate }, [dot(r.violated ? "critical" : "good"), r.violated ? "Policy gate failed" : "Policy gate passed"])
    ]));
    var bits = SEVERITIES.filter(function (s) { return b[s]; }).map(function (s) { return fmt(b[s]) + " " + s; });
    bits.push(fmt(r.active) + " active", fmt(r.archived) + " archived", plural(r.commits, "commit"), job.elapsed + " s in total");
    box.appendChild(el("p", { class: "res-sub", text: bits.join(" · ") }));
    var link = job.links && job.links.DefectDojo;
    if (link && /^https?:\/\//.test(link)) {
      box.appendChild(el("div", { class: "res-actions" }, [
        el("a", { class: "btn", href: link, target: "_blank", rel: "noopener noreferrer", text: "Open in DefectDojo ↗" })
      ]));
    }
  }
  function poll(id) {
    scan.timer = setTimeout(function () {
      api("/api/scans/" + encodeURIComponent(id)).then(function (job) {
        renderJob(job);
        if (job.status === "running") { poll(id); return; }
        scan.timer = null; setBusy(false);
        if (job.report_id) { state.report = job.report_id; refresh(); }
      }).catch(function (err) { scan.timer = null; setBusy(false); scanMessage(String(err)); });
    }, 700);
  }
  $("scan-try").addEventListener("click", function () {
    $("scan-target").value = "https://github.com/trufflesecurity/test_keys"; $("scan-target").focus();
  });
  $("scan-form").addEventListener("submit", function (e) {
    e.preventDefault();
    if (scan.timer || !scan.config) return;
    var target = $("scan-target").value.trim();
    if (!target) { scanMessage("Enter a repository URL, e.g. https://github.com/org/repo"); return; }
    scanMessage("");
    var dd = $("opt-defectdojo");
    var notify = scan.config.channels.filter(function (c) { var i = $("opt-" + c); return i && i.checked; });
    setPref("leaklens-last-target", target);
    setBusy(true);
    post("/api/scans", { target: target, defectdojo: !!(dd && dd.checked), notify: notify })
      .then(function (job) { renderJob(job); poll(job.id); })
      .catch(function (err) { setBusy(false); scanMessage(err.message); });
  });

  // ---------------------------------------------------------------- wiring
  function refresh() {
    var p = qs({ report: state.report });
    Promise.all([api("/api/reports"), api("/api/overview" + p)]).then(function (res) {
      state.overview = res[1];
      renderRepos(res[0]); renderHero(res[1]); renderSeverity(res[1]); renderTypes(res[1]); renderTimeline(res[1]);
    }).catch(showError);
    loadFindings();
  }
  function loadFindings() {
    var baseline = state.baselined === "new" ? "false" : state.baselined === "baselined" ? "true" : "";
    api("/api/findings" + qs({ report: state.report, severity: Array.from(state.severities), exposure: state.exposure,
      category: state.category, baselined: baseline, q: state.q })).then(renderFindings).catch(showError);
  }
  function showError(err) {
    $("hero-total").textContent = "!";
    $("hero-sub").textContent = "Could not load reports: " + String(err);
  }
  var chips = $("sev-chips");
  SEVERITIES.forEach(function (s) {
    var b = el("button", { class: "chip", "aria-pressed": "true", type: "button" }, [dot(s), s]);
    b.addEventListener("click", function () {
      if (state.severities.has(s)) state.severities.delete(s); else state.severities.add(s);
      b.setAttribute("aria-pressed", String(state.severities.has(s)));
      if (!state.severities.size) {
        state.severities = new Set(SEVERITIES);
        Array.prototype.forEach.call(chips.children, function (c) { c.setAttribute("aria-pressed", "true"); });
      }
      loadFindings();
    });
    chips.appendChild(b);
  });
  $("report-select").addEventListener("change", function (e) { state.report = e.target.value; refresh(); });
  $("f-exposure").addEventListener("change", function (e) { state.exposure = e.target.value; loadFindings(); });
  $("f-baselined").addEventListener("change", function (e) { state.baselined = e.target.value; loadFindings(); });
  $("f-category").addEventListener("change", function (e) { state.category = e.target.value; loadFindings(); });
  var t = null;
  $("f-q").addEventListener("input", function (e) { clearTimeout(t); t = setTimeout(function () { state.q = e.target.value; loadFindings(); }, 200); });
  var rt = null;
  window.addEventListener("resize", function () {
    clearTimeout(rt); rt = setTimeout(function () { if (state.overview) renderTimeline(state.overview); }, 150);
  });
  api("/api/health").then(function (h) { $("version").textContent = "LeakLens " + h.version; }).catch(function () {});
  api("/api/scans/config").then(function (cfg) {
    setupScan(cfg);
    if (!cfg.enabled) return null;
    return api("/api/scans/latest").then(function (job) {  // survive a page reload mid-scan
      if (!job || !job.id) return;
      renderJob(job);
      if (job.status === "running") { setBusy(true); poll(job.id); }
    });
  }).catch(function () { /* scanning disabled or not on localhost */ });
  refresh();
})();
