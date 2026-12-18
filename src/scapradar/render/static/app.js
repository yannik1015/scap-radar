/* Client side: stacked single-line bar charts (rule results + severity of
 * failed rules), grouped (default, server-rendered) vs mixed view toggle, and
 * the rule details modal. No statistics are computed here - only precomputed
 * datasets are switched. */
(function () {
  "use strict";
  const dataEl = document.getElementById("scapradarData");
  if (!dataEl) return;
  const data = JSON.parse(dataEl.textContent);

  const SEV_COLORS = {
    high: "#d9534f", medium: "#f0ad4e", low: "#428bca",
    info: "#777", unknown: "#999",
  };
  const RESULT_COLORS = {
    pass: "#3c763d", fail: "#a94442", notchecked: "#8a6d3b",
    error: "#d9534f", unknown: "#999",
  };
  const charts = {};

  // Chart.js sizes options as plain device pixels, so derive them from the
  // page's fluid root font size (style.css scales it with clamp()) to keep
  // legends, points and axis labels in step with the rem-based layout.
  const rootFontSize = () =>
    parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
  let rootPx = rootFontSize();
  const em = (value) => Math.max(1, Math.round(value * rootPx));

  if (typeof Chart !== "undefined") {
    Chart.defaults.font.size = em(0.8);
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  }

  function stackedBar(canvasId, segments) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || charts[canvasId] || typeof Chart === "undefined") return;
    const total = segments.reduce((sum, s) => sum + s.value, 0);
    charts[canvasId] = new Chart(canvas, {
      type: "bar",
      data: {
        labels: [""],
        datasets: segments.map((s) => ({
          label: s.label,
          data: [s.value],
          backgroundColor: s.color,
        })),
      },
      options: {
        indexAxis: "y",
        plugins: {
          legend: {
            position: "bottom",
            labels: { boxWidth: em(0.8), padding: em(0.6) },
          },
        },
        scales: {
          // max = total: the bar ends flush at the right edge, no slack
          x: { stacked: true, beginAtZero: true, max: total, ticks: { precision: 0 } },
          y: { stacked: true, display: false },
        },
        maintainAspectRatio: false,
      },
    });
  }

  function initPanels(prefix, block) {
    // the failures page embeds data without panel rows - nothing to draw there
    if (!block.result_rows || !block.severity_rows) return;
    stackedBar(
      "res" + prefix,
      block.result_rows.map((r) => ({
        label: r.result, value: r.count, color: RESULT_COLORS[r.result] || "#999",
      }))
    );
    stackedBar(
      "sev" + prefix,
      block.severity_rows.map((r) => ({
        label: r.severity, value: r.count, color: SEV_COLORS[r.severity] || "#999",
      }))
    );
  }

  // Charts are created in one place so they can be recreated when the fluid
  // root font size changes (see the resize handler below).
  function drawAllCharts() {
    data.groups.forEach((group, i) => {
      initPanels("Group" + i, group);
      if (group.has_history) drawHistory(i);
    });
    if (mixedMode) initPanels("Mixed", data.mixed);
  }

  const mixedSection = document.getElementById("mixedSection");
  const warning = document.getElementById("mixedWarning");
  const btnGrouped = document.getElementById("modeGrouped");
  const btnMixed = document.getElementById("modeMixed");
  const groupSections = document.querySelectorAll("section.group");
  // per-host pages have no grouped/mixed toggle
  const hasToggle = Boolean(mixedSection && warning && btnGrouped && btnMixed);

  let mixedMode = false;

  function setMode(mixed) {
    if (!hasToggle) return;
    if (mixed && !charts.sevMixed) initPanels("Mixed", data.mixed);
    mixedMode = mixed;
    groupSections.forEach((s) => { s.hidden = mixed; });
    mixedSection.hidden = !mixed;
    warning.hidden = !mixed;
    btnGrouped.classList.toggle("active", !mixed);
    btnMixed.classList.toggle("active", mixed);
  }

  if (hasToggle) {
    btnGrouped.addEventListener("click", () => setMode(false));
    btnMixed.addEventListener("click", () => setMode(true));
  }

  // Summary-table links (row labels and "View more" buttons) switch to the
  // matching view first, then scroll there - data-mixed marks the target view.
  document.querySelectorAll("#summary a[href^=\"#\"]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      setMode(link.dataset.mixed === "true");
      const target = document.querySelector(link.getAttribute("href"));
      if (target) target.scrollIntoView({ behavior: "smooth" });
    });
  });

  // Rule Overview (standalone-report style): tree table whose group rows
  // collapse on click, a search box with live match count and one checkbox
  // per XCCDF result value to toggle whole result classes.
  document.querySelectorAll("details.rule-overview").forEach((block) => {
    const ruleRows = Array.from(block.querySelectorAll("tr.ro-rule"));
    const groupRows = Array.from(block.querySelectorAll("tr.ro-group"));
    const search = block.querySelector(".ro-search");
    const matchesEl = block.querySelector(".ro-matches");
    const resultsEl = block.querySelector(".ro-results");
    const collapsed = new Set();
    const parentsOf = (row) => row.dataset.parents.split(" ").filter(Boolean);

    const wanted = new Set();
    const order = ["fail", "error", "unknown", "mixed", "pass", "fixed",
                   "notchecked", "notapplicable", "notselected", "informational"];
    const present = [...new Set(ruleRows.map((row) => row.dataset.result))]
      .sort((a, b) => order.indexOf(a) - order.indexOf(b));
    present.forEach((result) => {
      wanted.add(result);
      const label = document.createElement("label");
      label.className = "ro-res";
      const box = document.createElement("input");
      box.type = "checkbox";
      box.checked = true;
      box.addEventListener("change", () => {
        if (box.checked) wanted.add(result);
        else wanted.delete(result);
        apply();
      });
      const badge = document.createElement("span");
      badge.className = "badge res-" + result;
      badge.textContent = result;
      label.append(box, " ", badge);
      resultsEl.append(label);
    });

    function matches(row) {
      if (!wanted.has(row.dataset.result)) return false;
      const query = search.value.trim().toLowerCase();
      if (!query) return true;
      return row.cells[0].textContent.toLowerCase().includes(query) ||
        row.dataset.rule.toLowerCase().includes(query);
    }

    function apply() {
      const filtering = Boolean(search.value.trim()) || wanted.size < present.length;
      const liveGroups = new Set();
      let shown = 0;
      ruleRows.forEach((row) => {
        const ok = matches(row);
        if (ok) {
          shown += 1;
          parentsOf(row).forEach((id) => liveGroups.add(id));
        }
        row.hidden = !ok || parentsOf(row).some((id) => collapsed.has(id));
      });
      groupRows.forEach((row) => {
        row.hidden =
          parentsOf(row).some((id) => collapsed.has(id)) ||
          (filtering && !liveGroups.has(row.dataset.group));
      });
      matchesEl.textContent = filtering
        ? shown + " / " + ruleRows.length + " rules match" : "";
    }

    groupRows.forEach((row) => {
      row.addEventListener("click", (event) => {
        if (event.target.closest("button, a")) return;
        const id = row.dataset.group;
        if (collapsed.has(id)) collapsed.delete(id);
        else collapsed.add(id);
        row.classList.toggle("collapsed", collapsed.has(id));
        apply();
      });
    });
    search.addEventListener("input", apply);
    apply();
  });

  // Filter the "hosts per failed rule" page (failures.html only).
  const ruleFilter = document.getElementById("ruleFilter");
  if (ruleFilter) {
    const ruleRows = document.querySelectorAll("tr.rulefail");
    ruleFilter.addEventListener("input", () => {
      const query = ruleFilter.value.trim().toLowerCase();
      ruleRows.forEach((row) => {
        row.hidden = Boolean(query) && !row.textContent.toLowerCase().includes(query);
      });
    });
  }

  // Scan history: one aggregated line chart per group (all scans in the group,
  // bucketed per day). Counts (failed/passed rules) use the left axis, Fail %
  // the right one. Day labels are plain strings - no date adapter vendored.
  const histCharts = {};

  function drawHistory(groupIndex) {
    const canvas = document.getElementById("histGroup" + groupIndex);
    if (!canvas || typeof Chart === "undefined") return;
    const points = data.groups[groupIndex].history_aggregate;
    const series = (label, key, color, axis, dash) => ({
      label,
      data: points.map((p) => p[key]),
      borderColor: color,
      backgroundColor: color,
      // stroke widths are pixel values in Chart.js - scale them with the root size
      borderWidth: em(0.15),
      pointBorderWidth: em(0.075),
      pointRadius: em(0.25),
      tension: 0,
      yAxisID: axis,
      borderDash: dash || [],
    });
    if (histCharts[groupIndex]) histCharts[groupIndex].destroy();
    histCharts[groupIndex] = new Chart(canvas, {
      type: "line",
      data: {
        labels: points.map((p) => p.day),
        datasets: [
          series("Failed rules", "fail", "#a94442", "y"),
          series("Passed rules", "pass", "#3c763d", "y"),
          series("Fail %", "fail_ratio", "#f0ad4e", "y1", [em(0.3), em(0.25)]),
        ],
      },
      options: {
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              boxWidth: em(0.8), // = font size, so the swatches come out square
              padding: em(0.6),
              // Chart.js copies a dataset's borderDash into its legend swatch,
              // which turns the dashed Fail % marker into a broken square -
              // draw plain filled squares for every series instead.
              generateLabels: (chart) =>
                chart.data.datasets.map((set, i) => ({
                  text: set.label,
                  fontColor: Chart.defaults.color,
                  fillStyle: set.backgroundColor,
                  strokeStyle: set.borderColor,
                  lineWidth: 0,
                  lineDash: [],
                  hidden: !chart.isDatasetVisible(i),
                  datasetIndex: i,
                })),
            },
          },
          tooltip: {
            callbacks: {
              afterTitle: (items) =>
                points[items[0].dataIndex].hosts + " scan(s) on that day",
            },
          },
        },
        scales: {
          y: { beginAtZero: true, title: { display: true, text: "rules" } },
          y1: {
            beginAtZero: true,
            max: 100,
            position: "right",
            grid: { drawOnChartArea: false },
            ticks: { callback: (v) => v + "%" },
            title: { display: true, text: "fail ratio" },
          },
        },
        // fill the .chart-box.history container instead of keeping a 2:1 ratio,
        // otherwise the canvas overflows the box (and the section card)
        maintainAspectRatio: false,
      },
    });
  }

  drawAllCharts();

  // Chart.js bakes its pixel sizes in when a chart is created, so recreate the
  // charts after the window resize changed the fluid root font size.
  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const next = rootFontSize();
      if (Math.abs(next - rootPx) < 0.5) return;
      rootPx = next;
      Object.keys(charts).forEach((id) => {
        charts[id].destroy();
        delete charts[id];
      });
      drawAllCharts();
    }, 150);
  });

  // Rule details modal (description, rationale, references, remediation),
  // built with DOM APIs so XML-derived text is never treated as HTML.
  const modal = document.getElementById("ruleModal");
  if (modal) {
    const titleEl = document.getElementById("ruleModalTitle");
    const metaEl = document.getElementById("ruleModalMeta");
    const bodyEl = document.getElementById("ruleModalBody");

    function make(tag, className) {
      const el = document.createElement(tag);
      if (className) el.className = className;
      return el;
    }

    // Render the XCCDF markup subset found in descriptions/rationales
    // (<pre>, <code>, <br>, <i>, <b>, <ul>/<li>, <a href>) as real elements.
    // Only whitelisted tags survive; everything else is kept as plain text.
    function richText(text, root) {
      const stack = [{ tag: null, el: root }];
      const top = () => stack[stack.length - 1].el;
      const push = (tag, el) => { top().appendChild(el); stack.push({ tag, el }); };
      const token = /<(\/?)(\w+)((?:\s[^>]*)?)>/g;
      let last = 0;
      let match;
      while ((match = token.exec(text))) {
        if (match.index > last) top().appendChild(document.createTextNode(text.slice(last, match.index)));
        last = token.lastIndex;
        const [, closing, rawTag, attrs] = match;
        const tag = rawTag.toLowerCase();
        if (closing) {
          for (let i = stack.length - 1; i > 0; i--) {
            if (stack[i].tag === tag) { stack.length = i; break; }
          }
          continue;
        }
        if (tag === "br") top().appendChild(document.createTextNode("\n"));
        else if (tag === "pre") push(tag, make("pre", "code-block"));
        else if (tag === "code") push(tag, make("code"));
        else if (tag === "i" || tag === "em") push(tag, document.createElement("em"));
        else if (tag === "b" || tag === "strong") push(tag, document.createElement("strong"));
        else if (tag === "ul") push(tag, document.createElement("ul"));
        else if (tag === "li") push(tag, document.createElement("li"));
        else if (tag === "a") {
          const href = (/href="([^"]*)"/.exec(attrs) || [])[1] || "";
          if (/^https?:\/\//.test(href)) {
            const a = document.createElement("a");
            a.href = href;
            push(tag, a);
          }
        }
        // any other tag: dropped, its content stays as text
      }
      if (last < text.length) top().appendChild(document.createTextNode(text.slice(last)));
    }

    function textSection(heading, text, render) {
      if (!text) return;
      bodyEl.appendChild(make("h3", "section-heading")).textContent = heading;
      render(text);
    }

    function openRule(ruleId) {
      const detail = (data.rule_details || {})[ruleId];
      if (!detail) return;
      titleEl.textContent = detail.title;
      metaEl.textContent = "";
      const badge = make("span", "badge sev-" + detail.severity);
      badge.textContent = detail.severity;
      metaEl.append(badge, make("span", "rule-id"));
      metaEl.lastChild.textContent = ruleId;
      if (data.failures_link) {
        const hostsLink = make("a", "btn");
        // "rule-" prefix must match aggregate.rule_anchor()
        hostsLink.href = data.failures_link + "#rule-" + ruleId;
        hostsLink.textContent = "hosts that failed this rule";
        metaEl.appendChild(hostsLink);
      }
      bodyEl.textContent = "";
      textSection("Description", detail.description, (text) => {
        const div = make("div", "rule-text");
        richText(text, div);
        bodyEl.appendChild(div);
      });
      textSection("Rationale", detail.rationale, (text) => {
        const div = make("div", "rule-text");
        richText(text, div);
        bodyEl.appendChild(div);
      });
      if (detail.references && detail.references.length) {
        bodyEl.appendChild(make("h3", "section-heading")).textContent = "References";
        const table = document.createElement("table");
        table.className = "striped";
        for (const [name, href, refIds] of detail.references) {
          const tr = document.createElement("tr");
          const nameTd = document.createElement("td");
          if (/^https?:\/\//.test(href || "")) {
            const a = document.createElement("a");
            a.href = href;
            a.textContent = name;
            nameTd.appendChild(a);
          } else {
            nameTd.textContent = name;
          }
          const idsTd = document.createElement("td");
          idsTd.textContent = (refIds || []).join(", ");
          tr.append(nameTd, idsTd);
          table.appendChild(tr);
        }
        bodyEl.appendChild(table);
      }
      textSection("Remediation", detail.fix, (text) => {
        const pre = make("pre", "code-block");
        pre.textContent = text;
        bodyEl.appendChild(pre);
      });
      modal.hidden = false;
      modal.querySelector(".modal-box").scrollTop = 0;
    }

    document.querySelectorAll("button.rulelink").forEach((btn) =>
      btn.addEventListener("click", () => openRule(btn.dataset.rule))
    );
    document.getElementById("ruleModalClose").addEventListener("click", () => {
      modal.hidden = true;
    });
    modal.addEventListener("click", (event) => {
      if (event.target === modal) modal.hidden = true;
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") modal.hidden = true;
    });
  }
})();
