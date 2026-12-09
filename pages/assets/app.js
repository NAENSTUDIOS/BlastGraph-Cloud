function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function loadScenario(scenarioId) {
  const kpiEl = document.getElementById("demo-kpis");
  const findingsEl = document.getElementById("demo-findings");
  const remEl = document.getElementById("demo-remediation");
  const manifestEl = document.getElementById("demo-manifest");

  try {
    const [repRes, manRes] = await Promise.all([
      fetch(`./fixtures/scenario_${scenarioId}_report.json`),
      fetch(`./fixtures/scenario_${scenarioId}_manifest.json`),
    ]);
    if (!repRes.ok || !manRes.ok) {
      throw new Error("Unable to load bundled scenario fixtures.");
    }
    const report = await repRes.json();
    const manifest = await manRes.json();

    const graph = report.graph || {};
    const rem = report.remediation || {};
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const paths = Array.isArray(graph.paths) ? graph.paths : [];
    const confirmedCount = paths.filter((p) => p.classification === "CONFIRMED_IN_MODEL").length;
    const indetCount = paths.filter((p) => p.classification === "INDETERMINATE").length;

    kpiEl.innerHTML = [
      ["Findings", findings.length],
      ["Confirmed Paths", confirmedCount],
      ["Indeterminate Paths", indetCount],
      ["Solver Status", rem.status || "UNKNOWN"],
      ["Total Cost Weight", rem.total_cost ?? 0],
    ]
      .map(
        ([label, val]) =>
          `<div class="kpi"><div class="kpi-label">${escapeHtml(label)}</div><div class="kpi-val">${escapeHtml(val)}</div></div>`
      )
      .join("");

    if (findings.length === 0) {
      findingsEl.innerHTML =
        `<div class="item-card optimal"><div class="item-title">Hardened Baseline — 0 Findings</div><div class="item-meta">All modeled relationships satisfy baseline constraints cleanly.</div></div>`;
    } else {
      findingsEl.innerHTML = findings
        .map(
          (f) =>
            `<div class="item-card ${f.severity === "CRITICAL" ? "critical" : ""}">` +
            `<div class="item-title">${escapeHtml(f.title)}</div>` +
            `<div class="item-meta">${escapeHtml(f.finding_id)} · ${escapeHtml(f.severity)} · ${escapeHtml(f.classification)} · ${escapeHtml(f.provenance?.json_pointer || "")}</div>` +
            `<div>${escapeHtml(f.summary)}</div></div>`
        )
        .join("");
    }

    const candidates = Array.isArray(rem.candidates) ? rem.candidates : [];
    const selectedSet = new Set(rem.selected_control_ids || []);
    if (candidates.length === 0) {
      remEl.innerHTML =
        `<div class="item-card optimal"><div class="item-title">No Remediation Controls Needed</div><div class="item-meta">Targeted paths before: 0</div></div>`;
    } else {
      remEl.innerHTML = candidates
        .map((c) => {
          const picked = selectedSet.has(c.control_id);
          return (
            `<div class="item-card ${picked ? "optimal" : ""}">` +
            `<div class="item-title">${picked ? "[SELECTED] " : ""}${escapeHtml(c.title)}</div>` +
            `<div class="item-meta">${escapeHtml(c.control_id)} · Cost ${escapeHtml(c.cost_weight)} · Breaks ${escapeHtml((c.covered_path_ids || []).join(", "))}</div>` +
            `<div>${escapeHtml(c.rationale)}</div></div>`
          );
        })
        .join("");
    }

    manifestEl.innerHTML =
      `<div><strong>Manifest Schema:</strong> <code>${escapeHtml(manifest.manifest_version || "1.0.0")}</code></div>` +
      `<div><strong>Core Version:</strong> <code>${escapeHtml(manifest.blastgraph_core_version || "1.0.0")}</code></div>` +
      `<div><strong>Input SHA-256:</strong> <code>${escapeHtml(manifest.input_sha256 || "")}</code></div>` +
      `<div><strong>Report SHA-256:</strong> <code>${escapeHtml(manifest.report_sha256 || "")}</code></div>`;
  } catch (err) {
    findingsEl.innerHTML = `<div class="item-card critical">${escapeHtml(err.message)}</div>`;
  }
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    void loadScenario(btn.dataset.scenario || "1");
  });
});

void loadScenario("1");
