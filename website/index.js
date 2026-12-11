const INDEX_URL = "data/findings_index.json";

function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

async function loadIndex() {
  const response = await fetch(INDEX_URL);
  if (!response.ok) {
    throw new Error("missing index");
  }
  return response.json();
}

function flattenFindings(index) {
  const rows = [];
  for (const entry of index.entries || []) {
    for (const finding of entry.findings || []) {
      rows.push({ entry, finding });
    }
  }
  return rows;
}

function renderFindingsPage(index) {
  const status = document.querySelector("#index-status");
  const empty = document.querySelector("#index-empty");
  const total = document.querySelector("#index-total");
  const rowsEl = document.querySelector("#index-rows");
  const detail = document.querySelector("#index-detail");
  if (!status || !rowsEl || !total) return;

  const rows = flattenFindings(index);
  const storedTotal = index.summary ? index.summary.finding_count : rows.length;
  total.textContent = "Finding total: " + String(storedTotal) + ".";
  total.dataset.findingCount = String(storedTotal);

  if (rows.length === 0) {
    status.textContent = "No named sinks in the stored index.";
    if (empty) empty.hidden = false;
    return;
  }

  if (empty) empty.hidden = true;
  status.textContent = String(rows.length) + " stored findings.";
  rowsEl.replaceChildren();
  rows.forEach(({ entry, finding }) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.innerHTML =
      "<td>" +
      entry.corpus_id +
      "</td><td>" +
      finding.file_path +
      "</td><td class=\"num\">" +
      String(finding.line_number) +
      "</td><td>" +
      finding.primitive_type +
      "</td><td>" +
      (finding.unclassified ? "Unclassified" : "Classified") +
      "</td>";
    const show = () => {
      if (!detail) return;
      detail.hidden = false;
      document.querySelector("#i-corpus").textContent = finding.corpus_id;
      document.querySelector("#i-file").textContent = finding.file_path;
      document.querySelector("#i-line").textContent = String(finding.line_number);
      document.querySelector("#i-pattern").textContent = finding.matched_pattern;
      document.querySelector("#i-context").textContent = finding.context_window;
    };
    tr.addEventListener("click", show);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        show();
      }
    });
    rowsEl.append(tr);
  });
}

function renderShare(index) {
  const fill = document.querySelector("#share-fill");
  const label = document.querySelector("#share-label");
  const bar = document.querySelector("#share-bar");
  if (!fill || !label || !bar) return;
  const summary = index.summary || {};
  const percent = summary.percent_without_named_sinks;
  if (percent === null || percent === undefined || summary.successful_scans === 0) {
    label.textContent = "No successful corpus scans are available.";
    fill.style.width = "0%";
    return;
  }
  const shown = Math.round(percent);
  label.textContent =
    String(shown) +
    "% of successfully scanned tracked repositories have no named sinks (" +
    String(summary.repositories_without_named_sinks) +
    " of " +
    String(summary.successful_scans) +
    "). This is not a full security proof.";
  label.dataset.percent = String(shown);
  label.dataset.numerator = String(summary.repositories_without_named_sinks);
  label.dataset.denominator = String(summary.successful_scans);
  bar.setAttribute("aria-valuenow", String(shown));
  bar.setAttribute("aria-valuemin", "0");
  bar.setAttribute("aria-valuemax", "100");
  fill.style.width = String(percent) + "%";
}

function drawOpeningScene(index, settled) {
  const canvas = document.querySelector("#opening-scene");
  const summaryEl = document.querySelector("#scene-summary");
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  const findings = flattenFindings(index);
  const count = index.summary ? index.summary.finding_count : findings.length;
  if (summaryEl) {
    summaryEl.textContent =
      String(count) + " stored findings across " + String(index.entries.length) + " tracked repositories.";
    summaryEl.dataset.findingCount = String(count);
  }

  const points = Math.max(18, Math.min(48, count + 12));
  for (let i = 0; i < points; i += 1) {
    const seed = (i * 47) % 100;
    const x = settled ? 40 + ((i * 53) % (width - 80)) : 20 + ((seed * 7 + i * 11) % (width - 40));
    const y = settled ? 30 + ((i * 29) % (height - 60)) : 10 + ((seed * 5 + i * 17) % (height - 20));
    const marked = i < findings.length;
    ctx.beginPath();
    ctx.fillStyle = marked ? "#c49bff" : "rgba(230, 225, 216, 0.45)";
    ctx.arc(x, y, marked ? 3.2 : 1.6, 0, Math.PI * 2);
    ctx.fill();
  }
}

function animateOpeningScene(index) {
  const canvas = document.querySelector("#opening-scene");
  if (!(canvas instanceof HTMLCanvasElement)) return;
  drawOpeningScene(index, true);
  if (prefersReducedMotion()) {
    return;
  }
  const start = performance.now();
  const tick = (now) => {
    const progress = Math.min(1, (now - start) / 900);
    drawOpeningScene(index, progress > 0.85);
    if (progress < 1) requestAnimationFrame(tick);
    else drawOpeningScene(index, true);
  };
  requestAnimationFrame(tick);
}

async function bootIndexViews() {
  const needsIndex =
    document.querySelector("#index-rows") ||
    document.querySelector("#share-bar") ||
    document.querySelector("#opening-scene");
  if (!needsIndex) return;
  try {
    const index = await loadIndex();
    renderFindingsPage(index);
    renderShare(index);
    animateOpeningScene(index);
  } catch (_error) {
    const errorEl = document.querySelector("#index-error");
    const status = document.querySelector("#index-status");
    if (errorEl) errorEl.hidden = false;
    if (status) status.textContent = "Stored findings are unavailable.";
    const shareLabel = document.querySelector("#share-label");
    if (shareLabel) shareLabel.textContent = "The stored findings index could not be loaded.";
    const shareFill = document.querySelector("#share-fill");
    if (shareFill) shareFill.style.width = "0%";
    const canvas = document.querySelector("#opening-scene");
    if (canvas instanceof HTMLCanvasElement) {
      drawOpeningScene({ entries: [], summary: { finding_count: 0 } }, true);
    }
  }
}

bootIndexViews();

const BENCHMARKS_URL = "data/benchmarks.json";

function setText(selector, text) {
  const el = document.querySelector(selector);
  if (el) el.textContent = text;
}

function renderCountedRate(prefix, counted, description) {
  setText("#" + prefix + "-rate", counted.rate);
  setText(
    "#" + prefix + "-count",
    description + ": " + String(counted.numerator) + " of " + String(counted.denominator)
  );
}

function describeGoldenFixtures(golden) {
  const controls = golden.control_fixtures || [];
  const scored = golden.fixtures.filter((name) => !controls.includes(name));
  let text =
    String(golden.fixtures.length) +
    " fixtures. Scored (" +
    String(scored.length) +
    "): " +
    scored.join(", ") +
    ".";
  if (controls.length > 0) {
    text += " Control with no sinks (" + String(controls.length) + "): " + controls.join(", ") + ".";
  }
  return text;
}

function describeMissedKinds(missedByKind) {
  return Object.entries(missedByKind)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([kind, count]) => kind + " " + String(count))
    .join(", ");
}

function renderBenchmarks(benchmarks) {
  const heldout = benchmarks.heldout;
  const golden = benchmarks.golden;
  renderCountedRate("heldout-recall", heldout.sink_recall, "Labelled sinks reported");
  renderCountedRate("heldout-precision", heldout.sink_precision, "Findings that match a label");
  setText("#heldout-source-count", String(heldout.source_count));
  setText("#heldout-control-count", "Controls with no sinks: " + String(heldout.control_count));
  const missedByKind = heldout.missed_by_kind || {};
  setText("#heldout-missed-kinds", describeMissedKinds(missedByKind));
  const misses = document.querySelector("#heldout-misses");
  if (misses) {
    misses.hidden = Object.keys(missedByKind).length === 0;
  }
  renderCountedRate(
    "golden-recall",
    golden.file_recall,
    "Scored fixtures with an expected sink reported"
  );
  renderCountedRate(
    "golden-control",
    golden.control_false_positives,
    "Control fixtures with a finding"
  );
  renderCountedRate(
    "golden-citation",
    golden.citation_accuracy,
    "Findings that cite a real source line"
  );
  setText("#golden-fixtures", describeGoldenFixtures(golden));
}

async function bootBenchmarks() {
  const status = document.querySelector("#benchmarks-status");
  if (!status) return;
  try {
    const response = await fetch(BENCHMARKS_URL);
    if (!response.ok) {
      throw new Error("missing benchmarks");
    }
    renderBenchmarks(await response.json());
    status.hidden = true;
  } catch (_error) {
    status.textContent = "The stored benchmark figures could not be loaded.";
  }
}

bootBenchmarks();

const SINK_KINDS_URL = "data/sink_kinds.json";

function sinkKindItem(kind) {
  const item = document.createElement("li");
  const title = document.createElement("strong");
  title.textContent = kind.title;
  const body = document.createElement("div");
  const summary = document.createElement("span");
  summary.textContent = kind.summary;
  const labels = document.createElement("span");
  labels.className = "sink-labels";
  labels.textContent = "Pattern labels: " + kind.patterns.join(", ");
  body.append(summary, labels);
  item.append(title, body);
  item.dataset.kind = kind.kind;
  return item;
}

function renderSinkKinds(catalog) {
  const container = document.querySelector("#sink-kinds");
  if (!container) return;
  container.replaceChildren();
  for (const group of catalog.groups) {
    const heading = document.createElement("h3");
    heading.textContent = group.title;
    const list = document.createElement("ul");
    list.className = "sink-list";
    list.dataset.group = group.group;
    list.append(...group.kinds.map(sinkKindItem));
    container.append(heading, list);
  }
}

async function bootSinkKinds() {
  const status = document.querySelector("#sink-kinds-status");
  if (!status) return;
  try {
    const response = await fetch(SINK_KINDS_URL);
    if (!response.ok) {
      throw new Error("missing sink kinds");
    }
    renderSinkKinds(await response.json());
    status.hidden = true;
  } catch (_error) {
    status.textContent = "The list of sink kinds could not be loaded.";
  }
}

bootSinkKinds();
