const INDEX_URL = "data/findings_index.json";
const CLASSIFIED_URL = "data/classified_findings.json";

// What a language model said about a finding, in the words the page shows.
const USAGE_LABELS = {
  AUTH_SIGNER_CHECK: "Signer check",
  ZK_PROOF_VERIFICATION: "Proof verification",
  TOKEN_PERMIT: "Token permit",
  MULTISIG_THRESHOLD: "Multisig threshold",
  OTHER: "Other",
};
const DIFFICULTY_LABELS = {
  LOW: "Low",
  MEDIUM: "Medium",
  HIGH: "High",
  UNKNOWN: "Unknown",
};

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

// The stored classifications are optional: without them every finding is unclassified.
async function loadClassified() {
  try {
    const response = await fetch(CLASSIFIED_URL);
    if (!response.ok) return null;
    const stored = await response.json();
    return stored && Array.isArray(stored.classifications) ? stored : null;
  } catch (_error) {
    return null;
  }
}

function classificationsById(classified) {
  const byId = new Map();
  if (!classified) return byId;
  for (const entry of classified.classifications) {
    if (entry && typeof entry.finding_id === "string") byId.set(entry.finding_id, entry);
  }
  return byId;
}

function labelFor(labels, value) {
  if (typeof value !== "string") return "";
  return Object.hasOwn(labels, value) ? labels[value] : value;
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

// An address from the index becomes a link only when it has one of these two forms:
// a GitHub repository, or one line of a file at a full commit id. A name that is "." or
// "..", or a repository name that ends in ".git", is refused. The index is built with the
// same rule (src/corpus/upstream.py).
const REPOSITORY_PATTERN =
  /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)(?!.*\.git$)[A-Za-z0-9._-]{1,100}$/;
const LINE_URL_PATTERN =
  /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}\/)(?![^\/]*\.git\/)[A-Za-z0-9._-]{1,100}\/blob\/[0-9a-f]{40}(?:\/(?!\.{1,2}[\/#])[A-Za-z0-9._@+-]+)+#L[1-9][0-9]*$/;
const SHORT_COMMIT_CHARS = 12;

function externalLink(url, pattern, text, label) {
  if (typeof url !== "string" || !pattern.test(url)) return null;
  const link = document.createElement("a");
  link.href = url;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = text;
  if (label) link.setAttribute("aria-label", label);
  return link;
}

function tableCell(tag, content, className) {
  const cell = document.createElement(tag);
  if (className) cell.className = className;
  if (content instanceof Node) cell.append(content);
  else cell.textContent = String(content);
  return cell;
}

function headerCell(text, className, scope) {
  const cell = tableCell("th", text, className);
  cell.scope = scope || "col";
  return cell;
}

// Each word stays whole, so a narrow column breaks between words and not inside one.
function wholeWords(text) {
  const fragment = document.createDocumentFragment();
  String(text)
    .split(" ")
    .forEach((word, position) => {
      const span = document.createElement("span");
      span.className = "word";
      span.textContent = word;
      if (position > 0) fragment.append(" ");
      fragment.append(span);
    });
  return fragment;
}

// "owner/name" may break after the slash.
function packageName(name) {
  const fragment = document.createDocumentFragment();
  const slash = name.indexOf("/");
  if (slash === -1) {
    fragment.append(name);
    return fragment;
  }
  fragment.append(name.slice(0, slash + 1), document.createElement("wbr"), name.slice(slash + 1));
  return fragment;
}

function countCell(count) {
  const value = Number.isInteger(count) && count > 0 ? count : 0;
  return tableCell("td", value, value === 0 ? "num zero" : "num");
}

function packageRow(row, kinds) {
  const tr = document.createElement("tr");
  const counts = row.findings_by_kind || {};
  const name = String(row.package);
  const link = externalLink(row.repository, REPOSITORY_PATTERN, "", name + " on GitHub");
  if (link) link.append(packageName(name));
  const first = tableCell("th", link || name);
  first.scope = "row";
  tr.append(first, countCell(row.source_count), countCell(row.finding_count));
  for (const kind of kinds) {
    tr.append(countCell(Object.hasOwn(counts, kind.kind) ? counts[kind.kind] : 0));
  }
  return tr;
}

function renderPackages(index) {
  const table = document.querySelector("#packages-table");
  const note = document.querySelector("#packages-note");
  const head = document.querySelector("#packages-head");
  const body = document.querySelector("#packages-rows");
  const foot = document.querySelector("#packages-total");
  if (!table || !note || !head || !body || !foot) return;

  const summary = index.packages;
  const rows = summary && Array.isArray(summary.packages) ? summary.packages : [];
  if (rows.length === 0) {
    note.textContent = "No package counts are stored.";
    return;
  }
  const kinds = Array.isArray(summary.kinds) ? summary.kinds : [];
  const sum = (field) => rows.reduce((total, row) => total + (Number(row[field]) || 0), 0);

  head.replaceChildren(
    headerCell("Package"),
    headerCell("Sources", "num"),
    headerCell("Findings", "num"),
    ...kinds.map((kind) => headerCell(wholeWords(kind.title), "num"))
  );
  body.replaceChildren(...rows.map((row) => packageRow(row, kinds)));
  foot.replaceChildren(
    headerCell("All packages", "", "row"),
    countCell(sum("source_count")),
    countCell(sum("finding_count")),
    ...kinds.map((kind) => countCell(kind.finding_count))
  );
  note.textContent =
    String(sum("finding_count")) +
    " findings in " +
    String(sum("source_count")) +
    " tracked sources. " +
    String(sum("sources_without_named_sinks")) +
    " sources have no named sink.";
  note.dataset.findingCount = String(sum("finding_count"));
  note.dataset.sourceCount = String(sum("source_count"));
  table.hidden = false;
}

function describePackage(entry) {
  const upstream = entry.upstream;
  if (!upstream) return "Local fixture, with no public original.";
  return (
    String(upstream.repository).replace("https://github.com/", "") +
    ", tag " +
    String(upstream.tag) +
    ", commit " +
    String(upstream.commit).slice(0, SHORT_COMMIT_CHARS)
  );
}

function lineLink(entry, finding, text) {
  return externalLink(
    finding.upstream_url,
    LINE_URL_PATTERN,
    text,
    "Line " + String(finding.line_number) + " of " + String(finding.file_path) + " on GitHub"
  );
}

function showClassification(answer) {
  setText("#i-usage", answer ? labelFor(USAGE_LABELS, answer.usage_category) : "Unclassified");
  setText("#i-difficulty", answer ? labelFor(DIFFICULTY_LABELS, answer.migration_difficulty) : "");
  setText("#i-rationale", answer ? String(answer.rationale || "") : "");
  setText("#i-guidance", answer ? String(answer.migration_guidance || "") : "");
  setText("#i-model", answer ? String(answer.model || "") : "");
}

function describeClassified(classified, shown, total) {
  const models = (Array.isArray(classified.usage) ? classified.usage : [])
    .map((record) => String(record.model))
    .join(" and ");
  return (
    String(shown) +
    " of " +
    String(total) +
    " findings were classified in full mode" +
    (models ? " by " + models : "") +
    " on " +
    String(classified.generated_on) +
    ". The line and the quoted source come from the scanner. The usage, the difficulty and the" +
    " reasons are a model's judgement and can be wrong."
  );
}

function showFinding(entry, finding, answer) {
  const detail = document.querySelector("#index-detail");
  if (!detail) return;
  detail.hidden = false;
  showClassification(answer);
  setText("#i-corpus", finding.corpus_id);
  setText("#i-file", finding.file_path);
  setText("#i-line", String(finding.line_number));
  setText("#i-pattern", finding.matched_pattern);
  setText("#i-package", describePackage(entry));
  setText("#i-context", finding.context_window);
  const upstream = document.querySelector("#i-upstream");
  if (upstream) {
    const path = entry.upstream ? String(entry.upstream.path) : "";
    const link = lineLink(entry, finding, path + ", line " + String(finding.line_number));
    upstream.replaceChildren(link || "No upstream line.");
  }
}

function findingRow(entry, finding, answer) {
  const tr = document.createElement("tr");
  tr.tabIndex = 0;
  const line = String(finding.line_number);
  tr.append(
    tableCell("td", entry.corpus_id),
    tableCell("td", finding.file_path),
    tableCell("td", lineLink(entry, finding, line) || line, "num"),
    tableCell("td", finding.primitive_type),
    tableCell("td", answer ? labelFor(USAGE_LABELS, answer.usage_category) : "Unclassified"),
    tableCell("td", answer ? labelFor(DIFFICULTY_LABELS, answer.migration_difficulty) : "")
  );
  tr.addEventListener("click", () => showFinding(entry, finding, answer));
  tr.addEventListener("keydown", (event) => {
    // A key pressed on the link inside the row belongs to the link.
    if (event.target !== tr) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      showFinding(entry, finding, answer);
    }
  });
  return tr;
}

function renderFindingsPage(index, classified) {
  const status = document.querySelector("#index-status");
  const empty = document.querySelector("#index-empty");
  const total = document.querySelector("#index-total");
  const rowsEl = document.querySelector("#index-rows");
  if (!status || !rowsEl || !total) return;

  const rows = flattenFindings(index);
  const storedTotal = index.summary ? index.summary.finding_count : rows.length;
  total.textContent = "Finding total: " + String(storedTotal) + ".";
  total.dataset.findingCount = String(storedTotal);
  renderPackages(index);

  if (rows.length === 0) {
    status.textContent = "No named sinks in the stored index.";
    if (empty) empty.hidden = false;
    return;
  }

  if (empty) empty.hidden = true;
  status.textContent = String(rows.length) + " stored findings.";
  const answers = classificationsById(classified);
  rowsEl.replaceChildren(
    ...rows.map(({ entry, finding }) =>
      findingRow(entry, finding, answers.get(finding.finding_id) || null)
    )
  );
  const note = document.querySelector("#classified-note");
  const shown = rows.filter(({ finding }) => answers.has(finding.finding_id)).length;
  if (note && classified && shown > 0) {
    note.textContent = describeClassified(classified, shown, rows.length);
    note.dataset.classifiedCount = String(shown);
    note.hidden = false;
  }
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
    "% of successfully scanned tracked sources have no named sinks (" +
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
      String(count) + " stored findings across " + String(index.entries.length) + " tracked sources.";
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
    const wantsClassified = Boolean(document.querySelector("#index-rows"));
    const [index, classified] = await Promise.all([
      loadIndex(),
      wantsClassified ? loadClassified() : null,
    ]);
    renderFindingsPage(index, classified);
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

// Fills one per-sink block. `prefix` is "heldout" or "untouched"; both blocks
// use the same element ids after the prefix.
function renderSinkSplit(prefix, split) {
  renderCountedRate(prefix + "-recall", split.sink_recall, "Labelled sinks reported");
  renderCountedRate(prefix + "-precision", split.sink_precision, "Findings that match a label");
  setText("#" + prefix + "-source-count", String(split.source_count));
  setText(
    "#" + prefix + "-control-count",
    "Controls with no sinks: " + String(split.control_count)
  );
  const missedByKind = split.missed_by_kind || {};
  setText("#" + prefix + "-missed-kinds", describeMissedKinds(missedByKind));
  const misses = document.querySelector("#" + prefix + "-misses");
  if (misses) {
    misses.hidden = Object.keys(missedByKind).length === 0;
  }
}

function renderBenchmarks(benchmarks) {
  const golden = benchmarks.golden;
  renderSinkSplit("heldout", benchmarks.heldout);
  renderSinkSplit("untouched", benchmarks.untouched);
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
