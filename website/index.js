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
// The scanner settles a migration difficulty where its answer about the signer decides it,
// and by the kind of line where no signer is checked. Anywhere else the stored value is a
// model's estimate, and the page says so.
const SETTLED_UNKNOWN_LABEL = "Depends on callers";
// A line of this kind checks no signer, and its difficulty depends on what the result is
// used for. A test holds this to SETTLED_WITHOUT_SIGNER in schemas/audit_schema.py.
const DEPENDS_ON_USE_KIND = "MODEXP_PRECOMPILE";
const DEPENDS_ON_USE_LABEL = "Depends on the use";
const MODEL_ESTIMATE_SUFFIX = " (model's estimate)";
// The figure is the third run of evals/classification, full mode: a test holds it to that run.
// That run was made when the scanner settled a difficulty from the signer answer alone.
const ESTIMATES_SHARED = "4 of the 13";
const MODEL_ESTIMATE_NOTE =
  "The scanner settles no difficulty for this line. This is the model's estimate, made with no" +
  " definition to work from. In a test on 20 findings, two models gave the same estimate for " +
  ESTIMATES_SHARED +
  " that the scanner did not settle at the time.";

// Stored text is cut to the longest the stored file may hold.
const MAX_STORED_TEXT_CHARS = 1500;
// The longest key check note the report schema allows.
const MAX_KEY_CHECK_NOTE_CHARS = 600;
const MAX_KEY_CHECK_CALL_CHARS = 500;
const SCANNER_NOTE_SHOWN =
  " (This is the scanner's note. A check refused the model's sentence: ";

function settledByScanner(answer) {
  return Boolean(answer) && answer.difficulty_by === "SCANNER";
}

function difficultyText(answer, finding) {
  if (!answer) return "";
  const label = labelFor(DIFFICULTY_LABELS, answer.migration_difficulty);
  if (!settledByScanner(answer)) return label ? label + MODEL_ESTIMATE_SUFFIX : "";
  if (answer.migration_difficulty !== "UNKNOWN") return label;
  const onTheUse = Boolean(finding) && finding.primitive_type === DEPENDS_ON_USE_KIND;
  return onTheUse ? DEPENDS_ON_USE_LABEL : SETTLED_UNKNOWN_LABEL;
}

function difficultyReason(answer) {
  if (!answer) return "";
  if (!settledByScanner(answer)) return MODEL_ESTIMATE_NOTE;
  const reason = typeof answer.difficulty_reason === "string" ? answer.difficulty_reason : "";
  return ("Settled by the scanner, with no model. " + reason).trim();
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
// The shapes of the stored values that name who wrote the guidance, and when.
const MODEL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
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

// Whether a check found the model's sentence about a finding false. The stored file then
// holds what the check found and the scanner's own note on the line.
function reasonRefused(answer) {
  return (
    Boolean(answer) &&
    typeof answer.rationale_refused === "string" &&
    answer.rationale_refused !== "" &&
    typeof answer.scanner_note === "string" &&
    answer.scanner_note !== ""
  );
}

// The reason shown for a stored answer: the model's sentence, or the scanner's note
// where a check refused that sentence, with what the check found.
function reasonText(answer) {
  if (!answer) return "";
  if (!reasonRefused(answer)) return typeof answer.rationale === "string" ? answer.rationale : "";
  return (
    answer.scanner_note.slice(0, MAX_STORED_TEXT_CHARS) +
    SCANNER_NOTE_SHOWN +
    answer.rationale_refused.slice(0, MAX_STORED_TEXT_CHARS) +
    ".)"
  );
}

// What the note under the table says about the reasons that are the scanner's, or ""
// when every reason shown is the model's.
function describeRefused(answers) {
  const count = answers.filter(reasonRefused).length;
  if (count === 0) return "";
  return (
    " For " +
    String(count) +
    " of the findings the reason shown is the scanner's own note, because a check found" +
    " the model's sentence false."
  );
}

function showClassification(answer, finding) {
  setText("#i-usage", answer ? labelFor(USAGE_LABELS, answer.usage_category) : "Unclassified");
  setText("#i-difficulty", difficultyText(answer, finding));
  setText("#i-difficulty-reason", difficultyReason(answer));
  setText("#i-rationale", reasonText(answer));
  setText("#i-guidance", answer ? String(answer.migration_guidance || "") : "");
  setText("#i-model", answer ? String(answer.model || "") : "");
  setText("#i-guidance-model", guidanceBy(answer));
}

// The model that wrote a stored answer's guidance in a call of its own. It is "" when
// the guidance is the classification call's, or the name is not a plain model name.
function guidanceBy(answer) {
  const name = answer ? answer.guidance_model : "";
  return typeof name === "string" && MODEL_NAME_PATTERN.test(name) ? name : "";
}

// What the note under the table says about the guidance, or "" when no stored answer
// has guidance from the guidance step.
function describeGuidance(classified, answers) {
  const day = classified.guidance_written_on;
  const models = Array.from(new Set(answers.map(guidanceBy).filter(Boolean))).sort();
  if (typeof day !== "string" || !ISO_DATE_PATTERN.test(day) || models.length === 0) return "";
  return (
    " The guidance was written by " +
    models.join(" and ") +
    ", in a call of its own, the newest of it on " +
    day +
    ". That call is told what the scanner found, and it may name" +
    " a standard or a scheme only where one of the project's sourced notes does."
  );
}

// What the note says about the difficulties the scanner does not settle, or "" for none.
function describeEstimates(count) {
  if (count <= 0) return "";
  return (
    " For the other " +
    String(count) +
    " it is a model's estimate, which a second model often does not share."
  );
}

function describeClassified(classified, shown, total, settled) {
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
    ". The line and the quoted source come from the scanner. The usage and the reasons are a" +
    " model's judgement and can be wrong. The migration difficulty of " +
    String(settled) +
    " of the " +
    String(shown) +
    " is settled by the scanner: from who can sign at the line, or from the kind of line" +
    " where no signer is checked." +
    describeEstimates(shown - settled)
  );
}

// The detail of a selected finding sits in a table row of its own, under the row it
// describes. Selecting that row again, or pressing Escape on it, closes the detail.
let openRow = null;

function detailHolder(detail, columns) {
  let holder = document.querySelector("#index-detail-row");
  if (!holder) {
    holder = document.createElement("tr");
    holder.id = "index-detail-row";
    holder.className = "detail-row";
    const cell = document.createElement("td");
    cell.colSpan = columns;
    cell.append(detail);
    holder.append(cell);
  }
  return holder;
}

function closeFinding() {
  const detail = document.querySelector("#index-detail");
  const holder = document.querySelector("#index-detail-row");
  if (openRow) openRow.setAttribute("aria-expanded", "false");
  openRow = null;
  if (holder) holder.hidden = true;
  if (detail) detail.hidden = true;
}

// What the scanner read about a key-only check and what accepting a contract
// signer would need. It is the scanner's own text, shown as text. Empty for
// every other finding, and for anything that is not a string.
function keyCheckNote(finding) {
  const note = finding && typeof finding === "object" ? finding.key_check_note : "";
  return typeof note === "string" ? note.slice(0, MAX_KEY_CHECK_NOTE_CHARS) : "";
}

// The row is hidden where there is no note, so no finding shows an empty one.
function showKeyCheck(finding) {
  const note = keyCheckNote(finding);
  setText("#i-key-check", note);
  document.querySelectorAll("#index-detail .key-check").forEach((element) => {
    element.hidden = !note;
  });
}

// The call that would ask the signer a key-only check names, written by the scanner
// in the code's own names. Shown as text. Empty for every finding without one.
function keyCheckCall(finding) {
  const call = finding && typeof finding === "object" ? finding.key_check_call : "";
  return typeof call === "string" ? call.slice(0, MAX_KEY_CHECK_CALL_CHARS) : "";
}

// The row is hidden where there is no call, so no finding shows an empty one.
function showKeyCall(finding) {
  const call = keyCheckCall(finding);
  setText("#i-key-call", call);
  document.querySelectorAll("#index-detail .key-call").forEach((element) => {
    element.hidden = !call;
  });
}

function showFinding(tr, entry, finding, answer) {
  const detail = document.querySelector("#index-detail");
  if (!detail) return;
  if (openRow === tr) {
    closeFinding();
    return;
  }
  if (openRow) openRow.setAttribute("aria-expanded", "false");
  showClassification(answer, finding);
  showKeyCheck(finding);
  showKeyCall(finding);
  setText("#i-corpus", finding.corpus_id);
  setText("#i-file", finding.file_path);
  setText("#i-line", String(finding.line_number));
  setText("#i-pattern", finding.matched_pattern);
  setText("#i-package", describePackage(entry));
  showContext(
    document.querySelector("#i-context"),
    finding.context_window,
    finding.line_number,
    finding.sink_line
  );
  const upstream = document.querySelector("#i-upstream");
  if (upstream) {
    const path = entry.upstream ? String(entry.upstream.path) : "";
    const link = lineLink(entry, finding, path + ", line " + String(finding.line_number));
    upstream.replaceChildren(link || "No upstream line.");
  }
  const holder = detailHolder(detail, tr.cells.length);
  tr.after(holder);
  holder.hidden = false;
  detail.hidden = false;
  tr.setAttribute("aria-expanded", "true");
  openRow = tr;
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
    tableCell("td", difficultyText(answer, finding))
  );
  tr.setAttribute("aria-expanded", "false");
  tr.addEventListener("click", (event) => {
    // A click on the link inside the row opens the link and leaves the row as it is.
    if (event.target instanceof Element && event.target.closest("a")) return;
    showFinding(tr, entry, finding, answer);
  });
  tr.addEventListener("keydown", (event) => {
    // A key pressed on the link inside the row belongs to the link.
    if (event.target !== tr) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      showFinding(tr, entry, finding, answer);
    } else if (event.key === "Escape" && openRow === tr) {
      closeFinding();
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
    const settled = rows.filter(({ finding }) =>
      settledByScanner(answers.get(finding.finding_id))
    ).length;
    note.textContent = describeClassified(classified, shown, rows.length, settled);
    note.textContent += describeGuidance(classified, Array.from(answers.values()));
    note.textContent += describeRefused(
      rows.map(({ finding }) => answers.get(finding.finding_id) || null)
    );
    note.dataset.classifiedCount = String(shown);
    note.dataset.settledCount = String(settled);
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

// Home: one column for each tracked source and one mark for each stored finding,
// grouped by package. It is drawn once from the index and does not move.
const MAX_MARKS_PER_SOURCE = 24;

function corpusMark(className) {
  const mark = document.createElement("span");
  mark.className = className;
  return mark;
}

function countOf(count, one, many) {
  return String(count) + " " + (count === 1 ? one : many);
}

function sourceColumn(entry) {
  const column = document.createElement("span");
  column.className = "src";
  const count = Array.isArray(entry.findings) ? entry.findings.length : 0;
  column.dataset.findings = String(count);
  column.title =
    String(entry.corpus_id) + ": " + (count === 0 ? "no named sink" : countOf(count, "finding", "findings"));
  if (count === 0) column.append(corpusMark("mark mark-none"));
  for (let drawn = 0; drawn < Math.min(count, MAX_MARKS_PER_SOURCE); drawn += 1) {
    column.append(corpusMark("mark"));
  }
  return column;
}

function packageGroup(name, sources) {
  const item = document.createElement("li");
  item.className = "pkg";
  const columns = document.createElement("div");
  columns.className = "pkg-sources";
  columns.setAttribute("aria-hidden", "true");
  columns.append(...sources.map(sourceColumn));
  const title = document.createElement("strong");
  title.className = "pkg-name";
  title.append(packageName(name));
  const findings = sources.reduce(
    (total, entry) => total + (Array.isArray(entry.findings) ? entry.findings.length : 0),
    0
  );
  const counts = document.createElement("span");
  counts.className = "pkg-count";
  counts.textContent =
    countOf(sources.length, "source", "sources") + " \u00b7 " + countOf(findings, "finding", "findings");
  item.append(columns, title, counts);
  item.dataset.sources = String(sources.length);
  item.dataset.findings = String(findings);
  return item;
}

// A source belongs to the package whose repository it was taken from. A source with
// no public original has none, and neither does the package row for local fixtures.
function repositoryKey(repository) {
  return typeof repository === "string" ? repository : "";
}

function renderCorpusMap(index) {
  const map = document.querySelector("#corpus-map");
  if (!map) return;
  const entries = Array.isArray(index.entries) ? index.entries : [];
  const summaryEl = document.querySelector("#scene-summary");
  if (summaryEl) {
    const count = index.summary ? index.summary.finding_count : flattenFindings(index).length;
    summaryEl.textContent =
      String(count) + " stored findings across " + String(entries.length) + " tracked sources.";
    summaryEl.dataset.findingCount = String(count);
    summaryEl.dataset.sourceCount = String(entries.length);
  }
  const byRepository = new Map();
  for (const entry of entries) {
    const key = repositoryKey(entry.upstream ? entry.upstream.repository : null);
    if (!byRepository.has(key)) byRepository.set(key, []);
    byRepository.get(key).push(entry);
  }
  const summary = index.packages;
  const rows = summary && Array.isArray(summary.packages) ? summary.packages : [];
  const groups = [];
  for (const row of rows) {
    const key = repositoryKey(row.repository);
    const sources = byRepository.get(key);
    if (!sources) continue;
    byRepository.delete(key);
    groups.push(packageGroup(String(row.package), sources));
  }
  // A source whose package has no row is still drawn, so no finding goes unshown.
  for (const sources of byRepository.values()) {
    groups.push(packageGroup("Other sources", sources));
  }
  map.replaceChildren(...groups);
}

async function bootIndexViews() {
  const needsIndex =
    document.querySelector("#index-rows") ||
    document.querySelector("#share-bar") ||
    document.querySelector("#corpus-map");
  if (!needsIndex) return;
  try {
    const wantsClassified = Boolean(document.querySelector("#index-rows"));
    const [index, classified] = await Promise.all([
      loadIndex(),
      wantsClassified ? loadClassified() : null,
    ]);
    renderFindingsPage(index, classified);
    renderShare(index);
    renderCorpusMap(index);
  } catch (_error) {
    const errorEl = document.querySelector("#index-error");
    const status = document.querySelector("#index-status");
    if (errorEl) errorEl.hidden = false;
    if (status) status.textContent = "Stored findings are unavailable.";
    const shareLabel = document.querySelector("#share-label");
    if (shareLabel) shareLabel.textContent = "The stored findings index could not be loaded.";
    const shareFill = document.querySelector("#share-fill");
    if (shareFill) shareFill.style.width = "0%";
    const sceneSummary = document.querySelector("#scene-summary");
    if (sceneSummary) sceneSummary.textContent = "The stored findings index could not be loaded.";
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
