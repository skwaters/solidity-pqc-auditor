// The Comparison page: figures and one table row for each address of the two halves, read
// from the stored comparison. Every value from the data is written as text, never as markup.

const COMPARISON_URL = "data/comparison.json";
const EXPLORER_ADDRESS_URL = "https://etherscan.io/address/";

// A verdict, in the words the page shows.
const VERDICT_LABELS = {
  KEY_ONLY_PATH: "A key-only path",
  CONTRACT_SIGNERS_ACCEPTED: "Accepts a contract signer",
  NO_SIGNATURE_CHECK: "No signature check reached",
  UNDETERMINED: "Undetermined",
  NOT_SCANNED: "Not scanned",
};

// For a key-only path: how much of the address's checking it covers, in the words the page shows.
const KEY_ONLY_LABELS = {
  EVERY_CHECK: "Every signature check reached is key-only",
  SOME_CHECKS: "Beside a check that is not key-only, or not settled",
};

// How a verdict stands beside their label, in the words the page shows.
const OUTCOME_LABELS = {
  AGREES: "Agrees with their label",
  DIFFERS: "Differs from their label",
  NOT_SETTLED: "Not settled, so not compared",
  NOT_SCANNED: "",
};

// Which of two checks a line tries first, in the words the page shows.
const ORDER_LABELS = {
  KEY_FIRST: "key first",
  CODE_FIRST: "the account's code tested first",
};

// Their labels. One that is not listed here is not shown as theirs.
const THEIR_LABELS = [
  "ecrecover_only",
  "signer_selects_scheme",
  "ecrecover_first_then_1271",
  "code_check_first",
  "n/a",
];

const CONFIDENCE_LABELS = {
  high: "high confidence",
  medium: "medium confidence",
  low: "low confidence",
};

// Why an address has no source to show.
const STATUS_LABELS = {
  NOT_VERIFIED: "Not verified on Sourcify",
  NOT_USABLE: "Verified source the scanner cannot use",
};

const ADDRESS = /^0x[0-9a-f]{40}$/;
const COMMIT = /^[0-9a-f]{40}$/;

function labelFor(labels, value) {
  if (typeof value !== "string") return "";
  return Object.hasOwn(labels, value) ? labels[value] : value;
}

// A count as text. Anything that is not a whole number of zero or more is shown as a dash.
function count(value) {
  return Number.isInteger(value) && value >= 0 ? value.toLocaleString("en-US") : "–";
}

function outOf(part, whole) {
  return `${count(part)} of ${count(whole)}`;
}

// One scan in a sentence: how many agree, differ and are not settled.
function scanText(scan) {
  if (!scan || !Number.isInteger(scan.settled)) return "–";
  return (
    `${outOf(scan.agrees, scan.settled)} settled verdicts agree, ` +
    `${count(scan.differs)} differ and ${count(scan.not_settled)} are not settled`
  );
}

// The sum of some counts, or a dash when one of them is not a whole number of zero or more.
function sum(...values) {
  if (!values.every((value) => Number.isInteger(value) && value >= 0)) return "–";
  return count(values.reduce((total, value) => total + value, 0));
}

// A value of the data that should be an object, or an empty one in its place.
function part(value) {
  return value !== null && typeof value === "object" ? value : {};
}

function byKey(list, key, value) {
  for (const entry of Array.isArray(list) ? list : []) {
    if (entry && entry[key] === value) return entry;
  }
  return {};
}

// The text for every element marked with data-fill, by its key.
function figures(comparison) {
  const source = comparison.source || {};
  const split = comparison.split || {};
  const scans = Array.isArray(comparison.scans) ? comparison.scans : [];
  const first = byKey(scans, "scan", 1);
  const firstUnseen = comparison.first_unseen || {};
  const order = comparison.order || {};
  const orderUnseen = comparison.order_unseen || {};
  const low = byKey(comparison.by_confidence, "confidence", "low");
  const current = part(scans.length > 0 ? scans[scans.length - 1] : null);
  const held = part(comparison.held);
  const heldCounts = part(held.counts);
  const heldBefore = part(held.read_before);
  const heldFresh = part(held.fresh);
  const heldOrder = part(held.order);
  const heldLow = byKey(held.by_confidence, "confidence", "low");
  const bothAgreed = sum(current.agrees, heldCounts.agrees);
  const bothSettled = sum(current.settled, heldCounts.settled);
  const bothKnown = bothAgreed !== "–" && bothSettled !== "–";
  const noComparison = [current.not_scanned, current.not_settled];
  const heldNoComparison = [heldCounts.not_scanned, heldCounts.not_settled];
  return {
    commit:
      typeof source.commit === "string" && COMMIT.test(source.commit)
        ? source.commit.slice(0, 12)
        : "–",
    seed: Number.isInteger(split.seed) && split.seed >= 0 ? String(split.seed) : "–",
    open: count(split.open),
    held: count(split.held),
    "seen-before": count(split.seen_before),
    "first-agreed": count(first.agrees),
    "first-settled": count(first.settled),
    "first-differed": count(first.differs),
    "first-not-settled": count(first.not_settled),
    "not-scanned": count(first.not_scanned),
    "first-unseen": outOf(firstUnseen.agrees, firstUnseen.settled),
    "scan-1": scanText(byKey(scans, "scan", 1)),
    "scan-2": scanText(byKey(scans, "scan", 2)),
    "scan-3": scanText(byKey(scans, "scan", 3)),
    "scan-4": scanText(byKey(scans, "scan", 4)),
    "order-rows": count(order.rows),
    "order-read": count(order.read),
    "order-agreed": count(order.agrees),
    "order-not-read": count(order.not_read),
    "order-not-settled": count(order.not_settled),
    "order-not-scanned": count(order.not_scanned),
    "order-unseen": outOf(orderUnseen.agrees, orderUnseen.read),
    "low-rows": count(low.rows),
    "low-settled": count(low.settled),
    "low-agreed": count(low.agrees),
    labels: count(source.labels),
    "held-agreed": count(heldCounts.agrees),
    "held-settled": count(heldCounts.settled),
    "held-scan": scanText(heldCounts),
    "held-not-scanned": count(heldCounts.not_scanned),
    "held-not-settled": count(heldCounts.not_settled),
    "held-no-comparison": sum(...heldNoComparison),
    "held-scanned": sum(heldBefore.rows, heldFresh.rows),
    "held-read-before": count(heldBefore.rows),
    "held-fresh": count(heldFresh.rows),
    "held-fresh-agreed": outOf(heldFresh.agrees, heldFresh.settled),
    "held-low-rows": count(heldLow.rows),
    "held-low-settled": count(heldLow.settled),
    "held-order-rows": count(heldOrder.rows),
    "held-order-read": count(heldOrder.read),
    "held-order-agreed": count(heldOrder.agrees),
    "held-order-not-scanned": count(heldOrder.not_scanned),
    "both-agreed": bothKnown ? `${bothAgreed} of ${bothSettled}` : "–",
    "both-differed": sum(current.differs, heldCounts.differs),
    "both-no-comparison": sum(...noComparison, ...heldNoComparison),
  };
}

function fill(values) {
  for (const target of document.querySelectorAll("[data-fill]")) {
    const key = target.dataset.fill;
    target.textContent = Object.hasOwn(values, key) ? values[key] : "–";
  }
}

// Their label as they write it, or nothing when it is not one of theirs.
function theirLabel(value) {
  return typeof value === "string" && THEIR_LABELS.includes(value) ? value : "";
}

// The name to show for a row: the contract's, or why it has none.
function nameOf(row) {
  if (typeof row.name === "string" && row.name !== "") {
    return row.behind_proxy === true ? `${row.name}, behind a proxy` : row.name;
  }
  return labelFor(STATUS_LABELS, row.status) || "No source";
}

// The rows of a list that are objects. Anything else in the list is passed over.
function rowsOf(list) {
  const rows = Array.isArray(list) ? list : [];
  return rows.filter((row) => row !== null && typeof row === "object");
}

// The held rows, then the open ones.
function everyRow(comparison) {
  return [...rowsOf(part(comparison.held).rows), ...rowsOf(comparison.rows)];
}

// One line for each address whose verdict differs from their label.
function showDifferences(comparison) {
  const list = document.querySelector("#comparison-differences");
  if (!list) return;
  const items = everyRow(comparison)
    .filter((row) => row.outcome === "DIFFERS")
    .map((row) => {
      const item = document.createElement("li");
      const where = document.createElement("strong");
      where.textContent = nameOf(row);
      const label = document.createElement("code");
      label.textContent = theirLabel(row.label);
      const found = labelFor(VERDICT_LABELS, row.verdict);
      item.append(where, ": their label is ", label, `, the scanner says "${found}".`);
      return item;
    });
  if (items.length === 0) {
    const none = document.createElement("li");
    none.textContent = "Nowhere.";
    items.push(none);
  }
  list.replaceChildren(...items);
}

// A link to an address on the explorer, or plain text when the value is not an address.
// A value that is not text is not shown at all.
function addressNode(address) {
  if (typeof address !== "string" || !ADDRESS.test(address)) {
    const plain = document.createElement("span");
    plain.className = "addr";
    plain.textContent = typeof address === "string" ? address : "";
    return plain;
  }
  const link = document.createElement("a");
  link.className = "addr";
  link.href = `${EXPLORER_ADDRESS_URL}${address}`;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = address;
  return link;
}

// A cell that keeps its place in the table when a narrow screen lays the row out as a block.
function cell(className) {
  const td = document.createElement("td");
  td.setAttribute("role", "cell");
  if (className) td.className = className;
  return td;
}

function note(text, differs) {
  const line = document.createElement("span");
  line.className = "checked";
  if (differs) line.dataset.differs = "true";
  line.textContent = text;
  return line;
}

function contractCell(row) {
  const td = cell("who");
  const name = document.createElement("strong");
  name.textContent = nameOf(row);
  if (typeof row.name !== "string" || row.name === "") name.className = "unnamed";
  td.append(name, addressNode(row.address));
  if (typeof row.protocol === "string" && row.protocol !== "") {
    const theirs = document.createElement("span");
    theirs.className = "lines";
    theirs.textContent = `On their list as ${row.protocol}`;
    td.append(theirs);
  }
  return td;
}

function theirCell(row) {
  const td = cell("theirs");
  const label = document.createElement("code");
  label.textContent = theirLabel(row.label);
  td.append(label);
  const confidence = labelFor(CONFIDENCE_LABELS, row.confidence);
  td.append(note(confidence === "" ? "Their label" : `Their label, ${confidence}`, false));
  return td;
}

// What was read about the order of the two checks at a row, or nothing.
function orderNote(row) {
  const orders = (Array.isArray(row.orders) ? row.orders : [])
    .filter((order) => typeof order === "string" && Object.hasOwn(ORDER_LABELS, order))
    .map((order) => ORDER_LABELS[order]);
  if (row.order === "NOT_READ") return note("Their label names an order. None was read here", false);
  if (orders.length === 0) return null;
  const read = `Order read: ${orders.join(" and ")}`;
  if (row.order === "AGREES") return note(`${read}, as their label says`, false);
  if (row.order === "DIFFERS") return note(`${read}, which is not the order they name`, true);
  return note(read, false);
}

function verdictCell(row) {
  const td = cell("outcome");
  const tag = document.createElement("span");
  tag.className = "verdict";
  if (typeof row.verdict === "string" && Object.hasOwn(VERDICT_LABELS, row.verdict)) {
    tag.dataset.verdict = row.verdict;
  }
  tag.textContent = labelFor(VERDICT_LABELS, row.verdict);
  td.append(tag);
  if (
    row.verdict === "KEY_ONLY_PATH" &&
    typeof row.key_only === "string" &&
    Object.hasOwn(KEY_ONLY_LABELS, row.key_only)
  ) {
    const scope = document.createElement("span");
    scope.className = "checked scope";
    scope.dataset.scope = row.key_only;
    scope.textContent = KEY_ONLY_LABELS[row.key_only];
    td.append(scope);
  }
  const outcome = labelFor(OUTCOME_LABELS, row.outcome);
  if (outcome !== "") td.append(note(outcome, row.outcome === "DIFFERS"));
  const order = orderNote(row);
  if (order) td.append(order);
  if (row.seen_before === true) td.append(note("Compared before the split", false));
  return td;
}

// Fill one table with the rows of one half.
function showRows(list, bodySelector, tableSelector) {
  const body = document.querySelector(bodySelector);
  const table = document.querySelector(tableSelector);
  if (!body || !table) return;
  const rows = rowsOf(list);
  body.replaceChildren(
    ...rows.map((row) => {
      const line = document.createElement("tr");
      line.setAttribute("role", "row");
      if (typeof row.outcome === "string" && Object.hasOwn(OUTCOME_LABELS, row.outcome)) {
        line.dataset.outcome = row.outcome;
      }
      line.append(contractCell(row), theirCell(row), verdictCell(row));
      return line;
    }),
  );
  table.hidden = rows.length === 0;
}

async function loadComparison() {
  const response = await fetch(COMPARISON_URL);
  if (!response.ok) {
    throw new Error("missing comparison");
  }
  return response.json();
}

async function showComparison() {
  const status = document.querySelector("#comparison-status");
  try {
    const comparison = await loadComparison();
    if (!comparison || typeof comparison !== "object") throw new Error("unreadable comparison");
    fill(figures(comparison));
    showDifferences(comparison);
    showRows(part(comparison.held).rows, "#comparison-held-rows", "#comparison-held-table");
    showRows(comparison.rows, "#comparison-rows", "#comparison-table");
    if (status) status.hidden = true;
  } catch (_error) {
    if (status) {
      status.hidden = false;
      status.textContent =
        "The stored comparison could not be loaded. The figures are in the notes on GitHub.";
    }
  }
}

showComparison();
