// The Survey page: figures and one table row for each surveyed address, read from the
// stored survey. Every value from the data is written as text, never as markup.

const SURVEY_URL = "data/survey.json";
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

// A signer answer for one line, in the words the page shows.
const ANSWER_LABELS = {
  KEY_ONLY: "key only",
  CONTRACT_ONLY: "contract only",
  KEY_OR_CONTRACT: "key or contract",
  CONTRACT_FIXED_LENGTH: "contract, 65 bytes at most",
  CALLERS_UNKNOWN: "callers unknown",
  NOT_REACHED: "not reached",
  CALLEE_DECIDES: "passed to another contract",
  NOT_APPLICABLE: "no signer checked",
  NOT_ASSESSED: "not assessed",
};

// What the readers of a whole contract answered, in the words the page shows.
const READ_LABELS = {
  KEY_ONLY_PATH: "a key-only path",
  FORWARDED_ONLY: "the signature is passed to another contract",
  CONTRACT_SIGNERS_ACCEPTED: "accepts a contract signer",
  NO_SIGNATURE_CHECK: "no signature check",
  SOURCE_MISSING: "the implementation's source is missing",
};

// Why an address has no source to show.
const STATUS_LABELS = {
  NOT_VERIFIED: "Not verified on Sourcify",
  NOT_USABLE: "Verified source the scanner cannot use",
};

const ADDRESS = /^0x[0-9a-f]{40}$/;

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

function verdictCounts(list) {
  const counts = new Map();
  for (const entry of Array.isArray(list) ? list : []) {
    if (entry && typeof entry.verdict === "string") counts.set(entry.verdict, entry.addresses);
  }
  return counts;
}

// How many signer lines the current run found that the second run did not.
function linesAdded(now, then) {
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(then)) {
    return "–";
  }
  return count(now - then);
}

// The text for every element marked with data-fill, by its key.
function figures(survey) {
  const verdicts = verdictCounts(survey.verdicts);
  const selection = survey.selection || {};
  const check = survey.check || {};
  const first = survey.first_run || {};
  const second = survey.second_run || {};
  const earlier = verdictCounts(second.verdicts);
  const read = survey.verdict_check || {};
  const made = read.when_made || {};
  const keyOnly = survey.key_only || {};
  return {
    addresses: count(selection.addresses),
    "transactions-counted": count(selection.transactions_counted),
    scanned: count(survey.scanned),
    "not-verified": count(survey.not_verified),
    "not-usable": count(survey.not_usable),
    "signer-lines": count(survey.signer_lines),
    "unreached-lines": count(survey.unreached_lines),
    "verdict-accepted": count(verdicts.get("CONTRACT_SIGNERS_ACCEPTED")),
    "verdict-key-only": count(verdicts.get("KEY_ONLY_PATH")),
    "key-only-every": count(keyOnly.every_check),
    "key-only-some": count(keyOnly.some_checks),
    "verdict-none": count(verdicts.get("NO_SIGNATURE_CHECK")),
    "verdict-undetermined": count(verdicts.get("UNDETERMINED")),
    "verdict-not-scanned": count(verdicts.get("NOT_SCANNED")),
    "check-agreed": count(check.agreed),
    "check-labelled": count(check.labelled),
    "check-now": outOf(check.agreed_now, check.labelled),
    "check-drawn-from": count(check.drawn_from),
    "check-seed": Number.isInteger(check.seed) && check.seed >= 0 ? String(check.seed) : "–",
    "check-interval": `${count(check.interval_low_percent)}%`,
    "reader-agreed": count(check.second_reader_agreed),
    "read-agreed": count(read.agreed),
    "read-labelled": count(read.labelled),
    "read-answered-agreed": count(read.answered_agreed),
    "read-answered": count(read.answered),
    "read-readers-agreed": count(read.readers_agreed),
    "read-made-agreed": outOf(made.agreed, read.labelled),
    "read-made-answered": outOf(made.answered_agreed, made.answered),
    "first-agreed": outOf(first.agreed, first.labelled),
    "first-after-fix": outOf(first.agreed_after_fix, first.labelled),
    "first-now": outOf(first.agreed_now, first.labelled),
    "first-changed": count(first.verdicts_changed),
    "second-accepted": count(earlier.get("CONTRACT_SIGNERS_ACCEPTED")),
    "second-key-only": count(earlier.get("KEY_ONLY_PATH")),
    "second-changed": count(second.verdicts_changed),
    "lines-added": linesAdded(survey.signer_lines, second.signer_lines),
  };
}

function fill(values) {
  for (const target of document.querySelectorAll("[data-fill]")) {
    const key = target.dataset.fill;
    target.textContent = Object.hasOwn(values, key) ? values[key] : "–";
  }
}

function showDifferences(check) {
  const list = document.querySelector("#check-differences");
  if (!list) return;
  const differences = Array.isArray(check.differences) ? check.differences : [];
  const items = differences.map((difference) => {
    const item = document.createElement("li");
    const where = document.createElement("strong");
    where.textContent = `${String(difference.contract)}, ${String(difference.line_ref)}`;
    const expected = labelFor(ANSWER_LABELS, difference.expected);
    const found = labelFor(ANSWER_LABELS, difference.found);
    item.append(where, `: the reader says ${expected}, the scanner said ${found}.`);
    return item;
  });
  if (items.length === 0) {
    const none = document.createElement("li");
    none.textContent = "Nowhere in this sample.";
    items.push(none);
  }
  list.replaceChildren(...items);
}

// One line for each address whose verdict the reading of its contract does not agree with.
function showVerdictDifferences(read) {
  const list = document.querySelector("#verdict-differences");
  if (!list) return;
  const differences = Array.isArray(read.differences) ? read.differences : [];
  const items = differences.map((difference) => {
    const item = document.createElement("li");
    const where = document.createElement("strong");
    where.textContent = `${String(difference.contract)}, rank ${count(difference.rank)}`;
    const reading = labelFor(READ_LABELS, difference.read);
    const found = labelFor(VERDICT_LABELS, difference.found);
    item.append(where, `: read as "${reading}", the scanner says "${found}".`);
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
function addressNode(address) {
  const text = String(address);
  if (typeof address !== "string" || !ADDRESS.test(address)) {
    const plain = document.createElement("span");
    plain.className = "addr";
    plain.textContent = text;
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

function answersText(row) {
  const answers = Array.isArray(row.answers) ? row.answers : [];
  const parts = answers.map(
    (entry) => `${count(entry.lines)} ${labelFor(ANSWER_LABELS, entry.answer)}`,
  );
  if (Number.isInteger(row.unscanned_implementations) && row.unscanned_implementations > 0) {
    parts.push("implementation not scanned");
  } else if (row.code_not_scanned === true) {
    parts.push("hands calls to code that was not scanned");
  }
  return parts.join(" · ");
}

// A cell that keeps its place in the table when a narrow screen lays the row out as a block.
function cell(className) {
  const td = document.createElement("td");
  td.setAttribute("role", "cell");
  if (className) td.className = className;
  return td;
}

function contractCell(row) {
  const td = cell("who");
  const name = document.createElement("strong");
  if (typeof row.name === "string" && row.name !== "") {
    name.textContent = row.behind_proxy === true ? `${row.name}, behind a proxy` : row.name;
  } else {
    name.textContent = labelFor(STATUS_LABELS, row.status) || "No source";
    name.className = "unnamed";
  }
  td.append(name, addressNode(row.address));
  const lines = answersText(row);
  if (lines !== "") {
    const found = document.createElement("span");
    found.className = "lines";
    found.textContent = lines;
    td.append(found);
  }
  return td;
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
  if (Number.isInteger(row.checked) && row.checked > 0) {
    const checked = document.createElement("span");
    checked.className = "checked";
    const differing = Number.isInteger(row.differing) ? row.differing : 0;
    const lines = row.checked === 1 ? "1 line" : `${count(row.checked)} lines`;
    if (differing > 0) {
      checked.dataset.differs = "true";
      checked.textContent = `${lines} checked by reading, ${count(differing)} differing`;
    } else {
      checked.textContent = `${lines} checked by reading, none differing`;
    }
    td.append(checked);
  }
  if (typeof row.read === "string") {
    const reading = document.createElement("span");
    reading.className = "checked";
    if (row.reading_agrees === true) {
      reading.textContent = "Reading the contract agrees";
    } else {
      reading.dataset.differs = "true";
      reading.textContent = `Read as: ${labelFor(READ_LABELS, row.read)}`;
    }
    td.append(reading);
  }
  return td;
}

function numberCell(value, extraClass) {
  const td = cell(extraClass ? `num ${extraClass}` : "num");
  td.textContent = count(value);
  return td;
}

function showRows(survey) {
  const body = document.querySelector("#survey-rows");
  const table = document.querySelector("#survey-table");
  if (!body || !table) return;
  const rows = Array.isArray(survey.rows) ? survey.rows : [];
  body.replaceChildren(
    ...rows.map((row) => {
      const line = document.createElement("tr");
      line.setAttribute("role", "row");
      line.append(
        numberCell(row.rank),
        contractCell(row),
        numberCell(row.transactions, "tx"),
        verdictCell(row),
      );
      return line;
    }),
  );
  table.hidden = rows.length === 0;
}

async function loadSurvey() {
  const response = await fetch(SURVEY_URL);
  if (!response.ok) {
    throw new Error("missing survey");
  }
  return response.json();
}

async function showSurvey() {
  const status = document.querySelector("#survey-status");
  try {
    const survey = await loadSurvey();
    if (!survey || typeof survey !== "object") throw new Error("unreadable survey");
    fill(figures(survey));
    showDifferences(survey.check || {});
    showVerdictDifferences(survey.verdict_check || {});
    showRows(survey);
    if (status) status.hidden = true;
  } catch (_error) {
    if (status) {
      status.hidden = false;
      status.textContent =
        "The stored survey could not be loaded. The figures are in the README on GitHub.";
    }
  }
}

showSurvey();
