// The Auditor page: scan pasted Solidity with the project's scanner, in this browser.
//
// The scan runs in a Web Worker (scan-worker.mjs). This script only talks to the
// worker and shows what comes back. It treats both the pasted source and the
// worker's answer as untrusted: the source is size-checked before it is sent, a
// scan that runs too long is stopped, and every value is written with
// textContent, never as HTML. A signer answer is shown only when it is one of
// the scanner's own values.
//
// The page calls no model. Migration difficulty is the scanner's where its signer
// answer settles it. A sample that has not been edited also shows a stored model
// answer (data/sample_classifications.json), and only for a finding whose quoted
// source has the SHA-256 the answer was stored with.

const SCAN_WORKER_URL = "scan-worker.mjs";
const STORED_SCANS_URL = "data/sample_scans.json";
const SAMPLE_ANSWERS_URL = "data/sample_classifications.json";
// The same limits scanner/web.py applies. Checked here first to save the round trip.
const MAX_SOURCE_CHARS = 300000;
const MAX_FINDINGS = 500;
// The first scan downloads the runtime (about 6 MB compressed).
const LOAD_TIMEOUT_MS = 90000;
// A scan of the largest accepted source takes about a second.
const SCAN_TIMEOUT_MS = 10000;
const PASTED_NAME = "pasted.sol";
// The longest signer note the report schema allows.
const MAX_SIGNER_NOTE_CHARS = 600;
// The longest key check note the report schema allows.
const MAX_KEY_CHECK_NOTE_CHARS = 600;
const MAX_KEY_CHECK_CALL_CHARS = 500;

// Which signers a check accepts, in the words the page shows. The keys are the
// scanner's answers, in the order the summary lists them.
const SIGNER_LABELS = {
  KEY_ONLY: "Key only",
  CONTRACT_ONLY: "Contract only",
  KEY_OR_CONTRACT: "Key or contract",
  CONTRACT_FIXED_LENGTH: "Contract, 65 bytes at most",
  CALLERS_UNKNOWN: "Callers unknown",
  NOT_REACHED: "Not reached",
  CALLEE_DECIDES: "Passed to another contract",
  NOT_APPLICABLE: "No signer checked",
  NOT_ASSESSED: "Not assessed",
};

// The migration difficulty that follows from the scanner's signer answer alone, with
// the reason shown. A test holds this to SETTLED_DIFFICULTY in schemas/audit_schema.py.
const SETTLED_DIFFICULTY = {
  KEY_OR_CONTRACT: {
    difficulty: "LOW",
    reason:
      "A contract signer is accepted here, so this code need not change: a signer can move to an account contract that verifies another scheme.",
  },
  CONTRACT_ONLY: {
    difficulty: "LOW",
    reason:
      "The signer is a contract asked through ERC-1271, so this code need not change: the signer contract can verify another scheme.",
  },
  KEY_ONLY: {
    difficulty: "HIGH",
    reason:
      "Only a key holder can be the signer here. This code has to change, and the signers have to move to accounts it can then accept.",
  },
  CALLEE_DECIDES: {
    difficulty: "HIGH",
    reason:
      "The signature is passed to another contract as v, r, s. This code and the interface the two contracts share both have to change.",
  },
  CONTRACT_FIXED_LENGTH: {
    difficulty: "HIGH",
    reason:
      "A contract signer is asked, but it is handed a signature of fixed length, 64 or 65 bytes, which is too short for a post-quantum signature. This code has to change to pass on a signature of any length.",
  },
  CALLERS_UNKNOWN: {
    difficulty: "UNKNOWN",
    reason:
      "No function in this file reaches the line, so what its callers accept is in other files.",
  },
};

// Where a line checks no account's signature, the kind of line settles the difficulty.
// A test holds this to SETTLED_WITHOUT_SIGNER in schemas/audit_schema.py.
const NO_SIGNER_CHECKED = "NOT_APPLICABLE";
const SETTLED_WITHOUT_SIGNER = {
  P256: {
    difficulty: "MEDIUM",
    reason:
      "This line is P-256 signature verification or key recovery on values passed to it. P-256 is an elliptic curve, so a check built on it cannot be kept: the contract that relies on it has to check another scheme, and its key holders need new keys. No account's signature is traced to this line, so no account has to move.",
  },
  RSA: {
    difficulty: "MEDIUM",
    reason:
      "This line is RSA signature verification on values passed to it. The check cannot be kept: it has to be replaced by a check of another scheme, and the signers need new keys. No account's signature is traced to this line, so no account has to move.",
  },
  BN254_PRECOMPILE: {
    difficulty: "HIGH",
    reason:
      "This line is an operation on the BN254 curve, which pairing-based proof verifiers are built on. Such a verifier cannot be kept: it has to be replaced by a verifier for another proof system, and the prover outside this code changes with it.",
  },
  BLS12_PRECOMPILE: {
    difficulty: "HIGH",
    reason:
      "This line is an operation on the BLS12-381 curve, which BLS signatures and pairing-based proofs are built on. Code built on it cannot be kept as it is, and something outside it changes too: a proof system and its prover, or the signers' keys.",
  },
  ECRECOVER: {
    difficulty: "HIGH",
    reason:
      "This line uses ecrecover to multiply a secp256k1 point, as one step of a larger check. That check has to be replaced as a whole, together with the code off-chain that produces what it checks.",
  },
  MODEXP_PRECOMPILE: {
    difficulty: "UNKNOWN",
    reason:
      "This line is modular exponentiation, which a quantum computer does not break. Plain arithmetic needs no change, and an RSA check built on it has to be replaced.",
  },
};

// What a stored model answer says, in the words the page shows.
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
const SETTLED_UNKNOWN_LABEL = "Depends on callers";
const DEPENDS_ON_USE_LABEL = "Depends on the use";
const SETTLED_BY_SCANNER = "Settled by the scanner, with no model. ";
const MODEL_ESTIMATE_SUFFIX = " (model's estimate)";
const MODEL_ESTIMATE_NOTE =
  "The scanner settles no difficulty for this line. This is a stored model's estimate, made" +
  " with no definition to work from, and another model may give a different one.";
const STORED_ANSWER_SUFFIX = " (stored answer)";
const GUIDANCE_BY = "; guidance by ";
const NEEDS_FULL_MODE = "Needs full mode";
const NOT_SETTLED_NOTE =
  "The scanner settles no difficulty for this line, and this page calls no" +
  " model. Full mode, run from the command line, asks one.";
// The longest text a stored answer may hold, and the shapes of its other values.
const MAX_ANSWER_TEXT_CHARS = 1500;
const REASON_NOT_SHOWN = "Not shown. A check refused the model's sentence: ";
const REASON_SEE_WHY = ". What the line does is in the scanner's note, under Why.";
const MODEL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;

const MESSAGES = {
  unavailable: "The scanner could not start in this browser.",
  loadSlow: "The scanner took too long to load. Check the connection and scan again.",
  scanSlow: "The scan took longer than 10 seconds and was stopped.",
  tooLong: "The source is longer than 300,000 characters. The page scans up to that size.",
  empty: "Paste Solidity source before scanning.",
  unreadable: "The scanner gave an answer the page could not read.",
};

function createScanner() {
  let worker = null;
  let ready = null;
  let kinds = {};
  let nextId = 1;
  const waiting = new Map();

  function stop(reason) {
    if (worker) worker.terminate();
    worker = null;
    ready = null;
    waiting.forEach((entry) => {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    });
    waiting.clear();
  }

  function start() {
    if (ready) return ready;
    const starting = new Promise((resolve, reject) => {
      let created;
      try {
        created = new Worker(SCAN_WORKER_URL, { type: "module" });
      } catch (_error) {
        reject(new Error(MESSAGES.unavailable));
        return;
      }
      worker = created;
      const fail = (reason) => {
        clearTimeout(timer);
        if (worker === created) stop(reason);
        reject(new Error(reason));
      };
      const timer = setTimeout(() => fail(MESSAGES.loadSlow), LOAD_TIMEOUT_MS);
      created.addEventListener("message", (event) => {
        const message = event.data || {};
        if (message.type === "ready") {
          clearTimeout(timer);
          kinds = message.kinds && typeof message.kinds === "object" ? message.kinds : {};
          resolve();
        } else if (message.type === "failed") {
          fail(MESSAGES.unavailable);
        } else if (message.type === "result") {
          const entry = waiting.get(message.id);
          if (!entry) return;
          waiting.delete(message.id);
          clearTimeout(entry.timer);
          entry.resolve(message.payload);
        }
      });
      created.addEventListener("error", () => fail(MESSAGES.unavailable));
    });
    ready = starting;
    starting.catch(() => {
      if (ready === starting) ready = null;
    });
    return starting;
  }

  async function scan(source, fileName) {
    await start();
    const payload = await new Promise((resolve, reject) => {
      const id = nextId;
      nextId += 1;
      const timer = setTimeout(() => {
        waiting.delete(id);
        stop(MESSAGES.scanSlow);
        reject(new Error(MESSAGES.scanSlow));
      }, SCAN_TIMEOUT_MS);
      waiting.set(id, { resolve, reject, timer });
      worker.postMessage({ id, source, fileName });
    });
    return readOutcome(payload, kinds);
  }

  return { scan, start, isLoaded: () => worker !== null && ready !== null };
}

function kindOf(kinds, pattern) {
  return Object.prototype.hasOwnProperty.call(kinds, pattern) && typeof kinds[pattern] === "string"
    ? kinds[pattern]
    : "UNKNOWN";
}

// The signer answer and its note, from a finding of the scanner or of a stored
// result. An answer that is not one of the scanner's own is read as not assessed.
function signerOf(item) {
  const given = item && typeof item === "object" ? item : {};
  const known =
    typeof given.signer_support === "string" && Object.hasOwn(SIGNER_LABELS, given.signer_support);
  return {
    signer_support: known ? given.signer_support : "NOT_ASSESSED",
    signer_note:
      typeof given.signer_note === "string" ? given.signer_note.slice(0, MAX_SIGNER_NOTE_CHARS) : "",
  };
}

// How many findings have each signer answer, as one line. Findings that check no
// signer are left out, and the line is empty when no finding checks one.
function signerSummary(findings) {
  const counts = new Map();
  for (const finding of findings) {
    const answer = signerOf(finding).signer_support;
    if (answer !== "NOT_APPLICABLE") counts.set(answer, (counts.get(answer) || 0) + 1);
  }
  const parts = Object.keys(SIGNER_LABELS)
    .filter((answer) => counts.has(answer))
    .map((answer) => `${counts.get(answer)} ${SIGNER_LABELS[answer].toLowerCase()}`);
  return parts.length === 0 ? "" : `Signers accepted: ${parts.join(" · ")}.`;
}

// Turn the worker's JSON into the findings the table shows, trusting none of it.
function readOutcome(payload, kinds) {
  let outcome = null;
  try {
    outcome = JSON.parse(String(payload));
  } catch (_error) {
    outcome = null;
  }
  if (!outcome || typeof outcome !== "object") throw new Error(MESSAGES.unreadable);
  if (outcome.ok !== true) {
    throw new Error(typeof outcome.error === "string" ? outcome.error : MESSAGES.unreadable);
  }
  if (!Array.isArray(outcome.findings)) throw new Error(MESSAGES.unreadable);
  return outcome.findings.slice(0, MAX_FINDINGS).map((finding) => {
    const item = finding && typeof finding === "object" ? finding : {};
    const pattern = String(item.matched_pattern);
    return {
      line_number: Number(item.line_number) || 0,
      matched_pattern: pattern,
      primitive_type: kindOf(kinds, pattern),
      sink_line: String(item.sink_line),
      context_window: String(item.context_window),
      ...signerOf(item),
      key_check_note: keyCheckNote(item),
      key_check_call: keyCheckCall(item),
    };
  });
}

// The difficulty the scanner settles for a finding, or null for none: from its signer
// answer, or from the kind of line where that answer is that no signer is checked.
function settledFor(finding) {
  const support = signerOf(finding).signer_support;
  if (Object.hasOwn(SETTLED_DIFFICULTY, support)) return SETTLED_DIFFICULTY[support];
  const kind = String(finding.primitive_type);
  if (support !== NO_SIGNER_CHECKED || !Object.hasOwn(SETTLED_WITHOUT_SIGNER, kind)) return null;
  return SETTLED_WITHOUT_SIGNER[kind];
}

// The words for a settled difficulty. One that is not known says what it depends on.
function settledLabel(finding, settled) {
  if (settled.difficulty !== "UNKNOWN") return labelFor(DIFFICULTY_LABELS, settled.difficulty);
  return signerOf(finding).signer_support === NO_SIGNER_CHECKED
    ? DEPENDS_ON_USE_LABEL
    : SETTLED_UNKNOWN_LABEL;
}

function labelFor(labels, value) {
  return typeof value === "string" && Object.hasOwn(labels, value) ? labels[value] : "";
}

function answerText(value) {
  return typeof value === "string" ? value.slice(0, MAX_ANSWER_TEXT_CHARS) : "";
}

// What the detail shows for a finding's usage and migration. ``answer`` is the stored
// model answer for the finding, or null. The scanner's settled difficulty comes from
// this scan's own signer answer and is never taken from the stored answer.
function describeFinding(finding, answer) {
  const settled = settledFor(finding);
  const usage = answer ? labelFor(USAGE_LABELS, answer.usage_category) : "";
  const shown = { usage: usage || NEEDS_FULL_MODE, migration: NEEDS_FULL_MODE, setBy: NOT_SETTLED_NOTE };
  if (settled) {
    shown.migration = settledLabel(finding, settled);
    shown.setBy = SETTLED_BY_SCANNER + settled.reason;
  } else if (answer && answer.difficulty_by === "MODEL") {
    const estimate = labelFor(DIFFICULTY_LABELS, answer.migration_difficulty);
    if (estimate) {
      shown.migration = estimate + MODEL_ESTIMATE_SUFFIX;
      shown.setBy = MODEL_ESTIMATE_NOTE;
    }
  }
  return shown;
}

// The model's reason for a stored answer. Where a check found that sentence false, the
// stored file says what the check found. The sentence is then left out, and the
// scanner's own note is already in the row above.
function reasonShown(answer) {
  if (!answer) return "";
  const refused = answerText(answer.rationale_refused);
  if (!refused) return answerText(answer.rationale);
  return REASON_NOT_SHOWN + refused + REASON_SEE_WHY;
}

// Which model gave a stored answer, or "" when the name is not a plain model name.
function answeredBy(answer) {
  if (!answer || typeof answer.model !== "string" || !MODEL_NAME_PATTERN.test(answer.model)) {
    return "";
  }
  return answer.model + guidanceBy(answer) + STORED_ANSWER_SUFFIX;
}

// Names the model that wrote a stored answer's guidance in a call of its own, when it is
// not the model that classified the line. It is "" for a name that is not a plain model name.
function guidanceBy(answer) {
  const name = answer.guidance_model;
  if (typeof name !== "string" || !MODEL_NAME_PATTERN.test(name)) return "";
  return name === answer.model ? "" : GUIDANCE_BY + name;
}

async function digestOf(text) {
  if (!globalThis.crypto || !globalThis.crypto.subtle) return "";
  const bytes = new TextEncoder().encode(text);
  const hash = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// The stored answers are optional: without them a sample shows the scanner's answers alone.
let sampleAnswers = null;
function loadSampleAnswers() {
  if (sampleAnswers) return sampleAnswers;
  sampleAnswers = (async () => {
    try {
      const response = await fetch(SAMPLE_ANSWERS_URL);
      if (!response.ok) return null;
      const stored = await response.json();
      return stored && Array.isArray(stored.classifications) ? stored : null;
    } catch (_error) {
      return null;
    }
  })();
  return sampleAnswers;
}

// The stored model answer of each finding, in order, or null where there is none.
// Pasted and edited source gets none. A sample's finding gets its answer only when
// the source the finding quotes has the digest the answer was stored with.
async function answersFor(fileName, findings) {
  const none = findings.map(() => null);
  if (fileName === PASTED_NAME) return none;
  const stored = await loadSampleAnswers();
  if (!stored) return none;
  const byId = new Map();
  for (const entry of stored.classifications) {
    if (entry && typeof entry === "object" && typeof entry.finding_id === "string") {
      byId.set(entry.finding_id, entry);
    }
  }
  return Promise.all(
    findings.map(async (finding) => {
      const id = `${fileName}:${finding.line_number}:${finding.matched_pattern}`;
      const entry = byId.get(id);
      if (!entry || typeof entry.context_sha256 !== "string") return null;
      if (!SHA256_PATTERN.test(entry.context_sha256)) return null;
      try {
        const digest = await digestOf(String(finding.context_window));
        return digest === entry.context_sha256 ? entry : null;
      } catch (_error) {
        return null;
      }
    }),
  );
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
  document.querySelector("#d-key-check").textContent = note;
  document.querySelectorAll("#detail .key-check").forEach((element) => {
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
  document.querySelector("#d-key-call").textContent = call;
  document.querySelectorAll("#detail .key-call").forEach((element) => {
    element.hidden = !call;
  });
}

function showAnswer(finding, answer) {
  const shown = describeFinding(finding, answer);
  document.querySelector("#d-usage").textContent = shown.usage;
  document.querySelector("#d-mig").textContent = shown.migration;
  document.querySelector("#d-mig-by").textContent = shown.setBy;
  document.querySelector("#d-reason").textContent = reasonShown(answer);
  document.querySelector("#d-guidance").textContent = answer
    ? answerText(answer.migration_guidance)
    : "";
  document.querySelector("#d-model").textContent = answeredBy(answer);
  document.querySelectorAll("#detail .stored-only").forEach((element) => {
    element.hidden = !answer;
  });
}

function showSignerSummary(findings) {
  const summary = document.querySelector("#signer-summary");
  if (!summary) return;
  summary.textContent = signerSummary(findings);
  summary.hidden = summary.textContent === "";
}

function clearFindings() {
  const rows = document.querySelector("#rows");
  const detail = document.querySelector("#detail");
  if (rows) rows.replaceChildren();
  if (detail) detail.hidden = true;
  showSignerSummary([]);
}

function renderFindings(fileName, findings, how, stored) {
  const answers = Array.isArray(stored) ? stored : [];
  const rows = document.querySelector("#rows");
  const status = document.querySelector("#status");
  const detail = document.querySelector("#detail");
  if (!rows || !status || !detail) return;
  rows.replaceChildren();
  detail.hidden = true;
  showSignerSummary(findings);
  if (findings.length === 0) {
    status.textContent = `No named sinks in ${fileName}. ${how}`;
    return;
  }
  const count = `${findings.length} finding${findings.length === 1 ? "" : "s"}`;
  status.textContent = `${count} in ${fileName}. ${how}`;
  findings.forEach((finding, index) => {
    const answer = answers[index] || null;
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.setAttribute("aria-selected", index === 0 ? "true" : "false");
    const line = document.createElement("td");
    line.className = "num";
    line.textContent = String(finding.line_number);
    const primitive = document.createElement("td");
    primitive.textContent = String(finding.primitive_type);
    const pattern = document.createElement("td");
    pattern.textContent = String(finding.matched_pattern);
    const signer = signerOf(finding);
    const accepts = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = "signer";
    tag.dataset.signer = signer.signer_support;
    tag.textContent = SIGNER_LABELS[signer.signer_support];
    accepts.append(tag);
    tr.append(line, primitive, pattern, accepts);
    const show = () => {
      rows.querySelectorAll("tr").forEach((row) => row.setAttribute("aria-selected", "false"));
      tr.setAttribute("aria-selected", "true");
      detail.hidden = false;
      document.querySelector("#d-file").textContent = fileName;
      document.querySelector("#d-line").textContent = String(finding.line_number);
      document.querySelector("#d-primitive").textContent = String(finding.primitive_type);
      document.querySelector("#d-signer").textContent = SIGNER_LABELS[signer.signer_support];
      document.querySelector("#d-signer-note").textContent = signer.signer_note;
      showKeyCheck(finding);
      showKeyCall(finding);
      showAnswer(finding, answer);
      showContext(
        document.querySelector("#d-context"),
        finding.context_window,
        finding.line_number,
        finding.sink_line,
      );
    };
    tr.addEventListener("click", show);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        show();
      }
    });
    rows.append(tr);
    if (index === 0) show();
  });
}

async function storedSampleFindings(fileName) {
  const response = await fetch(STORED_SCANS_URL);
  if (!response.ok) throw new Error("Stored sample results could not be loaded.");
  const payload = await response.json();
  const report = payload && Object.prototype.hasOwnProperty.call(payload, fileName)
    ? payload[fileName]
    : null;
  if (!report || !Array.isArray(report.findings)) {
    throw new Error("There is no stored result for this sample.");
  }
  return report.findings;
}

async function loadSample(name) {
  const response = await fetch(`samples/${encodeURIComponent(name)}`);
  if (!response.ok) throw new Error("Sample could not be loaded.");
  return response.text();
}

async function setupAuditor() {
  const source = document.querySelector("#source");
  const sample = document.querySelector("#sample");
  const scan = document.querySelector("#scan");
  const status = document.querySelector("#status");
  if (!source || !sample || !scan || !status) return;

  const scanner = createScanner();
  let fileName = sample.value || PASTED_NAME;
  // Each scan and each sample load takes a number; only the newest may show its result.
  let latest = 0;

  // Show a sample's stored result, unless something newer has taken over meanwhile.
  const showStored = async (name, note, turn) => {
    const findings = await storedSampleFindings(name);
    const stored = await answersFor(name, findings);
    if (turn === latest) renderFindings(name, findings, note, stored);
  };

  const run = async () => {
    const text = source.value;
    const name = fileName;
    clearFindings();
    if (!text.trim()) {
      status.textContent = MESSAGES.empty;
      return;
    }
    if (text.length > MAX_SOURCE_CHARS) {
      status.textContent = MESSAGES.tooLong;
      return;
    }
    latest += 1;
    const turn = latest;
    status.textContent = scanner.isLoaded()
      ? "Scanning in your browser."
      : "Loading the scanner. The first scan downloads about 6 MB.";
    scan.disabled = true;
    try {
      const started = performance.now();
      const findings = await scanner.scan(text, name);
      const elapsed = Math.max(1, Math.round(performance.now() - started));
      const stored = await answersFor(name, findings);
      if (turn !== latest) return;
      renderFindings(name, findings, `Scanned in your browser in ${elapsed} ms.`, stored);
    } catch (error) {
      if (turn !== latest) return;
      const message = error instanceof Error ? error.message : MESSAGES.unavailable;
      const canFallBack = message === MESSAGES.unavailable || message === MESSAGES.loadSlow;
      if (canFallBack && name !== PASTED_NAME) {
        try {
          await showStored(
            name,
            "Stored result: the scanner could not start in this browser.",
            turn,
          );
          return;
        } catch (_fallbackError) {
          // Fall through to the scanner's own message.
        }
      }
      status.textContent = message;
    } finally {
      if (turn === latest) scan.disabled = false;
    }
  };

  const applySample = async () => {
    latest += 1;
    const turn = latest;
    const name = sample.value;
    // No scan may start until this sample is in the text box: a scan started
    // sooner would run on the previous text and then be shown under this name.
    scan.disabled = true;
    let text;
    try {
      text = await loadSample(name);
    } catch (_error) {
      if (turn === latest) {
        scan.disabled = false;
        status.textContent = "The sample could not be loaded. Paste a contract and scan it here.";
      }
      return;
    }
    // A newer choice of sample has taken over, and it will enable the button.
    if (turn !== latest) return;
    source.value = text;
    fileName = name;
    if (scanner.isLoaded()) {
      scan.disabled = false;
      await run();
      return;
    }
    try {
      await showStored(name, "Stored result. Press Scan source to run the scanner here.", turn);
    } catch (_error) {
      if (turn === latest) status.textContent = "Press Scan source to scan this sample.";
    } finally {
      if (turn === latest) scan.disabled = false;
    }
  };

  sample.addEventListener("change", () => {
    void applySample();
  });
  source.addEventListener("input", () => {
    fileName = PASTED_NAME;
  });
  // Start fetching the runtime as soon as the visitor shows they will use it.
  source.addEventListener("focus", () => void scanner.start().catch(() => {}), { once: true });
  scan.addEventListener("click", () => {
    void run();
  });
  await applySample();
}

setupAuditor();
