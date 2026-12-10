const PATTERNS = [
  { re: /\becrecover\b/g, primitive: "ECRECOVER", pattern: "ecrecover" },
  { re: /\bECDSA\./g, primitive: "ECDSA", pattern: "ECDSA." },
  { re: /\bSignatureChecker\./g, primitive: "SIGNATURE_CHECKER", pattern: "SignatureChecker." },
  { re: /\bRSA\./g, primitive: "RSA", pattern: "RSA." },
];

function stripComments(source) {
  let out = "";
  let i = 0;
  let block = false;
  let quote = null;
  while (i < source.length) {
    const char = source[i];
    const next = source[i + 1] || "";
    if (block) {
      if (char === "*" && next === "/") {
        out += "  ";
        i += 2;
        block = false;
        continue;
      }
      out += char === "\n" ? "\n" : " ";
      i += 1;
      continue;
    }
    if (quote) {
      out += char;
      if (char === "\\" && i + 1 < source.length) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if (char === quote) quote = null;
      i += 1;
      continue;
    }
    if (char === "/" && next === "/") {
      while (i < source.length && source[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }
    if (char === "/" && next === "*") {
      out += "  ";
      i += 2;
      block = true;
      continue;
    }
    if (char === '"' || char === "'") quote = char;
    out += char;
    i += 1;
  }
  return out;
}

function scanSource(source) {
  const rawLines = source.split("\n");
  const lines = stripComments(source).split("\n");
  const findings = [];
  lines.forEach((line, index) => {
    for (const item of PATTERNS) {
      item.re.lastIndex = 0;
      if (item.re.test(line)) {
        const start = Math.max(0, index - 15);
        const end = Math.min(rawLines.length, index + 16);
        findings.push({
          line_number: index + 1,
          primitive_type: item.primitive,
          matched_pattern: item.pattern,
          sink_line: rawLines[index].trimEnd(),
          context_window: rawLines.slice(start, end).join("\n"),
          usage_category: "OTHER",
          migration_difficulty: "UNKNOWN",
        });
      }
    }
  });
  return findings;
}

function setupNav() {
  const toggle = document.querySelector(".nav-toggle");
  const nav = document.querySelector("#site-nav");
  if (!toggle || !nav) return;
  toggle.addEventListener("click", () => {
    const open = nav.getAttribute("data-open") === "true";
    nav.setAttribute("data-open", open ? "false" : "true");
    toggle.setAttribute("aria-expanded", open ? "false" : "true");
  });
}

function renderFindings(fileName, findings) {
  const rows = document.querySelector("#rows");
  const status = document.querySelector("#status");
  const detail = document.querySelector("#detail");
  if (!rows || !status || !detail) return;
  rows.replaceChildren();
  detail.hidden = true;
  if (findings.length === 0) {
    status.textContent = "No named sinks in this source.";
    return;
  }
  status.textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"} in ${fileName}.`;
  findings.forEach((finding, index) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.setAttribute("aria-selected", index === 0 ? "true" : "false");
    tr.innerHTML = `<td class="num">${finding.line_number}</td><td>${finding.primitive_type}</td><td>${finding.matched_pattern}</td>`;
    const show = () => {
      rows.querySelectorAll("tr").forEach((row) => row.setAttribute("aria-selected", "false"));
      tr.setAttribute("aria-selected", "true");
      detail.hidden = false;
      document.querySelector("#d-file").textContent = fileName;
      document.querySelector("#d-line").textContent = String(finding.line_number);
      document.querySelector("#d-usage").textContent = "Unclassified (OTHER)";
      document.querySelector("#d-mig").textContent = "Unclassified (UNKNOWN)";
      document.querySelector("#d-context").textContent = finding.context_window;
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

async function loadSample(name) {
  const response = await fetch(`samples/${name}`);
  if (!response.ok) throw new Error("Sample could not be loaded.");
  return response.text();
}

async function setupAuditor() {
  const source = document.querySelector("#source");
  const sample = document.querySelector("#sample");
  const scan = document.querySelector("#scan");
  const status = document.querySelector("#status");
  if (!source || !sample || !scan || !status) return;

  const run = () => {
    const findings = scanSource(source.value);
    renderFindings(sample.value || "pasted source", findings);
  };

  const applySample = async () => {
    try {
      source.value = await loadSample(sample.value);
      run();
    } catch (error) {
      status.textContent = "Samples load when the site is served over HTTP. Paste a contract and scan it here.";
    }
  };

  sample.addEventListener("change", applySample);
  scan.addEventListener("click", run);
  await applySample();
}

setupNav();
setupAuditor();
