const AUDIT_API = "http://127.0.0.1:8000/audit";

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

function usageLabel(finding) {
  if (finding.usage_category === "OTHER") return "Unclassified (OTHER)";
  return finding.usage_category;
}

function migrationLabel(finding) {
  if (finding.migration_difficulty === "UNKNOWN") return "Unclassified (UNKNOWN)";
  return finding.migration_difficulty;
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
    const line = document.createElement("td");
    line.className = "num";
    line.textContent = String(finding.line_number);
    const primitive = document.createElement("td");
    primitive.textContent = finding.primitive_type;
    const pattern = document.createElement("td");
    pattern.textContent = finding.matched_pattern;
    tr.append(line, primitive, pattern);
    const show = () => {
      rows.querySelectorAll("tr").forEach((row) => row.setAttribute("aria-selected", "false"));
      tr.setAttribute("aria-selected", "true");
      detail.hidden = false;
      document.querySelector("#d-file").textContent = fileName;
      document.querySelector("#d-line").textContent = String(finding.line_number);
      document.querySelector("#d-usage").textContent = usageLabel(finding);
      document.querySelector("#d-mig").textContent = migrationLabel(finding);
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

function apiErrorText(payload) {
  if (!payload || payload.detail === undefined) return "The audit API rejected the request.";
  if (typeof payload.detail === "string") return payload.detail;
  if (Array.isArray(payload.detail)) {
    return payload.detail
      .map((item) => (item && item.msg ? item.msg : "The audit API rejected the request."))
      .join(" ");
  }
  return "The audit API rejected the request.";
}

async function scanStoredSample(fileName) {
  const response = await fetch("data/sample_scans.json");
  if (!response.ok) throw new Error("Stored sample results could not be loaded.");
  const payload = await response.json();
  const report = payload[fileName];
  if (!report || !Array.isArray(report.findings)) {
    throw new Error("The audit API is unreachable. Start it on port 8000 and scan again.");
  }
  return report;
}

async function scanViaApi(source, fileName) {
  const response = await fetch(AUDIT_API, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      source,
      file_name: fileName || "pasted.sol",
      mode: "scan-only",
    }),
  });
  let payload = null;
  try {
    payload = await response.json();
  } catch (_error) {
    payload = null;
  }
  if (!response.ok) {
    throw new Error(apiErrorText(payload));
  }
  return payload;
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

  let fileName = sample.value || "pasted.sol";

  const run = async () => {
    const rows = document.querySelector("#rows");
    const detail = document.querySelector("#detail");
    if (rows) rows.replaceChildren();
    if (detail) detail.hidden = true;
    if (!source.value.trim()) {
      status.textContent = "Paste Solidity source before scanning.";
      return;
    }
    status.textContent = "Scanning with the audit API.";
    scan.disabled = true;
    try {
      const report = await scanViaApi(source.value, fileName);
      renderFindings(fileName, report.findings || []);
    } catch (error) {
      const message = error instanceof Error ? error.message : "The audit API could not be reached.";
      if (message === "Failed to fetch" && fileName !== "pasted.sol") {
        try {
          const report = await scanStoredSample(fileName);
          renderFindings(fileName, report.findings || []);
          return;
        } catch (fallbackError) {
          status.textContent =
            fallbackError instanceof Error
              ? fallbackError.message
              : "Stored sample results could not be loaded.";
          return;
        }
      }
      status.textContent =
        message === "Failed to fetch"
          ? "The audit API is unreachable. Start it on port 8000 and scan again."
          : message;
    } finally {
      scan.disabled = false;
    }
  };

  const applySample = async () => {
    try {
      source.value = await loadSample(sample.value);
      fileName = sample.value;
      await run();
    } catch (error) {
      status.textContent =
        "Samples load when the site is served over HTTP. Paste a contract and scan it here.";
    }
  };

  sample.addEventListener("change", applySample);
  source.addEventListener("input", () => {
    fileName = "pasted.sol";
  });
  scan.addEventListener("click", () => {
    void run();
  });
  await applySample();
}

setupNav();
setupAuditor();
