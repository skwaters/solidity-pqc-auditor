// Shared by every page: the menu on narrow screens, and the numbered source context.

function setupNav() {
  const toggle = document.querySelector(".nav-toggle");
  const nav = document.querySelector("#site-nav");
  if (!toggle || !nav) return;
  const setOpen = (open) => {
    nav.setAttribute("data-open", open ? "true" : "false");
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
    toggle.textContent = open ? "Close" : "Menu";
  };
  toggle.addEventListener("click", () => {
    setOpen(nav.getAttribute("data-open") !== "true");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && nav.getAttribute("data-open") === "true") {
      setOpen(false);
      toggle.focus();
    }
  });
}

setupNav();

// How many lines the scanner keeps either side of a cited line.
const CONTEXT_LINES = 15;

// Show the source around a finding with its line numbers, and mark the cited line.
// Every value is written as text. When the cited line is not where the numbering
// says it should be, the source is shown as it came, without numbers.
function showContext(target, contextWindow, lineNumber, sinkLine) {
  if (!target) return;
  const text = String(contextWindow);
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  const cited = Number(lineNumber);
  const before = Math.min(cited - 1, CONTEXT_LINES);
  const placed =
    Number.isInteger(cited) && cited >= 1 && before < lines.length && lines[before] === String(sinkLine);
  if (!placed) {
    target.textContent = text;
    return;
  }
  const block = document.createElement("code");
  block.className = "ctx";
  lines.forEach((content, position) => {
    const row = document.createElement("span");
    row.className = "ctx-line";
    if (position === before) row.dataset.hit = "true";
    const number = document.createElement("span");
    number.className = "ctx-no";
    number.textContent = String(cited - before + position);
    const code = document.createElement("span");
    code.className = "ctx-code";
    code.textContent = content;
    row.append(number, code);
    block.append(row);
  });
  target.replaceChildren(block);
}
