// Runs the project's Python scanner in this browser, off the page's own thread.
//
// The scanner is the same code the command line runs. Its source files come from
// data/scanner_bundle.json and run under Pyodide (CPython as WebAssembly), which
// is served from this site at a pinned version. The pasted source arrives as a
// message and the findings go back as a message. Nothing is sent anywhere else.
import { loadPyodide } from "./vendor/pyodide/pyodide.mjs";

const RUNTIME_URL = new URL("./vendor/pyodide/", import.meta.url).href;
const BUNDLE_URL = new URL("./data/scanner_bundle.json", import.meta.url).href;
const PACKAGE_ROOT = "/scanner_bundle";
// The only paths a bundle may write: Python files directly inside the package.
const BUNDLE_PATH = /^scanner\/[a-z_]+\.py$/;
const ENTRY_MODULE = "scanner.web";
const ENTRY_FUNCTION = "scan_to_json";

let scanToJson = null;

async function loadBundle() {
  const response = await fetch(BUNDLE_URL);
  if (!response.ok) throw new Error("The scanner bundle could not be loaded.");
  const bundle = await response.json();
  if (!bundle || typeof bundle.files !== "object" || bundle.files === null) {
    throw new Error("The scanner bundle is not usable.");
  }
  return bundle;
}

async function start() {
  const [bundle, pyodide] = await Promise.all([
    loadBundle(),
    loadPyodide({ indexURL: RUNTIME_URL }),
  ]);
  pyodide.FS.mkdirTree(`${PACKAGE_ROOT}/scanner`);
  for (const [path, text] of Object.entries(bundle.files)) {
    if (!BUNDLE_PATH.test(path) || typeof text !== "string") {
      throw new Error("The scanner bundle is not usable.");
    }
    pyodide.FS.writeFile(`${PACKAGE_ROOT}/${path}`, text);
  }
  pyodide.runPython(`import sys\nsys.path.insert(0, "${PACKAGE_ROOT}")`);
  scanToJson = pyodide.pyimport(ENTRY_MODULE)[ENTRY_FUNCTION];
  return {
    kinds: bundle.kinds && typeof bundle.kinds === "object" ? bundle.kinds : {},
    pythonVersion: pyodide.runPython("import platform\nplatform.python_version()"),
    runtimeVersion: pyodide.version,
  };
}

const ready = start();

ready.then(
  (info) => self.postMessage({ type: "ready", ...info }),
  (error) =>
    self.postMessage({
      type: "failed",
      message: error instanceof Error ? error.message : "The scanner could not start.",
    }),
);

self.addEventListener("message", async (event) => {
  const request = event.data || {};
  let payload;
  try {
    await ready;
    payload = scanToJson(String(request.source), String(request.fileName));
  } catch (_error) {
    payload = JSON.stringify({ ok: false, error: "The scanner stopped unexpectedly." });
  }
  self.postMessage({ type: "result", id: request.id, payload });
});
