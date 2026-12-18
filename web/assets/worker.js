// Runs the pinready engine in the browser with Pyodide. The file stays in this worker:
// only the result summary is ever sent anywhere, and only by the page.
let web = null;
let booting = null;

async function boot(cfg) {
  const { loadPyodide } = await import(cfg.pyodideUrl + "pyodide.mjs");
  const py = await loadPyodide({ indexURL: cfg.pyodideUrl });
  await py.loadPackage(["cryptography"]);
  const res = await fetch(cfg.engineZip, { cache: "no-cache" });
  if (!res.ok) throw new Error(`could not load the checker (${res.status})`);
  py.unpackArchive(await res.arrayBuffer(), "zip", { extractDir: "/home/pyodide/engine" });
  py.runPython("import sys; sys.path.insert(0, '/home/pyodide/engine')");
  web = py.pyimport("pinready.web");
  return JSON.parse(web.index_info());
}

self.onmessage = async (ev) => {
  const msg = ev.data;
  try {
    if (msg.type === "boot") {
      booting = booting || boot(msg.cfg);
      self.postMessage({ id: msg.id, ok: true, value: await booting });
    } else if (msg.type === "start") {
      await booting;
      const out = web.start(new Uint8Array(msg.buffer), msg.name);
      self.postMessage({ id: msg.id, ok: true, value: JSON.parse(out) });
    } else if (msg.type === "finish") {
      await booting;
      const out = web.finish(msg.sid, JSON.stringify(msg.chains || []));
      self.postMessage({ id: msg.id, ok: true, value: JSON.parse(out) });
    }
  } catch (e) {
    booting = msg.type === "boot" ? null : booting;
    self.postMessage({ id: msg.id, ok: false, error: String((e && e.message) || e).split("\n").slice(-2).join(" ") });
  }
};
