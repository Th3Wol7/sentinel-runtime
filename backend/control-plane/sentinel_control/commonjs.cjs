// Loaded only inside the selected local Node.js process.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const os = require("node:os");
const destination = process.env.SENTINEL_CAPTURE_PATH;
delete process.env.SENTINEL_CAPTURE_PATH;
if (!destination || !require("node:worker_threads").isMainThread) return;
const started = new Date(Date.now() - process.uptime() * 1000).toISOString();
const instance = crypto.randomBytes(32).toString("hex");

const period = Number(process.env.SENTINEL_SAMPLE_MS || 0);
delete process.env.SENTINEL_SAMPLE_MS;
const modules = new Map();
if (process.env.SENTINEL_NODE_ESM === "1") {
  delete process.env.SENTINEL_NODE_ESM;
  const { registerHooks } = require("node:module");
  const { fileURLToPath } = require("node:url");
  if (!registerHooks) throw new Error("ES module capture requires Node 22.15+ or 24+");
  registerHooks({
    load(url, context, nextLoad) {
      const result = nextLoad(url, context);
      if (url.startsWith("file:") && result.format === "module" && result.source != null) {
        const filename = fileURLToPath(url);
        modules.set(filename, { filename, loaded: true,
          sha256: crypto.createHash("sha256").update(result.source).digest("hex") });
      }
      return result;
    }
  });
}

function sample(output) {
  const packages = new Map();
  const unresolved = [];
  for (const mod of [...Object.values(require.cache), ...modules.values()]) {
    if (!mod.loaded) continue;
    const parts = mod.filename.split(path.sep);
    const index = parts.lastIndexOf("node_modules");
    if (index < 0) continue;
    const end = index + (parts[index + 1].startsWith("@") ? 3 : 2);
    const root = parts.slice(0, end).join(path.sep);
    const relative = parts.slice(index + 1).join("/");
    try {
      const { name, version } = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
      if (!name || typeof name !== "string") throw new Error("Missing package name");
      const sha256 = mod.sha256 || crypto.createHash("sha256").update(fs.readFileSync(mod.filename)).digest("hex");
      const key = JSON.stringify([name, version]);
      if (!packages.has(key)) packages.set(key, { name, version: version || null, files: [] });
      packages.get(key).files.push({ file: relative, sha256, hash_checked: false, loader: mod.sha256 ? "esm" : "commonjs" });
    } catch {
      unresolved.push(relative);
    }
  }
  fs.writeFileSync(output, JSON.stringify({
    observation: "commonjs_cache", acquired_at: new Date().toISOString(), node_version: process.version,
    target: { system: os.hostname(), process: path.basename(process.argv[1]), pid: process.pid,
      started_at: started, instance_id: instance, container_id: process.env.SENTINEL_CONTAINER_ID || null },
    context: { ppid: process.ppid, root: process.geteuid ? process.geteuid() === 0 : null,
      pod: process.env.SENTINEL_POD, namespace: process.env.SENTINEL_NAMESPACE,
      cluster: process.env.SENTINEL_CLUSTER, deployment: process.env.SENTINEL_DEPLOYMENT,
      cloud_provider: process.env.SENTINEL_CLOUD_PROVIDER, cloud_region: process.env.SENTINEL_CLOUD_REGION,
      cloud_account: process.env.SENTINEL_CLOUD_ACCOUNT, node: process.env.SENTINEL_NODE, cloud_instance: process.env.SENTINEL_CLOUD_INSTANCE },
    node_packages: [...packages.values()], unresolved: unresolved.sort(),
  }), { flag: "wx", mode: 0o600 });
}
if (Number.isInteger(period) && period >= 100 && period <= 86400000) {
  setInterval(() => {
    const file = destination + "." + crypto.randomUUID();
    sample(file + ".tmp");
    fs.renameSync(file + ".tmp", file + ".json");
  }, period).unref();
}
process.on("exit", code => { if (code === 0) sample(destination); });
