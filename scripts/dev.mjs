import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const backend = resolve(root, "backend");
const venvPython = resolve(backend, ".venv", "bin", "python");
const viteEntry = resolve(root, "node_modules", "vite", "bin", "vite.js");
const viteConfig = resolve(root, "frontend", "vite.config.ts");
const env = { ...process.env, PYTHONPATH: resolve(backend, "src") };

if (!existsSync(viteEntry)) {
  console.error("Frontend packages are missing. Run `npm install` in this folder first.");
  process.exit(1);
}
if (!existsSync(viteConfig)) {
  console.error("Frontend files are missing: expected frontend/vite.config.ts.");
  process.exit(1);
}

function supportedPython(command) {
  const result = spawnSync(command, ["-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"], { stdio: "ignore" });
  return result.status === 0;
}

const pythonCommand = ["python3.11", "python3", "python"].find(supportedPython);
if (!pythonCommand && !existsSync(venvPython)) {
  console.error("Python 3.11 or newer is required for the local API.");
  process.exit(1);
}

if (!existsSync(venvPython)) {
  const madeVenv = spawnSync(pythonCommand, ["-m", "venv", "--system-site-packages", resolve(backend, ".venv")], { cwd: root, stdio: "inherit" });
  if (madeVenv.status !== 0) process.exit(madeVenv.status || 1);
}

const importsOkay = spawnSync(venvPython, ["-c", "import fastapi, httpx, jinja2, pydantic, yaml, uvicorn"], { stdio: "ignore" }).status === 0;
if (!importsOkay) {
  console.log("Setting up the Python API dependencies the first time. This may take a few minutes.");
  const installed = spawnSync(venvPython, ["-m", "pip", "install", "-r", resolve(backend, "requirements.txt")], { cwd: root, stdio: "inherit" });
  if (installed.status !== 0) process.exit(installed.status || 1);
}

const children = [];
let stopping = false;
function stopAll(exitCode = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    if (child.exitCode !== null) continue;
    try {
      if (process.platform === "win32") child.kill("SIGTERM");
      else process.kill(-child.pid, "SIGTERM");
    } catch {}
  }
  const forceStop = setTimeout(() => {
    for (const child of children) {
      if (child.exitCode !== null) continue;
      try {
        if (process.platform === "win32") child.kill("SIGKILL");
        else process.kill(-child.pid, "SIGKILL");
      } catch {}
    }
    process.exit(exitCode);
  }, 1500);
  forceStop.unref();
}

function start(label, command, args) {
  const child = spawn(command, args, {
    cwd: root,
    env,
    stdio: "inherit",
    detached: process.platform !== "win32",
  });
  children.push(child);
  child.on("error", () => {
    console.error(`${label} could not start.`);
    stopAll(1);
  });
  child.on("exit", (code) => {
    if (!stopping) {
      console.error(`${label} exited. Stopping the other local processes.`);
      stopAll(code || 1);
    }
  });
  return child;
}

const demo = start("Local demo target", venvPython, [resolve(backend, "demo_server.py")]);
await new Promise((resolvePromise) => setTimeout(resolvePromise, 400));
if (demo.exitCode !== null) process.exit(1);
start("FastAPI", venvPython, ["-m", "uvicorn", "vibeaudit.web.app:app", "--app-dir", resolve(backend, "src"), "--host", "127.0.0.1", "--port", "8000"]);
start("Vite", process.execPath, [viteEntry, "--config", viteConfig, "--host", "127.0.0.1", "--port", "5173", "--strictPort"]);
console.log("VibeAudit: http://127.0.0.1:5173");
console.log("Local demo target: http://127.0.0.1:3000");
console.log("SQLite database: initialized automatically by the backend in backend/data/");
console.log("Press Ctrl-C to stop all local processes.");

process.on("SIGINT", () => stopAll(0));
process.on("SIGTERM", () => stopAll(0));
