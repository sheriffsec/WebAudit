import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const python = resolve(root, "backend", ".venv", "bin", "python");
const command = process.platform === "win32" ? "python" : python;
const result = spawnSync(command, ["-m", "pytest", "-q", "backend/tests"], {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env, PYTHONPATH: resolve(root, "backend", "src") },
});
process.exit(result.status ?? 1);
