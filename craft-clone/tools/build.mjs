// "npm run build": saves the Flask app's pages as a still preview in dist/.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const inVenv = process.platform === "win32" ? join(root, ".venv", "Scripts", "python.exe") : join(root, ".venv", "bin", "python");
const run = (command, args) => spawnSync(command, args, { cwd: root, stdio: "inherit", env: { ...process.env, PYTHONUTF8: "1", PYTHONDONTWRITEBYTECODE: "1", PIP_NO_CACHE_DIR: "1", PIP_DISABLE_PIP_VERSION_CHECK: "1" } }).status;

if (!existsSync(inVenv)) {
  const python = process.platform === "win32" ? "python" : "python3";
  if (run(python, ["-m", "venv", ".venv"]) !== 0 || run(inVenv, ["-m", "pip", "install", "-q", "-r", "requirements.txt"]) !== 0) {
    console.error("Python 3.12 with the packages from requirements.txt is needed.");
    process.exit(1);
  }
}
process.exit(run(inVenv, ["tools/preview.py"]) ?? 1);
