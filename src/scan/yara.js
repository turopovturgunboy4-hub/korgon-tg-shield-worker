import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

function run(binary, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    execFile(binary, args, { timeout: timeoutMs, maxBuffer: 256 * 1024, windowsHide: true },
      (error, stdout, stderr) => {
        if (error) reject(new Error(`yara failed: ${String(stderr || error.message).slice(0, 300)}`));
        else resolve(stdout);
      });
  });
}

export async function yaraAvailable(options) {
  try {
    if (!fs.existsSync(options.rules)) return false;
    await run(options.binary, ["--version"], 5000);
    return true;
  } catch {
    return false;
  }
}

/** Parses `yara -g` output: "RuleName [tag1,tag2] /path". */
export function parseYaraOutput(stdout) {
  return stdout.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
    const match = /^(\S+)\s+\[([^\]]*)\]\s+/.exec(line);
    const rule = match ? match[1] : line.split(/\s+/)[0];
    const tags = match ? match[2].split(",").map((t) => t.trim().toLowerCase()).filter(Boolean) : [];
    return { rule, severity: tags.includes("malicious") ? "malicious" : "suspicious" };
  });
}

/** Writes the sample to a private temp file (never executed), runs yara on it, then removes it. */
export async function yaraScan(options, buffer, tmpDir, timeoutMs = 20_000) {
  fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
  const file = path.join(tmpDir, `${crypto.randomUUID()}.sample`);
  fs.writeFileSync(file, buffer, { mode: 0o600 });
  try {
    const stdout = await run(options.binary, ["-w", "-g", "-p", "1", options.rules, file], timeoutMs);
    return parseYaraOutput(stdout);
  } finally {
    fs.rmSync(file, { force: true });
  }
}
