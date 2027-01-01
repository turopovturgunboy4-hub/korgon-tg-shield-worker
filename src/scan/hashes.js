import crypto from "node:crypto";
import fs from "node:fs";

export function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

export function loadHashBlocklist(file) {
  const set = new Set();
  if (!file || !fs.existsSync(file)) return set;
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const value = line.trim().toLowerCase().split(/[\s,;]/)[0];
    if (/^[0-9a-f]{64}$/.test(value)) set.add(value);
  }
  return set;
}

/**
 * Local blocklist first, then MalwareBazaar when an API key is configured.
 * A configured remote lookup that fails throws, so the caller treats the scan as incomplete.
 */
export async function hashReputation(hash, { blocklist, malwareBazaarKey }, fetchImpl = fetch) {
  if (blocklist.has(hash)) return { status: "malicious", source: "local-blocklist" };
  if (!malwareBazaarKey) return { status: "unknown" };
  const response = await fetchImpl("https://mb-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: { "Auth-Key": malwareBazaarKey, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ query: "get_info", hash }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`MalwareBazaar HTTP ${response.status}`);
  const body = await response.json();
  if (body.query_status === "ok") {
    const signature = body.data?.[0]?.signature || "known malware";
    return { status: "malicious", source: "malwarebazaar", signature: String(signature).slice(0, 120) };
  }
  if (body.query_status === "hash_not_found") return { status: "unknown" };
  throw new Error(`MalwareBazaar: ${String(body.query_status).slice(0, 80)}`);
}
