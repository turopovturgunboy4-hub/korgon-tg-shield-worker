import path from "node:path";

const env = process.env;

function int(name, fallback, min, max) {
  const value = Number.parseInt(env[name] ?? "", 10);
  if (!Number.isFinite(value)) return fallback;
  return Math.min(Math.max(value, min), max);
}

export const config = Object.freeze({
  port: int("PORT", 3000, 1, 65535),
  dataDir: path.resolve(env.DATA_DIR || "./data"),
  supabaseUrl: (env.SUPABASE_URL || "").replace(/\/$/, ""),
  supabaseAnonKey: env.SUPABASE_ANON_KEY || "",
  sessionEncryptionKey: env.SESSION_ENCRYPTION_KEY || "",
  tgApiId: int("TG_API_ID", 0, 0, 2_147_483_647),
  tgApiHash: env.TG_API_HASH || "",
  botToken: env.TELEGRAM_BOT_TOKEN || "",
  clamdHost: env.CLAMD_HOST || "127.0.0.1",
  clamdPort: int("CLAMD_PORT", 3310, 1, 65535),
  clamdSocket: env.CLAMD_SOCKET || "",
  yaraBinary: env.YARA_BINARY || "yara",
  yaraRules: path.resolve(env.YARA_RULES || "./rules/index.yar"),
  hashBlocklist: env.HASH_BLOCKLIST ? path.resolve(env.HASH_BLOCKLIST) : "",
  malwareBazaarKey: env.MALWAREBAZAAR_API_KEY || "",
  safeBrowsingKey: env.GOOGLE_SAFE_BROWSING_KEY || "",
  maxFileBytes: int("MAX_FILE_BYTES", 20 * 1024 * 1024, 1024, 20 * 1024 * 1024),
  archive: Object.freeze({
    maxEntries: int("ARCHIVE_MAX_ENTRIES", 1000, 1, 100_000),
    maxTotalBytes: int("ARCHIVE_MAX_TOTAL_BYTES", 200 * 1024 * 1024, 1024, 2 ** 31),
    maxRatio: int("ARCHIVE_MAX_RATIO", 100, 2, 10_000),
    maxDepth: int("ARCHIVE_MAX_DEPTH", 3, 1, 10),
  }),
  scanTimeoutMs: int("SCAN_TIMEOUT_MS", 30_000, 1000, 120_000),
  repeatAttackThreshold: int("REPEAT_ATTACK_THRESHOLD", 2, 1, 100),
  repeatAttackWindowMs: int("REPEAT_ATTACK_WINDOW_HOURS", 24, 1, 720) * 3_600_000,
});

export function assertStartupConfig() {
  const missing = [];
  if (!config.supabaseUrl) missing.push("SUPABASE_URL");
  if (!config.supabaseAnonKey) missing.push("SUPABASE_ANON_KEY");
  if (config.sessionEncryptionKey.length < 32) missing.push("SESSION_ENCRYPTION_KEY (>=32 chars)");
  if (missing.length) throw new Error(`Missing required configuration: ${missing.join(", ")}`);
}
