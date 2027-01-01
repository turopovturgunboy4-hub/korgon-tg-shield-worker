import http from "node:http";
import { config, assertStartupConfig } from "./config.js";
import { Store } from "./store.js";
import { verifyUser, rateLimited } from "./auth.js";
import { createScanner } from "./scan/index.js";
import { Quarantine } from "./protection.js";
import { BotGuard } from "./telegram/bot.js";
import { MtprotoGuard, ShieldError } from "./telegram/mtproto.js";

const RULE_KEYS = ["autoClean", "dangerousFiles", "phishing", "maliciousVideos", "spam"];
const MAX_BODY = 256 * 1024;

function send(res, status, payload) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(payload));
}

function fail(res, status, code, retryAfter) {
  send(res, status, { ok: false, code, ...(retryAfter ? { retry_after: retryAfter } : {}) });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!/^application\/json\b/i.test(req.headers["content-type"] || "")) return reject(new Error("BAD_REQUEST"));
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error("BAD_REQUEST"));
        req.destroy();
      } else chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const value = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error();
        resolve(value);
      } catch {
        reject(new Error("BAD_REQUEST"));
      }
    });
    req.on("error", reject);
  });
}

function parseRules(value) {
  if (typeof value !== "object" || value === null) return null;
  const rules = {};
  for (const key of RULE_KEYS) {
    if (typeof value[key] !== "boolean") return null;
    rules[key] = value[key];
  }
  return rules;
}

function str(value, pattern, max) {
  return typeof value === "string" && value.length <= max && pattern.test(value) ? value : null;
}

export function createApp({ store, scanner, quarantine, bot, mtproto, verify = (h) => verifyUser(h, config) }) {
  async function capabilities(userId) {
    const engines = await scanner.engineStatus();
    const mtActive = mtproto.active(userId);
    const botRights = bot?.running() ? bot.rightsFor(userId) : { linked: 0, canDelete: false, canRestrict: false };
    const integration = mtActive ? "mtproto" : botRights.linked > 0 ? "bot" : "none";
    const watching = integration !== "none";
    return {
      version: 1,
      antivirus: engines.antivirus,
      sha256: true,
      yara: engines.yara,
      sandbox: engines.sandbox,
      url: true,
      qr: engines.sandbox,
      quarantine: store.writable(),
      archiveLimits: engines.sandbox,
      monitoring: watching,
      alerts: watching,
      rulesSync: mtproto.configured() || Boolean(bot?.running()),
      integration,
      canDelete: mtActive || botRights.canDelete,
      canRestrict: mtActive || botRights.canRestrict,
      maxFileBytes: config.maxFileBytes,
      checkedAt: new Date().toISOString(),
    };
  }

  function ready(caps) {
    return caps.integration !== "none" && ["antivirus", "sha256", "yara", "sandbox", "url", "qr",
      "quarantine", "archiveLimits", "monitoring", "alerts", "rulesSync"].every((k) => caps[k]);
  }

  const routes = {
    "GET /api/shield/capabilities": async ({ userId }) => capabilities(userId),
    "GET /api/shield/logs": async ({ userId }) => {
      const items = store.logsFor(userId);
      return { items, total: items.length };
    },
    "GET /api/shield/quarantine": async ({ userId }) => ({ items: quarantine.list(userId) }),
    "POST /api/shield/quarantine/delete": async ({ userId, body }) => {
      const id = str(body.id, /^[0-9a-f-]{36}$/, 36);
      if (!id) throw new ShieldError("BAD_REQUEST");
      return { ok: quarantine.remove(userId, id) };
    },
    "POST /shield/bot/link-code": async ({ userId }) => {
      if (!bot?.running()) throw new ShieldError("PROTECTION_UNAVAILABLE");
      const link = bot.linkCode(userId);
      return { ok: true, code: link.code, bot_username: link.botUsername, expires_at: link.expiresAt };
    },
    "POST /shield/auth/send-code": async ({ userId, body }) => {
      const phone = str(body.phone, /^\+[1-9][0-9]{6,14}$/, 16);
      if (!phone) throw new ShieldError("INVALID_PHONE");
      return { ok: true, ...(await mtproto.sendCode(userId, phone)) };
    },
    "POST /shield/auth/verify-code": async ({ userId, body }) => {
      const attemptId = str(body.attempt_id, /^[0-9a-f-]{36}$/, 36);
      const code = str(body.code, /^[0-9]{4,8}$/, 8);
      const password = body.password_2fa === undefined ? null : str(body.password_2fa, /^[\s\S]{1,256}$/, 256);
      if (!attemptId || !code || password === undefined) throw new ShieldError("CODE_EXPIRED");
      return { ok: true, status: "connected", ...(await mtproto.verifyCode(userId, attemptId, code, password)) };
    },
    "POST /shield/auth/disconnect": async ({ userId, body }) => {
      const session = typeof body.session_string === "string" && body.session_string.length <= 100_000 ? body.session_string : "";
      await mtproto.disconnect(userId, session);
      return { ok: true };
    },
    "POST /shield/rules": async ({ userId, body }) => {
      const rules = parseRules(body.rules);
      if (!rules || body.policy !== "maximum-v1") throw new ShieldError("BAD_REQUEST");
      const session = typeof body.session_string === "string" && body.session_string.length <= 100_000 ? body.session_string : "";
      if (session && mtproto.configured()) await mtproto.startMonitor(userId, session, rules);
      store.state.rules[userId] = { rules, updatedAt: new Date().toISOString() };
      bot?.applyRules(userId, rules);
      store.save();
      if (rules.autoClean && !ready(await capabilities(userId))) throw new ShieldError("PROTECTION_UNAVAILABLE");
      store.appendLog(userId, { threat_type: "Himoya qoidalari yangilandi", action: rules.autoClean ? "avtomatik tozalash yoqildi" : "faqat kuzatuv" });
      return { ok: true, applied: true, auto_clean_enabled: rules.autoClean };
    },
  };

  const STATUS = { BAD_REQUEST: 400, INVALID_PHONE: 400, CODE_EXPIRED: 400, SESSION_PASSWORD_NEEDED: 400,
    FLOOD_WAIT: 429, AUTH_REVOKED: 401, PROTECTION_UNAVAILABLE: 503, WORKER_UNDEPLOYED: 503, NETWORK_ERROR: 502 };

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://worker");
    if (req.method === "GET" && url.pathname === "/health") return send(res, 200, { ok: true });
    const handler = routes[`${req.method} ${url.pathname}`];
    if (!handler) return fail(res, 404, "NOT_FOUND");
    let userId;
    try {
      userId = await verify(req.headers.authorization);
    } catch {
      return fail(res, 503, "NETWORK_ERROR");
    }
    if (!userId) return fail(res, 401, "UNAUTHORIZED");
    if (rateLimited(userId)) return fail(res, 429, "FLOOD_WAIT", 60);
    try {
      const body = req.method === "POST" ? await readJson(req) : {};
      send(res, 200, await handler({ userId, body }));
    } catch (error) {
      const code = error instanceof ShieldError ? error.code : error.message === "BAD_REQUEST" ? "BAD_REQUEST" : "NETWORK_ERROR";
      if (code === "NETWORK_ERROR") console.error("[server]", req.method, url.pathname, error.message);
      fail(res, STATUS[code] || 500, code, error.retryAfter);
    }
  });
}

async function main() {
  assertStartupConfig();
  const store = new Store(config.dataDir);
  store.load();
  const scanner = createScanner(config);
  const quarantine = new Quarantine(store, config.dataDir, config.sessionEncryptionKey);
  const mtproto = new MtprotoGuard({ config, store, scanner, quarantine });
  let bot = null;
  if (config.botToken) {
    bot = new BotGuard({ token: config.botToken, store, scanner, quarantine, config });
    bot.start().catch((error) => console.error("[bot] start failed", error.message));
  }
  mtproto.restoreAll().catch((error) => console.error("[mtproto] restore failed", error.message));
  const server = createApp({ store, scanner, quarantine, bot, mtproto });
  server.requestTimeout = 30_000;
  server.listen(config.port, () => console.log(`[worker] listening on ${config.port}`));
  const shutdown = () => {
    bot?.stop();
    try { store.flushSync(); } catch {}
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

if (import.meta.url === `file://${process.argv[1]}`) main().catch((error) => {
  console.error("[worker] fatal", error.message);
  process.exit(1);
});
