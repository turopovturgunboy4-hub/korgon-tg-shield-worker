import http from "http";
import crypto from "crypto";
import { TelegramClient } from "telegram";
import { StringSession } from "telegram/sessions/index.js";
import { NewMessage } from "telegram/events/index.js";

const PORT = process.env.PORT || 3000;
const WORKER_SECRET_KEY = process.env.WORKER_SECRET_KEY || "";
const TG_API_ID = Number(process.env.TG_API_ID || 0);
const TG_API_HASH = process.env.TG_API_HASH || "";
const BACKEND_WEBHOOK_URL = process.env.BACKEND_WEBHOOK_URL || "";

const activeSessions = new Map();

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > 1e6) {
        reject(new Error("Payload too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function isAuthorized(req) {
  if (!WORKER_SECRET_KEY) return true;
  const headerKey =
    req.headers["x-worker-key"] ||
    req.headers["authorization"]?.replace(/^Bearer\s+/i, "");
  if (!headerKey) return false;
  const a = Buffer.from(String(headerKey));
  const b = Buffer.from(String(WORKER_SECRET_KEY));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function sendAlertWebhook(payload) {
  if (!BACKEND_WEBHOOK_URL) {
    console.log("[ALERT - webhook yo'q]", JSON.stringify(payload));
    return;
  }
  try {
    await fetch(BACKEND_WEBHOOK_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-worker-key": WORKER_SECRET_KEY,
      },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    console.error("[Webhook xato]", err.message);
  }
}

function matchRule(text, rules) {
  const lower = String(text || "").toLowerCase();
  for (const rule of rules) {
    const keyword = typeof rule === "string" ? rule : rule?.keyword;
    if (keyword && lower.includes(String(keyword).toLowerCase())) {
      return rule;
    }
  }
  return null;
}

async function startMtprotoSession(userId, sessionString, alertRules) {
  const existing = activeSessions.get(userId);
  if (existing?.client) {
    try {
      await existing.client.disconnect();
    } catch {}
  }

  const meta = {
    updatedAt: new Date().toISOString(),
    hasSessionString: Boolean(sessionString),
    alertRules,
    connected: false,
  };

  if (!sessionString || !TG_API_ID || !TG_API_HASH) {
    activeSessions.set(userId, { client: null, meta });
    return meta;
  }

  const client = new TelegramClient(
    new StringSession(sessionString),
    TG_API_ID,
    TG_API_HASH,
    { connectionRetries: 5 }
  );

  await client.connect();
  meta.connected = true;

  client.addEventHandler(async (event) => {
    const message = event.message;
    const text = message?.message || "";
    if (!text) return;

    const hit = matchRule(text, alertRules);
    if (!hit) return;

    await sendAlertWebhook({
      userId,
      matchedRule: hit,
      text: text.slice(0, 1000),
      chatId: String(message.chatId || ""),
      messageId: message.id,
      timestamp: new Date().toISOString(),
    });
  }, new NewMessage({}));

  activeSessions.set(userId, { client, meta });
  return meta;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return sendJson(res, 200, {
      status: "ok",
      service: "korgon-tg-shield-worker",
      activeSessions: activeSessions.size,
      uptimeSec: Math.floor(process.uptime()),
      mtprotoConfigured: Boolean(TG_API_ID && TG_API_HASH),
    });
  }

  if (!isAuthorized(req)) {
    return sendJson(res, 401, { error: "Unauthorized" });
  }

  if (req.method === "GET" && url.pathname === "/sessions") {
    return sendJson(res, 200, {
      sessions: Array.from(activeSessions.entries()).map(([userId, entry]) => ({
        userId,
        ...entry.meta,
      })),
    });
  }

  if (req.method === "POST" && url.pathname === "/sessions/register") {
    try {
      const body = await readBody(req);
      const userId = String(body.userId || "").trim();
      if (!userId) {
        return sendJson(res, 400, { error: "userId is required" });
      }
      const alertRules = Array.isArray(body.alertRules) ? body.alertRules : [];
      const meta = await startMtprotoSession(userId, body.sessionString || "", alertRules);
      return sendJson(res, 200, { ok: true, userId, ...meta });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (req.method === "POST" && url.pathname === "/webhook/test") {
    return sendJson(res, 200, {
      ok: true,
      webhookConfigured: Boolean(BACKEND_WEBHOOK_URL),
      timestamp: new Date().toISOString(),
    });
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[korgon-tg-shield-worker] listening on port ${PORT}`);
});
