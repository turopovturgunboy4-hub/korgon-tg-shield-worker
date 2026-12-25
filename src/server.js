const http = require("http");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const WORKER_SECRET_KEY = process.env.WORKER_SECRET_KEY || "";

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
      } catch (err) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function isAuthorized(req) {
  if (!WORKER_SECRET_KEY) return true;
  const headerKey = req.headers["x-worker-key"] || req.headers["authorization"]?.replace(/^Bearer\s+/i, "");
  if (!headerKey) return false;
  const a = Buffer.from(String(headerKey));
  const b = Buffer.from(String(WORKER_SECRET_KEY));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return sendJson(res, 200, {
      status: "ok",
      service: "korgon-tg-shield-worker",
      activeSessions: activeSessions.size,
      uptimeSec: Math.floor(process.uptime()),
    });
  }

  if (!isAuthorized(req)) {
    return sendJson(res, 401, { error: "Unauthorized" });
  }

  if (req.method === "GET" && url.pathname === "/sessions") {
    return sendJson(res, 200, {
      sessions: Array.from(activeSessions.entries()).map(([userId, meta]) => ({
        userId,
        ...meta,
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
      const record = {
        updatedAt: new Date().toISOString(),
        hasSessionString: Boolean(body.sessionString),
        alertRules: Array.isArray(body.alertRules) ? body.alertRules : [],
      };
      activeSessions.set(userId, record);
      return sendJson(res, 200, { ok: true, userId, ...record });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (req.method === "POST" && url.pathname === "/webhook/test") {
    const target = process.env.BACKEND_WEBHOOK_URL;
    return sendJson(res, 200, {
      ok: true,
      webhookConfigured: Boolean(target),
      timestamp: new Date().toISOString(),
    });
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[korgon-tg-shield-worker] listening on port ${PORT}`);
});
