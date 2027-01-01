import crypto from "node:crypto";

const CACHE_MS = 60_000;
const cache = new Map();

/** Verifies a Korgon user JWT against Supabase Auth and returns the user id, or null. */
export async function verifyUser(authorization, { supabaseUrl, supabaseAnonKey }, fetchImpl = fetch) {
  const match = /^Bearer ([A-Za-z0-9._-]{20,4096})$/.exec(authorization || "");
  if (!match) return null;
  const token = match[1];
  const key = crypto.createHash("sha256").update(token).digest("hex");
  const cached = cache.get(key);
  if (cached && cached.expires > Date.now()) return cached.userId;

  let response;
  try {
    response = await fetchImpl(`${supabaseUrl}/auth/v1/user`, {
      headers: { Authorization: `Bearer ${token}`, apikey: supabaseAnonKey },
      signal: AbortSignal.timeout(10_000),
      redirect: "error",
    });
  } catch {
    throw new Error("AUTH_UNAVAILABLE");
  }
  if (response.status === 401 || response.status === 403) return null;
  if (!response.ok) throw new Error("AUTH_UNAVAILABLE");
  const user = await response.json().catch(() => null);
  const userId = typeof user?.id === "string" && /^[0-9a-f-]{36}$/i.test(user.id) ? user.id : null;
  if (!userId) return null;

  cache.set(key, { userId, expires: Date.now() + CACHE_MS });
  if (cache.size > 5000) cache.delete(cache.keys().next().value);
  return userId;
}

const buckets = new Map();

/** Token bucket per caller: 60 requests per minute. */
export function rateLimited(userId, now = Date.now()) {
  const bucket = buckets.get(userId) || { tokens: 60, at: now };
  bucket.tokens = Math.min(60, bucket.tokens + ((now - bucket.at) / 60_000) * 60);
  bucket.at = now;
  if (bucket.tokens < 1) {
    buckets.set(userId, bucket);
    return true;
  }
  bucket.tokens -= 1;
  buckets.set(userId, bucket);
  return false;
}
