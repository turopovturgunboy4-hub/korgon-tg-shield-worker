import crypto from "crypto";

const ALGORITHM = "aes-256-gcm";

function getKey(secret) {
  if (!secret || secret.length < 16) {
    throw new Error("SESSION_ENCRYPTION_KEY must be at least 16 characters");
  }
  return crypto.createHash("sha256").update(secret).digest();
}

export function encryptSession(plainText, secret) {
  const key = getKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([
    cipher.update(plainText, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return [
    iv.toString("base64"),
    tag.toString("base64"),
    encrypted.toString("base64"),
  ].join(".");
}

export function decryptSession(payload, secret) {
  const key = getKey(secret);
  const parts = String(payload || "").split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid encrypted session payload");
  }
  const [ivB64, tagB64, dataB64] = parts;
  const iv = Buffer.from(ivB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const encrypted = Buffer.from(dataB64, "base64");
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]).toString("utf8");
}
