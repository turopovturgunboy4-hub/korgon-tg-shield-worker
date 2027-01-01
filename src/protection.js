import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/** Mirrors the app's protectionDecision: only a clean, complete, in-limit scan is allowed. */
export function decide({ verdict, enginesComplete, withinLimits, canDelete, canRestrict, repeatAttack }) {
  if (verdict === "malicious") {
    return { disposition: "block", deleteMessage: canDelete, restrictSender: canRestrict && repeatAttack };
  }
  if (verdict !== "clean" || !enginesComplete || !withinLimits) {
    return { disposition: "quarantine", deleteMessage: false, restrictSender: false };
  }
  return { disposition: "allow", deleteMessage: false, restrictSender: false };
}

export function threatLabel(result, kind) {
  const top = result.findings.find((f) => f.severity === "malicious")
    || result.findings.find((f) => f.severity === "suspicious")
    || result.findings[0];
  const prefix = { file: "Fayl", video: "Video", link: "Havola", qr: "QR-kod" }[kind] || "Xabar";
  return `${prefix}: ${top ? top.detail : result.verdict}`.slice(0, 256);
}

/** Encrypted at rest (AES-256-GCM), owner-only permissions, never written with its original name. */
export class Quarantine {
  constructor(store, dataDir, secret) {
    this.store = store;
    this.dir = path.join(dataDir, "quarantine");
    this.key = crypto.createHash("sha256").update(`korgon-quarantine:${secret}`).digest();
  }

  add(ownerId, buffer, meta) {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const id = crypto.randomUUID();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv);
    const data = buffer ? Buffer.concat([cipher.update(buffer), cipher.final()]) : Buffer.alloc(0);
    const tag = buffer ? cipher.getAuthTag() : Buffer.alloc(16);
    fs.writeFileSync(path.join(this.dir, `${id}.bin`), Buffer.concat([iv, tag, data]), { mode: 0o600 });
    const record = {
      id, ownerId: ownerId || null, createdAt: new Date().toISOString(),
      name: String(meta.name || "file").slice(0, 200), sha256: meta.sha256 || null,
      verdict: meta.verdict, reason: String(meta.reason || "").slice(0, 256),
      source: String(meta.source || "").slice(0, 120), stored: Boolean(buffer),
    };
    this.store.state.quarantine[id] = record;
    this.store.save();
    return record;
  }

  list(ownerId) {
    return Object.values(this.store.state.quarantine)
      .filter((r) => r.ownerId === ownerId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, 200);
  }

  remove(ownerId, id) {
    const record = this.store.state.quarantine[id];
    if (!record || record.ownerId !== ownerId) return false;
    fs.rmSync(path.join(this.dir, `${id}.bin`), { force: true });
    delete this.store.state.quarantine[id];
    this.store.save();
    return true;
  }
}
