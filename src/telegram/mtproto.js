import crypto from "node:crypto";
import { TelegramClient, Api } from "telegram";
import { StringSession } from "telegram/sessions/index.js";
import { NewMessage } from "telegram/events/index.js";
import { decide, threatLabel } from "../protection.js";
import { encryptSession, decryptSession } from "../crypto.js";

export class ShieldError extends Error {
  constructor(code, retryAfter) {
    super(code);
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

/** Maps Telegram RPC errors to the app contract codes. */
export function mapTelegramError(error) {
  const message = String(error?.errorMessage || error?.message || "");
  if (/FLOOD_WAIT/.test(message)) return new ShieldError("FLOOD_WAIT", Number(error.seconds) || undefined);
  if (/PHONE_NUMBER_(INVALID|BANNED|UNOCCUPIED)|PHONE_NUMBER_FLOOD/.test(message)) return new ShieldError("INVALID_PHONE");
  if (/PHONE_CODE_(EXPIRED|INVALID|EMPTY)|PHONE_CODE_HASH_EMPTY/.test(message)) return new ShieldError("CODE_EXPIRED");
  if (/SESSION_PASSWORD_NEEDED|PASSWORD_HASH_INVALID/.test(message)) return new ShieldError("SESSION_PASSWORD_NEEDED");
  if (/AUTH_KEY_(UNREGISTERED|INVALID)|SESSION_(REVOKED|EXPIRED)|USER_DEACTIVATED/.test(message)) return new ShieldError("AUTH_REVOKED");
  return new ShieldError("NETWORK_ERROR");
}

/**
 * Personal-account protection via the official MTProto API, acting only with the user's own
 * rights: delete messages in their private chats (both sides), block senders, alert to Saved Messages.
 */
export class MtprotoGuard {
  constructor({ config, store, scanner, quarantine }) {
    this.config = config;
    this.store = store;
    this.scanner = scanner;
    this.quarantine = quarantine;
    this.attempts = new Map();
    this.monitors = new Map();
  }

  configured() {
    return Boolean(this.config.tgApiId && this.config.tgApiHash);
  }

  client(session = "") {
    return new TelegramClient(new StringSession(session), this.config.tgApiId, this.config.tgApiHash, {
      connectionRetries: 3, useWSS: false, deviceModel: "Korgon Shield", appVersion: "2.0",
    });
  }

  async sendCode(ownerId, phone) {
    if (!this.configured()) throw new ShieldError("WORKER_UNDEPLOYED");
    for (const [id, attempt] of this.attempts) {
      if (attempt.ownerId === ownerId || attempt.expires < Date.now()) {
        this.attempts.delete(id);
        attempt.client.disconnect().catch(() => {});
      }
    }
    const client = this.client();
    try {
      await client.connect();
      const { phoneCodeHash } = await client.sendCode({ apiId: this.config.tgApiId, apiHash: this.config.tgApiHash }, phone);
      const attemptId = crypto.randomUUID();
      this.attempts.set(attemptId, { client, ownerId, phone, phoneCodeHash, expires: Date.now() + 10 * 60_000 });
      return { attempt_id: attemptId, phone_code_hash: phoneCodeHash };
    } catch (error) {
      client.disconnect().catch(() => {});
      throw mapTelegramError(error);
    }
  }

  async verifyCode(ownerId, attemptId, code, password) {
    const attempt = this.attempts.get(attemptId);
    if (!attempt || attempt.ownerId !== ownerId || attempt.expires < Date.now()) throw new ShieldError("CODE_EXPIRED");
    const { client } = attempt;
    try {
      try {
        await client.invoke(new Api.auth.SignIn({ phoneNumber: attempt.phone, phoneCodeHash: attempt.phoneCodeHash, phoneCode: code }));
      } catch (error) {
        if (!/SESSION_PASSWORD_NEEDED/.test(String(error?.errorMessage || error?.message))) throw error;
        if (!password) throw new ShieldError("SESSION_PASSWORD_NEEDED");
        await client.signInWithPassword(
          { apiId: this.config.tgApiId, apiHash: this.config.tgApiHash },
          { password: async () => password, onError: async (e) => { throw e; } },
        );
      }
      const sessionString = client.session.save();
      this.attempts.delete(attemptId);
      await client.disconnect().catch(() => {});
      return { session_string: sessionString };
    } catch (error) {
      if (error instanceof ShieldError) throw error;
      throw mapTelegramError(error);
    }
  }

  async disconnect(ownerId, sessionString) {
    await this.stopMonitor(ownerId);
    delete this.store.state.sessions[ownerId];
    this.store.save();
    if (!sessionString || !this.configured()) return;
    const client = this.client(sessionString);
    try {
      await client.connect();
      await client.invoke(new Api.auth.LogOut());
    } catch {
      // Session already revoked on Telegram's side; local state is cleared either way.
    } finally {
      await client.disconnect().catch(() => {});
    }
  }

  active(ownerId) {
    const monitor = this.monitors.get(ownerId);
    return Boolean(monitor?.client?.connected);
  }

  async stopMonitor(ownerId) {
    const monitor = this.monitors.get(ownerId);
    this.monitors.delete(ownerId);
    if (monitor) await monitor.client.disconnect().catch(() => {});
  }

  /** Starts (or restarts) monitoring and persists the session encrypted for restarts. */
  async startMonitor(ownerId, sessionString, rules) {
    if (!this.configured()) throw new ShieldError("WORKER_UNDEPLOYED");
    await this.stopMonitor(ownerId);
    const client = this.client(sessionString);
    try {
      await client.connect();
      if (!(await client.checkAuthorization())) throw new ShieldError("AUTH_REVOKED");
    } catch (error) {
      await client.disconnect().catch(() => {});
      throw error instanceof ShieldError ? error : mapTelegramError(error);
    }
    const monitor = { client, rules, me: await client.getMe() };
    client.addEventHandler((event) => this.onMessage(ownerId, monitor, event.message)
      .catch((error) => console.error("[mtproto] message failed", error.message)), new NewMessage({ incoming: true }));
    this.monitors.set(ownerId, monitor);
    this.store.state.sessions[ownerId] = encryptSession(sessionString, this.config.sessionEncryptionKey);
    this.store.save();
  }

  async restoreAll() {
    if (!this.configured()) return;
    for (const [ownerId, sealed] of Object.entries(this.store.state.sessions)) {
      try {
        const session = decryptSession(sealed, this.config.sessionEncryptionKey);
        await this.startMonitor(ownerId, session, this.store.state.rules[ownerId]?.rules);
      } catch (error) {
        console.error("[mtproto] restore failed", ownerId, error.code || error.message);
        if (error.code === "AUTH_REVOKED") {
          delete this.store.state.sessions[ownerId];
          this.store.appendLog(ownerId, { threat_type: "Telegram sessiyasi bekor qilindi", action: "monitoring to'xtadi" });
        }
      }
    }
  }

  async onMessage(ownerId, monitor, message) {
    if (!message) return;
    const rules = monitor.rules || this.store.state.rules[ownerId]?.rules;
    if (!rules) return;
    const results = [];
    const media = message.media;
    const document = media?.document;
    const isVideo = Boolean(document?.mimeType?.startsWith("video/"));
    const wantsMedia = isVideo ? rules.maliciousVideos : rules.dangerousFiles || rules.phishing;
    if ((document || media?.photo) && wantsMedia) {
      const size = Number(document?.size ?? 0);
      const name = document?.attributes?.find((a) => a.fileName)?.fileName || (media.photo ? "photo.jpg" : "file");
      let buffer = null;
      let result;
      try {
        if (size > this.config.maxFileBytes) {
          result = { verdict: "unknown", enginesComplete: false, withinLimits: false, findings: [{ severity: "suspicious", detail: "Fayl hajmi limitdan katta" }] };
        } else {
          buffer = await monitor.client.downloadMedia(message, {});
          result = Buffer.isBuffer(buffer) && buffer.length <= this.config.maxFileBytes
            ? await this.scanner.scanFile(buffer, name)
            : { verdict: "unknown", enginesComplete: false, withinLimits: false, findings: [{ severity: "suspicious", detail: "Faylni xavfsiz yuklab bo'lmadi" }] };
        }
      } catch (error) {
        result = { verdict: "error", enginesComplete: false, withinLimits: true, findings: [{ severity: "unknown", detail: `Tekshiruv ishlamadi: ${error.message}`.slice(0, 200) }] };
      }
      results.push({ kind: media.photo ? "qr" : isVideo ? "video" : "file", result, buffer: Buffer.isBuffer(buffer) ? buffer : null, name });
    }
    if (message.message && rules.phishing) {
      const result = await this.scanner.scanText(message.message);
      if (result.urls.length) results.push({ kind: "link", result });
    }
    if (!results.length) return;

    const isPrivate = message.isPrivate;
    const senderId = String(message.senderId ?? "");
    const rank = { allow: 0, quarantine: 1, block: 2 };
    let final = { disposition: "allow" };
    let chosen = null;
    for (const item of results) {
      const offenses = item.result.verdict === "malicious" && senderId
        ? this.store.recordOffense(`mt:${ownerId}`, senderId, this.config.repeatAttackWindowMs) : 0;
      const decision = decide({
        ...item.result, canDelete: rules.autoClean, canRestrict: isPrivate && rules.spam,
        repeatAttack: offenses >= this.config.repeatAttackThreshold,
      });
      if (rank[decision.disposition] > rank[final.disposition]) {
        final = decision;
        chosen = item;
      }
    }
    if (final.disposition === "allow") return;

    const label = threatLabel(chosen.result, chosen.kind);
    const actions = [];
    const record = this.quarantine.add(ownerId, chosen.buffer, {
      name: chosen.name || "message", sha256: chosen.result.sha256, verdict: chosen.result.verdict,
      reason: label, source: `mtproto:${isPrivate ? "private" : "group"}`,
    });
    actions.push(`karantin:${record.id.slice(0, 8)}`);
    if (final.deleteMessage) {
      try {
        // Revoke works for both sides in private chats; in groups Telegram allows it only for admins.
        await monitor.client.deleteMessages(message.peerId, [message.id], { revoke: true });
        actions.push("o'chirildi");
      } catch {
        try {
          await monitor.client.deleteMessages(message.peerId, [message.id], { revoke: false });
          actions.push("sizda o'chirildi");
        } catch {
          actions.push("o'chirish rad etildi");
        }
      }
    }
    if (final.restrictSender && senderId) {
      try {
        await monitor.client.invoke(new Api.contacts.Block({ id: await message.getInputSender() }));
        actions.push("yuboruvchi bloklandi");
      } catch {
        actions.push("bloklash rad etildi");
      }
    }
    const action = `${final.disposition}: ${actions.join(", ")}`;
    this.store.appendLog(ownerId, { threat_type: label, action });
    await monitor.client.sendMessage("me", {
      message: `Korgon Shield ogohlantirish\nTahdid: ${label}\nAmal: ${action}`.slice(0, 4000),
    }).catch(() => {});
  }
}
