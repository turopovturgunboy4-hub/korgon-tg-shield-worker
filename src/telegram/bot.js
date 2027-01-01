import crypto from "node:crypto";
import { decide, threatLabel } from "../protection.js";

const BOT_FILE_LIMIT = 20 * 1024 * 1024;
const DEFAULT_RULES = { autoClean: true, dangerousFiles: true, phishing: true, maliciousVideos: true, spam: true };

/**
 * Group/channel protection through the Bot API. The bot only acts where an admin added it,
 * and only with the rights Telegram granted it (delete / restrict members).
 */
export class BotGuard {
  constructor({ token, store, scanner, quarantine, config, fetchImpl = fetch }) {
    this.token = token;
    this.store = store;
    this.scanner = scanner;
    this.quarantine = quarantine;
    this.config = config;
    this.fetch = fetchImpl;
    this.me = null;
    this.healthy = false;
    this.lastPollAt = 0;
    this.offset = 0;
    this.stopped = false;
  }

  async api(method, params = {}, timeoutMs = 15_000) {
    const response = await this.fetch(`https://api.telegram.org/bot${this.token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const body = await response.json().catch(() => ({}));
    if (!body.ok) {
      const error = new Error(`${method}: ${body.description || response.status}`);
      error.code = body.error_code;
      error.retryAfter = body.parameters?.retry_after;
      throw error;
    }
    return body.result;
  }

  async start() {
    this.me = await this.api("getMe");
    this.healthy = true;
    this.loop();
  }

  stop() {
    this.stopped = true;
  }

  running() {
    return this.healthy && Date.now() - this.lastPollAt < 90_000;
  }

  async loop() {
    while (!this.stopped) {
      try {
        const updates = await this.api("getUpdates", {
          offset: this.offset, timeout: 30,
          allowed_updates: ["message", "edited_message", "channel_post", "edited_channel_post", "my_chat_member"],
        }, 40_000);
        this.lastPollAt = Date.now();
        this.healthy = true;
        for (const update of updates) {
          this.offset = update.update_id + 1;
          await this.handle(update).catch((error) => console.error("[bot] update failed", error.message));
        }
      } catch (error) {
        this.healthy = error.code !== 401;
        await new Promise((r) => setTimeout(r, Math.min((error.retryAfter || 5) * 1000, 60_000)));
      }
    }
  }

  chat(chatId) {
    return this.store.state.botChats[String(chatId)];
  }

  /** Issues a one-time code that a group admin posts as `/korgon <code>` to link the chat. */
  linkCode(ownerId) {
    const code = crypto.randomBytes(6).toString("base64url");
    this.store.state.linkCodes[code] = { ownerId, expires: Date.now() + 15 * 60_000 };
    this.store.save();
    return { code, botUsername: this.me?.username || null, expiresAt: new Date(Date.now() + 15 * 60_000).toISOString() };
  }

  rightsFor(ownerId) {
    const chats = Object.values(this.store.state.botChats).filter((c) => c.ownerId === ownerId);
    return {
      linked: chats.length,
      canDelete: chats.some((c) => c.canDelete),
      canRestrict: chats.some((c) => c.canRestrict),
    };
  }

  applyRules(ownerId, rules) {
    for (const chat of Object.values(this.store.state.botChats)) {
      if (chat.ownerId === ownerId) chat.rules = rules;
    }
    this.store.save();
  }

  async refreshRights(chatId) {
    const member = await this.api("getChatMember", { chat_id: chatId, user_id: this.me.id });
    const entry = (this.store.state.botChats[String(chatId)] ||= { chatId: String(chatId) });
    const admin = member.status === "administrator" || member.status === "creator";
    entry.isAdmin = admin;
    entry.canDelete = admin && member.can_delete_messages !== false;
    entry.canRestrict = admin && Boolean(member.can_restrict_members);
    this.store.save();
    return entry;
  }

  async handle(update) {
    if (update.my_chat_member) {
      const { chat, new_chat_member: member } = update.my_chat_member;
      if (["left", "kicked"].includes(member.status)) {
        delete this.store.state.botChats[String(chat.id)];
        this.store.save();
      } else {
        const entry = (this.store.state.botChats[String(chat.id)] ||= { chatId: String(chat.id) });
        entry.title = chat.title || null;
        entry.type = chat.type;
        entry.isAdmin = member.status === "administrator";
        entry.canDelete = entry.isAdmin && member.can_delete_messages !== false;
        entry.canRestrict = entry.isAdmin && Boolean(member.can_restrict_members);
        this.store.save();
      }
      return;
    }
    const message = update.message || update.edited_message || update.channel_post || update.edited_channel_post;
    if (!message) return;
    const text = message.text || message.caption || "";
    const link = /^\/korgon(?:@\w+)?\s+([A-Za-z0-9_-]{8})$/.exec(text.trim());
    if (link && message.from) return this.link(message, link[1]);
    if (message.chat.type === "private") return;
    await this.inspect(message, text);
  }

  async link(message, code) {
    const entry = this.store.state.linkCodes[code];
    delete this.store.state.linkCodes[code];
    if (!entry || entry.expires < Date.now()) {
      await this.api("sendMessage", { chat_id: message.chat.id, text: "Korgon Shield: kod eskirgan yoki noto'g'ri." }).catch(() => {});
      return;
    }
    const member = await this.api("getChatMember", { chat_id: message.chat.id, user_id: message.from.id });
    if (!["administrator", "creator"].includes(member.status)) {
      await this.api("sendMessage", { chat_id: message.chat.id, text: "Korgon Shield: faqat administrator ulashi mumkin." }).catch(() => {});
      return;
    }
    const chat = await this.refreshRights(message.chat.id);
    Object.assign(chat, {
      ownerId: entry.ownerId, alertTo: message.from.id, title: message.chat.title || null,
      type: message.chat.type, rules: this.store.state.rules[entry.ownerId]?.rules || DEFAULT_RULES,
    });
    this.store.save();
    await this.api("deleteMessage", { chat_id: message.chat.id, message_id: message.message_id }).catch(() => {});
    const rights = [chat.canDelete ? "xabar o'chirish" : null, chat.canRestrict ? "a'zoni cheklash" : null].filter(Boolean);
    await this.api("sendMessage", {
      chat_id: message.chat.id,
      text: `Korgon Shield ulandi. Ruxsatlar: ${rights.join(", ") || "yo'q — botga administrator huquqi bering"}.`,
    }).catch(() => {});
    this.store.appendLog(entry.ownerId, { threat_type: `Guruh ulandi: ${chat.title || chat.chatId}`, action: "linked" });
  }

  async download(fileId, declaredSize) {
    if (declaredSize && declaredSize > Math.min(BOT_FILE_LIMIT, this.config.maxFileBytes)) return null;
    const file = await this.api("getFile", { file_id: fileId });
    if (!file.file_path || (file.file_size && file.file_size > this.config.maxFileBytes)) return null;
    const response = await this.fetch(`https://api.telegram.org/file/bot${this.token}/${file.file_path}`, {
      signal: AbortSignal.timeout(60_000),
    });
    if (!response.ok || !response.body) throw new Error(`download HTTP ${response.status}`);
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > this.config.maxFileBytes) return null;
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  media(message) {
    if (message.document) return { kind: "file", ...message.document, name: message.document.file_name || "document" };
    if (message.video) return { kind: "video", ...message.video, name: message.video.file_name || "video.mp4" };
    if (message.animation) return { kind: "video", ...message.animation, name: message.animation.file_name || "animation.mp4" };
    if (message.video_note) return { kind: "video", ...message.video_note, name: "video_note.mp4" };
    if (message.audio) return { kind: "file", ...message.audio, name: message.audio.file_name || "audio.mp3" };
    if (message.voice) return { kind: "file", ...message.voice, name: "voice.ogg" };
    if (message.photo?.length) {
      const photo = [...message.photo].sort((a, b) => (b.file_size || 0) - (a.file_size || 0))[0];
      return { kind: "qr", ...photo, name: "photo.jpg" };
    }
    return null;
  }

  async inspect(message, text) {
    const chatId = String(message.chat.id);
    const chat = this.chat(chatId) || (await this.refreshRights(chatId).catch(() => null)) || {};
    const rules = chat.rules || DEFAULT_RULES;
    const ownerId = chat.ownerId || null;
    const results = [];

    const media = this.media(message);
    if (media && (media.kind !== "video" || rules.maliciousVideos) && (media.kind === "video" || rules.dangerousFiles || rules.phishing)) {
      let buffer = null;
      let result;
      try {
        buffer = await this.download(media.file_id, media.file_size);
        result = buffer
          ? await this.scanner.scanFile(buffer, media.name)
          : { verdict: "unknown", enginesComplete: false, withinLimits: false, findings: [{ severity: "suspicious", detail: "Fayl Bot API limitidan (20 MB) katta" }] };
      } catch (error) {
        result = { verdict: "error", enginesComplete: false, withinLimits: true, findings: [{ severity: "unknown", detail: `Tekshiruv ishlamadi: ${error.message}`.slice(0, 200) }] };
      }
      results.push({ kind: media.kind, result, buffer, name: media.name });
    }
    if (text && rules.phishing) {
      const result = await this.scanner.scanText(text).catch((error) => ({
        verdict: "error", enginesComplete: false, withinLimits: true, findings: [{ severity: "unknown", detail: error.message }],
      }));
      if (result.urls?.length) results.push({ kind: "link", result });
    }
    if (!results.length) return;

    const rank = { allow: 0, quarantine: 1, block: 2 };
    const sender = message.from?.id ?? message.sender_chat?.id;
    let final = { disposition: "allow" };
    let chosen = null;
    for (const item of results) {
      const malicious = item.result.verdict === "malicious";
      const offenses = malicious && sender ? this.store.recordOffense(`bot:${chatId}`, sender, this.config.repeatAttackWindowMs) : 0;
      const decision = decide({
        ...item.result, canDelete: Boolean(chat.canDelete) && rules.autoClean,
        canRestrict: Boolean(chat.canRestrict) && rules.spam && Boolean(message.from),
        repeatAttack: offenses >= this.config.repeatAttackThreshold,
      });
      if (rank[decision.disposition] > rank[final.disposition]) {
        final = decision;
        chosen = item;
      }
    }
    if (final.disposition === "allow") return;
    await this.enforce(message, chat, ownerId, final, chosen);
  }

  async enforce(message, chat, ownerId, decision, item) {
    const label = threatLabel(item.result, item.kind);
    const actions = [];
    if (decision.disposition === "quarantine" || decision.disposition === "block") {
      const record = this.quarantine.add(ownerId, item.buffer || null, {
        name: item.name || "message", sha256: item.result.sha256, verdict: item.result.verdict,
        reason: label, source: `bot:${chat.title || message.chat.id}`,
      });
      actions.push(`karantin:${record.id.slice(0, 8)}`);
    }
    if (decision.deleteMessage) {
      try {
        await this.api("deleteMessage", { chat_id: message.chat.id, message_id: message.message_id });
        actions.push("o'chirildi");
      } catch {
        actions.push("o'chirish rad etildi");
      }
    }
    if (decision.restrictSender && message.from) {
      try {
        await this.api("restrictChatMember", {
          chat_id: message.chat.id, user_id: message.from.id,
          permissions: { can_send_messages: false, can_send_other_messages: false, can_add_web_page_previews: false },
          until_date: Math.floor(Date.now() / 1000) + 86_400,
        });
        actions.push("yuboruvchi 24 soatga cheklandi");
      } catch {
        actions.push("cheklash rad etildi");
      }
    }
    if (decision.disposition === "quarantine" || !decision.deleteMessage) {
      const warning = decision.disposition === "block"
        ? `Korgon Shield: ZARARLI — ${label}. Ochmang.`
        : `Korgon Shield: tekshiruv yakunlanmadi, karantinga olindi — ${label}. Ochmang.`;
      await this.api("sendMessage", { chat_id: message.chat.id, text: warning.slice(0, 1000), reply_parameters: { message_id: message.message_id, allow_sending_without_reply: true } }).catch(() => {});
    }
    const action = `${decision.disposition}: ${actions.join(", ")}`;
    this.store.appendLog(ownerId, { threat_type: label, action });
    if (chat.alertTo) {
      await this.api("sendMessage", {
        chat_id: chat.alertTo,
        text: `Korgon Shield ogohlantirish\nGuruh: ${chat.title || message.chat.id}\nTahdid: ${label}\nAmal: ${action}`.slice(0, 4000),
      }).catch(() => {});
    }
  }
}
