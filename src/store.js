import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const MAX_LOGS_PER_OWNER = 500;

function emptyState() {
  return {
    version: 1,
    sessions: {},
    rules: {},
    logs: {},
    quarantine: {},
    offenders: {},
    botChats: {},
    linkCodes: {},
  };
}

/** Small JSON store with atomic writes; all state that survives restarts lives here. */
export class Store {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.file = path.join(dataDir, "state.json");
    this.state = emptyState();
    this.timer = null;
  }

  load() {
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(this.file)) return;
    const parsed = JSON.parse(fs.readFileSync(this.file, "utf8"));
    this.state = { ...emptyState(), ...parsed };
  }

  writable() {
    try {
      const probe = path.join(this.dataDir, `.probe-${process.pid}`);
      fs.writeFileSync(probe, "ok", { mode: 0o600 });
      fs.unlinkSync(probe);
      return true;
    } catch {
      return false;
    }
  }

  flushSync() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const temp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(this.state), { mode: 0o600 });
    fs.renameSync(temp, this.file);
  }

  save() {
    if (this.timer) return;
    this.timer = setTimeout(() => {
      try {
        this.flushSync();
      } catch (error) {
        console.error("[store] write failed", error.message);
      }
    }, 250);
    this.timer.unref?.();
  }

  appendLog(ownerId, entry) {
    if (!ownerId) return null;
    const item = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      threat_type: String(entry.threat_type).slice(0, 256),
      action: String(entry.action).slice(0, 256),
    };
    const list = (this.state.logs[ownerId] ||= []);
    list.unshift(item);
    if (list.length > MAX_LOGS_PER_OWNER) list.length = MAX_LOGS_PER_OWNER;
    this.save();
    return item;
  }

  logsFor(ownerId) {
    return this.state.logs[ownerId] || [];
  }

  /** Counts offenses by one sender in one scope within the sliding window. */
  recordOffense(scope, senderId, windowMs, now = Date.now()) {
    const key = `${scope}:${senderId}`;
    const recent = (this.state.offenders[key] || []).filter((t) => now - t < windowMs);
    recent.push(now);
    this.state.offenders[key] = recent.slice(-50);
    this.save();
    return recent.length;
  }
}
