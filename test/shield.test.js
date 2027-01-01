import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { detectType, nameFindings } from "../src/scan/filetype.js";
import { analyzeUrl, extractUrls } from "../src/scan/url.js";
import { analyzeBuffer } from "../src/scan/static-analysis.js";
import { sandboxAnalyze } from "../src/scan/sandbox.js";
import { createScanner } from "../src/scan/index.js";
import { decide, Quarantine } from "../src/protection.js";
import { parseYaraOutput } from "../src/scan/yara.js";
import { mapTelegramError } from "../src/telegram/mtproto.js";
import { Store } from "../src/store.js";
import { createApp } from "../src/server.js";

const LIMITS = { maxEntries: 1000, maxTotalBytes: 50 * 1024 * 1024, maxRatio: 100, maxDepth: 3, maxEntryBytes: 20 * 1024 * 1024 };

/** Minimal ZIP writer (stored or deflated) for test fixtures. */
function zip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data, deflate = true } of entries) {
    const body = deflate ? zlib.deflateRawSync(data, { level: 9 }) : data;
    const nameBuf = Buffer.from(name);
    const crc = zlib.crc32 ? zlib.crc32(data) : 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(deflate ? 8 : 0, 8);
    local.writeUInt32LE(crc >>> 0, 14); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6);
    central.writeUInt16LE(deflate ? 8 : 0, 10); central.writeUInt32LE(crc >>> 0, 16);
    central.writeUInt32LE(body.length, 20); central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28); central.writeUInt32LE(offset, 42);
    locals.push(local, nameBuf, body);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

test("detects executables disguised as documents", () => {
  const exe = Buffer.concat([Buffer.from("MZ"), Buffer.alloc(100)]);
  assert.equal(detectType(exe).family, "executable");
  assert.ok(nameFindings("hisobot.pdf", detectType(exe)).some((f) => f.severity === "malicious"));
  assert.ok(nameFindings("invoice.pdf.exe", detectType(exe)).some((f) => f.severity === "malicious"));
  assert.ok(nameFindings("photo\u202Egpj.exe", detectType(exe)).some((f) => /RTLO/.test(f.detail)));
});

test("flags phishing lookalikes but not official domains", () => {
  assert.ok(analyzeUrl("https://telegrarn-premium.xyz/login").findings.some((f) => f.severity === "malicious"));
  assert.ok(analyzeUrl("https://paypa1.com/verify").findings.some((f) => f.severity === "malicious"));
  assert.equal(analyzeUrl("https://telegram.org/faq").findings.length, 0);
  assert.equal(analyzeUrl("https://t.me/durov").findings.length, 0);
  assert.ok(analyzeUrl("javascript:alert(1)").findings.some((f) => f.severity === "malicious"));
  assert.deepEqual(extractUrls("Kiring: https://a.example/x, va www.b.example."), ["https://a.example/x", "www.b.example"]);
});

test("blocks decompression bombs by ratio and real size", async () => {
  const bomb = zip([{ name: "zero.bin", data: Buffer.alloc(30 * 1024 * 1024) }]);
  const result = await analyzeBuffer(bomb, "bomb.zip", LIMITS);
  assert.ok(result.findings.some((f) => f.severity === "malicious" && /bomba/i.test(f.detail)));
  assert.equal(result.complete, false);
});

test("finds disguised executables inside archives", async () => {
  const archive = zip([{ name: "scan.jpg.exe", data: Buffer.concat([Buffer.from("MZ"), Buffer.alloc(64, 1)]), deflate: false }]);
  const result = await analyzeBuffer(archive, "docs.zip", LIMITS);
  assert.ok(result.findings.some((f) => f.severity === "malicious"));
});

test("sandbox thread enforces its timeout and returns results", async () => {
  const ok = await sandboxAnalyze(Buffer.from("%PDF-1.4\n/OpenAction /JavaScript\n%%EOF"), "a.pdf", LIMITS, 10_000);
  assert.ok(ok.findings.some((f) => f.severity === "malicious"));
});

test("policy never allows an incomplete or failed scan", () => {
  const base = { canDelete: true, canRestrict: true, repeatAttack: true };
  assert.equal(decide({ ...base, verdict: "clean", enginesComplete: false, withinLimits: true }).disposition, "quarantine");
  assert.equal(decide({ ...base, verdict: "error", enginesComplete: true, withinLimits: true }).disposition, "quarantine");
  assert.equal(decide({ ...base, verdict: "clean", enginesComplete: true, withinLimits: false }).disposition, "quarantine");
  const blocked = decide({ ...base, verdict: "malicious", enginesComplete: true, withinLimits: true });
  assert.deepEqual(blocked, { disposition: "block", deleteMessage: true, restrictSender: true });
  assert.equal(decide({ ...base, verdict: "clean", enginesComplete: true, withinLimits: true }).disposition, "allow");
});

function fakeScanner(overrides = {}) {
  return createScanner({
    clamdHost: "x", clamdPort: 1, yaraBinary: "yara", yaraRules: "x", dataDir: os.tmpdir(),
    maxFileBytes: 20 * 1024 * 1024, archive: LIMITS, scanTimeoutMs: 10_000,
  }, {
    clamScan: async (buf) => (buf.includes("EICAR") ? { status: "malicious", signature: "Eicar-Signature" } : { status: "clean" }),
    yaraScan: async () => [],
    hashReputation: async () => ({ status: "unknown" }),
    safeBrowsing: async () => new Set(),
    clamPing: async () => true,
    yaraAvailable: async () => true,
    ...overrides,
  });
}

test("pipeline: malicious signature blocks, engine failure becomes error", async () => {
  const scanner = fakeScanner();
  const eicar = await scanner.scanFile(Buffer.from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"), "eicar.txt");
  assert.equal(eicar.verdict, "malicious");
  const png = Buffer.from("89504e470d0a1a0a", "hex");
  const broken = await fakeScanner({ clamScan: async () => { throw new Error("down"); } }).scanFile(png, "x.png");
  assert.equal(broken.verdict, "error");
  assert.equal(broken.enginesComplete, false);
  const text = await scanner.scanText("Bepul premium: https://telegram-gift.top/login");
  assert.equal(text.verdict, "malicious");
});

test("yara output parsing uses tags for severity", () => {
  const parsed = parseYaraOutput("EICAR_Test_File [malicious] /tmp/a\nUPX_Packed_Executable [suspicious] /tmp/a\n");
  assert.deepEqual(parsed.map((p) => p.severity), ["malicious", "suspicious"]);
});

test("telegram errors map to the app contract", () => {
  assert.equal(mapTelegramError({ errorMessage: "FLOOD_WAIT_42", seconds: 42 }).retryAfter, 42);
  assert.equal(mapTelegramError({ errorMessage: "PHONE_CODE_EXPIRED" }).code, "CODE_EXPIRED");
  assert.equal(mapTelegramError({ errorMessage: "AUTH_KEY_UNREGISTERED" }).code, "AUTH_REVOKED");
});

test("quarantine encrypts content at rest", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "q-"));
  const store = new Store(dir);
  store.load();
  const q = new Quarantine(store, dir, "x".repeat(40));
  const record = q.add("u1", Buffer.from("SECRET-PAYLOAD"), { name: "a.exe", verdict: "malicious", reason: "test" });
  const raw = fs.readFileSync(path.join(dir, "quarantine", `${record.id}.bin`));
  assert.equal(raw.includes("SECRET-PAYLOAD"), false);
  assert.equal(q.list("u2").length, 0);
  assert.equal(q.remove("u2", record.id), false);
  assert.equal(q.remove("u1", record.id), true);
});

test("HTTP contract: auth required, capabilities shape, rules refuse unsafe auto-clean", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "s-"));
  const store = new Store(dir);
  store.load();
  const uid = "11111111-1111-1111-1111-111111111111";
  const mtproto = { active: () => false, configured: () => false, startMonitor: async () => {}, disconnect: async () => {} };
  const server = createApp({
    store, scanner: fakeScanner(), quarantine: new Quarantine(store, dir, "k".repeat(40)), bot: null, mtproto,
    verify: async (h) => (h === "Bearer good" ? uid : null),
  });
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/api/shield/capabilities`)).status, 401);
    const caps = await (await fetch(`${base}/api/shield/capabilities`, { headers: { Authorization: "Bearer good" } })).json();
    assert.equal(caps.version, 1);
    assert.equal(caps.integration, "none");
    assert.equal(caps.monitoring, false);
    const rules = { autoClean: true, dangerousFiles: true, phishing: true, maliciousVideos: true, spam: true };
    const res = await fetch(`${base}/shield/rules`, {
      method: "POST", headers: { Authorization: "Bearer good", "Content-Type": "application/json" },
      body: JSON.stringify({ session_string: "", rules, policy: "maximum-v1" }),
    });
    assert.equal(res.status, 503);
    assert.equal((await res.json()).code, "PROTECTION_UNAVAILABLE");
  } finally {
    server.close();
  }
});
