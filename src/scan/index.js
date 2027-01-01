import path from "node:path";
import { clamPing, clamScan } from "./clamav.js";
import { yaraAvailable, yaraScan } from "./yara.js";
import { sha256, hashReputation, loadHashBlocklist } from "./hashes.js";
import { analyzeUrl, extractUrls, safeBrowsingMatches, loadDomainBlocklist } from "./url.js";
import { sandboxAnalyze } from "./sandbox.js";

const RANK = { clean: 0, unknown: 1, suspicious: 2, malicious: 3 };

function worst(findings) {
  return findings.reduce((acc, f) => (RANK[f.severity] > RANK[acc] ? f.severity : acc), "clean");
}

export function createScanner(config, overrides = {}) {
  const clam = { host: config.clamdHost, port: config.clamdPort, socket: config.clamdSocket };
  const yara = { binary: config.yaraBinary, rules: config.yaraRules };
  const tmpDir = path.join(config.dataDir, "tmp");
  const blocklist = loadHashBlocklist(config.hashBlocklist);
  const domains = loadDomainBlocklist(process.env.DOMAIN_BLOCKLIST || "");
  const limits = { ...config.archive, maxEntryBytes: config.maxFileBytes };
  const engines = {
    clamScan: (buf) => clamScan(clam, buf, config.scanTimeoutMs),
    clamPing: () => clamPing(clam),
    yaraScan: (buf) => yaraScan(yara, buf, tmpDir, config.scanTimeoutMs),
    yaraAvailable: () => yaraAvailable(yara),
    hashReputation: (hash) => hashReputation(hash, { blocklist, malwareBazaarKey: config.malwareBazaarKey }),
    sandbox: (buf, name) => sandboxAnalyze(buf, name, limits, config.scanTimeoutMs),
    safeBrowsing: (urls) => safeBrowsingMatches(urls, config.safeBrowsingKey),
    ...overrides,
  };

  async function scanUrls(urls) {
    const unique = [...new Set(urls)].slice(0, 50);
    const findings = [];
    let complete = true;
    const analyses = unique.map((u) => analyzeUrl(u, domains));
    for (const a of analyses) findings.push(...a.findings.map((f) => ({ engine: "url", ...f, detail: `${a.host}: ${f.detail}` })));
    try {
      const matches = await engines.safeBrowsing(analyses.map((a) => a.url));
      for (const url of matches) findings.push({ engine: "safe-browsing", severity: "malicious", detail: `Google Safe Browsing: ${url.slice(0, 120)}` });
    } catch {
      complete = false;
      findings.push({ engine: "safe-browsing", severity: "unknown", detail: "Havola reputatsiya xizmati javob bermadi" });
    }
    return { findings, complete, urls: unique };
  }

  /** Text/caption scan: links only. */
  async function scanText(text) {
    const urls = extractUrls(text);
    if (!urls.length) return { verdict: "clean", enginesComplete: true, withinLimits: true, findings: [], urls };
    const result = await scanUrls(urls);
    const verdict = worst(result.findings);
    return { verdict: verdict === "unknown" ? "suspicious" : verdict, enginesComplete: result.complete, withinLimits: true, findings: result.findings, urls };
  }

  /**
   * Full file scan. Every engine must finish; an engine failure makes the verdict "error",
   * which the policy turns into quarantine (never "clean").
   */
  async function scanFile(buffer, name = "file") {
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
      return { verdict: "error", enginesComplete: false, withinLimits: false, findings: [{ engine: "limits", severity: "suspicious", detail: "Bo'sh yoki o'qib bo'lmaydigan fayl" }] };
    }
    if (buffer.length > config.maxFileBytes) {
      return { verdict: "unknown", enginesComplete: false, withinLimits: false, findings: [{ engine: "limits", severity: "suspicious", detail: `Fayl hajmi limitdan katta (${buffer.length} bayt)` }] };
    }
    const hash = sha256(buffer);
    const findings = [];
    const errors = [];
    const guard = (engine, promise) => promise.catch((error) => {
      errors.push(engine);
      findings.push({ engine, severity: "unknown", detail: `${engine} ishlamadi: ${String(error.message).slice(0, 120)}` });
      return null;
    });

    const [rep, clamResult, yaraMatches, staticResult] = await Promise.all([
      guard("sha256", engines.hashReputation(hash)),
      guard("clamav", engines.clamScan(buffer)),
      guard("yara", engines.yaraScan(buffer)),
      guard("sandbox", engines.sandbox(buffer, name)),
    ]);

    if (rep?.status === "malicious") findings.push({ engine: "sha256", severity: "malicious", detail: `Ma'lum zararli xesh (${rep.source}${rep.signature ? `: ${rep.signature}` : ""})` });
    if (clamResult && clamResult.status !== "clean") findings.push({ engine: "clamav", severity: clamResult.status, detail: `ClamAV: ${clamResult.signature}` });
    for (const m of yaraMatches || []) findings.push({ engine: "yara", severity: m.severity, detail: `YARA: ${m.rule}` });
    let complete = errors.length === 0;
    let urls = [];
    if (staticResult) {
      findings.push(...staticResult.findings.map((f) => ({ engine: "sandbox", ...f })));
      if (!staticResult.complete) complete = false;
      if (staticResult.urls.length) {
        const urlResult = await scanUrls(staticResult.urls);
        findings.push(...urlResult.findings.map((f) => ({ ...f, detail: `QR/ichki havola — ${f.detail}` })));
        if (!urlResult.complete) complete = false;
        urls = urlResult.urls;
      }
    }

    let verdict = worst(findings);
    if (verdict !== "malicious" && errors.length) verdict = "error";
    else if (verdict === "unknown") verdict = "suspicious";
    return {
      verdict, enginesComplete: complete, withinLimits: true, sha256: hash,
      fileType: staticResult?.detected ?? null, findings: findings.slice(0, 50), urls,
    };
  }

  let cache = { at: 0, value: null };
  async function engineStatus() {
    if (cache.value && Date.now() - cache.at < 30_000) return cache.value;
    const [antivirus, yaraOk, sandboxOk] = await Promise.all([
      engines.clamPing(),
      engines.yaraAvailable(),
      engines.sandbox(Buffer.from("%PDF-1.4\n%%EOF"), "probe.pdf").then(() => true, () => false),
    ]);
    cache = { at: Date.now(), value: { antivirus, yara: yaraOk, sandbox: sandboxOk } };
    return cache.value;
  }

  return { scanFile, scanText, engineStatus };
}
