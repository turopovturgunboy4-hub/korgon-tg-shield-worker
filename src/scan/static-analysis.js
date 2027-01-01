import yauzl from "yauzl";
import { PNG } from "pngjs";
import jpeg from "jpeg-js";
import jsQR from "jsqr";
import { detectType, nameFindings, isExecutableName } from "./filetype.js";

const MAX_QR_PIXELS = 16_000_000;

function openZip(buffer) {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(buffer, { lazyEntries: true, validateEntrySizes: true, strictFileNames: false },
      (error, zip) => (error ? reject(error) : resolve(zip)));
  });
}

/** Reads one entry, counting real decompressed bytes so lying headers cannot bypass the cap. */
function readEntry(zip, entry, cap) {
  return new Promise((resolve, reject) => {
    zip.openReadStream(entry, (error, stream) => {
      if (error) return reject(error);
      const chunks = [];
      let size = 0;
      stream.on("data", (chunk) => {
        size += chunk.length;
        if (size > cap) {
          stream.destroy();
          reject(new Error("ENTRY_LIMIT"));
        } else chunks.push(chunk);
      });
      stream.on("error", reject);
      stream.on("end", () => resolve(Buffer.concat(chunks)));
    });
  });
}

/**
 * Inspects a ZIP (also APK/DOCX/XLSX) without writing to disk. Enforces entry count, total
 * decompressed size, compression ratio and nesting depth; returns findings plus nested payloads.
 */
export async function inspectZip(buffer, limits, depth, budget) {
  const findings = [];
  const nested = [];
  const names = [];
  let complete = true;
  const zip = await openZip(buffer);
  let count = 0;

  await new Promise((resolve, reject) => {
    zip.on("error", reject);
    zip.on("end", resolve);
    zip.on("entry", async (entry) => {
      try {
        count += 1;
        if (count > limits.maxEntries) {
          findings.push({ severity: "suspicious", detail: `Arxivda juda ko'p fayl (>${limits.maxEntries})` });
          complete = false;
          zip.close();
          return resolve();
        }
        const name = entry.fileName;
        names.push(name);
        if (name.includes("..") || name.startsWith("/")) {
          findings.push({ severity: "malicious", detail: `Arxivda yo'l o'tish hujumi: ${name.slice(0, 80)}` });
        }
        if ((entry.generalPurposeBitFlag & 0x1) !== 0) {
          findings.push({ severity: "suspicious", detail: "Parol bilan shifrlangan arxiv — ichini tekshirib bo'lmaydi" });
          complete = false;
          return zip.readEntry();
        }
        if (/\/$/.test(name)) return zip.readEntry();
        const ratio = entry.compressedSize > 0 ? entry.uncompressedSize / entry.compressedSize : 0;
        if (ratio > limits.maxRatio) {
          findings.push({ severity: "malicious", detail: `Arxiv-bomba: siqish nisbati ${Math.round(ratio)}:1` });
          complete = false;
          return zip.readEntry();
        }
        if (budget.remaining - entry.uncompressedSize < 0) {
          findings.push({ severity: "malicious", detail: "Arxiv-bomba: ochilgan hajm limitdan oshdi" });
          complete = false;
          zip.close();
          return resolve();
        }
        const data = await readEntry(zip, entry, Math.min(budget.remaining, limits.maxEntryBytes));
        budget.remaining -= data.length;
        if (isExecutableName(name) && !/\.(dex|so)$/i.test(name)) {
          findings.push({ severity: "suspicious", detail: `Arxiv ichida bajariluvchi fayl: ${name.slice(0, 80)}` });
        }
        nested.push({ name, data });
        zip.readEntry();
      } catch (error) {
        if (error.message === "ENTRY_LIMIT") {
          findings.push({ severity: "malicious", detail: "Arxiv-bomba: fayl e'lon qilinganidan katta ochildi" });
        }
        complete = false;
        zip.close();
        resolve();
      }
    });
    zip.readEntry();
  });

  const apk = names.includes("AndroidManifest.xml") && names.some((n) => /^classes\d*\.dex$/.test(n));
  const office = names.includes("[Content_Types].xml");
  if (office && names.some((n) => /vbaProject\.bin$/i.test(n))) {
    findings.push({ severity: "suspicious", detail: "Hujjatda makros (VBA) bor" });
  }
  if (office && names.some((n) => /(oleObject|activeX)/i.test(n))) {
    findings.push({ severity: "suspicious", detail: "Hujjatda joylashtirilgan OLE/ActiveX obyekt" });
  }
  const results = await Promise.all(
    nested.map((item) => analyzeBuffer(item.data, item.name, limits, depth + 1, budget)),
  );
  for (const [i, result] of results.entries()) {
    findings.push(...result.findings.map((f) => ({ ...f, detail: `${nested[i].name.slice(0, 60)}: ${f.detail}` })));
    result.urls.forEach((u) => budget.urls.add(u));
    if (!result.complete) complete = false;
  }
  return { findings, complete, apk, office };
}

function pdfFindings(buffer) {
  const text = buffer.toString("latin1");
  const findings = [];
  const has = (re) => re.test(text);
  const js = has(/\/(JavaScript|JS)\b/);
  const auto = has(/\/(OpenAction|AA)\b/);
  if (has(/\/Launch\b/)) findings.push({ severity: "malicious", detail: "PDF tashqi dasturni ishga tushiradi (/Launch)" });
  if (js && auto) findings.push({ severity: "malicious", detail: "PDF ochilganda avtomatik JavaScript bajaradi" });
  else if (js) findings.push({ severity: "suspicious", detail: "PDF ichida JavaScript" });
  if (has(/\/EmbeddedFile\b/)) findings.push({ severity: "suspicious", detail: "PDF ichiga fayl joylashtirilgan" });
  if (has(/\/(SubmitForm|ImportData)\b/)) findings.push({ severity: "suspicious", detail: "PDF ma'lumot yuboradigan forma" });
  return findings;
}

function decodeImage(buffer, kind) {
  if (kind === "png") {
    const png = PNG.sync.read(buffer, { checkCRC: true });
    if (png.width * png.height > MAX_QR_PIXELS) throw new Error("IMAGE_LIMIT");
    return { data: new Uint8ClampedArray(png.data), width: png.width, height: png.height };
  }
  const image = jpeg.decode(buffer, { useTArray: true, maxResolutionInMP: 16, maxMemoryUsageInMB: 256 });
  return { data: new Uint8ClampedArray(image.data), width: image.width, height: image.height };
}

export function decodeQr(buffer, kind) {
  const image = decodeImage(buffer, kind);
  const code = jsQR(image.data, image.width, image.height, { inversionAttempts: "attemptBoth" });
  return code?.data ? String(code.data).slice(0, 4096) : null;
}

function polyglotFindings(buffer, family) {
  if (!["image", "video", "audio", "pdf"].includes(family)) return [];
  const tail = buffer.subarray(Math.min(64, buffer.length));
  const findings = [];
  const pe = tail.indexOf("This program cannot be run in DOS mode", 0, "latin1");
  if (pe !== -1) findings.push({ severity: "malicious", detail: "Media fayl ichiga Windows dasturi yashirilgan" });
  if (family !== "pdf" && /<script[\s>]|powershell\s+-|cmd\.exe\s+\/c/i.test(tail.toString("latin1"))) {
    findings.push({ severity: "suspicious", detail: "Media fayl ichida skript bo'lagi" });
  }
  return findings;
}

/** Pure static analysis; runs inside the isolated sandbox thread and never executes content. */
export async function analyzeBuffer(buffer, name, limits, depth = 0, budget = null) {
  budget ||= { remaining: limits.maxTotalBytes, urls: new Set() };
  const detected = detectType(buffer);
  const findings = [...nameFindings(name, detected)];
  let complete = true;
  let subtype = detected.kind;

  if (depth > limits.maxDepth) {
    return {
      detected, findings: [{ severity: "suspicious", detail: "Arxiv juda chuqur joylashtirilgan" }],
      complete: false, urls: [],
    };
  }

  if (detected.kind === "zip") {
    const result = await inspectZip(buffer, limits, depth, budget);
    findings.push(...result.findings);
    complete &&= result.complete;
    if (result.apk) subtype = "apk";
    else if (result.office) subtype = "office";
  } else if (detected.family === "archive") {
    // RAR/7z/gzip are scanned by ClamAV but cannot be unpacked safely here: treat as not fully checked.
    findings.push({ severity: "suspicious", detail: `${detected.kind.toUpperCase()} arxiv ichini to'liq tekshirib bo'lmadi` });
    complete = false;
  } else if (detected.family === "pdf") {
    findings.push(...pdfFindings(buffer));
  } else if (detected.kind === "ole" && /VBA|Macros|_VBA_PROJECT/.test(buffer.toString("latin1"))) {
    findings.push({ severity: "suspicious", detail: "Eski Office hujjatida makros bor" });
  }

  if (detected.kind === "png" || detected.kind === "jpeg") {
    try {
      const qr = decodeQr(buffer, detected.kind);
      if (qr) budget.urls.add(qr);
    } catch {
      findings.push({ severity: "suspicious", detail: "Rasmni QR uchun xavfsiz ochib bo'lmadi" });
      complete = false;
    }
  }

  if (subtype === "apk" || detected.family === "executable") {
    findings.push({ severity: "suspicious", detail: "Noma'lum manbadan kelgan dastur (APK/EXE)" });
  }
  findings.push(...polyglotFindings(buffer, detected.family));
  return { detected: { ...detected, kind: subtype }, findings, complete, urls: [...budget.urls] };
}
