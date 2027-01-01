const EXECUTABLE_EXTENSIONS = new Set([
  "exe", "dll", "scr", "com", "pif", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
  "wsf", "wsh", "hta", "jar", "lnk", "reg", "cpl", "apk", "xapk", "apks", "elf", "sh", "bin",
  "dmg", "pkg", "app", "iso", "img",
]);

const FAMILY_EXTENSIONS = {
  image: ["jpg", "jpeg", "png", "gif", "webp", "bmp"],
  video: ["mp4", "m4v", "mov", "mkv", "webm", "avi", "3gp"],
  audio: ["mp3", "ogg", "oga", "opus", "wav", "flac", "m4a", "aac"],
  pdf: ["pdf"],
  archive: ["zip", "rar", "7z", "gz", "tgz", "tar"],
  office: ["docx", "xlsx", "pptx", "doc", "xls", "ppt", "docm", "xlsm", "pptm"],
  executable: [...EXECUTABLE_EXTENSIONS],
};

function startsWith(buffer, bytes, offset = 0) {
  if (buffer.length < offset + bytes.length) return false;
  return bytes.every((b, i) => buffer[offset + i] === b);
}

function ascii(buffer, start, end) {
  return buffer.subarray(start, Math.min(end, buffer.length)).toString("latin1");
}

/** Identifies a file from its bytes; the claimed name is only used to detect disguises. */
export function detectType(buffer) {
  if (startsWith(buffer, [0x4d, 0x5a])) return { family: "executable", kind: "pe" };
  if (startsWith(buffer, [0x7f, 0x45, 0x4c, 0x46])) return { family: "executable", kind: "elf" };
  if (
    startsWith(buffer, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(buffer, [0xfe, 0xed, 0xfa, 0xcf]) ||
    startsWith(buffer, [0xcf, 0xfa, 0xed, 0xfe]) || startsWith(buffer, [0xce, 0xfa, 0xed, 0xfe])
  ) return { family: "executable", kind: "macho" };
  if (startsWith(buffer, [0x64, 0x65, 0x78, 0x0a])) return { family: "executable", kind: "dex" };
  if (ascii(buffer, 0, 2) === "#!") return { family: "executable", kind: "script" };
  if (startsWith(buffer, [0x50, 0x4b, 0x03, 0x04]) || startsWith(buffer, [0x50, 0x4b, 0x05, 0x06]))
    return { family: "archive", kind: "zip" };
  if (ascii(buffer, 0, 7) === "Rar!\x1a\x07\x00" || ascii(buffer, 0, 8) === "Rar!\x1a\x07\x01\x00")
    return { family: "archive", kind: "rar" };
  if (startsWith(buffer, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { family: "archive", kind: "7z" };
  if (startsWith(buffer, [0x1f, 0x8b])) return { family: "archive", kind: "gzip" };
  if (ascii(buffer, 0, 5) === "%PDF-") return { family: "pdf", kind: "pdf" };
  if (startsWith(buffer, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
    return { family: "office", kind: "ole" };
  if (startsWith(buffer, [0x89, 0x50, 0x4e, 0x47])) return { family: "image", kind: "png" };
  if (startsWith(buffer, [0xff, 0xd8, 0xff])) return { family: "image", kind: "jpeg" };
  if (ascii(buffer, 0, 4) === "GIF8") return { family: "image", kind: "gif" };
  if (ascii(buffer, 0, 2) === "BM") return { family: "image", kind: "bmp" };
  if (ascii(buffer, 0, 4) === "RIFF" && ascii(buffer, 8, 12) === "WEBP") return { family: "image", kind: "webp" };
  if (ascii(buffer, 0, 4) === "RIFF" && ascii(buffer, 8, 12) === "AVI ") return { family: "video", kind: "avi" };
  if (ascii(buffer, 0, 4) === "RIFF" && ascii(buffer, 8, 12) === "WAVE") return { family: "audio", kind: "wav" };
  if (ascii(buffer, 4, 8) === "ftyp") {
    const brand = ascii(buffer, 8, 12);
    if (/^(M4A |M4B )/.test(brand)) return { family: "audio", kind: "m4a" };
    return { family: "video", kind: "mp4" };
  }
  if (startsWith(buffer, [0x1a, 0x45, 0xdf, 0xa3])) return { family: "video", kind: "matroska" };
  if (ascii(buffer, 0, 3) === "ID3" || startsWith(buffer, [0xff, 0xfb]) || startsWith(buffer, [0xff, 0xf3]))
    return { family: "audio", kind: "mp3" };
  if (ascii(buffer, 0, 4) === "OggS") return { family: "audio", kind: "ogg" };
  if (ascii(buffer, 0, 4) === "fLaC") return { family: "audio", kind: "flac" };
  return { family: "unknown", kind: "unknown" };
}

export function extensionsOf(name) {
  const parts = String(name || "").toLowerCase().split(".").slice(1);
  return parts.map((p) => p.replace(/[^a-z0-9]/g, "")).filter(Boolean);
}

/** Flags disguises such as "invoice.pdf.exe", RTL-override names and content/extension mismatches. */
export function nameFindings(name, detected) {
  const findings = [];
  const value = String(name || "");
  const exts = extensionsOf(value);
  const last = exts.at(-1);
  if (/[\u202a-\u202e\u2066-\u2069]/.test(value)) {
    findings.push({ severity: "malicious", detail: "Fayl nomida yo'nalishni yashiruvchi belgi (RTLO)" });
  }
  if (exts.length >= 2 && EXECUTABLE_EXTENSIONS.has(last) && !EXECUTABLE_EXTENSIONS.has(exts.at(-2))) {
    findings.push({ severity: "malicious", detail: `Ikki kengaytmali bajariluvchi fayl: .${exts.slice(-2).join(".")}` });
  }
  if (last && detected.family === "executable" && !EXECUTABLE_EXTENSIONS.has(last)) {
    findings.push({ severity: "malicious", detail: `.${last} sifatida yashirilgan bajariluvchi fayl` });
  }
  if (last && detected.family !== "unknown" && detected.family !== "executable") {
    const claimed = Object.entries(FAMILY_EXTENSIONS).find(([, list]) => list.includes(last))?.[0];
    const officeZip = detected.kind === "zip" && ["office", "executable"].includes(claimed);
    if (claimed && claimed !== detected.family && !officeZip) {
      findings.push({ severity: "suspicious", detail: `Kengaytma (.${last}) fayl mazmuniga mos emas` });
    }
  }
  return findings;
}

export function isExecutableName(name) {
  const last = extensionsOf(name).at(-1);
  return Boolean(last && EXECUTABLE_EXTENSIONS.has(last));
}
