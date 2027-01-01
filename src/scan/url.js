import fs from "node:fs";
import { domainToASCII } from "node:url";

const URL_PATTERN = /\b((?:https?:\/\/|www\.)[^\s<>"'`]{2,2048}|(?:[a-z0-9-]{1,63}\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})\/[^\s<>"'`]{0,2048})/gi;

const BRANDS = [
  "telegram", "google", "gmail", "apple", "icloud", "microsoft", "facebook", "instagram",
  "whatsapp", "paypal", "binance", "payme", "click", "uzum", "kapitalbank", "humo", "uzcard",
  "steam", "tiktok", "youtube", "netflix", "amazon", "olx", "korgon",
];
const OFFICIAL = new Set([
  "telegram.org", "t.me", "telegram.me", "google.com", "gmail.com", "apple.com", "icloud.com",
  "microsoft.com", "facebook.com", "instagram.com", "whatsapp.com", "paypal.com", "binance.com",
  "payme.uz", "click.uz", "uzum.uz", "kapitalbank.uz", "humocard.uz", "uzcard.uz",
  "steampowered.com", "steamcommunity.com", "tiktok.com", "youtube.com", "youtu.be",
  "netflix.com", "amazon.com", "olx.uz",
]);
const RISKY_TLDS = new Set([
  "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work",
  "rest", "monster", "cam", "icu", "buzz", "cfd", "sbs", "lol",
]);
const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "is.gd", "cutt.ly", "t.co", "ow.ly", "rb.gy", "shorturl.at",
  "tiny.cc", "clck.ru",
]);
const LURE_WORDS = /(login|signin|verify|verification|account|wallet|bonus|prize|gift|free|premium|airdrop|confirm|secure|update|password|unlock|yutuq|sovg|bepul|tasdiql)/i;

function levenshtein(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = temp;
    }
  }
  return row[b.length];
}

/** Collapses visually confusable ASCII sequences (rn→m, vv→w, 0→o, 1→l, 3→e, 5→s). */
function skeleton(value) {
  return value.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/1/g, "l")
    .replace(/3/g, "e").replace(/5/g, "s").replace(/\$/g, "s");
}

function registrable(host) {
  const parts = host.split(".");
  const twoLevel = /^(co|com|org|net|gov|edu)$/.test(parts.at(-2) || "") && parts.length > 2;
  return parts.slice(twoLevel ? -3 : -2).join(".");
}

export function loadDomainBlocklist(file) {
  const set = new Set();
  if (!file || !fs.existsSync(file)) return set;
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const value = line.trim().toLowerCase();
    if (value && !value.startsWith("#")) set.add(value);
  }
  return set;
}

export function extractUrls(text, limit = 50) {
  const found = new Set();
  for (const match of String(text || "").matchAll(URL_PATTERN)) {
    found.add(match[0].replace(/[),.;!?]+$/, ""));
    if (found.size >= limit) break;
  }
  return [...found];
}

/** Local phishing heuristics; returns findings with severity "malicious" or "suspicious". */
export function analyzeUrl(raw, domainBlocklist = new Set()) {
  const findings = [];
  let parsed;
  try {
    parsed = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `http://${raw}`);
  } catch {
    return { url: raw, host: "", findings: [{ severity: "suspicious", detail: "Buzilgan havola" }] };
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    findings.push({ severity: "malicious", detail: `Xavfli sxema: ${parsed.protocol}` });
  }
  const host = domainToASCII(parsed.hostname.toLowerCase()).replace(/\.$/, "");
  const base = registrable(host);
  const label = base.split(".")[0];

  if (domainBlocklist.has(host) || domainBlocklist.has(base)) {
    findings.push({ severity: "malicious", detail: `Zararli domenlar ro'yxatida: ${base}` });
  }
  if (parsed.username || parsed.password || raw.includes("@")) {
    findings.push({ severity: "suspicious", detail: "Havolada @ bilan yashirilgan manzil" });
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
    findings.push({ severity: "suspicious", detail: "Domen o'rniga IP manzil" });
  }
  if (host.split(".").some((part) => part.startsWith("xn--"))) {
    const brandLike = BRANDS.some((brand) => levenshtein(parsed.hostname.split(".")[0], brand) <= 2);
    findings.push({
      severity: brandLike ? "malicious" : "suspicious",
      detail: "Punycode (o'xshash harfli) domen",
    });
  }
  if (!OFFICIAL.has(base)) {
    const candidates = [label, ...label.split(/[-_]/)].filter((t) => t.length >= 4);
    const skeletons = candidates.map(skeleton);
    for (const brand of BRANDS) {
      const near = candidates.some((token, i) => {
        const distance = Math.min(levenshtein(token, brand), levenshtein(skeletons[i], brand));
        return distance <= (brand.length >= 6 ? 2 : 1) && (token !== brand || label !== brand);
      });
      // Short brands (click, humo, uzum) appear inside ordinary words, so only exact tokens count for them.
      const embedded = (brand.length >= 6 ? skeletons.some((s) => s.includes(brand)) : skeletons.includes(brand))
        || host.split(".").slice(0, -2).includes(brand);
      if (near || embedded) {
        findings.push({ severity: "malicious", detail: `Rasmiy ${brand} saytiga taqlid: ${base}` });
        break;
      }
    }
  }
  const tld = host.split(".").at(-1);
  if (RISKY_TLDS.has(tld)) findings.push({ severity: "suspicious", detail: `Xavfli domen zonasi: .${tld}` });
  if (SHORTENERS.has(host)) findings.push({ severity: "suspicious", detail: "Qisqartirilgan havola manzili yashirin" });
  if (host.split(".").length > 5) findings.push({ severity: "suspicious", detail: "Juda ko'p subdomen" });
  if (parsed.protocol === "http:" && LURE_WORDS.test(parsed.pathname + parsed.search)) {
    findings.push({ severity: "suspicious", detail: "Shifrlanmagan sahifada login/sovg'a so'rovi" });
  }
  if (/\.(exe|scr|apk|bat|cmd|msi|js|vbs|jar|hta)(\?|$)/i.test(parsed.pathname)) {
    findings.push({ severity: "suspicious", detail: "Havola bajariluvchi faylni yuklaydi" });
  }
  return { url: parsed.href.slice(0, 500), host, findings };
}

/** Google Safe Browsing v4 lookup; returns the set of matched URLs. Throws if the service fails. */
export async function safeBrowsingMatches(urls, key, fetchImpl = fetch) {
  if (!key || !urls.length) return new Set();
  const response = await fetchImpl(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        client: { clientId: "korgon-tg-shield", clientVersion: "2.0.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: urls.map((url) => ({ url })),
        },
      }),
    },
  );
  if (!response.ok) throw new Error(`Safe Browsing HTTP ${response.status}`);
  const body = await response.json();
  return new Set((body.matches || []).map((m) => m.threat?.url).filter(Boolean));
}
