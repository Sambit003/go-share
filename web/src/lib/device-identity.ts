"use client";

export const CLIENT_DEVICE_ID_KEY = "goshare_device_id";
export const DEVICE_MODEL_STORAGE_KEY = "goshare.device_model";
export const CUSTOM_DEVICE_NAME_STORAGE_KEY = "goshare.custom_device_name";
export const MAX_DEVICE_LABEL_LENGTH = 64;

let memoryClientDeviceId = "";
let memoryCachedModel = "";
let memoryCustomName: string | null = null;
let sessionUACHAttempted = false;
let inFlightUACH: Promise<string> | null = null;

interface NavigatorUAData {
  model?: string;
  platform?: string;
  mobile?: boolean;
  getHighEntropyValues?: (
    hints: string[]
  ) => Promise<{ model?: string; platform?: string; platformVersion?: string }>;
}

interface NavigatorWithUAData extends Navigator {
  userAgentData?: NavigatorUAData;
}

export interface ClientDeviceIdentity {
  deviceId: string;
  deviceName: string;
  deviceModel: string;
  platform: string;
}

const PLACEHOLDER_MODELS = new Set([
  "",
  "k",
  "android",
  "linux",
  "mobile",
  "phone",
  "tablet",
  "device",
  "browser",
  "web",
  "generic",
  "unknown",
  "null",
  "undefined",
]);

/**
 * Exact OEM hardware model code -> friendly marketing name mappings.
 * Checked before prefix tables so suffixes like "A142P" beat "A142".
 */
const EXACT_MODEL_MAP: Record<string, string> = {
  // Nothing / CMF
  A063: "Nothing Phone (1)",
  A065: "Nothing Phone (2)",
  A142: "Nothing Phone (2a)",
  A142P: "Nothing Phone (2a) Plus",
  A059: "Nothing Phone (3a)",
  A059P: "Nothing Phone (3a) Pro",
  A015: "CMF Phone 1",

  // Realme
  RMX3851: "Realme GT 6",
  RMX3853: "Realme GT 6T",
  RMX3800: "Realme GT 5 Pro",
  RMX3820: "Realme GT 5",
  RMX3823: "Realme GT 5",
  RMX3888: "Realme GT Neo 6",
  RMX3706: "Realme GT Neo 5",
  RMX3708: "Realme GT Neo 5",
  RMX5010: "Realme GT 7 Pro",
  RMX5011: "Realme GT 7 Pro",
  RMX3921: "Realme 13 Pro+",
  RMX3990: "Realme 13 Pro",
  RMX3840: "Realme 12 Pro+",
  RMX3842: "Realme 12 Pro",
  RMX3867: "Realme 12+",
  RMX3868: "Realme 12+",
  RMX3997: "Realme 12x",
  RMX3998: "Realme 12x",
  RMX3741: "Realme 11 Pro+",
  RMX3771: "Realme 11 Pro",
  RMX3660: "Realme 10 Pro+",
  RMX3661: "Realme 10 Pro+",
  RMX3760: "Realme C53",
  RMX3761: "Realme C53",
  RMX3710: "Realme C55",
  RMX3830: "Realme C67",
  RMX3930: "Realme C61",
  RMX3933: "Realme C61",
  RMX3943: "Realme P1",
  RMX3941: "Realme P1 Pro",
  RMX3993: "Realme Narzo 70",
  RMX3869: "Realme Narzo 70 Pro",

  // OnePlus
  CPH2653: "OnePlus 13",
  CPH2655: "OnePlus 13",
  PJZ110: "OnePlus 13",
  CPH2645: "OnePlus 13R",
  CPH2647: "OnePlus 13R",
  CPH2573: "OnePlus 12",
  CPH2581: "OnePlus 12",
  CPH2583: "OnePlus 12",
  PJD110: "OnePlus 12",
  CPH2585: "OnePlus 12R",
  CPH2609: "OnePlus 12R",
  CPH2611: "OnePlus 12R",
  CPH2447: "OnePlus 11",
  CPH2449: "OnePlus 11",
  CPH2451: "OnePlus 11",
  PHB110: "OnePlus 11",
  CPH2487: "OnePlus 11R",
  NE2210: "OnePlus 10 Pro",
  NE2211: "OnePlus 10 Pro",
  NE2213: "OnePlus 10 Pro",
  NE2215: "OnePlus 10 Pro",
  NE2217: "OnePlus 10 Pro",
  CPH2413: "OnePlus 10T",
  CPH2415: "OnePlus 10T",
  CPH2417: "OnePlus 10T",
  CPH2551: "OnePlus Open",
  CPH2621: "OnePlus Nord 4",
  CPH2663: "OnePlus Nord 4",
  CPH2491: "OnePlus Nord 3",
  CPH2493: "OnePlus Nord 3",
  CPH2613: "OnePlus Nord CE 4",
  CPH2619: "OnePlus Nord CE 4",
  CPH2465: "OnePlus Nord CE 3",
  CPH2467: "OnePlus Nord CE 3",
  LE2120: "OnePlus 9 Pro",
  LE2121: "OnePlus 9 Pro",
  LE2123: "OnePlus 9 Pro",
  LE2125: "OnePlus 9 Pro",
  LE2110: "OnePlus 9",
  LE2111: "OnePlus 9",
  LE2113: "OnePlus 9",
  LE2115: "OnePlus 9",

  // Xiaomi / Redmi / POCO
  "24129PN74G": "Xiaomi 15",
  "24129PN74I": "Xiaomi 15",
  "23127PN0CG": "Xiaomi 14",
  "23127PN0CI": "Xiaomi 14",
  "24030PN60G": "Xiaomi 14 Ultra",
  "2211133G": "Xiaomi 13",
  "2210132G": "Xiaomi 13 Pro",
  "2304FPN6DG": "Xiaomi 13 Ultra",
  "2311DRK48G": "POCO X6 Pro",
  "2311DRK48I": "POCO X6 Pro",
  "23122PCD1G": "POCO X6",
  "23122PCD1I": "POCO X6",
  "24069PC21G": "POCO F6",
  "24069PC21I": "POCO F6",
  "23113RKC6G": "POCO F6 Pro",
  "23049PCD8G": "POCO F5",
  "23049PCD8I": "POCO F5",
  "24090RA29G": "Redmi Note 14 Pro+",
  "24115RA8EG": "Redmi Note 14 Pro",
  "23090RA98G": "Redmi Note 13 Pro+",
  "23090RA98I": "Redmi Note 13 Pro+",
  "2312DRA50G": "Redmi Note 13 Pro",
  "2312DRA50I": "Redmi Note 13 Pro",
  "23129RAA4G": "Redmi Note 13",
  "23124RA7EO": "Redmi Note 13",
  "22101316G": "Redmi Note 12 Pro",
};

/**
 * Samsung Galaxy model prefixes (regional suffix like B/U/U1/W/N/E omitted).
 */
const SAMSUNG_PREFIX_MAP: Array<[string, string]> = [
  // S25 series
  ["SM-S938", "Galaxy S25 Ultra"],
  ["SM-S937", "Galaxy S25 Edge"],
  ["SM-S936", "Galaxy S25+"],
  ["SM-S931", "Galaxy S25"],
  // S24 series
  ["SM-S928", "Galaxy S24 Ultra"],
  ["SM-S926", "Galaxy S24+"],
  ["SM-S921", "Galaxy S24"],
  ["SM-S721", "Galaxy S24 FE"],
  // S23 series
  ["SM-S918", "Galaxy S23 Ultra"],
  ["SM-S916", "Galaxy S23+"],
  ["SM-S911", "Galaxy S23"],
  ["SM-S711", "Galaxy S23 FE"],
  // S22 series
  ["SM-S908", "Galaxy S22 Ultra"],
  ["SM-S906", "Galaxy S22+"],
  ["SM-S901", "Galaxy S22"],
  // Z Fold series
  ["SM-F966", "Galaxy Z Fold 7"],
  ["SM-F956", "Galaxy Z Fold 6"],
  ["SM-F946", "Galaxy Z Fold 5"],
  ["SM-F936", "Galaxy Z Fold 4"],
  ["SM-F926", "Galaxy Z Fold 3"],
  // Z Flip series
  ["SM-F766", "Galaxy Z Flip 7"],
  ["SM-F741", "Galaxy Z Flip 6"],
  ["SM-F731", "Galaxy Z Flip 5"],
  ["SM-F721", "Galaxy Z Flip 4"],
  ["SM-F711", "Galaxy Z Flip 3"],
  // A series
  ["SM-A566", "Galaxy A56"],
  ["SM-A556", "Galaxy A55"],
  ["SM-A546", "Galaxy A54"],
  ["SM-A536", "Galaxy A53"],
  ["SM-A366", "Galaxy A36"],
  ["SM-A356", "Galaxy A35"],
  ["SM-A346", "Galaxy A34"],
  ["SM-A256", "Galaxy A25"],
  ["SM-A166", "Galaxy A16"],
  ["SM-A165", "Galaxy A16"],
  ["SM-A156", "Galaxy A15"],
  ["SM-A155", "Galaxy A15"],
];

function generateUUID(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Strips control characters, collapses whitespace, trims, and caps to maxLen Unicode runes.
 */
export function sanitizeDeviceLabel(raw: string, maxLen = MAX_DEVICE_LABEL_LENGTH): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "";
  const chars = Array.from(cleaned);
  return (chars.length > maxLen ? chars.slice(0, maxLen).join("") : cleaned).trim();
}

/**
 * Returns true if the candidate model string is empty or a reduced/generic placeholder like "K".
 */
export function isPlaceholderDeviceModel(raw: string): boolean {
  const cleaned = sanitizeDeviceLabel(raw);
  if (!cleaned) return true;
  if (cleaned.length === 1) return true;
  const lower = cleaned.toLowerCase();
  if (PLACEHOLDER_MODELS.has(lower)) return true;
  if (/^android(\s+[\d.]+)?$/i.test(cleaned)) return true;
  if (/^linux(\s+[\w.]+)?$/i.test(cleaned)) return true;
  return false;
}

/**
 * Maps known OEM hardware codes (e.g. SM-S928B, RMX3851, CPH2581) to friendly labels
 * while keeping the hardware code in parentheses and leaving already-friendly names
 * (e.g. "Pixel 9 Pro") or unmapped codes (e.g. "RMX9999") untouched.
 */
export function formatFriendlyDeviceModel(rawModel: string): string {
  const cleaned = sanitizeDeviceLabel(rawModel);
  if (isPlaceholderDeviceModel(cleaned)) return "";

  const upper = cleaned.toUpperCase();
  const exact = EXACT_MODEL_MAP[upper];
  if (exact) {
    return `${exact} (${upper})`;
  }

  for (const [prefix, friendly] of SAMSUNG_PREFIX_MAP) {
    if (upper.startsWith(prefix)) {
      return `${friendly} (${upper})`;
    }
  }

  return cleaned;
}

/**
 * Extracts a real hardware model from legacy Android User-Agent strings,
 * strictly rejecting Chrome's reduced-UA "K" and generic "Android".
 */
export function extractAndroidModelFromUA(ua: string): string {
  if (!ua) return "";
  const match = ua.match(/Linux;\s*Android\s+[\d.]+;\s*([^;)]+?)(?:\s+Build\/|\))/i);
  if (!match || !match[1]) return "";
  const candidate = sanitizeDeviceLabel(match[1].replace(/\s*;?\s*wv$/i, ""));
  if (isPlaceholderDeviceModel(candidate)) return "";
  return candidate;
}

export function getOrCreateClientDeviceId(): string {
  if (typeof window === "undefined") return "web-ssr";
  let deviceId = memoryClientDeviceId;
  try {
    const stored = localStorage.getItem(CLIENT_DEVICE_ID_KEY) || "";
    if (stored) {
      deviceId = stored;
    } else {
      if (!deviceId) {
        deviceId = generateUUID();
      }
      localStorage.setItem(CLIENT_DEVICE_ID_KEY, deviceId);
    }
  } catch {
    if (!deviceId) {
      deviceId = generateUUID();
    }
  }
  memoryClientDeviceId = deviceId;
  return deviceId;
}

export function getCustomDeviceName(): string {
  if (typeof window === "undefined") return "";
  if (memoryCustomName !== null) return memoryCustomName;
  try {
    const stored = sanitizeDeviceLabel(localStorage.getItem(CUSTOM_DEVICE_NAME_STORAGE_KEY) || "");
    memoryCustomName = stored;
    return stored;
  } catch {
    return "";
  }
}

export function setCustomDeviceName(name: string): string {
  const cleaned = sanitizeDeviceLabel(name);
  memoryCustomName = cleaned;
  if (typeof window !== "undefined") {
    try {
      if (cleaned) {
        localStorage.setItem(CUSTOM_DEVICE_NAME_STORAGE_KEY, cleaned);
      } else {
        localStorage.removeItem(CUSTOM_DEVICE_NAME_STORAGE_KEY);
      }
    } catch {
      // ignore storage errors
    }
    window.dispatchEvent(new Event("goshare:device-identity-updated"));
  }
  return cleaned;
}

function readCachedModel(): string {
  if (typeof window === "undefined") return "";
  if (memoryCachedModel) return memoryCachedModel;
  try {
    const raw = sanitizeDeviceLabel(localStorage.getItem(DEVICE_MODEL_STORAGE_KEY) || "");
    if (!isPlaceholderDeviceModel(raw)) {
      memoryCachedModel = raw;
      return raw;
    }
  } catch {
    // ignore storage errors
  }
  return "";
}

function writeCachedModel(model: string): void {
  const cleaned = sanitizeDeviceLabel(model);
  if (isPlaceholderDeviceModel(cleaned)) return;
  memoryCachedModel = cleaned;
  if (typeof window !== "undefined") {
    try {
      localStorage.setItem(DEVICE_MODEL_STORAGE_KEY, cleaned);
    } catch {
      // ignore storage errors
    }
  }
}

function detectPlatformAndFallbackLabel(): {
  platform: string;
  deviceLabel: string;
  browser: string;
  iosModel: string;
} {
  if (typeof window === "undefined") {
    return { platform: "web", deviceLabel: "Browser", browser: "Browser", iosModel: "" };
  }
  const ua = navigator.userAgent || "";
  let platform = "web";
  let deviceLabel = "Browser";
  let iosModel = "";
  if (/iPhone/i.test(ua)) {
    platform = "ios";
    deviceLabel = "iPhone";
    iosModel = "iPhone";
  } else if (/iPad/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) {
    platform = "ios";
    deviceLabel = "iPad";
    iosModel = "iPad";
  } else if (/Android/i.test(ua)) {
    platform = "android";
    deviceLabel = "Android";
  } else if (/Macintosh|Mac OS X/i.test(ua)) {
    platform = "macos";
    deviceLabel = "Mac";
  } else if (/Windows/i.test(ua)) {
    platform = "windows";
    deviceLabel = "Windows";
  } else if (/Linux/i.test(ua)) {
    platform = "linux";
    deviceLabel = "Linux";
  }

  let browser = "Browser";
  if (/Edg\//i.test(ua)) browser = "Edge";
  else if (/FxiOS|Firefox/i.test(ua)) browser = "Firefox";
  else if (/CriOS|Chrome/i.test(ua)) browser = "Chrome";
  else if (/Safari/i.test(ua)) browser = "Safari";

  return { platform, deviceLabel, browser, iosModel };
}

function buildIdentityFromModel(rawModel: string): ClientDeviceIdentity {
  const deviceId = getOrCreateClientDeviceId();
  const { platform, deviceLabel, browser, iosModel } = detectPlatformAndFallbackLabel();
  const customName = getCustomDeviceName();

  let friendlyModel = formatFriendlyDeviceModel(rawModel);
  if (!friendlyModel && iosModel) {
    friendlyModel = iosModel;
  }

  let deviceName = customName;
  if (!deviceName) {
    if (friendlyModel && platform === "android") {
      deviceName = friendlyModel;
    } else if (friendlyModel && platform === "ios") {
      deviceName = `${friendlyModel} · ${browser}`;
    } else if (friendlyModel) {
      deviceName = friendlyModel;
    } else {
      deviceName = `${deviceLabel} · ${browser}`;
    }
  }

  return {
    deviceId,
    deviceName: sanitizeDeviceLabel(deviceName) || "Browser",
    deviceModel: sanitizeDeviceLabel(friendlyModel),
    platform,
  };
}

/**
 * Synchronously reads cached model (plus legacy UA fallback on Android) and custom device name.
 */
export function getCachedClientDeviceIdentity(): ClientDeviceIdentity {
  if (typeof window === "undefined") {
    return { deviceId: "web-ssr", deviceName: "Browser", deviceModel: "", platform: "web" };
  }
  const cached = readCachedModel();
  if (cached) {
    return buildIdentityFromModel(cached);
  }
  const legacyModel = extractAndroidModelFromUA(navigator.userAgent || "");
  if (legacyModel) {
    writeCachedModel(legacyModel);
    return buildIdentityFromModel(legacyModel);
  }
  return buildIdentityFromModel("");
}

/**
 * Queries High-Entropy Client Hints (when available on HTTPS) with a strict timeout
 * so sign-in and EventSource connections never stall, caches any real model found,
 * and falls back cleanly to legacy UA parsing or cached values.
 */
export async function resolveClientDeviceIdentity(
  timeoutMs = 250
): Promise<ClientDeviceIdentity> {
  if (typeof window === "undefined") {
    return { deviceId: "web-ssr", deviceName: "Browser", deviceModel: "", platform: "web" };
  }

  const cached = readCachedModel();
  if (cached) {
    return buildIdentityFromModel(cached);
  }

  const nav = navigator as NavigatorWithUAData;
  const uaData = nav.userAgentData;
  if (!uaData || typeof uaData.getHighEntropyValues !== "function" || sessionUACHAttempted) {
    return getCachedClientDeviceIdentity();
  }

  if (!inFlightUACH) {
    inFlightUACH = (async () => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const values = await Promise.race([
          uaData.getHighEntropyValues!(["model", "platform", "platformVersion"]),
          new Promise<null>((resolve) => {
            timer = setTimeout(() => resolve(null), Math.max(50, timeoutMs));
          }),
        ]);
        if (values !== null) {
          sessionUACHAttempted = true;
        }
        const raw = typeof values?.model === "string" ? sanitizeDeviceLabel(values.model) : "";
        if (!isPlaceholderDeviceModel(raw)) {
          writeCachedModel(raw);
          return raw;
        }
      } catch {
        sessionUACHAttempted = true;
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
        inFlightUACH = null;
      }
      return "";
    })();
  }

  const resolvedModel = await inFlightUACH;
  if (resolvedModel) {
    return buildIdentityFromModel(resolvedModel);
  }
  return getCachedClientDeviceIdentity();
}
