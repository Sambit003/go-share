"use client";

import { ConnectedDevice } from "@/lib/api";
import {
  formatFriendlyDeviceModel,
  isPlaceholderDeviceModel,
} from "@/lib/device-identity";

export type DeviceKind = "phone" | "tablet" | "desktop";

const GENERIC_DEVICE_NAMES = new Set([
  "",
  "connected device",
  "mobile device",
  "device",
  "browser",
  "android",
  "android · chrome",
  "android · browser",
  "android · firefox",
  "android · edge",
  "android · safari",
  "web",
]);

function formatPlatformLabel(platform?: string): string {
  const p = (platform || "").trim().toLowerCase();
  if (p === "ios") return "iOS";
  if (p === "ipad" || p === "ipados") return "iPadOS";
  if (p === "android") return "Android";
  if (p === "macos" || p === "darwin") return "macOS";
  if (p === "windows") return "Windows";
  if (p === "linux") return "Linux";
  if (p === "web") return "Browser";
  return p ? p.charAt(0).toUpperCase() + p.slice(1) : "Device";
}

/**
 * Classifies a connected device into phone, tablet, or desktop using platform,
 * device_name, device_model, and user_agent heuristics so mobile devices always
 * render with accurate iconography and sort ahead of secondary desktop browsers.
 */
export function getDeviceKind(
  dev: Pick<ConnectedDevice, "platform" | "device_name" | "device_model" | "user_agent">
): DeviceKind {
  const platform = (dev.platform || "").toLowerCase();
  const name = (dev.device_name || "").toLowerCase();
  const model = (dev.device_model || "").toLowerCase();
  const ua = (dev.user_agent || "").toLowerCase();

  if (
    platform === "ipad" ||
    platform === "tablet" ||
    name.includes("ipad") ||
    name.includes("tablet") ||
    model.includes("ipad") ||
    model.includes("tablet") ||
    ua.includes("ipad")
  ) {
    return "tablet";
  }

  if (
    platform === "ios" ||
    platform === "android" ||
    name.includes("iphone") ||
    name.includes("android") ||
    model.includes("iphone") ||
    model.includes("pixel") ||
    model.includes("galaxy") ||
    model.includes("oneplus") ||
    model.includes("realme") ||
    model.includes("nothing") ||
    model.includes("xiaomi") ||
    model.includes("redmi") ||
    model.includes("poco") ||
    ua.includes("iphone") ||
    ua.includes("android") ||
    ua.includes("mobile")
  ) {
    return "phone";
  }

  return "desktop";
}

/**
 * Returns crisp, non-duplicated primary name + secondary model/platform labels
 * for any connected or nearby device.
 */
export function getDeviceDisplayMeta(
  dev: Pick<ConnectedDevice, "device_name" | "device_model" | "platform">
): { title: string; subtitle: string } {
  const rawName = (dev.device_name || "").trim();
  const rawModel = (dev.device_model || "").trim();
  const friendlyModel = isPlaceholderDeviceModel(rawModel)
    ? ""
    : formatFriendlyDeviceModel(rawModel);
  const platformLabel = formatPlatformLabel(dev.platform);

  const isGenericName = GENERIC_DEVICE_NAMES.has(rawName.toLowerCase());

  if (isGenericName && friendlyModel) {
    return {
      title: friendlyModel,
      subtitle: platformLabel,
    };
  }

  // If the server upgraded a generic name to a raw OEM code (e.g. "SM-S928B"),
  // format it nicely and avoid duplicating it on the subtitle line.
  const nameAsFriendly = rawName ? formatFriendlyDeviceModel(rawName) : "";
  const title =
    friendlyModel &&
    rawName &&
    rawName.toLowerCase() === rawModel.toLowerCase()
      ? friendlyModel
      : rawName || friendlyModel || "Connected Device";

  if (!friendlyModel) {
    if (nameAsFriendly && nameAsFriendly !== rawName && !isGenericName) {
      return {
        title: nameAsFriendly,
        subtitle: platformLabel,
      };
    }
    return {
      title,
      subtitle: platformLabel,
    };
  }

  const sameAsModel =
    title.toLowerCase() === friendlyModel.toLowerCase() ||
    title.toLowerCase() === rawModel.toLowerCase();

  return {
    title,
    subtitle: sameAsModel ? platformLabel : friendlyModel,
  };
}

function deviceSortRank(dev: ConnectedDevice): number {
  const kind = getDeviceKind(dev);
  if (kind === "phone") return 0;
  if (kind === "tablet") return 1;
  return 2;
}

function normalizeHostIP(raw?: string): string {
  let v = (raw || "").trim().toLowerCase();
  if (!v) return "";
  if (v.startsWith("[") && v.endsWith("]")) {
    v = v.slice(1, -1);
  }
  const zoneIdx = v.indexOf("%");
  if (zoneIdx >= 0) {
    v = v.slice(0, zoneIdx);
  }
  if (v.startsWith("::ffff:")) {
    v = v.slice("::ffff:".length);
  }
  return v;
}

/**
 * Collects all normalized IP/localhost addresses belonging to the local Go-Share server
 * (loopback plus every advertised LAN IP in selfNode.urls) so multiple browser origins
 * on the same computer (e.g. 127.0.0.1:8443 vs 192.168.0.105:8443 vs .local:8443)
 * are recognized as the same host.
 */
export function extractSelfHostIPs(selfNodeURLs?: string[]): Set<string> {
  const ips = new Set<string>(["127.0.0.1", "::1", "localhost"]);
  if (Array.isArray(selfNodeURLs)) {
    for (const raw of selfNodeURLs) {
      if (!raw || typeof raw !== "string") continue;
      try {
        const parsed = new URL(raw);
        const host = normalizeHostIP(parsed.hostname);
        if (host) ips.add(host);
      } catch {
        // ignore unparseable URL
      }
    }
  }
  return ips;
}

function isLoopbackHost(host: string): boolean {
  return host === "localhost" || host === "::1" || host === "127.0.0.1" || host.startsWith("127.");
}

/**
 * Reports whether the current browser tab is running on the same desktop host
 * as the Go-Share server itself. Mobile/tablet viewers always return false so a
 * phone connected over Wi-Fi can still see and send files to the host computer's browser.
 */
export function isViewerOnSelfHost(
  devices: ConnectedDevice[],
  selfDeviceId: string,
  selfHostIPs: Set<string>
): boolean {
  const selfDev = selfDeviceId
    ? devices.find((d) => (d.device_id || d.id || "") === selfDeviceId)
    : undefined;

  if (selfDev) {
    if (getDeviceKind(selfDev) !== "desktop") {
      return false;
    }
    const selfIP = normalizeHostIP(selfDev.ip);
    if (selfIP) {
      return selfHostIPs.has(selfIP);
    }
  }

  if (typeof window !== "undefined") {
    const ua = typeof navigator !== "undefined" ? navigator.userAgent || "" : "";
    const isTouchMac =
      /Macintosh/i.test(ua) && typeof navigator !== "undefined" && navigator.maxTouchPoints > 1;
    if (/Android|iPhone|iPad|iPod|Mobile/i.test(ua) || isTouchMac) {
      return false;
    }
    // Only a loopback URL hostname proves from window.location alone that the viewer
    // is running on the server's own host; non-loopback LAN/mDNS origins wait for
    // server-observed selfDev.ip so remote laptops are never misclassified.
    const locHost = normalizeHostIP(window.location.hostname);
    return locHost !== "" && isLoopbackHost(locHost);
  }

  return false;
}

/**
 * Reports whether a connected browser session belongs to the same desktop computer
 * currently viewing the page (for example, a second tab opened at 192.168.0.x:8443
 * while viewing 127.0.0.1:8443, which gets a separate per-origin localStorage device_id).
 */
export function isSameHostDesktopDevice(
  dev: Pick<ConnectedDevice, "platform" | "device_name" | "device_model" | "user_agent" | "ip">,
  viewerOnSelfHost: boolean,
  selfHostIPs: Set<string>
): boolean {
  if (!viewerOnSelfHost) return false;
  if (getDeviceKind(dev) !== "desktop") return false;
  const devIP = normalizeHostIP(dev.ip);
  return devIP !== "" && selfHostIPs.has(devIP);
}

/**
 * Returns connected devices excluding the current browser's own deviceId and any
 * other desktop browser tabs running on the exact same host computer, deduplicated
 * by device_id, and sorted with phones first, tablets second, and other desktop
 * browsers after.
 */
export function filterAndSortOtherDevices(
  devices: ConnectedDevice[],
  selfDeviceId: string,
  selfNodeURLs?: string[]
): ConnectedDevice[] {
  if (!selfDeviceId || devices.length === 0) {
    return [];
  }

  const selfHostIPs = extractSelfHostIPs(selfNodeURLs);
  const viewerLocal = isViewerOnSelfHost(devices, selfDeviceId, selfHostIPs);

  const seen = new Set<string>();
  const filtered: ConnectedDevice[] = [];
  for (const dev of devices) {
    const id = dev.device_id || dev.id || "";
    if (!id || id === selfDeviceId || seen.has(id)) {
      continue;
    }
    if (isSameHostDesktopDevice(dev, viewerLocal, selfHostIPs)) {
      continue;
    }
    seen.add(id);
    filtered.push({
      ...dev,
      device_id: id,
    });
  }

  return filtered.sort((a, b) => {
    const rankDiff = deviceSortRank(a) - deviceSortRank(b);
    if (rankDiff !== 0) return rankDiff;
    const aAt = a.connected_at || "";
    const bAt = b.connected_at || "";
    if (aAt !== bAt) return aAt.localeCompare(bAt);
    return a.device_id.localeCompare(b.device_id);
  });
}

/**
 * Extracts a ConnectedDevice object from an SSE device.connected / device.updated payload.
 */
export function parseDeviceEventPayload(
  data?: Record<string, unknown>
): ConnectedDevice | null {
  if (!data) return null;
  const deviceId =
    typeof data.device_id === "string" && data.device_id.trim()
      ? data.device_id.trim()
      : typeof data.id === "string" && data.id.trim()
      ? data.id.trim()
      : "";
  if (!deviceId) return null;

  return {
    device_id: deviceId,
    device_name:
      typeof data.device_name === "string" && data.device_name.trim()
        ? data.device_name.trim()
        : "Connected Device",
    device_model:
      typeof data.device_model === "string" && data.device_model.trim()
        ? data.device_model.trim()
        : undefined,
    platform:
      typeof data.platform === "string" && data.platform.trim()
        ? data.platform.trim()
        : "web",
    ip: typeof data.ip === "string" ? data.ip : undefined,
    user_agent: typeof data.user_agent === "string" ? data.user_agent : undefined,
    connected_at: typeof data.connected_at === "string" ? data.connected_at : undefined,
    last_seen_at: typeof data.last_seen_at === "string" ? data.last_seen_at : undefined,
    tab_count: typeof data.tab_count === "number" ? data.tab_count : undefined,
    online: true,
  };
}
