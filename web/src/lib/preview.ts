import type { FileRecord } from "@/lib/api";

export type PreviewKind = "image" | "video" | "audio" | "pdf" | "text" | "unsupported";

export function detectPreviewKind(file: FileRecord): PreviewKind {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();

  // Exclude image/svg+xml from inline image preview unless explicitly raster
  if ((ct.startsWith("image/") && !ct.includes("svg")) || ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext)) {
    return "image";
  }
  if (ct.startsWith("video/") || ["mp4", "webm", "mov", "m4v", "ogv"].includes(ext)) {
    return "video";
  }
  if (ct.startsWith("audio/") || ["mp3", "wav", "ogg", "m4a", "flac", "aac", "opus"].includes(ext)) {
    return "audio";
  }
  if (ct === "application/pdf" || ext === "pdf") {
    return "pdf";
  }
  if (
    ct.startsWith("text/") ||
    ct.includes("json") ||
    ct.includes("xml") ||
    ct.includes("yaml") ||
    ["txt", "md", "json", "yaml", "yml", "go", "ts", "tsx", "js", "jsx", "py", "rs", "sh", "env", "csv", "log", "sql", "toml", "css", "html"].includes(ext)
  ) {
    return "text";
  }
  return "unsupported";
}

/** Validates that an untrusted peer/server URL strictly uses http: or https:. */
export function isSafeHTTPURL(raw?: string | null): raw is string {
  if (!raw) return false;
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/** Validates a relative same-origin path (blocks protocol-relative //evil.com). */
export function isSafeRelativePath(raw?: string | null): raw is string {
  if (!raw) return false;
  return raw.startsWith("/") && !raw.startsWith("//") && !raw.includes("\\");
}

/** Clipboard write that works safely even on plain-HTTP LAN origins without navigator.clipboard. */
export async function safeCopyText(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to execCommand fallback
    }
  }
  if (typeof document === "undefined") return false;
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/**
 * Triggers a browser file download from a Blob and revokes the ObjectURL after a
 * safe delay so Safari/iOS/Firefox never abort the download mid-handoff.
 */
export function downloadBlobSafely(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
