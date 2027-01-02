export interface FriendlyErrorResult {
  message: string;
  detail?: string;
}

const CODE_MESSAGES: Record<string, string> = {
  network_unreachable:
    "Can't reach Go-Share right now — check that you're on the same Wi-Fi and Go-Share is still running.",
  network_error:
    "The connection dropped — check your Wi-Fi and try again.",
  rate_limited:
    "Too many tries in a row. Wait a few seconds and try again.",
  unauthorized:
    "Please sign in again to continue.",
  forbidden:
    "You don't have permission to do that.",
  invalid_credentials:
    "That email or password didn't match. Please try again.",
  pin_required:
    "Enter the 6-digit PIN shown on the other device to continue.",
  invalid_pin:
    "That 6-digit PIN didn't match or has expired. Ask for a fresh code.",
  link_expired:
    "This share link has expired or reached its download limit.",
  not_found:
    "Couldn't find that item — it may have been moved, deleted, or expired.",
  quota_exceeded:
    "There isn't enough storage space left on this device.",
  file_too_large:
    "That file is larger than the limit allowed here.",
  encryption_disabled:
    "File storage isn't set up with encryption yet on this device.",
  sudo_required:
    "Please confirm your password to continue with this change.",
  bad_request:
    "Something in that request wasn't quite right. Please check your details and try again.",
  conflict:
    "That changed in the background. Refresh and try again.",
  internal_error:
    "Something went wrong on this device. Please try again in a moment.",
  tls_error:
    "Couldn't verify the private HTTPS connection. Run the one-time device setup and try again.",
};

function looksTechnical(msg: string): boolean {
  return (
    /^HTTP\s+\d{3}$/i.test(msg.trim()) ||
    /\b(x509|tls:|dial tcp|ECONNREFUSED|ENOTFOUND|ERR_CERT|offset repeatedly conflicted|sql:|panic:|EOF|internal_error|api_error|null pointer|stack trace|JSON\.parse|Unexpected token|Failed to fetch|NetworkError)\b/i.test(
      msg
    ) ||
    msg.trim() === "an internal error occurred"
  );
}

function mapRawPattern(raw: string): string | null {
  const lower = raw.toLowerCase();
  if (lower.includes("x509") || lower.includes("unknown authority") || lower.includes("certificate")) {
    return "Couldn't verify the other device's private connection. Try refreshing or check the safety code.";
  }
  if (lower.includes(".local") || lower.includes("mdns")) {
    return "Can't reach this device by its Wi-Fi name right now. Try opening localhost on this computer or use its network address.";
  }
  if (lower.includes("failed to fetch") || lower.includes("networkerror") || lower.includes("econnrefused") || lower.includes("dial tcp")) {
    return "Can't reach Go-Share right now — make sure it's still running and you're on the same Wi-Fi.";
  }
  if (lower.includes("offset repeatedly conflicted")) {
    return "Upload got out of sync. Tap Retry to finish sending.";
  }
  if (lower.includes("an internal error occurred")) {
    return "Something went wrong on this device. Please try again in a moment.";
  }
  if (lower.includes("root ca is only available") || lower.includes("tls_mode")) {
    return "Private HTTPS setup isn't turned on for this device right now.";
  }
  if (lower.includes("expired") && (lower.includes("qr") || lower.includes("handoff") || lower.includes("mobile"))) {
    return "That QR code expired or was already used — scan a fresh code on your computer.";
  }
  if (lower.includes("too many requests") || lower.includes("rate limit")) {
    return "Too many tries in a row. Wait a few seconds and try again.";
  }
  if (lower.includes("incorrect password") || lower.includes("invalid email or password") || lower.includes("invalid credentials")) {
    return "That email or password didn't match. Please try again.";
  }
  if (lower.includes("timeout") || lower.includes("timed out")) {
    return "That took too long to respond. Check your Wi-Fi and try again.";
  }
  return null;
}

function messageForStatus(status: number, context?: "upload" | "download" | "auth" | "general"): string | null {
  if (status === 0) return CODE_MESSAGES.network_unreachable;
  if (status === 400 || status === 422) return CODE_MESSAGES.bad_request;
  if (status === 401) {
    return context === "auth" ? CODE_MESSAGES.invalid_credentials : CODE_MESSAGES.unauthorized;
  }
  if (status === 403) return CODE_MESSAGES.forbidden;
  if (status === 404) return CODE_MESSAGES.not_found;
  if (status === 409) {
    return context === "upload" ? "Upload got out of sync. Tap Retry to finish sending." : CODE_MESSAGES.conflict;
  }
  if (status === 410) return "That link or code has expired. Ask for a fresh one.";
  if (status === 413) return CODE_MESSAGES.file_too_large;
  if (status === 429) return CODE_MESSAGES.rate_limited;
  if (status === 502 || status === 503 || status === 504) {
    return "Go-Share is temporarily unavailable — wait a moment and try again.";
  }
  if (status >= 500) return CODE_MESSAGES.internal_error;
  return null;
}

/**
 * Translates raw HTTP statuses, API error codes, or network/TLS error strings into
 * calm everyday English with a clear next-step hint while preserving technical details.
 */
export function translateAPIError(
  status: number,
  code?: string,
  rawMessage?: string,
  context: "upload" | "download" | "auth" | "general" = "general"
): FriendlyErrorResult {
  const trimmedRaw = (rawMessage || "").trim();
  const normalizedCode = (code || "").trim().toLowerCase();

  // Preserve clear, already-human server validation messages (e.g. "Password must be at least 8 characters")
  const patternMatch = trimmedRaw ? mapRawPattern(trimmedRaw) : null;
  if (patternMatch) {
    return {
      message: patternMatch,
      detail: trimmedRaw !== patternMatch ? trimmedRaw : undefined,
    };
  }

  if (normalizedCode && CODE_MESSAGES[normalizedCode]) {
    const mapped = CODE_MESSAGES[normalizedCode];
    // If server gave a specific non-technical message, keep it for helpful specificity
    if (trimmedRaw && !looksTechnical(trimmedRaw) && trimmedRaw.length <= 160 && normalizedCode !== "internal_error") {
      return { message: trimmedRaw, detail: `HTTP ${status} (${normalizedCode})` };
    }
    return {
      message: mapped,
      detail: trimmedRaw || (status ? `HTTP ${status} (${normalizedCode})` : normalizedCode),
    };
  }

  if (trimmedRaw && !looksTechnical(trimmedRaw)) {
    return {
      message: trimmedRaw,
      detail: status ? `HTTP ${status}` : undefined,
    };
  }

  const byStatus = messageForStatus(status, context);
  if (byStatus) {
    return {
      message: byStatus,
      detail: trimmedRaw || (status ? `HTTP ${status}` : undefined),
    };
  }

  return {
    message:
      context === "upload"
        ? "The upload ran into a problem. Check your Wi-Fi and tap Retry."
        : "Something went wrong. Please try again in a moment.",
    detail: trimmedRaw || (status ? `HTTP ${status}` : undefined),
  };
}

/**
 * Formats an unknown caught error into calm consumer-facing copy.
 */
export function friendlyErrorMessage(
  err: unknown,
  fallback = "Something went wrong. Please try again in a moment.",
  context: "upload" | "download" | "auth" | "general" = "general"
): string {
  if (!err) return fallback;
  if (typeof err === "object" && err !== null && "status" in err && typeof (err as { status: unknown }).status === "number") {
    const e = err as { status: number; code?: string; message?: string };
    return translateAPIError(e.status, e.code, e.message, context).message || fallback;
  }
  const raw = err instanceof Error ? err.message : String(err);
  const patternMatch = mapRawPattern(raw);
  if (patternMatch) return patternMatch;
  if (raw && !looksTechnical(raw)) return raw;
  return fallback;
}
