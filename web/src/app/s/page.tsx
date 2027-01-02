"use client";

import * as React from "react";
import {
  AlertCircle,
  Ban,
  Check,
  ChevronDown,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode2,
  Flame,
  Globe,
  Link2Off,
  Loader2,
  Lock,
  QrCode,
  Share2,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api, APIError, FileManifest, PublicLinkPreview } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

type InlinePreviewKind = "image" | "video" | "audio" | "pdf" | "text";

const MAX_INLINE_TEXT_BYTES = 512 * 1024;
const AUTO_PREVIEW_MAX_BYTES = 2 * 1024 * 1024;

const SAFE_INLINE_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/avif",
]);

function previewMediaType(preview: PublicLinkPreview): InlinePreviewKind | null {
  const ct = (preview.content_type || "").toLowerCase().split(";")[0].trim();
  const ext = (preview.file_name.split(".").pop() || "").toLowerCase();
  if (
    ct === "text/html" ||
    ct === "image/svg+xml" ||
    ct === "application/xhtml+xml" ||
    ct === "text/xml" ||
    ct === "application/xml" ||
    ct.endsWith("+xml")
  ) {
    return null;
  }
  if (
    SAFE_INLINE_IMAGE_MIMES.has(ct) ||
    ((!ct || ct === "application/octet-stream") && ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext))
  ) {
    return "image";
  }
  if (ct.startsWith("video/") || ((!ct || ct === "application/octet-stream") && ["mp4", "webm", "mov", "m4v"].includes(ext))) {
    return "video";
  }
  if (ct.startsWith("audio/") || ((!ct || ct === "application/octet-stream") && ["mp3", "wav", "ogg", "m4a", "flac"].includes(ext))) {
    return "audio";
  }
  if (ct === "application/pdf" || ((!ct || ct === "application/octet-stream") && ext === "pdf")) {
    return "pdf";
  }
  if (
    ct === "text/plain" ||
    ct === "text/markdown" ||
    ct === "text/csv" ||
    ct === "application/json" ||
    ((!ct || ct === "application/octet-stream") && ["txt", "md", "csv", "json"].includes(ext))
  ) {
    return "text";
  }
  return null;
}

type ShareErrorKind = "revoked" | "expired" | "exhausted" | "not_found" | "generic";

interface ShareErrorState {
  kind: ShareErrorKind;
  title: string;
  description: string;
}

function classifyShareError(err: unknown): ShareErrorState {
  const status = err instanceof APIError ? err.status : 0;
  const raw = err instanceof Error ? err.message : "Share link unavailable";
  const lower = raw.toLowerCase();

  if (lower.includes("revok")) {
    return {
      kind: "revoked",
      title: "Link Revoked",
      description: "The sender revoked this share link. Ask the sender to generate a fresh link if you still need this file.",
    };
  }
  if (lower.includes("expir")) {
    return {
      kind: "expired",
      title: "Link Expired",
      description: "This time-limited share link has expired. Ask the sender to generate a fresh share link.",
    };
  }
  if (lower.includes("download limit") || lower.includes("exhausted") || lower.includes("max download") || lower.includes("remaining")) {
    return {
      kind: "exhausted",
      title: "Download Limit Reached",
      description: "All allowed downloads for this link have been used. Ask the sender to create a new link.",
    };
  }
  if (status === 404 || lower.includes("not found") || lower.includes("missing share token")) {
    return {
      kind: "not_found",
      title: "Link Not Found",
      description: "This share link does not exist or the file was removed. Double-check the URL or ask the sender for a new link.",
    };
  }
  return {
    kind: "generic",
    title: "Link Unavailable",
    description: raw,
  };
}

export default function PublicSharePage() {
  const { privacyMode } = useSecurityUX();
  const [token, setToken] = React.useState("");
  const [preview, setPreview] = React.useState<PublicLinkPreview | null>(null);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [errorState, setErrorState] = React.useState<ShareErrorState | null>(null);

  const [linkPassword, setLinkPassword] = React.useState("");
  const [passphrase, setPassphrase] = React.useState("");
  const [showLinkPassword, setShowLinkPassword] = React.useState(false);
  const [showPassphrase, setShowPassphrase] = React.useState(false);
  const [formError, setFormError] = React.useState("");

  const [showQR, setShowQR] = React.useState(false);
  const [showProvenance, setShowProvenance] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [canNativeShare, setCanNativeShare] = React.useState(false);

  const [mediaURL, setMediaURL] = React.useState("");
  const [textPreview, setTextPreview] = React.useState<string | null>(null);
  const [textTruncated, setTextTruncated] = React.useState(false);
  const [previewBusy, setPreviewBusy] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [isFunnelHost, setIsFunnelHost] = React.useState(false);

  const dlAbortRef = React.useRef<AbortController | null>(null);
  const mediaURLRef = React.useRef("");
  mediaURLRef.current = mediaURL;
  const previewConsumedDownloadRef = React.useRef(false);
  const autoPreviewAttemptedRef = React.useRef(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setCanNativeShare(typeof navigator !== "undefined" && typeof navigator.share === "function");
    setIsFunnelHost(/\.ts\.net$/i.test(window.location.hostname));
    const parts = window.location.pathname.split("/").filter(Boolean);
    const queryTok = new URLSearchParams(window.location.search).get("t") || "";
    const tok = parts[0] === "s" && parts[1] ? decodeURIComponent(parts[1]) : queryTok.trim();
    if (!tok) {
      setErrorState(classifyShareError(new Error("Missing share token in URL.")));
      return;
    }
    setToken(tok);
    const controller = new AbortController();
    api
      .inspectPublicLink(tok, controller.signal)
      .then((p) => {
        if (controller.signal.aborted) return;
        setPreview(p);
        api
          .getPublicManifest(tok, controller.signal)
          .then((m) => {
            if (!controller.signal.aborted) setManifest(m);
          })
          .catch(() => {});
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setErrorState(classifyShareError(err));
      });
    return () => controller.abort();
  }, []);

  React.useEffect(() => {
    return () => {
      dlAbortRef.current?.abort();
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (mediaURLRef.current) URL.revokeObjectURL(mediaURLRef.current);
    };
  }, []);

  const requiresLinkPassword = Boolean(preview?.requires_link_password || preview?.has_password);
  const requiresFilePassphrase = Boolean(
    preview?.requires_file_passphrase || preview?.encryption_mode === "passphrase"
  );
  const isExhausted = typeof preview?.remaining_downloads === "number" && preview.remaining_downloads <= 0;
  const mediaType = preview ? previewMediaType(preview) : null;
  const hasLoadedPreview = Boolean(mediaURL || textPreview !== null);

  const copyWithFeedback = async (key: string, val: string, label: string) => {
    if (!val) return;
    const ok = await safeCopyText(val);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1600);
    toast.success(label);
  };

  const fetchDecryptedBlob = React.useCallback(
    async (isPreview = false): Promise<{ blob: Blob; remainingDownloads: number | null }> => {
      dlAbortRef.current?.abort();
      const controller = new AbortController();
      dlAbortRef.current = controller;
      const qs = isPreview ? "?preview=1" : "";
      const resp = await fetch(`/api/v1/s/${encodeURIComponent(token)}/download${qs}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password: linkPassword || undefined,
          passphrase: passphrase || undefined,
        }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new APIError(resp.status, err.code || "download_error", err.error || `Download failed (HTTP ${resp.status})`);
      }
      const remHeader = resp.headers.get("X-GoShare-Remaining-Downloads");
      const parsedRem = remHeader !== null && remHeader !== "" ? Number(remHeader) : Number.NaN;
      const remainingDownloads = Number.isFinite(parsedRem) && parsedRem >= 0 ? parsedRem : null;
      const blob = await resp.blob();
      return { blob, remainingDownloads };
    },
    [token, linkPassword, passphrase]
  );

  const validateSecrets = (): boolean => {
    if (requiresLinkPassword && !linkPassword) {
      setFormError("Enter the share link password to unlock this file.");
      return false;
    }
    if (requiresFilePassphrase && !passphrase) {
      setFormError("Enter the passphrase from the sender to unlock this file.");
      return false;
    }
    setFormError("");
    return true;
  };

  const loadInlinePreview = React.useCallback(
    async (silentErrors = false) => {
      if (!token || !preview || !mediaType || isExhausted) return;
      if (!silentErrors && !validateSecrets()) return;
      setPreviewBusy(true);
      if (!silentErrors) setFormError("");
      try {
        const { blob, remainingDownloads } = await fetchDecryptedBlob(true);
        const consumedDownload = requiresLinkPassword;
        previewConsumedDownloadRef.current = consumedDownload;

        if (remainingDownloads !== null) {
          setPreview((prev) => (prev ? { ...prev, remaining_downloads: remainingDownloads } : prev));
        }

        if (mediaType === "text") {
          const slice = blob.size > MAX_INLINE_TEXT_BYTES ? blob.slice(0, MAX_INLINE_TEXT_BYTES) : blob;
          const decoded = await slice.text();
          setTextPreview(decoded);
          setTextTruncated(blob.size > MAX_INLINE_TEXT_BYTES);
          const safeTextBlob = new Blob([blob], { type: "text/plain;charset=utf-8" });
          const url = URL.createObjectURL(safeTextBlob);
          setMediaURL((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return url;
          });
        } else if (mediaType === "pdf") {
          const header = await blob.slice(0, 5).text();
          if (!header.startsWith("%PDF-")) {
            setMediaURL((prev) => {
              if (prev) URL.revokeObjectURL(prev);
              return "";
            });
            const msg = "Invalid PDF signature — download to inspect locally.";
            if (!silentErrors) {
              setFormError(msg);
              toast.error(msg);
            }
            return;
          }
          // Force application/pdf so an uploaded HTML/XML/SVG file named *.pdf can never
          // execute same-origin script inside the preview <iframe> or "Open PDF" tab.
          const safeBlob = new Blob([blob], { type: "application/pdf" });
          const url = URL.createObjectURL(safeBlob);
          setMediaURL((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return url;
          });
        } else {
          const blobMime = (blob.type || "").toLowerCase().split(";")[0].trim();
          const safeBlob =
            mediaType === "image" && !SAFE_INLINE_IMAGE_MIMES.has(blobMime)
              ? new Blob([blob], { type: "application/octet-stream" })
              : blob;
          const url = URL.createObjectURL(safeBlob);
          setMediaURL((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return url;
          });
        }

        if (!silentErrors) {
          setLinkPassword("");
          setPassphrase("");
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        const msg = err instanceof Error ? err.message : "Preview failed";
        if (!silentErrors) {
          setFormError(msg);
          toast.error(msg);
        }
      } finally {
        setPreviewBusy(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [token, preview, mediaType, isExhausted, requiresLinkPassword, fetchDecryptedBlob]
  );

  // Auto-load inline preview for small un-passworded images & text files
  React.useEffect(() => {
    if (
      !preview ||
      !token ||
      autoPreviewAttemptedRef.current ||
      isExhausted ||
      requiresLinkPassword ||
      requiresFilePassphrase ||
      preview.size > AUTO_PREVIEW_MAX_BYTES ||
      (mediaType !== "image" && mediaType !== "text")
    ) {
      return;
    }
    autoPreviewAttemptedRef.current = true;
    void loadInlinePreview(true);
  }, [preview, token, isExhausted, requiresLinkPassword, requiresFilePassphrase, mediaType, loadInlinePreview]);

  const handleDownload = async () => {
    if (!token || !preview || isExhausted) return;
    if (!validateSecrets()) return;
    setBusy(true);
    setFormError("");
    try {
      // Only reuse cached mediaURL when link is unlimited OR preview already consumed a download.
      // When max_downloads is set and ?preview=1 skipped decrementing, call /download to record it cleanly.
      const isUnlimited = typeof preview.remaining_downloads !== "number";
      const canReuseCachedBlob = Boolean(mediaURL && (isUnlimited || previewConsumedDownloadRef.current));

      if (canReuseCachedBlob) {
        const a = document.createElement("a");
        a.href = mediaURL;
        a.download = preview.file_name;
        a.rel = "noopener";
        document.body.appendChild(a);
        a.click();
        a.remove();
      } else {
        const { blob, remainingDownloads } = await fetchDecryptedBlob(false);
        downloadBlobSafely(blob, preview.file_name);
        setPreview((prev) => {
          if (!prev) return prev;
          if (remainingDownloads !== null) {
            return { ...prev, remaining_downloads: remainingDownloads };
          }
          return typeof prev.remaining_downloads === "number"
            ? { ...prev, remaining_downloads: Math.max(0, prev.remaining_downloads - 1) }
            : prev;
        });
      }
      setLinkPassword("");
      setPassphrase("");
      setFormError("");
      toast.success(`Downloaded ${preview.file_name}`);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      const msg = err instanceof Error ? err.message : "Download failed";
      // Preserve password/passphrase inputs on error so user can fix a typo without retyping
      setFormError(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleNativeShare = async () => {
    const shareURL = typeof window !== "undefined" ? window.location.href : "";
    if (!shareURL) return;
    if (canNativeShare) {
      try {
        await navigator.share({
          title: privacyMode ? "Go-Share File" : preview?.file_name || "Go-Share File",
          url: shareURL,
        });
        return;
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
      }
    }
    await copyWithFeedback("share-url", shareURL, "Link copied");
  };

  const renderErrorIcon = (kind: ShareErrorKind) => {
    switch (kind) {
      case "revoked":
        return <Ban className="h-8 w-8 text-destructive" />;
      case "expired":
        return <Clock className="h-8 w-8 text-amber-500" />;
      case "exhausted":
        return <Flame className="h-8 w-8 text-amber-500" />;
      case "not_found":
        return <Link2Off className="h-8 w-8 text-muted-foreground" />;
      default:
        return <AlertCircle className="h-8 w-8 text-destructive" />;
    }
  };

  const digest = preview?.sha384 || preview?.sha256 || "";

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-md space-y-6">
        <div className="flex justify-center">
          <BrandWordmark size={26} />
        </div>

        <div className="overflow-hidden rounded-xl border border-border bg-card">
          {errorState ? (
            <div className="flex flex-col items-center px-6 py-12 text-center">
              {renderErrorIcon(errorState.kind)}
              <p className="mt-3 font-display text-base font-semibold tracking-tight text-foreground">
                {errorState.title}
              </p>
              <p className="mt-1.5 max-w-xs text-xs leading-relaxed text-muted-foreground">
                {errorState.description}
              </p>
            </div>
          ) : !preview ? (
            <div className="space-y-3 p-6">
              <Skeleton className="h-6 w-2/3" />
              <Skeleton className="h-4 w-1/2" />
              <Skeleton className="mt-4 h-24 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : (
            <div className="space-y-5 p-5 sm:p-6">
              {isFunnelHost && (
                <div className="space-y-1 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3 py-2">
                  <Badge variant="warning" className="gap-1">
                    <Globe className="h-3 w-3" />
                    Public web link
                  </Badge>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    Best for quick sharing and smaller files. Very large files transfer faster over a Private VPN.
                  </p>
                </div>
              )}

              <div className="min-w-0">
                <h1
                  className="line-clamp-2 break-words font-display text-lg font-semibold leading-snug tracking-[-0.03em] text-foreground [overflow-wrap:anywhere]"
                  title={preview.file_name}
                >
                  {preview.file_name}
                </h1>
                <p className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground tabular-nums">
                  <span className="shrink-0">{formatBytes(preview.size)}</span>
                  <span aria-hidden="true">·</span>
                  <span className="min-w-0 truncate">{preview.content_type}</span>
                  {preview.encryption_mode !== "none" && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="inline-flex shrink-0 items-center gap-1">
                        <Lock className="h-3 w-3" />{" "}
                        {preview.encryption_mode === "managed"
                          ? "Auto-Encrypted"
                          : preview.encryption_mode === "passphrase"
                          ? "Passphrase-Locked"
                          : preview.encryption_mode === "pqc"
                          ? "Quantum-Locked"
                          : preview.encryption_mode}
                      </span>
                    </>
                  )}
                </p>
              </div>

              {/* Inline Media / PDF / Text Preview */}
              {hasLoadedPreview && mediaType && (
                <div className="gs-bar-enter min-h-[140px] space-y-2 overflow-hidden rounded-xl border border-border/60 bg-background p-2.5">
                  {mediaType === "image" && mediaURL && (
                    <div className="flex items-center justify-center">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img
                        src={mediaURL}
                        alt={preview.file_name}
                        decoding="async"
                        className="max-h-72 rounded-lg object-contain"
                      />
                    </div>
                  )}
                  {mediaType === "video" && mediaURL && (
                    <video src={mediaURL} controls playsInline className="max-h-72 w-full rounded-lg" />
                  )}
                  {mediaType === "audio" && mediaURL && <audio src={mediaURL} controls className="w-full" />}
                  {mediaType === "pdf" && mediaURL && (
                    <div className="space-y-2">
                      <iframe
                        src={mediaURL}
                        title={preview.file_name}
                        className="h-[400px] w-full rounded-lg border-0 bg-white"
                      />
                      <div className="flex justify-end">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-8 gap-1.5 text-xs"
                          onClick={() => window.open(mediaURL, "_blank", "noopener,noreferrer")}
                        >
                          <ExternalLink className="h-3.5 w-3.5" /> Open PDF
                        </Button>
                      </div>
                    </div>
                  )}
                  {mediaType === "text" && textPreview !== null && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between gap-2 px-1">
                        <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                          <FileCode2 className="h-3.5 w-3.5" />
                          Text Preview{textTruncated ? " (first 512 KiB)" : ""}
                        </span>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-8 gap-1 px-2 text-[11px]"
                          onClick={() => void copyWithFeedback("text-preview", textPreview, "Copied preview text")}
                        >
                          {copiedKey === "text-preview" ? (
                            <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === "text-preview" ? "Copied" : "Copy text"}
                        </Button>
                      </div>
                      <pre className="max-h-72 w-full overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border/50 bg-card/70 p-3 font-mono text-xs leading-relaxed text-foreground">
                        {textPreview}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {(preview.expires_at || typeof preview.remaining_downloads === "number") && (
                <dl className="divide-y divide-border/60 border-y border-border/60 text-xs tabular-nums">
                  {preview.expires_at && (
                    <div className="flex items-center justify-between gap-3 py-2.5">
                      <dt className="shrink-0 text-muted-foreground">Expires</dt>
                      <dd className="min-w-0 truncate text-foreground">{formatDateTime(preview.expires_at)}</dd>
                    </div>
                  )}
                  {typeof preview.remaining_downloads === "number" && (
                    <div className="flex items-center justify-between gap-3 py-2.5">
                      <dt className="shrink-0 text-muted-foreground">Downloads remaining</dt>
                      <dd className="shrink-0">
                        {preview.remaining_downloads <= 0 ? (
                          <Badge variant="destructive" className="font-mono text-[10px]">
                            0 remaining — exhausted
                          </Badge>
                        ) : preview.remaining_downloads === 1 ? (
                          <Badge variant="warning" className="gap-1 font-mono text-[10px]">
                            <Flame className="h-3 w-3" /> Final download
                          </Badge>
                        ) : (
                          <span className="font-mono text-foreground">{preview.remaining_downloads}</span>
                        )}
                      </dd>
                    </div>
                  )}
                </dl>
              )}

              {isExhausted ? (
                <div className="gs-bar-enter space-y-2 rounded-xl border border-destructive/30 bg-destructive/5 p-4 text-center">
                  <div className="flex items-center justify-center gap-1.5 text-sm font-semibold text-destructive">
                    <Flame className="h-4 w-4" />
                    <span>Download Limit Reached</span>
                  </div>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    This share link has 0 downloads remaining. Ask the sender to generate a fresh link if you still need this file.
                  </p>
                </div>
              ) : (
                <form
                  className="space-y-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleDownload();
                  }}
                >
                  {requiresLinkPassword && (
                    <div className="relative">
                      <Input
                        type={showLinkPassword ? "text" : "password"}
                        placeholder="Share link password"
                        enterKeyHint="go"
                        className="h-10 pr-10 text-base sm:text-sm"
                        value={linkPassword}
                        onChange={(e) => {
                          setLinkPassword(e.target.value);
                          if (formError) setFormError("");
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setShowLinkPassword((v) => !v)}
                        aria-label={showLinkPassword ? "Hide password" : "Show password"}
                        title={showLinkPassword ? "Hide password" : "Show password"}
                        className="absolute right-0.5 top-0.5 inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground transition-colors hover:text-foreground"
                      >
                        {showLinkPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  )}

                  {requiresFilePassphrase && (
                    <div className="relative">
                      <Input
                        type={showPassphrase ? "text" : "password"}
                        placeholder="File passphrase (from sender)"
                        enterKeyHint="go"
                        className="h-10 pr-10 text-base sm:text-sm"
                        value={passphrase}
                        onChange={(e) => {
                          setPassphrase(e.target.value);
                          if (formError) setFormError("");
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassphrase((v) => !v)}
                        aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
                        title={showPassphrase ? "Hide passphrase" : "Show passphrase"}
                        className="absolute right-0.5 top-0.5 inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground transition-colors hover:text-foreground"
                      >
                        {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                  )}

                  {formError && (
                    <p role="alert" className="flex items-start gap-1.5 text-xs text-destructive">
                      <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>{formError}</span>
                    </p>
                  )}

                  {mediaType && !hasLoadedPreview && requiresLinkPassword && typeof preview.remaining_downloads === "number" && (
                    <p className="text-[11px] text-muted-foreground">
                      Note: previewing a password-protected link uses 1 download.
                    </p>
                  )}

                  <div className="flex flex-wrap items-center gap-2">
                    <Button type="submit" className="min-h-[44px] min-w-[130px] flex-1 sm:min-h-[40px]" disabled={busy || isExhausted}>
                      {busy ? (
                        <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                      ) : (
                        <Download className="h-4 w-4" />
                      )}
                      {busy ? "Preparing…" : "Download"}
                    </Button>
                    {mediaType && !hasLoadedPreview && (
                      <Button
                        type="button"
                        variant="outline"
                        className="min-h-[44px] shrink-0 gap-1.5 px-3 text-xs sm:min-h-[40px]"
                        disabled={previewBusy || isExhausted}
                        onClick={() => void loadInlinePreview(false)}
                      >
                        {previewBusy ? (
                          <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                        ) : (
                          <Eye className="h-4 w-4" />
                        )}
                        Preview
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="outline"
                      size="icon"
                      className="h-11 w-11 shrink-0 sm:h-10 sm:w-10"
                      onClick={() =>
                        void copyWithFeedback(
                          "share-url",
                          typeof window !== "undefined" ? window.location.href : "",
                          "Link copied"
                        )
                      }
                      title="Copy link"
                      aria-label="Copy link"
                    >
                      {copiedKey === "share-url" ? (
                        <Check className="gs-check-pop h-4 w-4 text-signal-ink" />
                      ) : (
                        <Copy className="h-4 w-4" />
                      )}
                    </Button>
                    {canNativeShare && (
                      <Button
                        type="button"
                        variant="outline"
                        className="min-h-[44px] shrink-0 gap-1.5 px-3 text-xs sm:min-h-[40px]"
                        onClick={() => void handleNativeShare()}
                        title="Share link"
                        aria-label="Share link"
                      >
                        <Share2 className="h-4 w-4" />
                        <span>Share…</span>
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="outline"
                      size="icon"
                      className="h-11 w-11 shrink-0 sm:h-10 sm:w-10"
                      onClick={() => setShowQR((v) => !v)}
                      title="Show QR"
                      aria-label="Show QR"
                    >
                      <QrCode className="h-4 w-4" />
                    </Button>
                  </div>
                  <p className="text-center text-[11px] text-muted-foreground">
                    Private direct transfer — verified intact before download.
                  </p>
                </form>
              )}

              {showQR && token && (
                <div className="gs-bar-enter flex flex-col items-center gap-2 pt-1">
                  <div className="rounded-xl border border-border bg-white p-3">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={`/api/v1/s/${encodeURIComponent(token)}/qr`} alt="Share QR" className="h-40 w-40" />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    {isFunnelHost ? "Scan from any device" : "Scan from any device on the same Wi-Fi"}
                  </p>
                </div>
              )}

              {(manifest || digest) && (
                <div className="rounded-xl border border-border/60 bg-background/50">
                  <button
                    type="button"
                    onClick={() => setShowProvenance((v) => !v)}
                    className="flex min-h-[44px] w-full items-center justify-between gap-2 px-3 py-2 text-left text-[11px] text-muted-foreground transition-colors hover:text-foreground sm:min-h-[40px]"
                  >
                    <span className="inline-flex min-w-0 items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
                      <span className="truncate font-medium text-foreground">
                        {manifest ? "Verified authentic" : "Integrity check"}
                      </span>
                    </span>
                    <span className="inline-flex shrink-0 items-center gap-1.5 text-[11px]">
                      <span>Technical details</span>
                      <ChevronDown
                        className={cn(
                          "h-3.5 w-3.5 transition-transform duration-150",
                          showProvenance && "rotate-180"
                        )}
                      />
                    </span>
                  </button>

                  {showProvenance && (
                    <div className="gs-bar-enter space-y-2 border-t border-border/60 px-3 py-3 font-mono text-[11px]">
                      {digest && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="shrink-0 text-muted-foreground">SHA-384</span>
                          <div className="flex min-w-0 items-center gap-1">
                            <span className="min-w-0 truncate text-foreground" title={digest}>
                              {truncateHash(digest, 12, 8)}
                            </span>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8 shrink-0 text-muted-foreground hover:text-foreground"
                              onClick={() => void copyWithFeedback("sha384", digest, "Copied SHA-384 digest")}
                              aria-label="Copy SHA-384 digest"
                              title="Copy SHA-384"
                            >
                              {copiedKey === "sha384" ? (
                                <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                              ) : (
                                <Copy className="h-3.5 w-3.5" />
                              )}
                            </Button>
                          </div>
                        </div>
                      )}
                      {manifest && (
                        <>
                          <div className="flex items-center justify-between gap-2">
                            <span className="shrink-0 text-muted-foreground">Algorithm</span>
                            <span className="truncate text-foreground">
                              FIPS 204 {manifest.algorithm}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="shrink-0 text-muted-foreground">Key ID</span>
                            <span className="min-w-0 truncate text-foreground" title={manifest.key_id}>
                              {manifest.key_id}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span className="shrink-0 text-muted-foreground">Signed At</span>
                            <span className="truncate text-foreground tabular-nums">
                              {formatDateTime(manifest.signed_at)}
                            </span>
                          </div>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="mt-1 h-9 w-full font-sans text-xs"
                            onClick={() => {
                              const blob = new Blob([JSON.stringify(manifest, null, 2)], {
                                type: "application/json",
                              });
                              downloadBlobSafely(blob, `${preview.file_name}.manifest.json`);
                              toast.success("Downloaded verification receipt");
                            }}
                          >
                            <Download className="h-3.5 w-3.5" /> Download .manifest.json
                          </Button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
