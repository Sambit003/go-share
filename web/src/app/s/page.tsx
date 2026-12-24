"use client";

import * as React from "react";
import { AlertCircle, Download, Eye, Globe, Loader2, Lock, QrCode, Share2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api, FileManifest, PublicLinkPreview } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

function previewMediaType(preview: PublicLinkPreview): "image" | "video" | "audio" | null {
  const ct = (preview.content_type || "").toLowerCase();
  const ext = (preview.file_name.split(".").pop() || "").toLowerCase();
  if ((ct.startsWith("image/") && !ct.includes("svg")) || ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext)) {
    return "image";
  }
  if (ct.startsWith("video/") || ["mp4", "webm", "mov", "m4v"].includes(ext)) return "video";
  if (ct.startsWith("audio/") || ["mp3", "wav", "ogg", "m4a", "flac"].includes(ext)) return "audio";
  return null;
}

export default function PublicSharePage() {
  const [token, setToken] = React.useState("");
  const [preview, setPreview] = React.useState<PublicLinkPreview | null>(null);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [error, setError] = React.useState("");
  const [linkPassword, setLinkPassword] = React.useState("");
  const [passphrase, setPassphrase] = React.useState("");
  const [showQR, setShowQR] = React.useState(false);
  const [mediaURL, setMediaURL] = React.useState("");
  const [previewBusy, setPreviewBusy] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [isFunnelHost, setIsFunnelHost] = React.useState(false);

  const dlAbortRef = React.useRef<AbortController | null>(null);
  const mediaURLRef = React.useRef("");
  mediaURLRef.current = mediaURL;

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setIsFunnelHost(/\.ts\.net$/i.test(window.location.hostname));
    const parts = window.location.pathname.split("/").filter(Boolean);
    const queryTok = new URLSearchParams(window.location.search).get("t") || "";
    const tok = parts[0] === "s" && parts[1] ? decodeURIComponent(parts[1]) : queryTok.trim();
    if (!tok) {
      setError("Missing share token in URL.");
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
        setError(err instanceof Error ? err.message : "Share link unavailable");
      });
    return () => controller.abort();
  }, []);

  React.useEffect(() => {
    return () => {
      dlAbortRef.current?.abort();
      if (mediaURLRef.current) URL.revokeObjectURL(mediaURLRef.current);
    };
  }, []);

  const fetchDecryptedBlob = async (isPreview = false): Promise<{ blob: Blob; remainingDownloads: number | null }> => {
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
      throw new Error(err.error || `Download failed (HTTP ${resp.status})`);
    }
    const remHeader = resp.headers.get("X-GoShare-Remaining-Downloads");
    const parsedRem = remHeader !== null && remHeader !== "" ? Number(remHeader) : Number.NaN;
    const remainingDownloads = Number.isFinite(parsedRem) && parsedRem >= 0 ? parsedRem : null;
    const blob = await resp.blob();
    return { blob, remainingDownloads };
  };

  const handleDownload = async () => {
    if (!token || !preview) return;
    setBusy(true);
    try {
      // Reuse already-decrypted mediaURL directly instead of double-buffering into a second Blob!
      if (mediaURL) {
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
      toast.success(`Downloaded ${preview.file_name}`);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      toast.error(err instanceof Error ? err.message : "Download failed");
    } finally {
      setBusy(false);
    }
  };

  const handleInlinePreview = async () => {
    if (!token || !preview) return;
    setPreviewBusy(true);
    try {
      const { blob, remainingDownloads } = await fetchDecryptedBlob(true);
      const url = URL.createObjectURL(blob);
      setMediaURL((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return url;
      });
      if (remainingDownloads !== null) {
        setPreview((prev) => (prev ? { ...prev, remaining_downloads: remainingDownloads } : prev));
      }
      setLinkPassword("");
      setPassphrase("");
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      toast.error(err instanceof Error ? err.message : "Preview failed");
    } finally {
      setPreviewBusy(false);
    }
  };

  const handleNativeShare = async () => {
    const shareURL = typeof window !== "undefined" ? window.location.href : "";
    if (!shareURL) return;
    if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
      try {
        await navigator.share({ title: preview?.file_name || "Go-Share File", url: shareURL });
        return;
      } catch {
        // user cancelled
      }
    }
    const ok = await safeCopyText(shareURL);
    if (ok) toast.success("Link copied");
  };

  const mediaType = preview ? previewMediaType(preview) : null;

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-md space-y-6">
        <div className="flex justify-center">
          <BrandWordmark size={26} />
        </div>

        <div className="overflow-hidden rounded-2xl border border-border/80 bg-card shadow-sm">
          {error ? (
            <div className="flex flex-col items-center px-6 py-12 text-center">
              <AlertCircle className="h-8 w-8 text-destructive" />
              <p className="mt-3 text-base font-semibold">Link Unavailable</p>
              <p className="mt-1 text-sm text-muted-foreground">{error}</p>
            </div>
          ) : !preview ? (
            <div className="space-y-3 p-6">
              <Skeleton className="h-6 w-2/3" />
              <Skeleton className="h-4 w-1/2" />
              <Skeleton className="mt-4 h-24 w-full" />
              <Skeleton className="h-9 w-full" />
            </div>
          ) : (
            <div className="space-y-5 p-5 sm:p-6">
              {isFunnelHost && (
                <div className="space-y-1 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3 py-2">
                  <Badge variant="warning" className="gap-1">
                    <Globe className="h-3 w-3" />
                    Public Internet Guest Link (Funnel)
                  </Badge>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    Tailscale Funnel is best for quick guest drops/links; use Tailnet Overlay for multi-GB builds.
                  </p>
                </div>
              )}

              <div className="min-w-0">
                <h1 className="truncate text-lg font-semibold tracking-[-0.02em] text-foreground">
                  {preview.file_name}
                </h1>
                <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground tabular-nums">
                  <span className="shrink-0">{formatBytes(preview.size)}</span>
                  <span aria-hidden="true">·</span>
                  <span className="min-w-0 truncate">{preview.content_type}</span>
                  {preview.encryption_mode !== "none" && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="inline-flex shrink-0 items-center gap-1 capitalize">
                        <Lock className="h-3 w-3" /> {preview.encryption_mode}
                      </span>
                    </>
                  )}
                </p>
              </div>

              {mediaURL && mediaType && (
                <div className="gs-bar-enter flex items-center justify-center overflow-hidden rounded-xl border border-border/60 bg-background p-2">
                  {mediaType === "image" && (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img src={mediaURL} alt={preview.file_name} decoding="async" className="max-h-72 rounded-lg object-contain" />
                  )}
                  {mediaType === "video" && (
                    <video src={mediaURL} controls playsInline className="max-h-72 w-full rounded-lg" />
                  )}
                  {mediaType === "audio" && <audio src={mediaURL} controls className="w-full" />}
                </div>
              )}

              <dl className="divide-y divide-border/60 border-y border-border/60 text-xs tabular-nums">
                <div className="flex items-center justify-between gap-3 py-2.5">
                  <dt className="shrink-0 text-muted-foreground">SHA-384</dt>
                  <dd className="min-w-0 truncate font-mono text-foreground">
                    {truncateHash(preview.sha384 || preview.sha256, 12, 8)}
                  </dd>
                </div>
                {preview.expires_at && (
                  <div className="flex items-center justify-between gap-3 py-2.5">
                    <dt className="shrink-0 text-muted-foreground">Expires</dt>
                    <dd className="min-w-0 truncate text-foreground">{formatDateTime(preview.expires_at)}</dd>
                  </div>
                )}
                {typeof preview.remaining_downloads === "number" && (
                  <div className="flex items-center justify-between gap-3 py-2.5">
                    <dt className="shrink-0 text-muted-foreground">Downloads remaining</dt>
                    <dd className="font-mono text-foreground">{preview.remaining_downloads}</dd>
                  </div>
                )}
              </dl>

              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleDownload();
                }}
              >
                {(preview.requires_link_password || preview.has_password) && (
                  <Input
                    type="password"
                    placeholder="Share link password"
                    enterKeyHint="go"
                    value={linkPassword}
                    onChange={(e) => setLinkPassword(e.target.value)}
                  />
                )}
                {(preview.requires_file_passphrase || preview.encryption_mode === "passphrase") && (
                  <Input
                    type="password"
                    placeholder="Zero-knowledge decryption passphrase"
                    enterKeyHint="go"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                )}

                <div className="flex gap-2">
                  <Button type="submit" className="flex-1" disabled={busy}>
                    {busy ? (
                      <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                    ) : (
                      <Download className="h-4 w-4" />
                    )}
                    {busy ? "Decrypting..." : "Download"}
                  </Button>
                  {mediaType && !mediaURL && (
                    <Button
                      type="button"
                      variant="outline"
                      size="icon"
                      disabled={previewBusy}
                      onClick={handleInlinePreview}
                      title="Preview media"
                      aria-label="Preview media"
                    >
                      {previewBusy ? (
                        <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </Button>
                  )}
                  <Button type="button" variant="outline" size="icon" onClick={handleNativeShare} title="Share link" aria-label="Share link">
                    <Share2 className="h-4 w-4" />
                  </Button>
                  <Button type="button" variant="outline" size="icon" onClick={() => setShowQR((v) => !v)} title="Show QR" aria-label="Show QR">
                    <QrCode className="h-4 w-4" />
                  </Button>
                </div>
              </form>

              {showQR && token && (
                <div className="gs-bar-enter flex flex-col items-center gap-2 pt-1">
                  <div className="rounded-xl bg-white p-3">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={`/api/v1/s/${encodeURIComponent(token)}/qr`} alt="Share QR" className="h-40 w-40" />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    {isFunnelHost ? "Scan from any device" : "Scan from any device on the same Wi-Fi"}
                  </p>
                </div>
              )}

              {manifest && (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-500" /> {manifest.algorithm} signed
                  </span>
                  <span className="font-mono">{manifest.key_id.slice(0, 12)}</span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
