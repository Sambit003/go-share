"use client";

import * as React from "react";
import { AlertCircle, Download, Eye, Lock, QrCode, Share2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, FileManifest, PublicLinkPreview } from "@/lib/api";
import { formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

function previewMediaType(preview: PublicLinkPreview): "image" | "video" | "audio" | null {
  const ct = (preview.content_type || "").toLowerCase();
  const ext = (preview.file_name.split(".").pop() || "").toLowerCase();
  if (ct.startsWith("image/") || ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext)) return "image";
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

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const parts = window.location.pathname.split("/").filter(Boolean);
    const queryTok = new URLSearchParams(window.location.search).get("t") || "";
    const tok = parts[0] === "s" && parts[1] ? decodeURIComponent(parts[1]) : queryTok.trim();
    if (!tok) {
      setError("Missing share token in URL.");
      return;
    }
    setToken(tok);
    api
      .inspectPublicLink(tok)
      .then((p) => {
        setPreview(p);
        api.getPublicManifest(tok).then(setManifest).catch(() => {});
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Share link unavailable"));
  }, []);

  React.useEffect(() => {
    return () => {
      if (mediaURL) URL.revokeObjectURL(mediaURL);
    };
  }, [mediaURL]);

  const fetchDecryptedBlob = async (): Promise<Blob> => {
    const resp = await fetch(`/api/v1/s/${encodeURIComponent(token)}/download`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password: linkPassword || undefined,
        passphrase: passphrase || undefined,
      }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || `Download failed (HTTP ${resp.status})`);
    }
    return resp.blob();
  };

  const handleDownload = async () => {
    if (!token || !preview) return;
    setBusy(true);
    try {
      const blob = mediaURL ? await fetch(mediaURL).then((r) => r.blob()) : await fetchDecryptedBlob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = preview.file_name;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Downloaded ${preview.file_name}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Download failed");
    } finally {
      setBusy(false);
    }
  };

  const handleInlinePreview = async () => {
    if (!token || !preview) return;
    setPreviewBusy(true);
    try {
      const blob = await fetchDecryptedBlob();
      const url = URL.createObjectURL(blob);
      setMediaURL((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return url;
      });
    } catch (err) {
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
    await navigator.clipboard.writeText(shareURL).catch(() => {});
    toast.success("Link copied");
  };

  const mediaType = preview ? previewMediaType(preview) : null;

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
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
            <div className="px-6 py-12 text-center text-sm text-muted-foreground">
              Loading share link...
            </div>
          ) : (
            <div className="space-y-5 p-6">
              <div>
                <h1 className="truncate text-lg font-semibold tracking-[-0.02em] text-foreground">
                  {preview.file_name}
                </h1>
                <p className="mt-1 flex items-center gap-2 text-xs text-muted-foreground tabular-nums">
                  <span>{formatBytes(preview.size)}</span>
                  <span>·</span>
                  <span className="truncate">{preview.content_type}</span>
                  {preview.encryption_mode !== "none" && (
                    <>
                      <span>·</span>
                      <span className="inline-flex items-center gap-1 capitalize">
                        <Lock className="h-3 w-3" /> {preview.encryption_mode}
                      </span>
                    </>
                  )}
                </p>
              </div>

              {mediaURL && mediaType && (
                <div className="flex items-center justify-center overflow-hidden rounded-xl border border-border/60 bg-background p-2">
                  {mediaType === "image" && (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img src={mediaURL} alt={preview.file_name} className="max-h-72 rounded-lg object-contain" />
                  )}
                  {mediaType === "video" && (
                    <video src={mediaURL} controls playsInline className="max-h-72 w-full rounded-lg" />
                  )}
                  {mediaType === "audio" && <audio src={mediaURL} controls className="w-full" />}
                </div>
              )}

              <dl className="divide-y divide-border/60 border-y border-border/60 text-xs tabular-nums">
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-muted-foreground">SHA-384</dt>
                  <dd className="font-mono text-foreground">{truncateHash(preview.sha384 || preview.sha256, 12, 8)}</dd>
                </div>
                {preview.expires_at && (
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-muted-foreground">Expires</dt>
                    <dd className="text-foreground">{formatDateTime(preview.expires_at)}</dd>
                  </div>
                )}
                {typeof preview.remaining_downloads === "number" && (
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-muted-foreground">Downloads remaining</dt>
                    <dd className="font-mono text-foreground">{preview.remaining_downloads}</dd>
                  </div>
                )}
              </dl>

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
                <Button className="flex-1" disabled={busy} onClick={handleDownload}>
                  <Download className="h-4 w-4" /> {busy ? "Decrypting..." : "Download"}
                </Button>
                {mediaType && !mediaURL && (
                  <Button
                    variant="outline"
                    size="icon"
                    disabled={previewBusy}
                    onClick={handleInlinePreview}
                    title="Preview media"
                    aria-label="Preview media"
                  >
                    <Eye className="h-4 w-4" />
                  </Button>
                )}
                <Button variant="outline" size="icon" onClick={handleNativeShare} title="Share link" aria-label="Share link">
                  <Share2 className="h-4 w-4" />
                </Button>
                <Button variant="outline" size="icon" onClick={() => setShowQR((v) => !v)} title="Show QR" aria-label="Show QR">
                  <QrCode className="h-4 w-4" />
                </Button>
              </div>

              {showQR && token && (
                <div className="flex flex-col items-center gap-2 pt-1">
                  <div className="rounded-xl bg-white p-3">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={`/api/v1/s/${encodeURIComponent(token)}/qr`} alt="Share QR" className="h-40 w-40" />
                  </div>
                  <p className="text-[11px] text-muted-foreground">Scan from any device on the same Wi-Fi</p>
                </div>
              )}

              {manifest && (
                <div className="flex items-center justify-between pt-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" /> {manifest.algorithm} signed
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
