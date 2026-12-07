"use client";

import * as React from "react";
import { AlertCircle, Download, Eye, Lock, QrCode, Share2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { api, FileManifest, PublicLinkPreview } from "@/lib/api";
import { formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

function previewMediaType(preview: PublicLinkPreview): "image" | "video" | "audio" | null {
  const ct = (preview.content_type || "").toLowerCase();
  const ext = (preview.file_name.split(".").pop() || "").toLowerCase();
  if (ct.startsWith("image/") || ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext)) return "image";
  if (ct.startsWith("video/") || ["mp4", "webm", "mov", "m4v"].includes(ext)) return "video";
  if (ct.startsWith("audio/") || ["mp3", "wav", "ogg", "m4a"].includes(ext)) return "audio";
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
        // user cancelled native sheet
      }
    }
    await navigator.clipboard.writeText(shareURL).catch(() => {});
    toast.success("Link copied to clipboard");
  };

  const mediaType = preview ? previewMediaType(preview) : null;

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-gradient-to-b from-background via-background to-sky-950/15 px-4 pb-[calc(1.25rem+env(safe-area-inset-bottom,0px))] pt-[calc(1.25rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-lg space-y-6">
        <div className="flex justify-center">
          <BrandWordmark size={42} live />
        </div>

        <Card className="shadow-xl">
          {error ? (
            <CardContent className="flex flex-col items-center py-10 text-center">
              <AlertCircle className="h-10 w-10 text-destructive" />
              <p className="mt-3 text-base font-semibold">Share Link Unavailable</p>
              <p className="mt-1 text-sm text-muted-foreground">{error}</p>
            </CardContent>
          ) : !preview ? (
            <CardContent className="py-10 text-center text-sm text-muted-foreground">
              Loading encrypted share link metadata...
            </CardContent>
          ) : (
            <>
              <CardHeader>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <CardTitle className="truncate">{preview.file_name}</CardTitle>
                    <CardDescription className="mt-1 tabular-nums">
                      {formatBytes(preview.size)} · {preview.content_type}
                    </CardDescription>
                  </div>
                  <Badge variant={preview.encryption_mode === "none" ? "secondary" : "success"} className="shrink-0">
                    <Lock className="h-3 w-3" /> {preview.encryption_mode}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {mediaURL && mediaType && (
                  <div className="flex items-center justify-center overflow-hidden rounded-xl border bg-muted/25 p-2">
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

                <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3 font-mono text-xs tabular-nums">
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">SHA-384</span>
                    <span>{truncateHash(preview.sha384 || preview.sha256, 14, 10)}</span>
                  </div>
                  {preview.expires_at && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Expires</span>
                      <span>{formatDateTime(preview.expires_at)}</span>
                    </div>
                  )}
                  {typeof preview.remaining_downloads === "number" && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Downloads Left</span>
                      <span>{preview.remaining_downloads}</span>
                    </div>
                  )}
                </div>

                {(preview.requires_link_password || preview.has_password) && (
                  <Input
                    type="password"
                    placeholder="Enter share link password"
                    enterKeyHint="go"
                    value={linkPassword}
                    onChange={(e) => setLinkPassword(e.target.value)}
                  />
                )}
                {(preview.requires_file_passphrase || preview.encryption_mode === "passphrase") && (
                  <Input
                    type="password"
                    placeholder="Enter zero-knowledge decryption passphrase"
                    enterKeyHint="go"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                )}

                <div className="flex gap-2">
                  <Button className="flex-1" disabled={busy} onClick={handleDownload}>
                    <Download className="h-4 w-4" /> {busy ? "Decrypting..." : "Download File"}
                  </Button>
                  {mediaType && !mediaURL && (
                    <Button
                      variant="outline"
                      size="icon"
                      disabled={previewBusy}
                      onClick={handleInlinePreview}
                      title="Preview media inline"
                      aria-label="Preview media inline"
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
                  <div className="flex flex-col items-center gap-2 rounded-xl border bg-muted/20 p-4">
                    <div className="rounded-lg bg-white p-2.5 shadow-sm">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img src={`/api/v1/s/${encodeURIComponent(token)}/qr`} alt="Share QR" className="h-40 w-40" />
                    </div>
                    <p className="text-[11px] text-muted-foreground">Scan from any phone on the same Wi-Fi</p>
                  </div>
                )}

                {manifest && (
                  <>
                    <Separator />
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <span className="inline-flex items-center gap-1.5 text-emerald-500">
                        <ShieldCheck className="h-4 w-4" /> Signed with {manifest.algorithm}
                      </span>
                      <span className="font-mono">kid={manifest.key_id.slice(0, 12)}</span>
                    </div>
                  </>
                )}
              </CardContent>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
