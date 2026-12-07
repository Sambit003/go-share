"use client";

import * as React from "react";
import { Download, Lock, QrCode, ShieldCheck, AlertCircle } from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { api, FileManifest, PublicLinkPreview } from "@/lib/api";
import { formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

export default function PublicSharePage() {
  const [token, setToken] = React.useState("");
  const [preview, setPreview] = React.useState<PublicLinkPreview | null>(null);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [error, setError] = React.useState("");
  const [linkPassword, setLinkPassword] = React.useState("");
  const [passphrase, setPassphrase] = React.useState("");
  const [showQR, setShowQR] = React.useState(false);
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

  const handleDownload = async () => {
    if (!token || !preview) return;
    setBusy(true);
    try {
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
      const blob = await resp.blob();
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

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-gradient-to-b from-background via-background to-sky-950/15 p-4">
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
                    <CardDescription className="mt-1">
                      {formatBytes(preview.size)} · {preview.content_type}
                    </CardDescription>
                  </div>
                  <Badge variant={preview.encryption_mode === "none" ? "secondary" : "success"}>
                    <Lock className="h-3 w-3" /> {preview.encryption_mode}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3 font-mono text-xs">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">SHA-384</span>
                    <span>{truncateHash(preview.sha384 || preview.sha256, 14, 10)}</span>
                  </div>
                  {preview.expires_at && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Expires</span>
                      <span>{formatDateTime(preview.expires_at)}</span>
                    </div>
                  )}
                  {typeof preview.remaining_downloads === "number" && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Downloads Left</span>
                      <span>{preview.remaining_downloads}</span>
                    </div>
                  )}
                </div>

                {(preview.requires_link_password || preview.has_password) && (
                  <Input
                    type="password"
                    placeholder="Enter share link password"
                    value={linkPassword}
                    onChange={(e) => setLinkPassword(e.target.value)}
                  />
                )}
                {(preview.requires_file_passphrase || preview.encryption_mode === "passphrase") && (
                  <Input
                    type="password"
                    placeholder="Enter zero-knowledge decryption passphrase"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                )}

                <div className="flex gap-2">
                  <Button className="flex-1" disabled={busy} onClick={handleDownload}>
                    <Download className="h-4 w-4" /> {busy ? "Decrypting..." : "Download File"}
                  </Button>
                  <Button variant="outline" size="icon" onClick={() => setShowQR((v) => !v)} title="Show QR">
                    <QrCode className="h-4 w-4" />
                  </Button>
                </div>

                {showQR && token && (
                  <div className="flex justify-center rounded-xl border bg-muted/20 p-4">
                    <div className="rounded-lg bg-white p-2.5">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img src={`/api/v1/s/${encodeURIComponent(token)}/qr`} alt="Share QR" className="h-40 w-40" />
                    </div>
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
