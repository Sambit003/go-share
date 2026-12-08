"use client";

import * as React from "react";
import { AlertTriangle, Check, Copy, Eye, EyeOff, Link2, QrCode, ShieldCheck, Trash2, UserPlus } from "lucide-react";
import { toast } from "sonner";
import { useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileManifest, FileRecord, ShareLink } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

function maskShareURL(rawURL: string): string {
  if (!rawURL) return "";
  try {
    const u = new URL(rawURL);
    if (u.pathname.startsWith("/s/")) {
      return `${u.origin}/s/••••••••••••`;
    }
    return `${u.origin}/••••••••`;
  } catch {
    return "https://••••/s/••••••••••••";
  }
}

export const ShareDialog = React.memo(function ShareDialog({
  file,
  onClose,
}: {
  file: FileRecord | null;
  onClose: () => void;
}) {
  const { privacyMode } = useSecurityUX();
  const [ttl, setTtl] = React.useState("3600");
  const [maxDl, setMaxDl] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [createdToken, setCreatedToken] = React.useState("");
  const [createdShareURL, setCreatedShareURL] = React.useState("");
  const [createdHasPassword, setCreatedHasPassword] = React.useState(false);
  const [linkRevealed, setLinkRevealed] = React.useState(false);
  const [links, setLinks] = React.useState<ShareLink[]>([]);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [shareEmail, setShareEmail] = React.useState("");
  const [shareRole, setShareRole] = React.useState<"viewer" | "editor">("viewer");
  const [copied, setCopied] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    if (!file) return;
    let active = true;
    setCreatedToken("");
    setCreatedShareURL("");
    setCreatedHasPassword(false);
    setLinkRevealed(false);
    setPassword("");
    setCopied(false);
    setLinks([]);
    setManifest(null);
    api
      .listShareLinks(file.id)
      .then((res) => {
        if (active) setLinks(res.items || []);
      })
      .catch(() => {
        if (active) setLinks([]);
      });
    api
      .getManifest(file.id)
      .then((m) => {
        if (active) setManifest(m);
      })
      .catch(() => {
        if (active) setManifest(null);
      });
    return () => {
      active = false;
    };
  }, [file]);

  if (!file) return null;

  const shareURL =
    createdShareURL ||
    (createdToken && typeof window !== "undefined"
      ? `${window.location.origin}/s/${encodeURIComponent(createdToken)}`
      : "");

  const handleCreateLink = async () => {
    setBusy(true);
    try {
      const body: { expires_in_seconds?: number; max_downloads?: number; password?: string } = {};
      const ttlNum = parseInt(ttl, 10);
      const maxNum = parseInt(maxDl, 10);
      if (ttlNum > 0) body.expires_in_seconds = ttlNum;
      if (maxNum > 0) body.max_downloads = maxNum;
      const hadPassword = password.length > 0;
      if (hadPassword) body.password = password;
      const res = await api.createShareLink(file.id, body);
      setCreatedToken(res.token);
      setCreatedShareURL(res.share_url || "");
      setCreatedHasPassword(hadPassword);
      setLinkRevealed(false);
      setPassword("");
      toast.success("Public share link & QR created");
      const updated = await api.listShareLinks(file.id);
      setLinks(updated.items || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create share link");
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (linkId: string) => {
    try {
      await api.revokeShareLink(linkId);
      setLinks((prev) => prev.filter((l) => l.id !== linkId));
      toast.success("Share link revoked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Revoke failed");
    }
  };

  const handleShareUser = async () => {
    if (!shareEmail.trim()) return;
    setBusy(true);
    try {
      await api.shareWithUser(file.id, shareEmail.trim(), shareRole);
      toast.success(`Shared with ${shareEmail.trim()} (${shareRole})`);
      setShareEmail("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Share failed");
    } finally {
      setBusy(false);
    }
  };

  const copyURL = async () => {
    if (!shareURL) return;
    const ok = await safeCopyText(shareURL);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
    toast.success("Share URL copied");
  };

  return (
    <Dialog open={!!file} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl p-4 sm:p-6">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="truncate">Share &amp; Provenance: {file.name}</DialogTitle>
          <DialogDescription>
            Create expiring QR links, share directly with LAN accounts, or inspect the FIPS 204 ML-DSA-87 signature.
          </DialogDescription>
        </DialogHeader>

        <Tabs defaultValue="links" className="min-w-0">
          <TabsList className="grid w-full grid-cols-3">
            <TabsTrigger value="links" className="px-2 text-xs sm:px-3 sm:text-sm">
              <Link2 className="mr-1 h-3.5 w-3.5 shrink-0" /> <span className="truncate">Link</span>
            </TabsTrigger>
            <TabsTrigger value="users" className="px-2 text-xs sm:px-3 sm:text-sm">
              <UserPlus className="mr-1 h-3.5 w-3.5 shrink-0" /> <span className="truncate">LAN User</span>
            </TabsTrigger>
            <TabsTrigger value="manifest" className="px-2 text-xs sm:px-3 sm:text-sm">
              <ShieldCheck className="mr-1 h-3.5 w-3.5 shrink-0" /> <span className="truncate">ML-DSA</span>
            </TabsTrigger>
          </TabsList>

          <TabsContent value="links" className="space-y-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                type="number"
                inputMode="numeric"
                min={60}
                value={ttl}
                onChange={(e) => setTtl(e.target.value)}
                placeholder="TTL seconds"
              />
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                value={maxDl}
                onChange={(e) => setMaxDl(e.target.value)}
                placeholder="Max downloads"
              />
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Optional password"
              />
            </div>
            <Button onClick={handleCreateLink} disabled={busy} className="w-full">
              <QrCode className="h-4 w-4" /> Generate Share Link &amp; QR Code
            </Button>

            {shareURL && (
              <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border bg-muted/30 p-4">
                {!createdHasPassword && (
                  <div className="flex w-full items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    <span>No password set — anyone on this LAN with the link can download.</span>
                  </div>
                )}
                <div className="flex w-full min-w-0 items-center gap-2">
                  <Input
                    readOnly
                    value={linkRevealed && !privacyMode ? shareURL : maskShareURL(shareURL)}
                    className="min-w-0 flex-1 font-mono text-xs"
                  />
                  {!privacyMode && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="shrink-0"
                      onClick={() => setLinkRevealed((v) => !v)}
                      aria-label={linkRevealed ? "Hide share link & QR" : "Reveal share link & QR"}
                      title={linkRevealed ? "Hide share link & QR" : "Reveal share link & QR"}
                    >
                      {linkRevealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </Button>
                  )}
                  <Button
                    variant="secondary"
                    size="icon"
                    className="shrink-0"
                    onClick={copyURL}
                    aria-label="Copy share link"
                    title="Copy share link (without revealing)"
                  >
                    {copied ? <Check className="gs-check-pop h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
                  </Button>
                </div>
                <div className="relative rounded-lg bg-white p-2.5 shadow-sm">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={`/api/v1/s/${encodeURIComponent(createdToken)}/qr`}
                    alt="Share QR code"
                    className={cn(
                      "h-40 w-40 transition-[filter] duration-150",
                      (!linkRevealed || privacyMode) && "select-none blur-md"
                    )}
                  />
                  {(!linkRevealed || privacyMode) && (
                    <button
                      type="button"
                      disabled={privacyMode}
                      onClick={() => setLinkRevealed(true)}
                      className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-lg bg-background/60 text-xs font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
                    >
                      <Eye className="h-4 w-4" />
                      <span>{privacyMode ? "Masked in Privacy Mode" : "Click to Reveal QR"}</span>
                    </button>
                  )}
                </div>
                <p className="text-center text-[11px] text-muted-foreground">
                  Scan from any phone on the same Wi-Fi network (uses direct LAN IP).
                </p>
              </div>
            )}

            {links.length > 0 && (
              <div className="space-y-2">
                <Separator />
                <p className="text-xs font-medium text-muted-foreground">Active Share Links ({links.length})</p>
                <div className="max-h-36 space-y-1.5 overflow-y-auto overscroll-contain">
                  {links.map((l) => (
                    <div key={l.id} className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono">{l.id.slice(0, 8)}</span>
                          {l.has_password && <Badge variant="secondary">Password</Badge>}
                          <Badge variant="outline">
                            {l.download_count}
                            {l.max_downloads ? ` / ${l.max_downloads}` : ""} downloads
                          </Badge>
                        </div>
                        <p className="truncate text-muted-foreground">
                          {l.expires_at ? `Expires ${formatDateTime(l.expires_at)}` : "No expiration"}
                        </p>
                      </div>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8 shrink-0 text-destructive"
                        onClick={() => handleRevoke(l.id)}
                        aria-label={`Revoke link ${l.id.slice(0, 8)}`}
                        title="Revoke share link"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </TabsContent>

          <TabsContent value="users" className="space-y-3">
            <p className="text-xs text-muted-foreground">
              Grant direct access to another account registered on this node or any paired LAN node.
            </p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                type="email"
                placeholder="collaborator@lan.local"
                className="min-w-0 flex-1"
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
              />
              <Select value={shareRole} onValueChange={(v) => setShareRole(v as "viewer" | "editor")}>
                <SelectTrigger className="w-full sm:w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="viewer">Viewer</SelectItem>
                  <SelectItem value="editor">Editor</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Button onClick={handleShareUser} disabled={busy || !shareEmail.trim()} className="w-full">
              Share With User
            </Button>
          </TabsContent>

          <TabsContent value="manifest" className="space-y-3">
            {manifest ? (
              <div className="space-y-2 rounded-lg border bg-muted/30 p-3 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Algorithm</span>
                  <Badge variant="success" className="shrink-0">{manifest.algorithm}</Badge>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Key ID</span>
                  <span className="min-w-0 truncate">{manifest.key_id}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">SHA-384</span>
                  <span className="min-w-0 truncate">{truncateHash(manifest.sha384 || manifest.sha256, 12, 10)}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Signed At</span>
                  <span className="min-w-0 truncate">{formatDateTime(manifest.signed_at)}</span>
                </div>
                <Separator />
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: "application/json" });
                    downloadBlobSafely(blob, `${file.name}.manifest.json`);
                  }}
                >
                  Download Signed Manifest (.json)
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">Manifest unavailable for this file.</p>
            )}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
});
