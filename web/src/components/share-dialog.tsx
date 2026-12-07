"use client";

import * as React from "react";
import { Check, Copy, Link2, QrCode, ShieldCheck, Trash2, UserPlus } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileManifest, FileRecord, ShareLink } from "@/lib/api";
import { formatDateTime, truncateHash } from "@/lib/utils";

export function ShareDialog({
  file,
  onClose,
}: {
  file: FileRecord | null;
  onClose: () => void;
}) {
  const [ttl, setTtl] = React.useState("3600");
  const [maxDl, setMaxDl] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [createdToken, setCreatedToken] = React.useState("");
  const [createdShareURL, setCreatedShareURL] = React.useState("");
  const [links, setLinks] = React.useState<ShareLink[]>([]);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [shareEmail, setShareEmail] = React.useState("");
  const [shareRole, setShareRole] = React.useState<"viewer" | "editor">("viewer");
  const [copied, setCopied] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!file) return;
    setCreatedToken("");
    setCreatedShareURL("");
    setPassword("");
    setManifest(null);
    api.listShareLinks(file.id).then((res) => setLinks(res.items || [])).catch(() => setLinks([]));
    api.getManifest(file.id).then(setManifest).catch(() => setManifest(null));
  }, [file]);

  if (!file) return null;

  const shareURL =
    createdShareURL ||
    (createdToken && typeof window !== "undefined" ? `${window.location.origin}/s/${createdToken}` : "");

  const handleCreateLink = async () => {
    setBusy(true);
    try {
      const body: { expires_in_seconds?: number; max_downloads?: number; password?: string } = {};
      const ttlNum = parseInt(ttl, 10);
      const maxNum = parseInt(maxDl, 10);
      if (ttlNum > 0) body.expires_in_seconds = ttlNum;
      if (maxNum > 0) body.max_downloads = maxNum;
      if (password) body.password = password;
      const res = await api.createShareLink(file.id, body);
      setCreatedToken(res.token);
      setCreatedShareURL(res.share_url || "");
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
    await navigator.clipboard.writeText(shareURL).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
    toast.success("Share URL copied");
  };

  return (
    <Dialog open={!!file} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle className="truncate pr-6">Share &amp; Provenance: {file.name}</DialogTitle>
          <DialogDescription>
            Create expiring QR links, share directly with LAN accounts, or inspect the FIPS 204 ML-DSA-87 signature.
          </DialogDescription>
        </DialogHeader>

        <Tabs defaultValue="links">
          <TabsList className="grid w-full grid-cols-3">
            <TabsTrigger value="links">
              <Link2 className="mr-1.5 h-3.5 w-3.5" /> Public Link
            </TabsTrigger>
            <TabsTrigger value="users">
              <UserPlus className="mr-1.5 h-3.5 w-3.5" /> LAN User
            </TabsTrigger>
            <TabsTrigger value="manifest">
              <ShieldCheck className="mr-1.5 h-3.5 w-3.5" /> ML-DSA-87
            </TabsTrigger>
          </TabsList>

          <TabsContent value="links" className="space-y-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                type="number"
                min={60}
                value={ttl}
                onChange={(e) => setTtl(e.target.value)}
                placeholder="TTL seconds"
              />
              <Input
                type="number"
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
              <div className="flex flex-col items-center gap-3 rounded-xl border bg-muted/30 p-4">
                <div className="flex w-full items-center gap-2">
                  <Input readOnly value={shareURL} className="font-mono text-xs" />
                  <Button variant="secondary" size="icon" onClick={copyURL}>
                    {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
                  </Button>
                </div>
                <div className="rounded-lg bg-white p-2.5 shadow-sm">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img src={`/api/v1/s/${createdToken}/qr`} alt="Share QR code" className="h-40 w-40" />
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
                <div className="max-h-36 space-y-1.5 overflow-y-auto">
                  {links.map((l) => (
                    <div key={l.id} className="flex items-center justify-between rounded-lg border px-3 py-2 text-xs">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono">{l.id.slice(0, 8)}</span>
                          {l.has_password && <Badge variant="secondary">Password</Badge>}
                          <Badge variant="outline">
                            {l.download_count}
                            {l.max_downloads ? ` / ${l.max_downloads}` : ""} downloads
                          </Badge>
                        </div>
                        <p className="text-muted-foreground">
                          {l.expires_at ? `Expires ${formatDateTime(l.expires_at)}` : "No expiration"}
                        </p>
                      </div>
                      <Button variant="ghost" size="icon" className="h-7 w-7 text-destructive" onClick={() => handleRevoke(l.id)}>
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
            <div className="flex gap-2">
              <Input
                type="email"
                placeholder="collaborator@lan.local"
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
              />
              <Select value={shareRole} onValueChange={(v) => setShareRole(v as "viewer" | "editor")}>
                <SelectTrigger className="w-32">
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
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Algorithm</span>
                  <Badge variant="success">{manifest.algorithm}</Badge>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">Key ID</span>
                  <span className="truncate">{manifest.key_id}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">SHA-384</span>
                  <span>{truncateHash(manifest.sha384 || manifest.sha256, 16, 12)}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">Signed At</span>
                  <span>{formatDateTime(manifest.signed_at)}</span>
                </div>
                <Separator />
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: "application/json" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `${file.name}.manifest.json`;
                    a.click();
                    URL.revokeObjectURL(url);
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
}
