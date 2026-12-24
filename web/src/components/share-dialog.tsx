"use client";

import * as React from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Link2,
  QrCode,
  ShieldCheck,
  Trash2,
  UserPlus,
  Wifi,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useSecurityUX } from "@/components/providers";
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

const TTL_PRESETS = [
  { label: "15m", seconds: 900 },
  { label: "1h", seconds: 3600 },
  { label: "4h", seconds: 14400 },
  { label: "24h", seconds: 86400 },
  { label: "7d", seconds: 604800 },
] as const;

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

const FUNNEL_BANDWIDTH_NOTE =
  "Tailscale Funnel is best for quick guest drops/links; use Tailnet Overlay for multi-GB builds.";

function resolveLinkScope(
  scope?: string,
  url?: string,
  wanMode?: string
): { kind: "public" | "overlay" | "lan"; label: string } {
  const s = (scope || "").toLowerCase();
  const mode = (wanMode || "").toLowerCase();
  const isTsNetURL = Boolean(url && /\.ts\.net(?:[:/?#]|$)/i.test(url));
  if (
    s === "public" ||
    s === "funnel" ||
    s === "guest-funnel" ||
    mode === "guest-funnel" ||
    (isTsNetURL && mode !== "overlay" && mode !== "tsnet")
  ) {
    return { kind: "public", label: "Public Internet Guest Link (Funnel)" };
  }
  if (
    s === "overlay" ||
    mode === "overlay" ||
    mode === "tsnet" ||
    (url && (/\.ts\.net\b|\.internal\b/i.test(url) || /\/\/100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(url)))
  ) {
    return { kind: "overlay", label: "Tailnet Overlay" };
  }
  return { kind: "lan", label: "Same Wi-Fi / LAN Only" };
}

export const ShareDialog = React.memo(function ShareDialog({
  file,
  onClose,
}: {
  file: FileRecord | null;
  onClose: () => void;
}) {
  const { setupStatus } = useAuth();
  const { privacyMode } = useSecurityUX();

  const [ttlSeconds, setTtlSeconds] = React.useState<number>(3600);
  const [customTtlMode, setCustomTtlMode] = React.useState(false);
  const [customTtlInput, setCustomTtlInput] = React.useState("3600");
  const [maxDl, setMaxDl] = React.useState("");
  const [password, setPassword] = React.useState("");

  const [createdToken, setCreatedToken] = React.useState("");
  const [createdShareURL, setCreatedShareURL] = React.useState("");
  const [createdHasPassword, setCreatedHasPassword] = React.useState(false);
  const [createdScope, setCreatedScope] = React.useState<string | undefined>(undefined);
  const [linkRevealed, setLinkRevealed] = React.useState(!privacyMode);

  const [links, setLinks] = React.useState<ShareLink[]>([]);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [shareEmail, setShareEmail] = React.useState("");
  const [shareRole, setShareRole] = React.useState<"viewer" | "editor">("viewer");
  const [copiedId, setCopiedId] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    setLinkRevealed(!privacyMode);
  }, [privacyMode]);

  React.useEffect(() => {
    if (!file) return;
    let active = true;
    setCreatedToken("");
    setCreatedShareURL("");
    setCreatedHasPassword(false);
    setCreatedScope(undefined);
    setLinkRevealed(!privacyMode);
    setPassword("");
    setCopiedId(null);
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
  }, [file, privacyMode]);

  if (!file) return null;

  const shareURL =
    createdShareURL ||
    (createdToken && typeof window !== "undefined"
      ? `${window.location.origin}/s/${encodeURIComponent(createdToken)}`
      : "");

  const activeScope = resolveLinkScope(createdScope, shareURL, setupStatus?.wan_mode);

  const handleCreateLink = async () => {
    setBusy(true);
    try {
      const body: { expires_in_seconds?: number; max_downloads?: number; password?: string } = {};
      const ttlNum = customTtlMode ? parseInt(customTtlInput, 10) : ttlSeconds;
      const maxNum = parseInt(maxDl, 10);
      if (ttlNum > 0) body.expires_in_seconds = ttlNum;
      if (maxNum > 0) body.max_downloads = maxNum;
      const hadPassword = password.length > 0;
      if (hadPassword) body.password = password;
      const res = await api.createShareLink(file.id, body);
      setCreatedToken(res.token);
      setCreatedShareURL(res.share_url || "");
      setCreatedHasPassword(hadPassword);
      setCreatedScope(res.link?.scope);
      setLinkRevealed(!privacyMode);
      setPassword("");
      toast.success("Share link & QR ready");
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

  const copyLinkValue = async (key: string, url: string) => {
    if (!url) return;
    const ok = await safeCopyText(url);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopiedId(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedId(null), 1800);
    toast.success("Share URL copied");
  };

  const resolveActiveLinkURL = (l: ShareLink): string => {
    if (l.url) return l.url;
    if (l.token && typeof window !== "undefined") {
      return `${window.location.origin}/s/${encodeURIComponent(l.token)}`;
    }
    return "";
  };

  const extractTokenFromLink = (l: ShareLink): string => {
    if (l.token) return l.token;
    if (l.url) {
      try {
        const u = new URL(l.url);
        const parts = u.pathname.split("/").filter(Boolean);
        if (parts[0] === "s" && parts[1]) return decodeURIComponent(parts[1]);
      } catch {
        // ignore
      }
    }
    return "";
  };

  const handleShowExistingQR = (l: ShareLink) => {
    const url = resolveActiveLinkURL(l);
    const tok = extractTokenFromLink(l);
    if (!url && !tok) return;
    setCreatedShareURL(url);
    setCreatedToken(tok);
    setCreatedHasPassword(l.has_password);
    setCreatedScope(l.scope);
    setLinkRevealed(!privacyMode);
  };

  return (
    <Dialog open={!!file} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl p-4 sm:p-6">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="truncate">Share &amp; Provenance: {file.name}</DialogTitle>
          <DialogDescription>
            Create expiring QR links, share with LAN accounts, or inspect the FIPS 204 ML-DSA-87 signature.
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
            {setupStatus?.wan_mode === "guest-funnel" && !shareURL && (
              <div className="space-y-1 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3.5 py-2.5">
                <Badge variant="warning" className="gap-1">
                  <Globe className="h-3 w-3" />
                  Public Internet Guest Link (Funnel)
                </Badge>
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {FUNNEL_BANDWIDTH_NOTE}
                </p>
              </div>
            )}

            {/* Friendly TTL Preset Chips */}
            <div className="space-y-1.5">
              <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Expires After
              </label>
              <div className="flex flex-wrap items-center gap-1.5">
                {TTL_PRESETS.map((p) => {
                  const selected = !customTtlMode && ttlSeconds === p.seconds;
                  return (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setCustomTtlMode(false);
                        setTtlSeconds(p.seconds);
                      }}
                      className={cn(
                        "rounded-md border px-2.5 py-1 font-mono text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                        selected
                          ? "border-foreground bg-foreground text-background"
                          : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {p.label}
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => setCustomTtlMode(true)}
                  className={cn(
                    "rounded-md border px-2.5 py-1 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                    customTtlMode
                      ? "border-foreground bg-foreground text-background"
                      : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
                  )}
                >
                  Custom
                </button>
              </div>
              {customTtlMode && (
                <Input
                  type="number"
                  inputMode="numeric"
                  min={60}
                  value={customTtlInput}
                  onChange={(e) => setCustomTtlInput(e.target.value)}
                  placeholder="Custom TTL in seconds"
                  className="mt-2 h-8 font-mono text-xs"
                />
              )}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                value={maxDl}
                onChange={(e) => setMaxDl(e.target.value)}
                placeholder="Max downloads (optional)"
              />
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Optional link password"
              />
            </div>

            <Button onClick={() => void handleCreateLink()} disabled={busy} className="w-full">
              <QrCode className="h-4 w-4" /> Generate Share Link &amp; QR Code
            </Button>

            {shareURL && (
              <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border bg-muted/30 p-4">
                <div className="flex w-full flex-wrap items-center justify-between gap-2">
                  <Badge
                    variant={
                      activeScope.kind === "public"
                        ? "warning"
                        : activeScope.kind === "overlay"
                        ? "success"
                        : "outline"
                    }
                    className="gap-1"
                  >
                    {activeScope.kind === "public" ? (
                      <Globe className="h-3 w-3" />
                    ) : (
                      <Wifi className="h-3 w-3" />
                    )}
                    {activeScope.label}
                  </Badge>
                  {activeScope.kind === "lan" && (
                    <span className="text-[11px] text-muted-foreground">
                      Need off-Wi-Fi sharing? Enable WAN Overlay in Admin.
                    </span>
                  )}
                </div>

                {activeScope.kind === "public" && (
                  <p className="w-full text-[11px] leading-relaxed text-muted-foreground">
                    {FUNNEL_BANDWIDTH_NOTE}
                  </p>
                )}

                {!createdHasPassword && (
                  <div className="flex w-full items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    <span>No password set — anyone with reachability to this link can download.</span>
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
                    onClick={() => void copyLinkValue("created", shareURL)}
                    aria-label="Copy share link"
                    title="Copy share link"
                  >
                    {copiedId === "created" ? (
                      <Check className="gs-check-pop h-4 w-4 text-emerald-500" />
                    ) : (
                      <Copy className="h-4 w-4" />
                    )}
                  </Button>
                </div>

                {createdToken && (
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
                )}
              </div>
            )}

            {links.length > 0 && (
              <div className="space-y-2">
                <Separator />
                <p className="text-xs font-medium text-muted-foreground">Active Share Links ({links.length})</p>
                <div className="max-h-44 space-y-1.5 overflow-y-auto overscroll-contain">
                  {links.map((l) => {
                    const existingURL = resolveActiveLinkURL(l);
                    const hasReconstructible = Boolean(existingURL);
                    const linkScope = resolveLinkScope(l.scope, existingURL, setupStatus?.wan_mode);
                    return (
                      <div key={l.id} className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono">{l.id.slice(0, 8)}</span>
                            <Badge variant={linkScope.kind === "public" ? "warning" : "outline"} className="text-[10px]">
                              {linkScope.kind === "lan" ? "LAN" : linkScope.kind === "overlay" ? "Overlay" : "Public (Funnel)"}
                            </Badge>
                            {l.has_password && <Badge variant="secondary">Password</Badge>}
                            {!hasReconstructible && (
                              <Badge variant="warning" className="text-[10px]">
                                Legacy link
                              </Badge>
                            )}
                            <Badge variant="outline">
                              {l.download_count}
                              {l.max_downloads ? ` / ${l.max_downloads}` : ""} dl
                            </Badge>
                          </div>
                          <p className="truncate text-[11px] text-muted-foreground">
                            {l.expires_at ? `Expires ${formatDateTime(l.expires_at)}` : "No expiration"}
                          </p>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {hasReconstructible && (
                            <>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                onClick={() => void copyLinkValue(l.id, existingURL)}
                                title="Copy link"
                                aria-label={`Copy link ${l.id.slice(0, 8)}`}
                              >
                                {copiedId === l.id ? (
                                  <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                onClick={() => handleShowExistingQR(l)}
                                title="Show QR"
                                aria-label={`Show QR for ${l.id.slice(0, 8)}`}
                              >
                                <QrCode className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-destructive"
                            onClick={() => void handleRevoke(l.id)}
                            aria-label={`Revoke link ${l.id.slice(0, 8)}`}
                            title="Revoke share link"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                    );
                  })}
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
            <Button onClick={() => void handleShareUser()} disabled={busy || !shareEmail.trim()} className="w-full">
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
