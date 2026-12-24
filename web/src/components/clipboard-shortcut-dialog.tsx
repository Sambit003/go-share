"use client";

import * as React from "react";
import { Check, Copy, Eye, EyeOff, KeyRound, Plus, Smartphone, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, ClipboardShortcutToken } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import { formatDateTime } from "@/lib/utils";

export function ClipboardShortcutDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { privacyMode, requestSudo } = useSecurityUX();
  const [tokens, setTokens] = React.useState<ClipboardShortcutToken[]>([]);
  const [label, setLabel] = React.useState("iPhone Back-Tap");
  const [ttlDays, setTtlDays] = React.useState("30");
  const [createdToken, setCreatedToken] = React.useState("");
  const [revealed, setRevealed] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const loadTokens = React.useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.listShortcutTokens(signal);
      if (!signal?.aborted) setTokens(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    if (!open) {
      setCreatedToken("");
      setRevealed(false);
      return;
    }
    const ctrl = new AbortController();
    void loadTokens(ctrl.signal);
    return () => ctrl.abort();
  }, [open, loadTokens]);

  const copyVal = (key: string, val: string, msg: string) => {
    void safeCopyText(val).then((ok) => {
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      setCopiedKey(key);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopiedKey((p) => (p === key ? null : p)), 1600);
      toast.success(msg);
    });
  };

  const handleCreate = async () => {
    const sudoToken = await requestSudo({
      title: "Confirm Password for Shortcut Token",
      description:
        "Creates a revocable clipboard-only token (gsc_...) for iOS Shortcuts or Android quick tiles. It cannot access files, mesh pairing, or PKI.",
    });
    if (!sudoToken) return;
    setBusy(true);
    try {
      const res = await api.createShortcutToken(label.trim() || "Mobile Shortcut", parseInt(ttlDays, 10) || 30, sudoToken);
      setCreatedToken(res.token);
      setRevealed(false);
      setTokens((prev) => [res.item, ...prev]);
      toast.success("Scoped clipboard shortcut token created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create shortcut token");
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (id: string, tokLabel: string) => {
    try {
      await api.revokeShortcutToken(id);
      setTokens((prev) => prev.filter((t) => t.id !== id));
      toast.success(`Revoked "${tokLabel}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke token");
    }
  };

  const origin = typeof window !== "undefined" ? window.location.origin : "https://192.168.0.129:8443";
  const endpointURL = `${origin}/api/v1/clipboard`;
  const tokenPlaceholder = createdToken || "gsc_YOUR_SHORTCUT_TOKEN";
  const curlPush = `curl -X POST "${endpointURL}" -H "Content-Type: application/json" -H "X-Clipboard-Token: ${tokenPlaceholder}" -d '{"text":"Hello from phone","ttl_seconds":600,"gossip":true}'`;
  const curlPull = `curl -s "${endpointURL}" -H "X-Clipboard-Token: ${tokenPlaceholder}"`;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90dvh] max-w-xl overflow-y-auto overscroll-contain p-4 sm:p-6">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="flex flex-wrap items-center gap-2 text-base">
            <Smartphone className="h-4 w-4 shrink-0 text-emerald-500" />
            <span>Mobile Clipboard Shortcuts</span>
            <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
              Clipboard-Only Scope
            </Badge>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Trigger instant Phone ↔ PC clipboard pushes with iPhone Back-Tap, Action Button, or Android HTTP Shortcuts.
            Tokens are scoped strictly to RAM clipboard endpoints and can be revoked anytime.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-5">
          {/* Create Token Row */}
          <div className="space-y-2.5 rounded-xl border border-border/80 bg-card p-3.5">
            <p className="text-xs font-medium text-foreground">Mint Scoped Shortcut Token</p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Label (e.g. iPhone Back-Tap)"
                maxLength={64}
                className="min-w-0 flex-1 text-base sm:text-xs"
              />
              <Select value={ttlDays} onValueChange={setTtlDays}>
                <SelectTrigger className="w-full text-xs sm:w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="7">7 days</SelectItem>
                  <SelectItem value="30">30 days</SelectItem>
                  <SelectItem value="90">90 days</SelectItem>
                  <SelectItem value="365">1 year</SelectItem>
                </SelectContent>
              </Select>
              <Button size="sm" disabled={busy} onClick={() => void handleCreate()} className="shrink-0">
                <Plus className="h-3.5 w-3.5" /> Create
              </Button>
            </div>

            {createdToken && (
              <div className="gs-bar-enter space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                <p className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                  Shown once — copy into your iOS/Android Shortcut now:
                </p>
                <div className="flex items-center gap-1.5">
                  <Input
                    readOnly
                    value={revealed && !privacyMode ? createdToken : `${createdToken.slice(0, 8)}••••••••••••••••••••`}
                    className="h-9 min-w-0 flex-1 font-mono text-base sm:h-8 sm:text-xs"
                  />
                  {!privacyMode && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-9 w-9 shrink-0 sm:h-8 sm:w-8"
                      onClick={() => setRevealed((v) => !v)}
                      aria-label={revealed ? "Hide token" : "Reveal token"}
                    >
                      {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                  )}
                  <Button
                    variant="secondary"
                    size="icon"
                    className="h-9 w-9 shrink-0 sm:h-8 sm:w-8"
                    onClick={() => copyVal("new-tok", createdToken, "Copied shortcut token")}
                    aria-label="Copy shortcut token"
                    title="Copy token without revealing"
                  >
                    {copiedKey === "new-tok" ? (
                      <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>
              </div>
            )}
          </div>

          {/* Setup Recipes */}
          <Tabs defaultValue="ios" className="min-w-0">
            <TabsList className="grid w-full grid-cols-3">
              <TabsTrigger value="ios" className="text-xs">
                iOS Shortcuts
              </TabsTrigger>
              <TabsTrigger value="android" className="text-xs">
                Android Tile
              </TabsTrigger>
              <TabsTrigger value="curl" className="text-xs">
                CLI / curl
              </TabsTrigger>
            </TabsList>

            <TabsContent value="ios" className="space-y-2 rounded-xl border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
              <p className="font-medium text-foreground">Push iPhone Clipboard → PC (4 actions in Apple Shortcuts):</p>
              <ol className="list-decimal space-y-1 pl-4">
                <li>
                  Add <strong className="text-foreground">Get Clipboard</strong>.
                </li>
                <li>
                  Add <strong className="text-foreground">Get Contents of URL</strong> →{" "}
                  <code className="break-all font-mono text-foreground">{endpointURL}</code> (Method: <strong>POST</strong>).
                </li>
                <li>
                  Header: <code className="font-mono text-foreground">X-Clipboard-Token</code> = your{" "}
                  <code className="font-mono text-foreground">gsc_…</code> token.
                </li>
                <li>
                  Request Body (JSON): <code className="font-mono text-foreground">text</code> = <em>Clipboard</em>,{" "}
                  <code className="font-mono text-foreground">gossip</code> = <em>true</em>. Bind to{" "}
                  <strong className="text-foreground">Settings → Accessibility → Touch → Back Tap</strong>!
                </li>
              </ol>
              <Button
                variant="outline"
                size="sm"
                className="h-9 text-xs sm:h-7"
                onClick={() => copyVal("ios-url", endpointURL, "Copied clipboard endpoint URL")}
              >
                {copiedKey === "ios-url" ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                Copy Endpoint URL
              </Button>
            </TabsContent>

            <TabsContent value="android" className="space-y-2 rounded-xl border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
              <p className="font-medium text-foreground">Android Quick Settings Tile (HTTP Shortcuts / Tasker):</p>
              <ol className="list-decimal space-y-1 pl-4">
                <li>
                  Create a <strong>POST</strong> request to{" "}
                  <code className="break-all font-mono text-foreground">{endpointURL}</code>.
                </li>
                <li>
                  Add header <code className="font-mono text-foreground">X-Clipboard-Token: gsc_…</code> and{" "}
                  <code className="font-mono text-foreground">Content-Type: application/json</code>.
                </li>
                <li>
                  Body: <code className="font-mono text-foreground">{`{"text":"{{clipboard}}","gossip":true}`}</code> (or use PWA{" "}
                  <strong>Share → Go-Share → Send to LAN Clipboard</strong> for screenshots &amp; links!).
                </li>
              </ol>
            </TabsContent>

            <TabsContent value="curl" className="space-y-2.5 rounded-xl border border-border/80 bg-card p-3.5">
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                  <span>Push text</span>
                  <button
                    type="button"
                    className="inline-flex h-8 items-center gap-1 rounded px-2 -mr-2 text-foreground hover:opacity-80 sm:h-6"
                    onClick={() => copyVal("curl-push", curlPush, "Copied push curl command")}
                  >
                    {copiedKey === "curl-push" ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />} Copy
                  </button>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-muted/50 p-2 font-mono text-[11px] text-foreground">
                  {privacyMode ? "curl -X POST ••••••••" : curlPush}
                </pre>
              </div>
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                  <span>Pull latest</span>
                  <button
                    type="button"
                    className="inline-flex h-8 items-center gap-1 rounded px-2 -mr-2 text-foreground hover:opacity-80 sm:h-6"
                    onClick={() => copyVal("curl-pull", curlPull, "Copied pull curl command")}
                  >
                    {copiedKey === "curl-pull" ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />} Copy
                  </button>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-muted/50 p-2 font-mono text-[11px] text-foreground">
                  {privacyMode ? "curl -s ••••••••" : curlPull}
                </pre>
              </div>
            </TabsContent>
          </Tabs>

          {/* Active Tokens List */}
          <div className="space-y-2">
            <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              Active Shortcut Tokens ({tokens.length})
            </p>
            {tokens.length === 0 ? (
              <p className="rounded-lg border border-dashed border-border/80 px-4 py-5 text-center text-xs text-muted-foreground">
                No active mobile shortcut tokens yet.
              </p>
            ) : (
              <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                {tokens.map((t) => (
                  <div key={t.id} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span className="inline-flex min-w-0 max-w-full items-center gap-1.5">
                          <KeyRound className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                          <span className="truncate font-medium text-foreground" title={t.label}>
                            {t.label}
                          </span>
                        </span>
                        <code className="shrink-0 font-mono text-[11px] text-muted-foreground">{t.prefix}</code>
                      </div>
                      <p className="text-[11px] text-muted-foreground tabular-nums">
                        Expires {formatDateTime(t.expires_at)}
                        {t.last_used_at ? ` · Used ${formatDateTime(t.last_used_at)}` : " · Never used"}
                      </p>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-9 w-9 shrink-0 text-destructive hover:text-destructive sm:h-8 sm:w-8"
                      onClick={() => void handleRevoke(t.id, t.label)}
                      title={`Revoke ${t.label}`}
                      aria-label={`Revoke ${t.label}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
