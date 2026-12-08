"use client";

import * as React from "react";
import { Check, Copy, Eye, EyeOff, Flame, Lock, RefreshCw, Send } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useMesh, useSecurityUX, useSSE } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, ClipboardSnippet } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const MAX_BYTES = 64 * 1024;
const TEXT_ENCODER = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

function ClipboardWorkspace() {
  const { peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { privacyMode } = useSecurityUX();
  const [text, setText] = React.useState("");
  const [dirty, setDirty] = React.useState(false);
  const [revealed, setRevealed] = React.useState(false);
  const [remotePending, setRemotePending] = React.useState(false);
  const [ttl, setTtl] = React.useState("300");
  const [gossip, setGossip] = React.useState(true);
  const [meta, setMeta] = React.useState<ClipboardSnippet | null>(null);
  const [copied, setCopied] = React.useState(false);
  const [copiedCmd, setCopiedCmd] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const dirtyRef = React.useRef(dirty);
  dirtyRef.current = dirty;
  const copyTimerRef = React.useRef<number | null>(null);
  const cmdTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (cmdTimerRef.current !== null) window.clearTimeout(cmdTimerRef.current);
    };
  }, []);

  const loadClipboard = React.useCallback(async (forceApply = false, signal?: AbortSignal) => {
    try {
      const snip = await api.getClipboard(signal);
      if (signal?.aborted) return;
      if (!forceApply && dirtyRef.current) {
        setRemotePending(true);
        return;
      }
      setMeta(snip);
      setText(snip ? snip.text : "");
      setDirty(false);
      setRevealed(false);
      setRemotePending(false);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
    }
  }, []);

  const clipTick = eventTick["clipboard.updated"] || 0;
  React.useEffect(() => {
    const controller = new AbortController();
    void loadClipboard(clipTick === 0, controller.signal);
    return () => controller.abort();
  }, [loadClipboard, clipTick]);

  // Client-side auto-zero timer so sensitive clipboard snippets clear from React state on expiry.
  React.useEffect(() => {
    if (!meta?.expires_at) return;
    const expiresMs = Date.parse(meta.expires_at);
    if (!Number.isFinite(expiresMs)) return;
    const delay = expiresMs - Date.now();
    if (delay <= 0) {
      setMeta(null);
      if (!dirtyRef.current) setText("");
      return;
    }
    const timer = window.setTimeout(() => {
      setMeta(null);
      if (!dirtyRef.current) setText("");
    }, Math.min(delay, 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [meta?.expires_at]);

  // Re-mask automatically whenever global Privacy Mode turns on
  React.useEffect(() => {
    if (privacyMode) setRevealed(false);
  }, [privacyMode]);

  const isMasked = text.length > 0 && (privacyMode || !revealed);

  const byteLen = React.useMemo(() => {
    if (!text) return 0;
    return TEXT_ENCODER ? TEXT_ENCODER.encode(text).length : text.length;
  }, [text]);
  const pct = Math.min(100, Math.round((byteLen / MAX_BYTES) * 100));
  const overLimit = byteLen > MAX_BYTES;

  const handleSave = async () => {
    if (!text) {
      toast.error("Paste or type text first");
      return;
    }
    if (overLimit) {
      toast.error("Clipboard snippet exceeds 64 KiB limit");
      return;
    }
    setBusy(true);
    try {
      const saved = await api.setClipboard(text, parseInt(ttl, 10) || 300, gossip);
      setMeta(saved);
      setDirty(false);
      setRevealed(false);
      setRemotePending(false);
      toast.success(gossip ? "Encrypted in RAM & synced to paired nodes" : "Encrypted in local RAM");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update clipboard");
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    if (!text) return;
    const ok = await safeCopyText(text);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1600);
    toast.success("Copied to local clipboard");
  };

  const handleWipe = async () => {
    setBusy(true);
    try {
      await api.deleteClipboard();
      setText("");
      setMeta(null);
      setDirty(false);
      setRevealed(false);
      setRemotePending(false);
      toast.success("Clipboard wiped from RAM");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Wipe failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Clipboard</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            AES-256-GCM volatile RAM buffer · never touches disk · auto-zeroed on expiry
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {text.length > 0 && !privacyMode && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1.5 text-xs"
              onClick={() => setRevealed((v) => !v)}
            >
              {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              {revealed ? "Hide" : "Reveal"}
            </Button>
          )}
          <span className="inline-flex shrink-0 items-center gap-1.5 text-xs text-muted-foreground">
            <Lock className="h-3.5 w-3.5" /> Zero-Disk RAM
          </span>
        </div>
      </div>

      {remotePending && (
        <div className="gs-bar-enter flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-secondary/60 px-3.5 py-2 text-xs">
          <span className="text-foreground">A newer LAN clipboard update arrived while you were editing.</span>
          <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => void loadClipboard(true)}>
            <RefreshCw className="h-3 w-3" /> Load Remote
          </Button>
        </div>
      )}

      {/* Single Clean Surface: Editor + Integrated Control Footer */}
      <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
        <div className="relative">
          <Textarea
            rows={7}
            placeholder="Paste code, tokens, links, or notes to sync across your paired LAN devices..."
            className={cn(
              "min-h-[11rem] resize-none rounded-none border-0 bg-transparent p-4 font-mono text-sm leading-relaxed shadow-none focus-visible:ring-0 sm:min-h-[16rem] sm:p-5",
              isMasked && "pointer-events-none select-none blur-md"
            )}
            aria-hidden={isMasked || undefined}
            tabIndex={isMasked ? -1 : undefined}
            value={isMasked ? "••••••••••••••••••••••••••••••••••••••••••••••" : text}
            onChange={(e) => {
              if (isMasked) return;
              setText(e.target.value);
              setDirty(true);
            }}
          />
          {isMasked && (
            <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-card/65 p-4 text-center backdrop-blur-sm">
              <div className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                <EyeOff className="h-4 w-4 text-muted-foreground" />
                <span>
                  {privacyMode
                    ? "Clipboard masked in Privacy Mode"
                    : `Encrypted RAM snippet hidden (${formatBytes(byteLen)})`}
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2">
                <Button type="button" size="sm" variant="secondary" onClick={handleCopy}>
                  {copied ? (
                    <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  Copy Without Revealing
                </Button>
                {!privacyMode && (
                  <Button type="button" size="sm" variant="outline" onClick={() => setRevealed(true)}>
                    <Eye className="h-3.5 w-3.5" /> Reveal to Edit
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="space-y-4 border-t border-border/60 bg-background/40 p-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground tabular-nums">
              <span className={cn("min-w-0 break-words", overLimit && "font-medium text-destructive")}>
                {formatBytes(byteLen)} / 64 KiB
                {overLimit && " (limit exceeded)"}
                {meta && (
                  <span className="ml-2">
                    · Expires {formatDateTime(meta.expires_at)}
                    {meta.origin_node_id ? ` · From ${peerDisplayName(meta.origin_node_id)}` : ""}
                  </span>
                )}
              </span>
              <span className={cn("shrink-0", overLimit && "font-medium text-destructive")}>{pct}%</span>
            </div>
            <Progress value={pct} className={overLimit ? "[&>div]:bg-destructive" : undefined} />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 sm:gap-4">
              <div className="w-36">
                <Select value={ttl} onValueChange={setTtl}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="60">Auto-wipe 1m</SelectItem>
                    <SelectItem value="300">Auto-wipe 5m</SelectItem>
                    <SelectItem value="900">Auto-wipe 15m</SelectItem>
                    <SelectItem value="3600">Auto-wipe 1h</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                <Switch checked={gossip} onCheckedChange={setGossip} />
                <span>Sync to LAN</span>
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <HoldButton
                disabled={busy || (!text && !meta)}
                onConfirm={handleWipe}
                holdingLabel={
                  <>
                    <Flame className="h-3.5 w-3.5" /> Wiping...
                  </>
                }
              >
                <Flame className="h-3.5 w-3.5" /> Hold to Wipe
              </HoldButton>
              <Button variant="outline" size="sm" onClick={handleCopy} disabled={!text}>
                {copied ? <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                Copy
              </Button>
              <Button size="sm" onClick={handleSave} disabled={busy || !text || overLimit}>
                <Send className="h-3.5 w-3.5" /> {gossip ? "Encrypt & Sync" : "Save"}
              </Button>
            </div>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-4 text-xs text-muted-foreground">
        <span>
          Sync your real OS clipboard (<kbd className="rounded border border-border px-1 font-mono text-[10px]">Ctrl+C</kbd> →{" "}
          <kbd className="rounded border border-border px-1 font-mono text-[10px]">Ctrl+V</kbd>) in the background:
        </span>
        <button
          type="button"
          onClick={() => {
            void safeCopyText("go-share clip sync").then((ok) => {
              if (!ok) return;
              setCopiedCmd(true);
              if (cmdTimerRef.current !== null) window.clearTimeout(cmdTimerRef.current);
              cmdTimerRef.current = window.setTimeout(() => setCopiedCmd(false), 1600);
              toast.success("Copied `go-share clip sync`");
            });
          }}
          className="inline-flex items-center gap-1.5 rounded-md border border-border/80 bg-card px-2.5 py-1 font-mono text-[11px] text-foreground transition-[background-color,transform] duration-150 ease-out-quint hover:bg-secondary/60 active:scale-[0.97]"
        >
          go-share clip sync{" "}
          {copiedCmd ? (
            <Check className="gs-check-pop h-3 w-3 text-emerald-500" />
          ) : (
            <Copy className="h-3 w-3 text-muted-foreground" />
          )}
        </button>
      </div>
    </div>
  );
}

export default function ClipboardPage() {
  return (
    <AppShell>
      <ClipboardWorkspace />
    </AppShell>
  );
}
