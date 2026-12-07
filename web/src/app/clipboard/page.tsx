"use client";

import * as React from "react";
import { Check, Copy, Flame, Lock, Send } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, ClipboardSnippet } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/utils";

const MAX_BYTES = 64 * 1024;

function ClipboardWorkspace() {
  const { eventTick, peerDisplayName } = useApp();
  const [text, setText] = React.useState("");
  const [ttl, setTtl] = React.useState("300");
  const [gossip, setGossip] = React.useState(true);
  const [meta, setMeta] = React.useState<ClipboardSnippet | null>(null);
  const [copied, setCopied] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const loadClipboard = React.useCallback(async () => {
    try {
      const snip = await api.getClipboard();
      setMeta(snip);
      if (snip) setText(snip.text);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    loadClipboard();
  }, [loadClipboard, eventTick["clipboard.updated"]]);

  const byteLen = new TextEncoder().encode(text).length;
  const pct = Math.min(100, Math.round((byteLen / MAX_BYTES) * 100));

  const handleSave = async () => {
    if (!text) {
      toast.error("Paste or type text first");
      return;
    }
    if (byteLen > MAX_BYTES) {
      toast.error("Clipboard snippet exceeds 64 KiB limit");
      return;
    }
    setBusy(true);
    try {
      const saved = await api.setClipboard(text, parseInt(ttl, 10) || 300, gossip);
      setMeta(saved);
      toast.success(gossip ? "Encrypted in RAM & synced to paired nodes" : "Encrypted in local RAM");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update clipboard");
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    if (!text) return;
    await navigator.clipboard.writeText(text).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
    toast.success("Copied to local clipboard");
  };

  const handleWipe = async () => {
    setBusy(true);
    try {
      await api.deleteClipboard();
      setText("");
      setMeta(null);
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
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Clipboard</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            AES-256-GCM volatile RAM buffer · never touches disk · auto-zeroed on expiry
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
          <Lock className="h-3.5 w-3.5" /> Zero-Disk RAM
        </span>
      </div>

      {/* Single Clean Surface: Editor + Integrated Control Footer */}
      <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
        <Textarea
          rows={11}
          placeholder="Paste code, tokens, links, or notes to sync across your paired LAN devices..."
          className="resize-none rounded-none border-0 bg-transparent p-5 font-mono text-sm leading-relaxed shadow-none focus-visible:ring-0"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />

        <div className="space-y-4 border-t border-border/60 bg-background/40 p-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
              <span>
                {formatBytes(byteLen)} / 64 KiB
                {meta && (
                  <span className="ml-2">
                    · Expires {formatDateTime(meta.expires_at)}
                    {meta.origin_node_id ? ` · From ${peerDisplayName(meta.origin_node_id)}` : ""}
                  </span>
                )}
              </span>
              <span>{pct}%</span>
            </div>
            <Progress value={pct} />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-4">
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

            <div className="flex items-center gap-2">
              <Button variant="ghost" size="sm" onClick={handleWipe} disabled={busy || (!text && !meta)} className="text-muted-foreground hover:text-destructive">
                <Flame className="h-3.5 w-3.5" /> Wipe
              </Button>
              <Button variant="outline" size="sm" onClick={handleCopy} disabled={!text}>
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                Copy
              </Button>
              <Button size="sm" onClick={handleSave} disabled={busy || !text || byteLen > MAX_BYTES}>
                <Send className="h-3.5 w-3.5" /> {gossip ? "Encrypt & Sync" : "Save"}
              </Button>
            </div>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-4 text-xs text-muted-foreground">
        <span>
          Sync your real OS clipboard (<kbd className="rounded border border-border px-1 font-mono text-[10px]">Ctrl+C</kbd> → <kbd className="rounded border border-border px-1 font-mono text-[10px]">Ctrl+V</kbd>) in the background:
        </span>
        <button
          type="button"
          onClick={() => {
            navigator.clipboard.writeText("go-share clip sync").catch(() => {});
            toast.success("Copied `go-share clip sync`");
          }}
          className="inline-flex items-center gap-1.5 rounded-md border border-border/80 bg-card px-2.5 py-1 font-mono text-[11px] text-foreground transition-colors duration-150 hover:bg-secondary/60"
        >
          go-share clip sync <Copy className="h-3 w-3 text-muted-foreground" />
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
