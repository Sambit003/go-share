"use client";

import * as React from "react";
import { Check, Clipboard, Copy, Flame, Lock, Send } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
      if (snip) {
        setText(snip.text);
      }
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
      toast.success(gossip ? "Encrypted in RAM & gossiped to paired LAN nodes" : "Encrypted in local RAM");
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
    toast.success("Copied to local device clipboard");
  };

  const handleWipe = async () => {
    setBusy(true);
    try {
      await api.deleteClipboard();
      setText("");
      setMeta(null);
      toast.success("Clipboard zeroed and wiped from volatile RAM");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Wipe failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Clipboard className="h-5 w-5 text-sky-500" /> RAM-Only Encrypted LAN Clipboard
              </CardTitle>
              <CardDescription>
                Share URLs, shell commands, or tokens across Windows ↔ Linux ↔ Phone. Encrypted with a per-boot AES-256-GCM key and never written to disk or WAL.
              </CardDescription>
            </div>
            <Badge variant="success">
              <Lock className="h-3 w-3" /> Volatile RAM Only
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <Textarea
            rows={9}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Paste a URL, SSH command, or snippet to sync across your paired LAN devices..."
            className="font-mono text-sm"
          />

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>
                {formatBytes(byteLen)} / {formatBytes(MAX_BYTES)}
              </span>
              {meta ? (
                <span>
                  Synced from <strong>{peerDisplayName(meta.origin_node_id)}</strong> · Expires {formatDateTime(meta.expires_at)}
                </span>
              ) : (
                <span>Empty or expired</span>
              )}
            </div>
            <Progress value={pct} className="h-1.5" />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select value={ttl} onValueChange={setTtl}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="300">Auto-wipe in 5 minutes</SelectItem>
                <SelectItem value="900">Auto-wipe in 15 minutes</SelectItem>
                <SelectItem value="1800">Auto-wipe in 30 minutes</SelectItem>
              </SelectContent>
            </Select>

            <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
              <span className="font-medium">Gossip to paired LAN nodes</span>
              <Switch checked={gossip} onCheckedChange={setGossip} />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button onClick={handleSave} disabled={busy || !text || byteLen > MAX_BYTES}>
              <Send className="h-4 w-4" /> Send to LAN Clipboard
            </Button>
            <Button variant="secondary" onClick={handleCopy} disabled={!text}>
              {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
              Copy Local
            </Button>
            <Button variant="destructive" onClick={handleWipe} disabled={busy} className="ml-auto">
              <Flame className="h-4 w-4" /> Wipe RAM
            </Button>
          </div>
        </CardContent>
      </Card>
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
