"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import {
  Check,
  ClipboardPaste,
  Code2,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Flame,
  FolderDown,
  Image as ImageIcon,
  ImagePlus,
  Link2,
  Lock,
  Monitor,
  Palette,
  Pin,
  PinOff,
  Send,
  ShieldAlert,
  Smartphone,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useMesh, useSecurityUX, useSSE, useUploadActions } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, ClipboardBridgeStatus, ClipboardSnippet } from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const ClipboardShortcutDialog = dynamic(
  () => import("@/components/clipboard-shortcut-dialog").then((m) => m.ClipboardShortcutDialog),
  { ssr: false }
);

const MAX_BYTES = 128 * 1024;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const TEXT_ENCODER = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

async function copyImageBlobToOS(blob: Blob): Promise<boolean> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.write || typeof ClipboardItem === "undefined") {
    return false;
  }
  try {
    // Browsers require image/png for ClipboardItem; convert JPEG/WebP via canvas if needed.
    let pngBlob = blob;
    if (blob.type !== "image/png") {
      const bmp = await createImageBitmap(blob);
      const canvas = document.createElement("canvas");
      canvas.width = bmp.width;
      canvas.height = bmp.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) return false;
      ctx.drawImage(bmp, 0, 0);
      bmp.close();
      const converted = await new Promise<Blob | null>((res) => canvas.toBlob(res, "image/png"));
      if (!converted) return false;
      pngBlob = converted;
    }
    await navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlob })]);
    return true;
  } catch {
    return false;
  }
}

const ClipboardHistoryCard = React.memo(function ClipboardHistoryCard({
  item,
  privacyMode,
  originLabel,
  onPin,
  onDelete,
  onSaveToVault,
}: {
  item: ClipboardSnippet;
  privacyMode: boolean;
  originLabel: string;
  onPin: (item: ClipboardSnippet) => void;
  onDelete: (item: ClipboardSnippet) => void;
  onSaveToVault: (item: ClipboardSnippet, blob?: Blob) => void;
}) {
  const [revealed, setRevealed] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [imgURL, setImgURL] = React.useState("");
  const [imgBlob, setImgBlob] = React.useState<Blob | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);
  const imgURLRef = React.useRef("");
  imgURLRef.current = imgURL;

  React.useEffect(() => {
    if (privacyMode) setRevealed(false);
  }, [privacyMode]);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (imgURLRef.current) URL.revokeObjectURL(imgURLRef.current);
    };
  }, []);

  // Lazily fetch decrypted image blob for image cards, revoking cleanly on unmount/change.
  React.useEffect(() => {
    if (item.kind !== "image") return;
    const ctrl = new AbortController();
    api
      .fetchClipboardItemBlob(item.id, ctrl.signal)
      .then((blob) => {
        if (ctrl.signal.aborted) return;
        const url = URL.createObjectURL(blob);
        setImgBlob(blob);
        setImgURL((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return url;
        });
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, [item.id, item.kind]);

  const isMasked = privacyMode || !revealed;
  const isImage = item.kind === "image";
  const safeLink = !isImage && item.category === "link" && isSafeHTTPURL(item.text.trim()) ? item.text.trim() : "";

  const handleCopy = async () => {
    let ok = false;
    if (isImage) {
      const blob = imgBlob || (await api.fetchClipboardItemBlob(item.id).catch(() => null));
      if (blob) {
        ok = await copyImageBlobToOS(blob);
      }
      if (!ok) {
        toast.error("Browser blocked image copy — use Save to Vault or reveal & save");
        return;
      }
    } else {
      ok = await safeCopyText(item.text || "");
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
    }
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1500);
    toast.success(isImage ? "Copied image to OS clipboard" : "Copied without revealing");
  };

  const categoryBadge = () => {
    if (isImage) {
      return (
        <Badge variant="secondary" className="gap-1 text-[10px]">
          <ImageIcon className="h-2.5 w-2.5" /> Image
        </Badge>
      );
    }
    if (item.sensitive || item.category === "secret") {
      return (
        <Badge variant="warning" className="gap-1 text-[10px]">
          <ShieldAlert className="h-2.5 w-2.5" /> Secret
        </Badge>
      );
    }
    if (item.category === "link") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Link2 className="h-2.5 w-2.5" /> Link
        </Badge>
      );
    }
    if (item.category === "code") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Code2 className="h-2.5 w-2.5" /> Code
        </Badge>
      );
    }
    if (item.category === "color") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Palette className="h-2.5 w-2.5" /> Color
        </Badge>
      );
    }
    return null;
  };

  return (
    <div className="space-y-2.5 rounded-xl border border-border/80 bg-card p-3.5 transition-colors hover:border-border">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums">
          {categoryBadge()}
          {item.pinned && (
            <Badge variant="default" className="gap-1 text-[10px]">
              <Pin className="h-2.5 w-2.5" /> Pinned
            </Badge>
          )}
          <span className="font-mono">{formatBytes(item.size)}</span>
          <span aria-hidden="true">·</span>
          <span className="truncate">{originLabel}</span>
          <span aria-hidden="true">·</span>
          <span>{item.pinned ? "RAM until restart" : `Expires ${formatDateTime(item.expires_at)}`}</span>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            className="h-7 gap-1 px-2 text-xs"
            onClick={() => void handleCopy()}
            title="Copy without revealing"
          >
            {copied ? <Check className="gs-check-pop h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
            Copy
          </Button>
          {!privacyMode && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              onClick={() => setRevealed((v) => !v)}
              title={revealed ? "Hide" : "Reveal"}
              aria-label={revealed ? "Hide item" : "Reveal item"}
            >
              {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            </Button>
          )}
          {safeLink && !isMasked && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              asChild
              title="Open link"
            >
              <a href={safeLink} target="_blank" rel="noopener noreferrer" aria-label="Open link">
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className={cn("h-7 w-7", item.pinned ? "text-foreground" : "text-muted-foreground hover:text-foreground")}
            onClick={() => onPin(item)}
            title={item.pinned ? "Unpin from RAM" : "Pin in RAM"}
            aria-label={item.pinned ? "Unpin item" : "Pin item"}
          >
            {item.pinned ? <PinOff className="h-3.5 w-3.5" /> : <Pin className="h-3.5 w-3.5" />}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7 text-muted-foreground hover:text-foreground"
            onClick={() => onSaveToVault(item, imgBlob || undefined)}
            title="Save permanently to Vault"
            aria-label="Save to Vault"
          >
            <FolderDown className="h-3.5 w-3.5" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7 text-muted-foreground hover:text-destructive"
            onClick={() => onDelete(item)}
            title="Delete across LAN mesh"
            aria-label="Delete item"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {isImage ? (
        <div className="relative overflow-hidden rounded-lg border border-border/60 bg-background/60 p-2">
          {imgURL ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img
              src={imgURL}
              alt="Encrypted RAM clipboard image"
              className={cn(
                "mx-auto max-h-56 rounded object-contain transition-[filter] duration-150",
                isMasked && "select-none blur-xl"
              )}
            />
          ) : (
            <div className="flex h-28 items-center justify-center text-xs text-muted-foreground">
              Loading encrypted RAM image...
            </div>
          )}
          {isMasked && (
            <div className="absolute inset-0 flex items-center justify-center bg-background/45 backdrop-blur-[2px]">
              {!privacyMode ? (
                <Button type="button" size="sm" variant="outline" onClick={() => setRevealed(true)}>
                  <Eye className="h-3.5 w-3.5" /> Reveal Image
                </Button>
              ) : (
                <span className="text-xs font-medium text-muted-foreground">Masked in Privacy Mode</span>
              )}
            </div>
          )}
        </div>
      ) : isMasked ? (
        <div className="flex items-center justify-between gap-2 rounded-lg border border-border/50 bg-background/40 px-3 py-2 text-xs text-muted-foreground">
          <span className="flex items-center gap-1.5">
            <EyeOff className="h-3.5 w-3.5 shrink-0" />
            <span>
              {privacyMode
                ? "Hidden in Privacy Mode"
                : item.sensitive
                ? "Detected secret auto-masked · click Copy or Reveal"
                : "Masked in RAM · click Copy without revealing"}
            </span>
          </span>
          {!privacyMode && (
            <button
              type="button"
              onClick={() => setRevealed(true)}
              className="shrink-0 font-medium text-foreground underline underline-offset-4"
            >
              Reveal
            </button>
          )}
        </div>
      ) : item.category === "code" ? (
        <pre className="max-h-52 overflow-auto rounded-lg border border-border/60 bg-secondary/40 p-3 font-mono text-xs leading-relaxed text-foreground">
          <code>{item.text}</code>
        </pre>
      ) : (
        <div className="flex items-start gap-2 rounded-lg border border-border/50 bg-background/40 p-3 text-sm text-foreground">
          {item.category === "color" && (
            <span
              className="mt-0.5 h-4 w-4 shrink-0 rounded border border-border"
              style={{ backgroundColor: item.text.trim() }}
              aria-hidden="true"
            />
          )}
          <p className="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono text-xs leading-relaxed">
            {item.text}
          </p>
        </div>
      )}
    </div>
  );
});

function ClipboardWorkspace() {
  const { peers, peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { privacyMode } = useSecurityUX();
  const { enqueueUploads } = useUploadActions();

  const [history, setHistory] = React.useState<ClipboardSnippet[]>([]);
  const [bridge, setBridge] = React.useState<ClipboardBridgeStatus | null>(null);
  const [bridgeBusy, setBridgeBusy] = React.useState(false);

  const [text, setText] = React.useState("");
  const [stagedImage, setStagedImage] = React.useState<File | null>(null);
  const [stagedImageURL, setStagedImageURL] = React.useState("");
  const [ttl, setTtl] = React.useState("300");
  const [gossip, setGossip] = React.useState(true);
  const [targetNodeId, setTargetNodeId] = React.useState<string>("all");
  const [busy, setBusy] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);
  const [shortcutOpen, setShortcutOpen] = React.useState(false);

  const imageInputRef = React.useRef<HTMLInputElement>(null);
  const stagedURLRef = React.useRef("");
  stagedURLRef.current = stagedImageURL;

  const pairedPeers = React.useMemo(() => peers.filter((p) => p.paired), [peers]);

  React.useEffect(() => {
    return () => {
      if (stagedURLRef.current) URL.revokeObjectURL(stagedURLRef.current);
    };
  }, []);

  const stageImageFile = React.useCallback((file: File | Blob) => {
    if (file.size > MAX_IMAGE_BYTES) {
      toast.error("Clipboard image exceeds 8 MiB limit");
      return;
    }
    if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
      toast.error("Only PNG, JPEG, and WebP images are supported");
      return;
    }
    const normalized =
      file instanceof File ? file : new File([file], "screenshot.png", { type: file.type || "image/png" });
    const url = URL.createObjectURL(normalized);
    setStagedImage(normalized);
    setStagedImageURL((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return url;
    });
  }, []);

  const clearStagedImage = React.useCallback(() => {
    setStagedImage(null);
    setStagedImageURL((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return "";
    });
  }, []);

  const loadHistory = React.useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.listClipboardHistory(signal);
      if (!signal?.aborted) {
        setHistory(res.items || []);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
    }
  }, []);

  const loadBridge = React.useCallback(async (signal?: AbortSignal) => {
    try {
      const st = await api.getClipboardBridge(signal);
      if (!signal?.aborted) setBridge(st);
    } catch {
      // ignore if unavailable
    }
  }, []);

  const clipTick = eventTick["clipboard.updated"] || 0;
  React.useEffect(() => {
    const controller = new AbortController();
    void loadHistory(controller.signal);
    void loadBridge(controller.signal);
    return () => controller.abort();
  }, [loadHistory, loadBridge, clipTick]);

  // Client-side expiry refresh so expired cards disappear promptly from RAM view.
  const nextExpiryMs = React.useMemo(() => {
    let soonest = Number.POSITIVE_INFINITY;
    for (const it of history) {
      if (it.pinned) continue;
      const ms = Date.parse(it.expires_at);
      if (Number.isFinite(ms) && ms < soonest) soonest = ms;
    }
    return Number.isFinite(soonest) ? soonest : 0;
  }, [history]);

  React.useEffect(() => {
    if (!nextExpiryMs) return;
    const delay = Math.max(500, nextExpiryMs - Date.now() + 250);
    const timer = window.setTimeout(() => {
      void loadHistory();
    }, Math.min(delay, 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [nextExpiryMs, loadHistory]);

  const byteLen = React.useMemo(() => {
    if (!text) return 0;
    return TEXT_ENCODER ? TEXT_ENCODER.encode(text).length : text.length;
  }, [text]);
  const pct = Math.min(100, Math.round((byteLen / MAX_BYTES) * 100));
  const overLimit = byteLen > MAX_BYTES;

  const resolvedTarget = targetNodeId === "all" ? undefined : targetNodeId;

  const handleToggleBridge = async (enabled: boolean) => {
    setBridgeBusy(true);
    try {
      const st = await api.toggleClipboardBridge(enabled);
      setBridge(st);
      toast.success(
        enabled
          ? `Native OS clipboard bridge live (${st.adapter}) — Ctrl+C auto-syncs across LAN`
          : "OS clipboard auto-sync paused"
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not toggle OS clipboard bridge");
    } finally {
      setBridgeBusy(false);
    }
  };

  const handleSave = async () => {
    const ttlSec = parseInt(ttl, 10) || 300;
    if (stagedImage) {
      setBusy(true);
      try {
        await api.setClipboardImage(stagedImage, ttlSec, gossip, resolvedTarget);
        clearStagedImage();
        toast.success(gossip ? "Image encrypted in RAM & synced to LAN" : "Image encrypted in local RAM");
        void loadHistory();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Image clipboard sync failed");
      } finally {
        setBusy(false);
      }
      return;
    }

    if (!text) {
      toast.error("Paste text or a screenshot first");
      return;
    }
    if (overLimit) {
      toast.error("Clipboard snippet exceeds 128 KiB limit");
      return;
    }
    setBusy(true);
    try {
      await api.setClipboard(text, ttlSec, gossip, resolvedTarget);
      setText("");
      toast.success(gossip ? "Encrypted in RAM & synced across LAN" : "Encrypted in local RAM");
      void loadHistory();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to sync clipboard");
    } finally {
      setBusy(false);
    }
  };

  // 1-Tap Mobile & Desktop "Paste From Device" supporting both images and text!
  const handleOneTapPaste = async () => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      toast.error("Device clipboard read requires HTTPS — paste directly into the box below");
      return;
    }
    setBusy(true);
    const ttlSec = parseInt(ttl, 10) || 300;
    try {
      if (typeof navigator.clipboard.read === "function") {
        try {
          const items = await navigator.clipboard.read();
          for (const ci of items) {
            const imgType = ci.types.find((t) => t === "image/png" || t === "image/jpeg" || t === "image/webp");
            if (imgType) {
              const blob = await ci.getType(imgType);
              await api.setClipboardImage(blob, ttlSec, gossip, resolvedTarget);
              toast.success("Pasted screenshot from device & synced to LAN");
              void loadHistory();
              return;
            }
          }
        } catch {
          // fall back to readText
        }
      }
      const clipText = await navigator.clipboard.readText();
      if (!clipText) {
        toast.info("Device clipboard is empty");
        return;
      }
      await api.setClipboard(clipText, ttlSec, gossip, resolvedTarget);
      toast.success("Pasted from device & synced across LAN");
      void loadHistory();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Clipboard permission denied — tap the input box & paste");
    } finally {
      setBusy(false);
    }
  };

  const handleCopyLatest = async () => {
    const latest = history[0];
    if (!latest) return;
    if (latest.kind === "image") {
      const blob = await api.fetchClipboardItemBlob(latest.id).catch(() => null);
      if (blob && (await copyImageBlobToOS(blob))) {
        toast.success("Copied latest screenshot to OS clipboard");
      } else {
        toast.error("Browser blocked image copy — use Save to Vault on the card");
      }
      return;
    }
    const ok = await safeCopyText(latest.text || "");
    if (ok) toast.success("Copied latest snippet without revealing");
    else toast.error("Clipboard unavailable on this origin");
  };

  const handleWipeAll = async () => {
    setBusy(true);
    try {
      await api.deleteClipboard();
      setText("");
      clearStagedImage();
      setHistory([]);
      toast.success("Wiped RAM clipboard across all paired LAN nodes");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Wipe failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePinItem = React.useCallback(async (item: ClipboardSnippet) => {
    try {
      const updated = await api.pinClipboardItem(item.id, !item.pinned);
      setHistory((prev) => prev.map((it) => (it.id === item.id ? { ...it, pinned: updated.pinned } : it)));
      toast.success(updated.pinned ? "Pinned in volatile RAM" : "Unpinned");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update pin");
    }
  }, []);

  const handleDeleteItem = React.useCallback(async (item: ClipboardSnippet) => {
    try {
      await api.deleteClipboardItem(item.id);
      setHistory((prev) => prev.filter((it) => it.id !== item.id));
      toast.success("Deleted clipboard item across LAN");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  }, []);

  const handleSaveToVault = React.useCallback(
    async (item: ClipboardSnippet, existingBlob?: Blob) => {
      try {
        const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        let file: File;
        if (item.kind === "image") {
          const blob = existingBlob || (await api.fetchClipboardItemBlob(item.id));
          const ext = item.mime_type === "image/jpeg" ? "jpg" : item.mime_type === "image/webp" ? "webp" : "png";
          file = new File([blob], `clipboard-${stamp}.${ext}`, { type: item.mime_type || "image/png" });
        } else {
          file = new File([item.text || ""], `clipboard-${stamp}.txt`, { type: "text/plain;charset=utf-8" });
        }
        enqueueUploads([{ file, folderPath: "clipboard" }], {
          encryptionMode: "managed",
          passphrase: "",
          description: "Saved from LAN Clipboard",
          syncPolicy: "local",
        });
        toast.success(`Saving "${file.name}" to Vault (/clipboard)`);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not save to Vault");
      }
    },
    [enqueueUploads]
  );

  const handlePasteEvent = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      if (it.kind === "file" && it.type.startsWith("image/")) {
        const f = it.getAsFile();
        if (f) {
          e.preventDefault();
          stageImageFile(f);
          toast.info("Screenshot staged — click Encrypt & Sync to send across LAN");
          return;
        }
      }
    }
  };

  const bridgeActive = Boolean(bridge?.available && bridge.running && !bridge.paused && bridge.owner_id);

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <input
        ref={imageInputRef}
        type="file"
        accept="image/png,image/jpeg,image/webp"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) stageImageFile(f);
          e.target.value = "";
        }}
      />

      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Universal Clipboard</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            AES-256-GCM volatile RAM ring · text &amp; screenshots · password-manager safe · mesh-wide wipe
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setShortcutOpen(true)}>
            <Smartphone className="h-3.5 w-3.5" /> Mobile Shortcuts
          </Button>
          <span className="hidden items-center gap-1.5 text-xs text-muted-foreground sm:inline-flex">
            <Lock className="h-3.5 w-3.5" /> Zero-Disk RAM
          </span>
        </div>
      </div>

      {/* Native OS Clipboard Bridge Strip */}
      {bridge?.available && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/80 bg-card px-4 py-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <Monitor className="h-4 w-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-foreground">
                <span
                  className={cn(
                    "h-2 w-2 shrink-0 rounded-full",
                    bridgeActive ? "bg-emerald-500" : "bg-muted-foreground/40"
                  )}
                />
                <span className="truncate">OS Auto-Sync · {bridge.adapter}</span>
                {bridge.skipped_concealed > 0 && (
                  <Badge variant="outline" className="text-[10px] font-normal tabular-nums">
                    {bridge.skipped_concealed} password-manager skip{bridge.skipped_concealed === 1 ? "" : "s"}
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                {bridgeActive
                  ? `Ctrl+C / Win+Shift+S syncs automatically (${bridge.synced_out} out · ${bridge.synced_in} in)`
                  : "Paused — toggle on for live zero-subprocess OS clipboard sync on this machine"}
              </p>
            </div>
          </div>
          <Switch
            checked={bridgeActive}
            disabled={bridgeBusy}
            onCheckedChange={(on) => void handleToggleBridge(on)}
            aria-label="Toggle live OS clipboard sync"
          />
        </div>
      )}

      {/* 1-Tap Mobile / Quick Action Bar */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        <Button type="button" variant="default" size="sm" disabled={busy} onClick={() => void handleOneTapPaste()}>
          <ClipboardPaste className="h-3.5 w-3.5" /> Paste From Device
        </Button>
        <Button type="button" variant="outline" size="sm" disabled={history.length === 0} onClick={() => void handleCopyLatest()}>
          <Copy className="h-3.5 w-3.5" /> Copy Latest
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="col-span-2 sm:col-span-1"
          onClick={() => imageInputRef.current?.click()}
        >
          <ImagePlus className="h-3.5 w-3.5" /> Send Screenshot
        </Button>
      </div>

      {/* Instant Composer (Text + Ctrl+V / Drag-Drop Image) */}
      <div
        className={cn(
          "overflow-hidden rounded-xl border bg-card transition-colors",
          dragActive ? "border-foreground ring-1 ring-foreground/20" : "border-border/80"
        )}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const f = e.dataTransfer.files?.[0];
          if (f && f.type.startsWith("image/")) {
            stageImageFile(f);
          }
        }}
      >
        {stagedImage ? (
          <div className="space-y-3 p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="flex items-center gap-1.5 font-medium text-foreground">
                <ImageIcon className="h-3.5 w-3.5 text-muted-foreground" />
                Staged Screenshot ({formatBytes(stagedImage.size)})
              </span>
              <Button type="button" variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={clearStagedImage}>
                <X className="h-3.5 w-3.5" /> Clear
              </Button>
            </div>
            {stagedImageURL && (
              // eslint-disable-next-line @next/next/no-img-element
              <img
                src={stagedImageURL}
                alt="Staged clipboard image"
                className={cn(
                  "mx-auto max-h-56 rounded-lg border border-border/60 object-contain",
                  privacyMode && "select-none blur-xl"
                )}
              />
            )}
          </div>
        ) : (
          <Textarea
            rows={4}
            placeholder="Paste text, code, links, or press Ctrl+V with a screenshot to broadcast to your LAN..."
            className={cn(
              "min-h-[7rem] resize-none rounded-none border-0 bg-transparent p-4 font-mono text-sm leading-relaxed shadow-none focus-visible:ring-0",
              privacyMode && text.length > 0 && "blur-[5px]"
            )}
            value={text}
            onPaste={handlePasteEvent}
            onChange={(e) => setText(e.target.value)}
          />
        )}

        <div className="space-y-3.5 border-t border-border/60 bg-background/40 p-4">
          {!stagedImage && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground tabular-nums">
                <span className={cn(overLimit && "font-medium text-destructive")}>
                  {formatBytes(byteLen)} / 128 KiB {overLimit && "(limit exceeded)"}
                </span>
                <span className={cn(overLimit && "font-medium text-destructive")}>{pct}%</span>
              </div>
              <Progress value={pct} className={overLimit ? "[&>div]:bg-destructive" : undefined} />
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="w-32">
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
              {pairedPeers.length > 0 && gossip && (
                <div className="w-36">
                  <Select value={targetNodeId} onValueChange={setTargetNodeId}>
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Paired ({pairedPeers.length})</SelectItem>
                      {pairedPeers.map((p) => (
                        <SelectItem key={p.node_id} value={p.node_id}>
                          {p.name || p.hostname}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground">
                <Switch checked={gossip} onCheckedChange={setGossip} />
                <span>Sync to LAN</span>
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <HoldButton
                disabled={busy || (history.length === 0 && !text && !stagedImage)}
                onConfirm={handleWipeAll}
                holdingLabel={
                  <>
                    <Flame className="h-3.5 w-3.5" /> Wiping Mesh...
                  </>
                }
              >
                <Flame className="h-3.5 w-3.5" /> Hold to Wipe All
              </HoldButton>
              <Button size="sm" onClick={() => void handleSave()} disabled={busy || (!stagedImage && (!text || overLimit))}>
                <Send className="h-3.5 w-3.5" /> {gossip ? "Encrypt & Sync" : "Save"}
              </Button>
            </div>
          </div>
        </div>
      </div>

      {/* Encrypted RAM History Ring */}
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold tracking-tight">
            RAM History Ring{" "}
            <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
              {history.length} / 20
            </span>
          </h2>
          <p className="text-[11px] text-muted-foreground">Masked by default · never written to disk</p>
        </div>

        {history.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border/80 px-6 py-12 text-center text-xs text-muted-foreground">
            Clipboard ring is empty. Paste text or a screenshot above, tap <strong>Paste From Device</strong>, or enable{" "}
            <strong>OS Auto-Sync</strong>.
          </div>
        ) : (
          <div className="space-y-2.5">
            {history.map((item) => (
              <ClipboardHistoryCard
                key={item.id}
                item={item}
                privacyMode={privacyMode}
                originLabel={item.origin_node_id ? peerDisplayName(item.origin_node_id) : "This Node"}
                onPin={(it) => void handlePinItem(it)}
                onDelete={(it) => void handleDeleteItem(it)}
                onSaveToVault={(it, blob) => void handleSaveToVault(it, blob)}
              />
            ))}
          </div>
        )}
      </section>

      {shortcutOpen && <ClipboardShortcutDialog open={shortcutOpen} onOpenChange={setShortcutOpen} />}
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
