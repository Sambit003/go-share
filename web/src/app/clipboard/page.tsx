"use client";

import * as React from "react";
import { createPortal } from "react-dom";
import dynamic from "next/dynamic";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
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
  RotateCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  WrapText,
  X,
  ZoomIn,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useMesh, useSecurityUX, useSSE, useUploadActions } from "@/components/providers";
import { SecureContextPrompt } from "@/components/tls-upgrade-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { HoldButton } from "@/components/ui/hold-button";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api, ClipboardBridgeStatus, ClipboardSnippet } from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const ClipboardShortcutDialog = dynamic(
  () => import("@/components/clipboard-shortcut-dialog").then((m) => m.ClipboardShortcutDialog),
  { ssr: false }
);

const MAX_BYTES = 128 * 1024;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const CLAMP_LINE_THRESHOLD = 6;
const CLAMP_CHAR_THRESHOLD = 420;
const TEXT_ENCODER = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

const CHECKERBOARD_STYLE: React.CSSProperties = {
  backgroundImage:
    "linear-gradient(45deg, rgba(128,128,128,0.22) 25%, transparent 25%), linear-gradient(-45deg, rgba(128,128,128,0.22) 25%, transparent 25%), linear-gradient(45deg, transparent 75%, rgba(128,128,128,0.22) 75%), linear-gradient(-45deg, transparent 75%, rgba(128,128,128,0.22) 75%)",
  backgroundSize: "8px 8px",
  backgroundPosition: "0 0, 0 4px, 4px -4px, -4px 0",
};

type ClientPlatform = "mac" | "linux" | "windows";

function detectPlatform(): ClientPlatform {
  if (typeof navigator === "undefined") return "windows";
  const raw = `${navigator.platform || ""} ${navigator.userAgent || ""}`;
  if (/Mac|iPhone|iPad|iPod/i.test(raw)) return "mac";
  if (/Linux|X11|CrOS/i.test(raw)) return "linux";
  return "windows";
}

function isEditableElement(el: Element | null): boolean {
  if (!el || !(el instanceof HTMLElement)) return false;
  if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) {
    return true;
  }
  return el.isContentEditable || Boolean(el.closest('[contenteditable="true"]'));
}

function hasOpenDialog(): boolean {
  if (typeof document === "undefined") return false;
  return Boolean(document.querySelector('[role="dialog"], [role="alertdialog"]'));
}

function formatRelativeAge(iso: string | undefined, nowMs: number, showSeconds = false): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (showSeconds) {
    if (diffSec < 10) return "just now";
    if (diffSec < 60) return `${diffSec}s ago`;
  } else if (diffSec < 45) {
    return "just now";
  }
  if (diffSec < 3600) return `${Math.max(1, Math.round(diffSec / 60))}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function formatRelativeExpiry(iso: string | undefined, nowMs: number): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return `Expires ${formatDateTime(iso)}`;
  const remSec = Math.floor((ms - nowMs) / 1000);
  if (remSec <= 0) return "expiring soon";
  if (remSec < 60) return "expires in <1m";
  if (remSec < 3600) return `expires in ${Math.ceil(remSec / 60)}m`;
  if (remSec < 86400) return `expires in ${Math.ceil(remSec / 3600)}h`;
  return `expires in ${Math.ceil(remSec / 86400)}d`;
}

async function blobToPNG(blob: Blob): Promise<Blob> {
  if (blob.type === "image/png") return blob;
  const bmp = await createImageBitmap(blob);
  const canvas = document.createElement("canvas");
  canvas.width = bmp.width;
  canvas.height = bmp.height;
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    bmp.close();
    throw new Error("Canvas 2D unavailable");
  }
  ctx.drawImage(bmp, 0, 0);
  bmp.close();
  const converted = await new Promise<Blob | null>((res) => canvas.toBlob(res, "image/png"));
  if (!converted) throw new Error("PNG conversion failed");
  return converted;
}

/**
 * Safari-safe synchronous ClipboardItem write:
 * Calls navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlobPromise })])
 * SYNCHRONOUSLY inside the user click handler with ZERO await beforehand so Safari
 * preserves the user-gesture activation token.
 */
function writeImagePromiseSyncToOS(blobPromise: Promise<Blob>): Promise<boolean> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.write || typeof ClipboardItem === "undefined") {
    return Promise.resolve(false);
  }
  try {
    const pngBlobPromise = blobPromise.then(blobToPNG);
    return navigator.clipboard
      .write([new ClipboardItem({ "image/png": pngBlobPromise })])
      .then(() => true)
      .catch(() => false);
  } catch {
    return Promise.resolve(false);
  }
}

interface LightboxState {
  item: ClipboardSnippet;
  url: string;
  blob?: Blob;
  originLabel: string;
}

const ClipboardHistoryCard = React.memo(function ClipboardHistoryCard({
  item,
  privacyMode,
  maskAll,
  originLabel,
  nowMs,
  isNewArrival,
  onPin,
  onDelete,
  onSaveToVault,
  onOpenLightbox,
}: {
  item: ClipboardSnippet;
  privacyMode: boolean;
  maskAll: boolean;
  originLabel: string;
  nowMs: number;
  isNewArrival: boolean;
  onPin: (item: ClipboardSnippet) => void;
  onDelete: (item: ClipboardSnippet) => void;
  onSaveToVault: (item: ClipboardSnippet, blob?: Blob) => void;
  onOpenLightbox: (item: ClipboardSnippet, url: string, blob?: Blob) => void;
}) {
  const autoMasked = Boolean(privacyMode || maskAll || item.sensitive || item.category === "secret");
  const [revealed, setRevealed] = React.useState(!autoMasked);
  const [revealBlur, setRevealBlur] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);
  const [codeWrap, setCodeWrap] = React.useState(false);
  const [imgURL, setImgURL] = React.useState("");
  const [imgBlob, setImgBlob] = React.useState<Blob | null>(null);
  const [imgError, setImgError] = React.useState(false);
  const [imgRetryKey, setImgRetryKey] = React.useState(0);

  const copyTimerRef = React.useRef<number | null>(null);
  const blurRafRef = React.useRef<number | null>(null);
  const imgURLRef = React.useRef("");
  imgURLRef.current = imgURL;

  React.useEffect(() => {
    if (privacyMode || maskAll) {
      setRevealed(false);
    } else if (!item.sensitive && item.category !== "secret") {
      setRevealed(true);
    }
  }, [privacyMode, maskAll, item.sensitive, item.category]);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (blurRafRef.current !== null) window.cancelAnimationFrame(blurRafRef.current);
      if (imgURLRef.current) URL.revokeObjectURL(imgURLRef.current);
    };
  }, []);

  React.useEffect(() => {
    if (item.kind !== "image") return;
    const ctrl = new AbortController();
    setImgError(false);
    api
      .fetchClipboardItemBlob(item.id, ctrl.signal)
      .then((blob) => {
        if (ctrl.signal.aborted) return;
        const url = URL.createObjectURL(blob);
        setImgBlob(blob);
        setImgError(false);
        setImgURL((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return url;
        });
      })
      .catch(() => {
        if (ctrl.signal.aborted) return;
        setImgError(true);
      });
    return () => ctrl.abort();
  }, [item.id, item.kind, imgRetryKey]);

  const triggerRevealTransition = React.useCallback((next: boolean) => {
    setRevealBlur(true);
    setRevealed(next);
    if (blurRafRef.current !== null) window.cancelAnimationFrame(blurRafRef.current);
    blurRafRef.current = window.requestAnimationFrame(() => {
      blurRafRef.current = window.requestAnimationFrame(() => {
        setRevealBlur(false);
        blurRafRef.current = null;
      });
    });
  }, []);

  const isMasked = privacyMode || !revealed;
  const isImage = item.kind === "image";
  const safeLink = !isImage && item.category === "link" && isSafeHTTPURL(item.text.trim()) ? item.text.trim() : "";

  const lineCount = React.useMemo(() => (item.text ? item.text.split("\n").length : 0), [item.text]);
  const shouldClamp =
    !isImage &&
    item.category !== "code" &&
    item.category !== "color" &&
    (lineCount > CLAMP_LINE_THRESHOLD || (item.text?.length || 0) > CLAMP_CHAR_THRESHOLD);

  const relativeAge = formatRelativeAge(item.created_at, nowMs);
  const relativeExpiry = formatRelativeExpiry(item.expires_at, nowMs);
  const timestampSummary = item.pinned
    ? relativeAge
      ? `Pinned · ${relativeAge}`
      : "RAM until restart"
    : relativeAge && relativeExpiry
    ? `${relativeAge} · ${relativeExpiry}`
    : relativeExpiry || `Expires ${formatDateTime(item.expires_at)}`;

  const timestampTitle = item.pinned
    ? `Created ${formatDateTime(item.created_at)} · Kept in memory until you restart (never saved to disk)`
    : `Created ${formatDateTime(item.created_at)} · Clears ${formatDateTime(item.expires_at)}`;

  // Synchronous click handler for Safari ClipboardItem user-gesture compliance!
  const handleCopy = () => {
    if (isImage) {
      const blobPromise = imgBlob ? Promise.resolve(imgBlob) : api.fetchClipboardItemBlob(item.id);
      void writeImagePromiseSyncToOS(blobPromise).then((ok) => {
        if (!ok) {
          toast.error("Browser blocked image copy — use Save to Vault or enable HTTPS trust");
          return;
        }
        setCopied(true);
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => setCopied(false), 1500);
        toast.success("Copied image to OS clipboard");
      });
      return;
    }

    void safeCopyText(item.text || "").then((ok) => {
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      setCopied(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopied(false), 1500);
      toast.success(isMasked ? "Copied without revealing" : "Copied to clipboard");
    });
  };

  const categoryBadge = () => {
    if (isImage) {
      return (
        <Badge variant="secondary" className="gap-1 text-[10px]">
          <ImageIcon className="h-2.5 w-2.5 shrink-0" /> Image
        </Badge>
      );
    }
    if (item.sensitive || item.category === "secret") {
      return (
        <Badge variant="warning" className="gap-1 text-[10px]">
          <ShieldAlert className="h-2.5 w-2.5 shrink-0" /> Secret
        </Badge>
      );
    }
    if (item.category === "link") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Link2 className="h-2.5 w-2.5 shrink-0" /> Link
        </Badge>
      );
    }
    if (item.category === "code") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Code2 className="h-2.5 w-2.5 shrink-0" /> Code
        </Badge>
      );
    }
    if (item.category === "color") {
      return (
        <Badge variant="outline" className="gap-1 text-[10px]">
          <Palette className="h-2.5 w-2.5 shrink-0" /> Color
        </Badge>
      );
    }
    return null;
  };

  return (
    <div
      className={cn(
        "gs-card-hover space-y-2.5 rounded-xl border border-border/80 bg-card p-3.5",
        isNewArrival && "gs-bar-enter"
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground tabular-nums">
          {categoryBadge()}
          {item.pinned && (
            <Badge variant="default" className="gap-1 text-[10px]">
              <Pin className="h-2.5 w-2.5 shrink-0" /> Pinned
            </Badge>
          )}
          <Badge
            variant="outline"
            className="max-w-[170px] overflow-hidden text-[10px] font-normal"
            title={privacyMode ? undefined : originLabel}
          >
            <span className={cn("min-w-0 truncate", privacyMode && "select-none blur-[4px]")}>
              {originLabel}
            </span>
          </Badge>
          <span className="whitespace-nowrap font-mono">{formatBytes(item.size)}</span>
          <span className="whitespace-nowrap" title={timestampTitle}>
            {timestampSummary}
          </span>
        </div>

        <div className="flex w-full flex-wrap items-center gap-1.5 sm:w-auto sm:flex-nowrap">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            className={cn(
              "h-9 justify-center gap-1.5 px-3 text-xs sm:h-7 sm:px-2",
              isImage ? "min-w-[104px]" : "min-w-[68px]"
            )}
            onClick={handleCopy}
            title={isMasked ? "Copy without revealing" : isImage ? "Copy image to OS clipboard" : "Copy"}
          >
            {copied ? <Check className="gs-check-pop h-3 w-3 text-signal-ink" /> : <Copy className="h-3 w-3" />}
            <span>{copied ? "Copied" : isImage ? "Copy Image" : "Copy"}</span>
          </Button>
          {!privacyMode && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
              onClick={() => triggerRevealTransition(!revealed)}
              title={revealed ? "Mask" : "Reveal"}
              aria-label={revealed ? "Mask item" : "Reveal item"}
            >
              {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            </Button>
          )}
          {safeLink && !isMasked && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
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
            className={cn(
              "h-9 w-9 sm:h-7 sm:w-7",
              item.pinned ? "text-foreground" : "text-muted-foreground hover:text-foreground"
            )}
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
            className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
            onClick={() => onSaveToVault(item, imgBlob || undefined)}
            title="Save permanently to Vault"
            aria-label="Save to Vault"
          >
            <FolderDown className="h-3.5 w-3.5" />
          </Button>
          <div className="ml-auto flex items-center gap-1.5 sm:ml-0">
            <span aria-hidden="true" className="h-4 w-px bg-border/70" />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-9 w-9 text-muted-foreground hover:text-destructive sm:h-7 sm:w-7"
              onClick={() => onDelete(item)}
              title="Delete across LAN mesh"
              aria-label="Delete item"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      </div>

      <div
        className={cn(
          "transition-[filter,opacity] ease-out-quint motion-reduce:transition-none",
          revealBlur && "opacity-75 blur-[2px] motion-reduce:opacity-100 motion-reduce:blur-0"
        )}
        style={{ transitionDuration: "160ms" }}
      >
        {isImage ? (
          <div className="relative overflow-hidden rounded-lg border border-border/60 bg-background/60 p-2">
            {imgURL ? (
              !isMasked ? (
                <button
                  type="button"
                  onClick={() => onOpenLightbox(item, imgURL, imgBlob || undefined)}
                  className="group relative mx-auto block w-full cursor-zoom-in rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  aria-label="Inspect full-size clipboard image"
                >
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={imgURL}
                    alt="Encrypted RAM clipboard image"
                    className="mx-auto max-h-56 rounded object-contain"
                  />
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute bottom-2 right-2 inline-flex items-center gap-1 rounded-md border border-border/60 bg-background/85 px-2 py-1 text-[11px] font-medium text-foreground opacity-0 backdrop-blur-sm transition-opacity duration-150 group-hover:opacity-100 group-focus-visible:opacity-100"
                  >
                    <ZoomIn className="h-3 w-3" /> Zoom
                  </span>
                </button>
              ) : (
                // eslint-disable-next-line @next/next/no-img-element
                <img
                  src={imgURL}
                  alt="Encrypted RAM clipboard image"
                  className="mx-auto max-h-56 select-none rounded object-contain blur-xl"
                />
              )
            ) : imgError ? (
              <div className="flex h-28 flex-col items-center justify-center gap-2 text-xs text-muted-foreground">
                <span>Failed to load encrypted RAM image</span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-8 gap-1.5 text-xs"
                  onClick={() => setImgRetryKey((k) => k + 1)}
                >
                  <RotateCw className="h-3.5 w-3.5" /> Retry
                </Button>
              </div>
            ) : (
              <div className="flex h-28 items-center justify-center text-xs text-muted-foreground">
                Loading encrypted RAM image...
              </div>
            )}
            {isMasked && (
              <div className="absolute inset-0 flex items-center justify-center bg-background/45 backdrop-blur-[2px]">
                {!privacyMode ? (
                  <Button type="button" size="sm" variant="outline" onClick={() => triggerRevealTransition(true)}>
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
            <span className="flex min-w-0 items-center gap-1.5">
              <EyeOff className="h-3.5 w-3.5 shrink-0" />
              <span className="min-w-0 break-words">
                {privacyMode
                  ? "Hidden in Privacy Mode"
                  : item.sensitive || item.category === "secret"
                  ? "Detected secret auto-masked · click Copy or Reveal"
                  : "Masked in RAM · click Copy without revealing"}
              </span>
            </span>
            {!privacyMode && (
              <button
                type="button"
                onClick={() => triggerRevealTransition(true)}
                className="shrink-0 font-medium text-foreground underline underline-offset-4"
              >
                Reveal
              </button>
            )}
          </div>
        ) : item.category === "code" ? (
          <div className="overflow-hidden rounded-lg border border-border/60 bg-secondary/40">
            <div className="flex items-center justify-between border-b border-border/50 bg-secondary/60 px-3 py-1 text-[11px] text-muted-foreground">
              <span className="font-mono tabular-nums">
                {lineCount} {lineCount === 1 ? "line" : "lines"}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-8 gap-1 px-2 text-[11px] text-muted-foreground hover:text-foreground sm:h-6"
                onClick={() => setCodeWrap((w) => !w)}
                aria-pressed={codeWrap}
                title={codeWrap ? "Switch to horizontal scroll" : "Wrap long code lines"}
              >
                <WrapText className="h-3 w-3" />
                {codeWrap ? "Scroll" : "Wrap"}
              </Button>
            </div>
            <pre
              className={cn(
                "max-h-52 overflow-auto overscroll-contain p-3 font-mono text-xs leading-relaxed text-foreground",
                codeWrap ? "whitespace-pre-wrap break-words [overflow-wrap:anywhere]" : "whitespace-pre"
              )}
            >
              <code>{item.text}</code>
            </pre>
          </div>
        ) : item.category === "color" ? (
          <div className="flex items-center gap-2.5 rounded-lg border border-border/50 bg-background/40 p-3">
            <span
              className="relative h-6 w-6 shrink-0 overflow-hidden rounded-md ring-1 ring-inset ring-black/15 dark:ring-white/15"
              style={CHECKERBOARD_STYLE}
              aria-hidden="true"
            >
              <span className="absolute inset-0" style={{ backgroundColor: item.text.trim() }} />
            </span>
            <span className="min-w-0 flex-1 break-all [overflow-wrap:anywhere] font-mono text-xs font-medium text-foreground">
              {item.text.trim()}
            </span>
          </div>
        ) : (
          <div className="rounded-lg border border-border/50 bg-background/40 p-3 text-sm text-foreground">
            <div className={cn("relative", shouldClamp && !expanded && "max-h-40 overflow-hidden")}>
              {safeLink ? (
                <a
                  href={safeLink}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block min-w-0 break-all [overflow-wrap:anywhere] font-mono text-xs leading-relaxed text-foreground underline decoration-border underline-offset-4 transition-colors hover:decoration-foreground"
                >
                  {item.text.trim()}
                </a>
              ) : (
                <p className="min-w-0 whitespace-pre-wrap break-words [overflow-wrap:anywhere] font-mono text-xs leading-relaxed">
                  {item.text}
                </p>
              )}
              {shouldClamp && !expanded && (
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 bottom-0 h-12 bg-gradient-to-t from-card/95 via-card/70 to-transparent"
                />
              )}
            </div>
            {shouldClamp && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="mt-2 h-8 w-full justify-center gap-1.5 text-xs text-muted-foreground hover:text-foreground"
                onClick={() => setExpanded((v) => !v)}
                aria-expanded={expanded}
              >
                {expanded ? (
                  <>
                    <ChevronUp className="h-3.5 w-3.5" /> Collapse
                  </>
                ) : (
                  <>
                    <ChevronDown className="h-3.5 w-3.5" /> Show all ({lineCount}{" "}
                    {lineCount === 1 ? "line" : "lines"} · {formatBytes(item.size)})
                  </>
                )}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
});

function ClipboardWorkspace() {
  const { user, setupStatus } = useAuth();
  const isAdmin = user?.role === "admin";
  const { selfNode, peers, peerDisplayName } = useMesh();
  const { eventTick, sseStatus } = useSSE();
  const { privacyMode } = useSecurityUX();
  const { enqueueUploads } = useUploadActions();

  const [history, setHistory] = React.useState<ClipboardSnippet[]>([]);
  const [newItemIds, setNewItemIds] = React.useState<Set<string>>(() => new Set());
  const [bridge, setBridge] = React.useState<ClipboardBridgeStatus | null>(null);
  const [bridgeBusy, setBridgeBusy] = React.useState(false);

  const [text, setText] = React.useState("");
  const [stagedImage, setStagedImage] = React.useState<File | null>(null);
  const [stagedImageURL, setStagedImageURL] = React.useState("");
  const [ttl, setTtl] = React.useState("300");
  const [gossip, setGossip] = React.useState(true);
  const [targetNodeId, setTargetNodeId] = React.useState<string>("all");
  const [maskAll, setMaskAll] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);
  const [shortcutOpen, setShortcutOpen] = React.useState(false);
  const [lightbox, setLightbox] = React.useState<LightboxState | null>(null);
  const [lightboxCopied, setLightboxCopied] = React.useState(false);
  const [platform, setPlatform] = React.useState<ClientPlatform>("windows");
  const [isMobileClient, setIsMobileClient] = React.useState(false);
  const [isLocalHost, setIsLocalHost] = React.useState(true);
  const [insecureContext, setInsecureContext] = React.useState(false);
  const [photoStatus, setPhotoStatus] = React.useState<{
    state: "idle" | "uploading" | "done" | "error";
    name?: string;
    size?: number;
    message?: string;
  }>({ state: "idle" });
  const [nowMs, setNowMs] = React.useState<number>(() => Date.now());

  const imageInputRef = React.useRef<HTMLInputElement>(null);
  const textareaRef = React.useRef<HTMLTextAreaElement>(null);
  const dragDepthRef = React.useRef(0);
  const hasLoadedOnceRef = React.useRef(false);
  const knownIdsRef = React.useRef<Set<string>>(new Set());
  const arrivalTimersRef = React.useRef<number[]>([]);
  const photoStatusTimerRef = React.useRef<number | null>(null);
  const lightboxCopyTimerRef = React.useRef<number | null>(null);
  const stagedURLRef = React.useRef("");
  stagedURLRef.current = stagedImageURL;

  const pairedPeers = React.useMemo(() => peers.filter((p) => p.paired), [peers]);

  React.useEffect(() => {
    setPlatform(detectPlatform());
    if (typeof window !== "undefined") {
      setInsecureContext(!window.isSecureContext);
      const ua = navigator.userAgent || "";
      const coarse = typeof window.matchMedia === "function" && window.matchMedia("(pointer: coarse)").matches;
      setIsMobileClient(/iPhone|iPad|iPod|Android|Mobile/i.test(ua) || coarse);
      const host = (window.location.hostname || "").toLowerCase();
      setIsLocalHost(host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]");
      try {
        localStorage.setItem("goshare.onboard.v1.clipboard", "1");
      } catch {
        // ignore storage errors
      }
    }
    const tickId = window.setInterval(() => setNowMs(Date.now()), 15_000);
    const arrivalTimers = arrivalTimersRef.current;
    return () => {
      window.clearInterval(tickId);
      if (stagedURLRef.current) URL.revokeObjectURL(stagedURLRef.current);
      if (lightboxCopyTimerRef.current !== null) window.clearTimeout(lightboxCopyTimerRef.current);
      if (photoStatusTimerRef.current !== null) window.clearTimeout(photoStatusTimerRef.current);
      arrivalTimers.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  React.useEffect(() => {
    if (privacyMode) setLightbox(null);
  }, [privacyMode]);

  React.useEffect(() => {
    if (lightbox && !history.some((h) => h.id === lightbox.item.id)) {
      setLightbox(null);
    }
  }, [history, lightbox]);

  const isMac = platform === "mac";
  const copyKey = isMac ? "⌘C" : "Ctrl+C";
  const pasteKey = isMac ? "⌘V" : "Ctrl+V";
  const screenshotKey = isMac ? "⌃⇧⌘4" : platform === "linux" ? "PrintScreen" : "Win+Shift+S";
  const submitKey = isMac ? "⌘Enter" : "Ctrl+Enter";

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
      if (signal?.aborted) return;
      const items = res.items || [];
      if (!hasLoadedOnceRef.current) {
        hasLoadedOnceRef.current = true;
        knownIdsRef.current = new Set(items.map((it) => it.id));
        setHistory(items);
        return;
      }
      const arrived = items.filter((it) => !knownIdsRef.current.has(it.id)).map((it) => it.id);
      knownIdsRef.current = new Set(items.map((it) => it.id));
      setHistory(items);
      if (arrived.length > 0) {
        setNewItemIds((prev) => {
          const next = new Set(prev);
          arrived.forEach((id) => next.add(id));
          return next;
        });
        const tid = window.setTimeout(() => {
          setNewItemIds((prev) => {
            const next = new Set(prev);
            arrived.forEach((id) => next.delete(id));
            return next;
          });
        }, 420);
        arrivalTimersRef.current.push(tid);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
    }
  }, []);

  const loadBridge = React.useCallback(
    async (signal?: AbortSignal) => {
      if (!isAdmin) {
        setBridge(null);
        return;
      }
      try {
        const st = await api.getClipboardBridge(signal);
        if (!signal?.aborted) setBridge(st);
      } catch {
        // ignore if unavailable
      }
    },
    [isAdmin]
  );

  const clipTick = eventTick["clipboard.updated"] || 0;
  const bridgeTick = eventTick["clipboard.bridge_updated"] || 0;
  React.useEffect(() => {
    const controller = new AbortController();
    void loadHistory(controller.signal);
    if (isAdmin) {
      void loadBridge(controller.signal);
    } else {
      setBridge(null);
    }
    return () => controller.abort();
  }, [loadHistory, loadBridge, isAdmin, clipTick]);

  // Instant bridge refresh on clipboard.bridge_updated SSE events
  React.useEffect(() => {
    if (!isAdmin || bridgeTick === 0) return;
    const controller = new AbortController();
    void loadBridge(controller.signal);
    return () => controller.abort();
  }, [isAdmin, bridgeTick, loadBridge]);

  // Re-sync history & bridge status on SSE reconnect, tab wake, window focus, and network online
  React.useEffect(() => {
    if (sseStatus === "connected") {
      const controller = new AbortController();
      void loadHistory(controller.signal);
      if (isAdmin) {
        void loadBridge(controller.signal);
      }
      return () => controller.abort();
    }
  }, [sseStatus, isAdmin, loadHistory, loadBridge]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onWake = () => {
      if (document.hidden) return;
      setNowMs(Date.now());
      void loadHistory();
      if (isAdmin) void loadBridge();
    };
    window.addEventListener("focus", onWake);
    window.addEventListener("online", onWake);
    document.addEventListener("visibilitychange", onWake);
    const bridgePollId = isAdmin
      ? window.setInterval(() => {
          if (!document.hidden) void loadBridge();
        }, 15_000)
      : null;
    return () => {
      window.removeEventListener("focus", onWake);
      window.removeEventListener("online", onWake);
      document.removeEventListener("visibilitychange", onWake);
      if (bridgePollId !== null) window.clearInterval(bridgePollId);
    };
  }, [isAdmin, loadHistory, loadBridge]);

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
          ? `Computer clipboard sync is on — ${copyKey} now syncs with your other devices`
          : "Computer clipboard sync paused",
        { id: "gs-clipboard-action" }
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not toggle computer clipboard sync", {
        id: "gs-clipboard-action",
      });
    } finally {
      setBridgeBusy(false);
    }
  };

  const markClipboardUsed = React.useCallback(() => {
    try {
      localStorage.setItem("goshare.onboard.v1.clipboard", "1");
    } catch {
      // ignore storage errors
    }
  }, []);

  const uploadImageNow = React.useCallback(
    async (file: File) => {
      if (file.size > MAX_IMAGE_BYTES) {
        const msg = "Image is too large (max 8 MB).";
        setPhotoStatus({ state: "error", name: file.name, message: msg });
        return;
      }
      if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
        const msg = "Only PNG, JPEG, and WebP images are supported.";
        setPhotoStatus({ state: "error", name: file.name, message: msg });
        return;
      }
      if (photoStatusTimerRef.current !== null) {
        window.clearTimeout(photoStatusTimerRef.current);
        photoStatusTimerRef.current = null;
      }
      const ttlSec = parseInt(ttl, 10) || 300;
      setBusy(true);
      setPhotoStatus({ state: "uploading", name: file.name, size: file.size });
      try {
        await api.setClipboardImage(file, ttlSec, gossip, resolvedTarget);
        markClipboardUsed();
        setPhotoStatus({
          state: "done",
          name: file.name,
          size: file.size,
          message: gossip ? "Sent & synced to your devices" : "Saved to Shared Clipboard",
        });
        photoStatusTimerRef.current = window.setTimeout(() => {
          setPhotoStatus({ state: "idle" });
          photoStatusTimerRef.current = null;
        }, 4000);
        void loadHistory();
      } catch (err) {
        setPhotoStatus({
          state: "error",
          name: file.name,
          message: err instanceof Error ? err.message : "Could not send photo. Please try again.",
        });
      } finally {
        setBusy(false);
      }
    },
    [ttl, gossip, resolvedTarget, loadHistory, markClipboardUsed]
  );

  const handleSave = React.useCallback(async () => {
    const ttlSec = parseInt(ttl, 10) || 300;
    if (stagedImage) {
      setBusy(true);
      try {
        await api.setClipboardImage(stagedImage, ttlSec, gossip, resolvedTarget);
        clearStagedImage();
        markClipboardUsed();
        toast.success(gossip ? "Image added & synced to your devices" : "Image saved to Shared Clipboard", {
          id: "gs-clipboard-action",
        });
        void loadHistory();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not send image", {
          id: "gs-clipboard-action",
        });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (!text) {
      toast.error("Paste text or a photo first", { id: "gs-clipboard-action" });
      return;
    }
    if (overLimit) {
      toast.error("Text is too long (max 128 KB)", { id: "gs-clipboard-action" });
      return;
    }
    setBusy(true);
    try {
      await api.setClipboard(text, ttlSec, gossip, resolvedTarget);
      setText("");
      markClipboardUsed();
      toast.success(gossip ? "Copied & synced to your devices" : "Saved to Shared Clipboard", {
        id: "gs-clipboard-action",
      });
      void loadHistory();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to sync clipboard", {
        id: "gs-clipboard-action",
      });
    } finally {
      setBusy(false);
    }
  }, [ttl, stagedImage, gossip, resolvedTarget, clearStagedImage, loadHistory, text, overLimit, markClipboardUsed]);

  const handleSaveRef = React.useRef(handleSave);
  handleSaveRef.current = handleSave;

  // Global paste-anywhere (Cmd+V / Ctrl+V) when not typing in an input or dialog
  React.useEffect(() => {
    const onWindowPaste = (e: ClipboardEvent) => {
      if (shortcutOpen || lightbox !== null || hasOpenDialog()) return;
      if (isEditableElement(document.activeElement)) return;

      const items = e.clipboardData?.items;
      if (items) {
        for (let i = 0; i < items.length; i++) {
          const it = items[i];
          if (it.kind === "file" && it.type.startsWith("image/")) {
            const f = it.getAsFile();
            if (f) {
              e.preventDefault();
              stageImageFile(f);
              toast.info(`Screenshot staged — press ${submitKey} to sync`);
              return;
            }
          }
        }
      }

      const pastedText = e.clipboardData?.getData("text/plain");
      if (pastedText) {
        e.preventDefault();
        clearStagedImage();
        setText(pastedText);
        window.requestAnimationFrame(() => textareaRef.current?.focus());
        toast.info(`Text pasted — press ${submitKey} to sync`);
      }
    };

    window.addEventListener("paste", onWindowPaste);
    return () => window.removeEventListener("paste", onWindowPaste);
  }, [shortcutOpen, lightbox, stageImageFile, clearStagedImage, submitKey]);

  // Global Cmd+Enter / Ctrl+Enter push shortcut (works for BOTH text and staged screenshots)
  React.useEffect(() => {
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.key !== "Enter") return;
      if (shortcutOpen || lightbox !== null || hasOpenDialog()) return;
      const active = document.activeElement;
      if (active && active !== textareaRef.current && isEditableElement(active)) return;
      if (busy || (!stagedImage && (!text || overLimit))) return;
      e.preventDefault();
      void handleSaveRef.current();
    };

    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, [shortcutOpen, lightbox, busy, stagedImage, text, overLimit]);

  // Reset drag overlay cleanly if drag cancels outside window
  React.useEffect(() => {
    const resetDrag = () => {
      dragDepthRef.current = 0;
      setDragActive(false);
    };
    window.addEventListener("dragend", resetDrag);
    window.addEventListener("blur", resetDrag);
    return () => {
      window.removeEventListener("dragend", resetDrag);
      window.removeEventListener("blur", resetDrag);
    };
  }, []);

  /**
   * Safari-safe single Paste prompt:
   * Reads BOTH image/* and text/plain from ONE navigator.clipboard.read() call
   * before ever falling back to navigator.clipboard.readText().
   */
  const handleOneTapPaste = async () => {
    if (typeof window !== "undefined" && !window.isSecureContext) {
      setInsecureContext(true);
      toast.error("Enable HTTPS trust (/trust) for 1-tap device paste, or paste directly into the box below.");
      return;
    }
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      toast.error("Device clipboard unavailable — paste directly into the box below");
      return;
    }
    setBusy(true);
    const ttlSec = parseInt(ttl, 10) || 300;
    try {
      if (typeof navigator.clipboard.read === "function") {
        let items: ClipboardItems | null = null;
        try {
          items = await navigator.clipboard.read();
        } catch {
          items = null;
        }
        if (items) {
          let foundText = "";
          for (const ci of items) {
            const imgType = ci.types.find((t) => t === "image/png" || t === "image/jpeg" || t === "image/webp");
            if (imgType) {
              const blob = await ci.getType(imgType);
              await api.setClipboardImage(blob, ttlSec, gossip, resolvedTarget);
              markClipboardUsed();
              toast.success("Screenshot added & synced to your devices", { id: "gs-clipboard-action" });
              void loadHistory();
              return;
            }
            if (!foundText && ci.types.includes("text/plain")) {
              const textBlob = await ci.getType("text/plain");
              foundText = await textBlob.text();
            }
          }
          if (foundText) {
            await api.setClipboard(foundText, ttlSec, gossip, resolvedTarget);
            markClipboardUsed();
            toast.success("Pasted & synced to your devices", { id: "gs-clipboard-action" });
            void loadHistory();
            return;
          }
          toast.info("Device clipboard is empty", { id: "gs-clipboard-action" });
          return;
        }
      }

      // Fallback ONLY when navigator.clipboard.read() is unsupported or failed
      const clipText = await navigator.clipboard.readText();
      if (!clipText) {
        toast.info("Device clipboard is empty", { id: "gs-clipboard-action" });
        return;
      }
      await api.setClipboard(clipText, ttlSec, gossip, resolvedTarget);
      markClipboardUsed();
      toast.success("Pasted & synced to your devices", { id: "gs-clipboard-action" });
      void loadHistory();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Clipboard permission denied — tap the input box & paste");
    } finally {
      setBusy(false);
    }
  };

  // Synchronous click handler for Safari ClipboardItem compliance
  const handleCopyLatest = () => {
    const latest = history[0];
    if (!latest) return;
    if (latest.kind === "image") {
      const blobPromise = api.fetchClipboardItemBlob(latest.id);
      void writeImagePromiseSyncToOS(blobPromise).then((ok) => {
        if (ok) {
          toast.success("Copied latest screenshot to OS clipboard");
        } else {
          toast.error("Browser blocked image copy — use Save to Vault on the card");
        }
      });
      return;
    }
    void safeCopyText(latest.text || "").then((ok) => {
      if (ok) toast.success("Copied latest snippet");
      else toast.error("Clipboard unavailable on this origin");
    });
  };

  // Synchronous click handler for Safari ClipboardItem compliance inside Lightbox
  const handleLightboxCopy = () => {
    if (!lightbox) return;
    const blobPromise = lightbox.blob
      ? Promise.resolve(lightbox.blob)
      : api.fetchClipboardItemBlob(lightbox.item.id);
    void writeImagePromiseSyncToOS(blobPromise).then((ok) => {
      if (!ok) {
        toast.error("Browser blocked image copy — use Save to Vault or enable HTTPS trust");
        return;
      }
      setLightboxCopied(true);
      if (lightboxCopyTimerRef.current !== null) window.clearTimeout(lightboxCopyTimerRef.current);
      lightboxCopyTimerRef.current = window.setTimeout(() => setLightboxCopied(false), 1500);
      toast.success("Copied image to OS clipboard");
    });
  };

  const handleWipeAll = async () => {
    setBusy(true);
    try {
      await api.deleteClipboard();
      setText("");
      clearStagedImage();
      setHistory([]);
      setLightbox(null);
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
      toast.success(updated.pinned ? "Pinned — stays until restart" : "Unpinned", { id: "gs-clipboard-action" });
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
          description: "Saved from Shared Clipboard",
          syncPolicy: "local",
        });
        toast.success(`Saving "${file.name}" to Vault (Clipboard)`);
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
          toast.info(`Screenshot staged — press ${submitKey} to sync`);
          return;
        }
      }
    }
  };

  const isFileDrag = (e: React.DragEvent) => Array.from(e.dataTransfer?.types || []).includes("Files");

  const handleWorkspaceDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepthRef.current += 1;
    setDragActive(true);
  };

  const handleWorkspaceDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    if (!dragActive) setDragActive(true);
  };

  const handleWorkspaceDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragActive(false);
  };

  const handleWorkspaceDrop = (e: React.DragEvent<HTMLDivElement>) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepthRef.current = 0;
    setDragActive(false);
    const files = Array.from(e.dataTransfer.files || []);
    const img = files.find((f) => f.type.startsWith("image/")) || files[0];
    if (img) {
      stageImageFile(img);
    }
  };

  const bridgeBound = bridge ? (bridge.bound ?? Boolean(bridge.owner_id)) : false;
  const bridgeEnabled = bridge ? (bridge.enabled ?? !bridge.paused) : false;
  const bridgeActive = Boolean(bridge?.available && bridge.running && !bridge.paused && bridgeEnabled && bridgeBound);
  const bridgeSyncedOut = bridge?.pushed_count ?? bridge?.synced_out ?? 0;
  const bridgeSyncedIn = bridge?.applied_count ?? bridge?.synced_in ?? 0;
  const bridgeLastSyncIso = bridge?.last_synced_at || bridge?.last_sync_at;
  const bridgeHostName = selfNode?.name?.trim() || "";
  const bridgeTitle = !isLocalHost && bridgeHostName && !privacyMode
    ? `Auto-sync · ${bridgeHostName}`
    : "Computer Clipboard Sync";

  const bridgeTelemetryLine = React.useMemo(() => {
    if (!bridge) return "";
    if (!bridge.available) {
      return (
        bridge.state_reason ||
        "Available on desktop hosts with macOS, Windows, Wayland (wl-clipboard), or X11 (xclip)."
      );
    }
    if (bridgeLastSyncIso) {
      const age = formatRelativeAge(bridgeLastSyncIso, nowMs, true);
      const rawPeer = (bridge.last_peer || "").trim();
      const direction = bridge.last_direction || "";
      const maskedPeer = privacyMode
        ? direction === "applied" || rawPeer
          ? "another device"
          : "this computer"
        : rawPeer || (direction === "applied" ? "another device" : "this computer");
      if (direction === "applied") {
        return `Synced from ${maskedPeer} · ${age}`;
      }
      if (direction === "pushed") {
        return `Synced from ${maskedPeer} · ${age}`;
      }
      return `Last synced · ${age}`;
    }
    if (bridgeActive) {
      return `${copyKey} / ${screenshotKey} syncs automatically (${bridgeSyncedOut} out · ${bridgeSyncedIn} in)`;
    }
    return "Paused — turn on to auto-sync copies from this computer";
  }, [bridge, bridgeActive, bridgeLastSyncIso, bridgeSyncedIn, bridgeSyncedOut, copyKey, nowMs, privacyMode, screenshotKey]);

  return (
    <div
      className="relative mx-auto max-w-3xl space-y-6"
      onDragEnter={handleWorkspaceDragEnter}
      onDragOver={handleWorkspaceDragOver}
      onDragLeave={handleWorkspaceDragLeave}
      onDrop={handleWorkspaceDrop}
    >
      {/* Full-Workspace Drag-Drop Overlay (portaled outside .gs-page-enter) */}
      {dragActive &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            aria-live="polite"
            className="gs-bar-enter pointer-events-none fixed inset-4 z-40 flex items-center justify-center rounded-xl border-2 border-dashed border-signal bg-background/85 backdrop-blur-sm"
          >
            <div className="flex flex-col items-center gap-2 px-6 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-signal/30 bg-signal/10 text-signal-ink">
                <ImagePlus className="h-6 w-6" />
              </div>
              <p className="font-display text-base font-semibold tracking-tight text-foreground">
                Drop image to add to Shared Clipboard
              </p>
              <p className="text-xs text-muted-foreground">PNG, JPEG, or WebP · up to 8 MB · never saved to disk</p>
            </div>
          </div>,
          document.body
        )}

      <input
        ref={imageInputRef}
        type="file"
        accept="image/png,image/jpeg,image/webp"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void uploadImageNow(f);
          e.target.value = "";
        }}
      />

      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">Shared Clipboard</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Copy on one device, paste on another. Clears automatically — never saved to disk.
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setShortcutOpen(true)}>
            <Smartphone className="h-3.5 w-3.5" /> Phone Shortcuts
          </Button>
          <span className="hidden items-center gap-1.5 text-xs text-muted-foreground sm:inline-flex">
            <Lock className="h-3.5 w-3.5 text-muted-foreground" /> Never saved to disk
          </span>
        </div>
      </div>

      {/* Contextual HTTPS Upgrade Prompt on plain HTTP */}
      {insecureContext && (
        <SecureContextPrompt
          feature="1-Tap Paste & Screenshot Copy"
          description="Your browser needs private HTTPS for 1-tap paste and copying screenshots. Complete the quick one-time setup to turn it on."
          trustUrl={setupStatus?.trust_url}
        />
      )}

      {/* Desktop-only Auto-Sync Strip (shown on localhost, .local, and LAN IPs; hidden on phones/touch devices) */}
      {!isMobileClient && isAdmin && bridge !== null && (
        <div className="space-y-2 rounded-xl border border-border/80 bg-card px-4 py-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-w-0 flex-1 items-start gap-2.5">
              <Monitor className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs font-medium text-foreground">
                  <span
                    className="min-w-0 max-w-full truncate"
                    title={bridge.adapter ? `Adapter: ${bridge.adapter}` : undefined}
                  >
                    {bridgeTitle}
                  </span>
                  {bridge.available ? (
                    bridgeActive ? (
                      <Badge variant="success" className="shrink-0 text-[10px] font-medium">
                        Auto-sync on
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="shrink-0 text-[10px] font-normal">
                        Paused
                      </Badge>
                    )
                  ) : (
                    <Badge variant="outline" className="shrink-0 text-[10px] font-normal">
                      Desktop only
                    </Badge>
                  )}
                  {bridgeActive && bridge.password_safe === false && (
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Badge
                          variant="outline"
                          className="shrink-0 cursor-default gap-1 text-[10px] font-normal"
                        >
                          <ShieldAlert className="h-2.5 w-2.5 shrink-0" />
                          Limited secret filter
                        </Badge>
                      </TooltipTrigger>
                      <TooltipContent className="max-w-xs text-balance">
                        {bridge.warning ||
                          "This clipboard backend cannot inspect password-manager concealed hints. Install wl-clipboard or xclip for full protection."}
                      </TooltipContent>
                    </Tooltip>
                  )}
                  {bridgeActive && bridge.password_safe !== false && (
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Badge
                          variant="outline"
                          className="shrink-0 cursor-default gap-1 text-[10px] font-normal"
                        >
                          <ShieldCheck className="h-2.5 w-2.5 shrink-0 text-signal-ink" />
                          Password-manager safe
                        </Badge>
                      </TooltipTrigger>
                      <TooltipContent className="max-w-xs text-balance">
                        Concealed entries from 1Password, Bitwarden, KeePassXC, and macOS Keychain are automatically
                        ignored and never leave this machine.
                      </TooltipContent>
                    </Tooltip>
                  )}
                </div>
                <p className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                  {bridgeTelemetryLine}
                </p>
                {bridgeActive && bridge.skipped_concealed > 0 && (
                  <p className="mt-1 flex items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums">
                    <ShieldCheck className="h-3 w-3 shrink-0 text-signal-ink" />
                    <span>
                      Skipped {bridge.skipped_concealed} password-manager item
                      {bridge.skipped_concealed === 1 ? "" : "s"} for your safety
                    </span>
                  </p>
                )}
              </div>
            </div>
            {bridge.available && (
              <div className="mt-0.5 flex shrink-0 items-center gap-2">
                {bridgeBusy && (
                  <span className="text-[11px] text-muted-foreground" aria-live="polite">
                    Saving…
                  </span>
                )}
                <Switch
                  checked={bridgeActive}
                  disabled={bridgeBusy}
                  onCheckedChange={(on) => void handleToggleBridge(on)}
                  aria-label="Toggle computer clipboard sync"
                />
              </div>
            )}
          </div>
          {bridge.last_error && (
            <details className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-[11px] text-destructive">
              <summary className="flex cursor-pointer list-none items-center gap-2 font-medium">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span>Couldn&apos;t sync with your computer&apos;s clipboard</span>
              </summary>
              <div className="mt-1.5 space-y-1 pl-5 font-mono text-[10px] opacity-90">
                {bridge.adapter && <p>Adapter: {bridge.adapter}</p>}
                <p className="break-words">{bridge.last_error}</p>
              </div>
            </details>
          )}
        </div>
      )}

      {/* 1-Tap Mobile / Quick Action Bar */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        <Button type="button" variant="default" size="sm" className="min-h-[44px] sm:min-h-[34px]" disabled={busy} onClick={() => void handleOneTapPaste()}>
          <ClipboardPaste className="h-3.5 w-3.5" /> Paste From Device
        </Button>
        <Button type="button" variant="outline" size="sm" className="min-h-[44px] sm:min-h-[34px]" disabled={history.length === 0} onClick={handleCopyLatest}>
          <Copy className="h-3.5 w-3.5" /> Copy Latest
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={busy}
          className="col-span-2 min-h-[44px] sm:col-span-1 sm:min-h-[34px]"
          onClick={() => imageInputRef.current?.click()}
        >
          <ImagePlus className="h-3.5 w-3.5" />
          <span>{photoStatus.state === "uploading" ? "Sending Photo…" : "Send Photo / Screenshot"}</span>
        </Button>
      </div>

      {/* Inline 1-Click Photo Upload Progress / Confirmation (no overlapping mobile toasts) */}
      {photoStatus.state !== "idle" && (
        <div
          role={photoStatus.state === "error" ? "alert" : "status"}
          aria-live="polite"
          className={cn(
            "gs-bar-enter flex items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs",
            photoStatus.state === "done"
              ? "border-signal/35 bg-signal/10 text-foreground"
              : photoStatus.state === "error"
              ? "border-destructive/35 bg-destructive/10 text-destructive"
              : "border-border bg-card text-foreground"
          )}
        >
          <div className="flex min-w-0 flex-1 items-center gap-2">
            {photoStatus.state === "done" ? (
              <Check className="gs-check-pop h-3.5 w-3.5 shrink-0 text-signal-ink" />
            ) : photoStatus.state === "error" ? (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <ImagePlus className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
            )}
            <span className="min-w-0 truncate">
              {photoStatus.state === "uploading" &&
                `Sending ${photoStatus.name || "photo"}${photoStatus.size ? ` (${formatBytes(photoStatus.size)})` : ""}…`}
              {photoStatus.state === "done" && `${photoStatus.message || "Sent"}`}
              {photoStatus.state === "error" && (photoStatus.message || "Could not send photo.")}
            </span>
          </div>
          {photoStatus.state !== "uploading" && (
            <button
              type="button"
              onClick={() => setPhotoStatus({ state: "idle" })}
              aria-label="Dismiss photo status"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:text-foreground sm:h-6 sm:w-6"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Instant Composer (Text + Paste / Drag-Drop Image + Cmd/Ctrl+Enter submit) */}
      <div
        className={cn(
          "overflow-hidden rounded-xl border bg-card transition-[border-color,transform,background-color] duration-150 ease-out-quint",
          dragActive ? "scale-[1.005] border-signal ring-1 ring-signal/30" : "border-border/80"
        )}
      >
        {stagedImage ? (
          <div className="space-y-3 p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="flex min-w-0 items-center gap-1.5 font-medium text-foreground">
                <ImageIcon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                <span className="truncate">Staged Screenshot ({formatBytes(stagedImage.size)})</span>
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-8 shrink-0 px-2.5 text-xs sm:h-7 sm:px-2"
                onClick={clearStagedImage}
              >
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
            ref={textareaRef}
            rows={4}
            placeholder={
              isMobileClient
                ? "Paste text, code, or links here…"
                : `Paste text, code, links, or press ${pasteKey} anywhere with a screenshot · ${submitKey} to sync…`
            }
            className={cn(
              "min-h-[7rem] resize-none rounded-none border-0 bg-transparent p-4 font-mono text-base leading-relaxed shadow-none focus-visible:ring-0 sm:text-sm",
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
                <span>Share with my devices</span>
              </label>
            </div>

            <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
              <HoldButton
                className="min-h-[44px] w-full sm:min-h-[32px] sm:h-8 sm:w-auto"
                disabled={busy || (history.length === 0 && !text && !stagedImage)}
                onConfirm={handleWipeAll}
                holdingLabel={
                  <>
                    <Flame className="h-3.5 w-3.5" /> Clearing...
                  </>
                }
              >
                <Flame className="h-3.5 w-3.5" /> Hold to Clear All
              </HoldButton>
              <Button
                size="sm"
                className="min-h-[44px] w-full gap-1.5 sm:min-h-[32px] sm:h-8 sm:w-auto"
                onClick={() => void handleSave()}
                disabled={busy || (!stagedImage && (!text || overLimit))}
              >
                <Send className="h-3.5 w-3.5" />
                <span>{gossip ? "Send" : "Save"}</span>
                {!isMobileClient && (
                  <kbd className="hidden rounded border border-primary-foreground/25 bg-primary-foreground/10 px-1 py-0.5 font-mono text-[10px] font-normal leading-none sm:inline-flex">
                    {submitKey}
                  </kbd>
                )}
              </Button>
            </div>
          </div>
        </div>
      </div>

      {/* Recent Clips History */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold tracking-tight">
            Recent Clips{" "}
            <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
              {history.length} / 20
            </span>
          </h2>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
            <span>Mask all items</span>
            <Switch checked={maskAll} onCheckedChange={setMaskAll} aria-label="Mask all clipboard items" />
          </label>
        </div>

        {history.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border/80 px-6 py-12 text-center text-xs text-muted-foreground">
            Nothing here yet. Paste text or a screenshot above, or tap <strong>Paste From Device</strong> — it shows up
            on your other devices in seconds.
          </div>
        ) : (
          <div className="space-y-2.5">
            {history.map((item) => {
              const origin = item.origin_device_name
                ? `From ${item.origin_device_name}`
                : item.origin_node_id
                ? peerDisplayName(item.origin_node_id)
                : "This Device";
              return (
                <ClipboardHistoryCard
                  key={item.id}
                  item={item}
                  privacyMode={privacyMode}
                  maskAll={maskAll}
                  originLabel={origin}
                  nowMs={nowMs}
                  isNewArrival={newItemIds.has(item.id)}
                  onPin={(it) => void handlePinItem(it)}
                  onDelete={(it) => void handleDeleteItem(it)}
                  onSaveToVault={(it, blob) => void handleSaveToVault(it, blob)}
                  onOpenLightbox={(it, url, blob) => {
                    setLightboxCopied(false);
                    setLightbox({ item: it, url, blob, originLabel: origin });
                  }}
                />
              );
            })}
          </div>
        )}
      </section>

      {/* Click-to-Zoom Image Lightbox Dialog */}
      <Dialog open={Boolean(lightbox)} onOpenChange={(o) => { if (!o) setLightbox(null); }}>
        <DialogContent className="max-h-[92dvh] max-w-4xl overflow-hidden p-4 sm:p-5">
          {lightbox && (
            <>
              <DialogHeader className="min-w-0 pr-8">
                <DialogTitle className="flex flex-wrap items-center gap-2 text-base">
                  <ImageIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                  <span>Shared Screenshot</span>
                  <Badge
                    variant="outline"
                    className="max-w-[200px] overflow-hidden text-[10px] font-normal"
                    title={privacyMode ? undefined : lightbox.originLabel}
                  >
                    <span className={cn("min-w-0 truncate", privacyMode && "select-none blur-[4px]")}>
                      {lightbox.originLabel}
                    </span>
                  </Badge>
                </DialogTitle>
                <DialogDescription className="text-xs tabular-nums">
                  {formatBytes(lightbox.item.size)} ·{" "}
                  {lightbox.item.pinned
                    ? "Kept in memory until you restart (never saved to disk)"
                    : `${formatRelativeAge(lightbox.item.created_at, nowMs) || formatDateTime(lightbox.item.created_at)} · ${formatRelativeExpiry(lightbox.item.expires_at, nowMs)}`}
                </DialogDescription>
              </DialogHeader>

              <div className="flex max-h-[65dvh] items-center justify-center overflow-auto overscroll-contain rounded-lg border border-border/60 bg-background/60 p-2">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={lightbox.url}
                  alt="Full-size encrypted RAM clipboard image"
                  className={cn(
                    "max-h-[61dvh] max-w-full rounded object-contain",
                    privacyMode && "select-none blur-[12px]"
                  )}
                />
              </div>

              <DialogFooter className="flex-row flex-wrap items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-9 gap-1.5 sm:h-8"
                  onClick={() => void handleSaveToVault(lightbox.item, lightbox.blob)}
                >
                  <FolderDown className="h-3.5 w-3.5" /> Save to Vault
                </Button>
                <Button
                  type="button"
                  variant="default"
                  size="sm"
                  className={cn(
                    "h-9 min-w-[116px] justify-center gap-1.5 sm:h-8",
                    lightboxCopied && "bg-signal text-signal-foreground hover:bg-signal/90"
                  )}
                  onClick={handleLightboxCopy}
                >
                  {lightboxCopied ? (
                    <Check className="gs-check-pop h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{lightboxCopied ? "Copied" : "Copy Image"}</span>
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {shortcutOpen && <ClipboardShortcutDialog open={shortcutOpen} onOpenChange={setShortcutOpen} />}
    </div>
  );
}

export default function ClipboardPage() {
  return <ClipboardWorkspace />;
}
