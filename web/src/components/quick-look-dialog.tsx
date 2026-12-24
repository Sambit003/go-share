"use client";

import * as React from "react";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Loader2,
  Lock,
  Play,
  Share2,
} from "lucide-react";
import { toast } from "sonner";
import { FolderKindIcon } from "@/components/folder-icon";
import { MiddleTruncate } from "@/components/middle-truncate";
import { useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { api, apiFetch, FileRecord } from "@/lib/api";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { detectPreviewKind, isSafeHTTPURL, isSafeRelativePath, safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

export { detectPreviewKind } from "@/lib/preview";

const MAX_INLINE_BLOB_BYTES = 32 * 1024 * 1024; // 32 MiB cap prevents mobile browser OOM

function formatEncryptionLabel(mode: string): string {
  switch (mode) {
    case "managed":
      return "Auto-Encrypted";
    case "passphrase":
      return "Passphrase-Locked";
    case "pqc":
      return "Quantum-Locked";
    case "none":
      return "Unencrypted";
    default:
      return mode;
  }
}

interface QuickLookDialogProps {
  files: FileRecord[];
  index: number;
  onIndexChange: (idx: number) => void;
  onClose: () => void;
  onDownload: (f: FileRecord) => void;
  onShare: (f: FileRecord) => void;
}

export const QuickLookDialog = React.memo(function QuickLookDialog({
  files,
  index,
  onIndexChange,
  onClose,
  onDownload,
  onShare,
}: QuickLookDialogProps) {
  const { privacyMode } = useSecurityUX();
  const file = index >= 0 && index < files.length ? files[index] : null;
  const [passphrase, setPassphrase] = React.useState("");
  const [blobURL, setBlobURL] = React.useState("");
  const [streamPath, setStreamPath] = React.useState("");
  const [streamShareURL, setStreamShareURL] = React.useState("");
  const [copiedStream, setCopiedStream] = React.useState(false);
  const [copiedText, setCopiedText] = React.useState(false);
  const [textContent, setTextContent] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const abortRef = React.useRef<AbortController | null>(null);
  const reqGenRef = React.useRef(0);
  const copyTimerRef = React.useRef<number | null>(null);
  const copyTextTimerRef = React.useRef<number | null>(null);
  const blobURLRef = React.useRef("");
  blobURLRef.current = blobURL;

  const navStateRef = React.useRef({ index, count: files.length, onIndexChange, onClose });
  navStateRef.current = { index, count: files.length, onIndexChange, onClose };

  const kind = file ? detectPreviewKind(file) : "unsupported";
  const needsPassphrase = file?.encryption_mode === "passphrase";
  const isStreamableMedia =
    (kind === "video" || kind === "audio") &&
    (file?.encryption_mode === "managed" || file?.encryption_mode === "none");

  const revokeActiveBlob = React.useCallback(() => {
    setBlobURL((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return "";
    });
  }, []);

  const loadPreview = React.useCallback(
    async (target: FileRecord, pass: string) => {
      const k = detectPreviewKind(target);
      if (k === "unsupported") return;
      if (k === "text" && target.size > 512 * 1024) {
        setError("Text file is larger than 500 KB — download it to open on your device.");
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const myGen = ++reqGenRef.current;

      setLoading(true);
      setError("");
      setTextContent(null);
      setStreamPath("");
      setStreamShareURL("");
      try {
        // Direct O(1) HTTP Range streaming for video/audio without buffering the full file into RAM
        if (
          (k === "video" || k === "audio") &&
          !pass &&
          (target.encryption_mode === "managed" || target.encryption_mode === "none")
        ) {
          const tok = await api.createStreamToken(target.id);
          if (reqGenRef.current !== myGen || controller.signal.aborted) return;
          if (isSafeRelativePath(tok.stream_path) || isSafeHTTPURL(tok.stream_path)) {
            setStreamPath(tok.stream_path);
          }
          if (isSafeHTTPURL(tok.stream_url) || isSafeRelativePath(tok.stream_url)) {
            setStreamShareURL(tok.stream_url);
          }
          return;
        }

        if (target.size > MAX_INLINE_BLOB_BYTES) {
          setError("File is larger than 32 MB — use Download below to open it on your device.");
          return;
        }

        const headers: Record<string, string> = {};
        if (pass) headers["X-File-Passphrase"] = pass;
        const resp = await apiFetch(`/api/v1/files/${encodeURIComponent(target.id)}/download`, {
          headers,
          signal: controller.signal,
        });
        if (reqGenRef.current !== myGen || controller.signal.aborted) return;
        if (!resp.ok) {
          const errBody = await resp.json().catch(() => ({}));
          throw new Error(errBody.error || `Preview unavailable (HTTP ${resp.status})`);
        }
        const blob = await resp.blob();
        if (reqGenRef.current !== myGen || controller.signal.aborted) return;

        if (k === "text") {
          const txt = await blob.text();
          if (reqGenRef.current !== myGen || controller.signal.aborted) return;
          setTextContent(txt);
        } else {
          let safeBlob = blob;
          if (k === "pdf") {
            const header = await blob.slice(0, 5).text();
            if (reqGenRef.current !== myGen || controller.signal.aborted) return;
            if (!header.startsWith("%PDF-")) {
              throw new Error("Couldn't preview this PDF — download it to open on your device.");
            }
            // Force application/pdf so an uploaded HTML/SVG file named *.pdf can never
            // execute same-origin script inside the Quick Look <iframe>.
            safeBlob = new Blob([blob], { type: "application/pdf" });
          }
          const url = URL.createObjectURL(safeBlob);
          if (reqGenRef.current !== myGen || controller.signal.aborted) {
            URL.revokeObjectURL(url);
            return;
          }
          setBlobURL((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return url;
          });
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (reqGenRef.current !== myGen) return;
        setError(err instanceof Error ? err.message : "Preview failed");
      } finally {
        if (reqGenRef.current === myGen) {
          setLoading(false);
        }
      }
    },
    []
  );

  React.useEffect(() => {
    abortRef.current?.abort();
    reqGenRef.current++;
    setPassphrase("");
    setError("");
    setTextContent(null);
    setStreamPath("");
    setStreamShareURL("");
    setCopiedStream(false);
    setCopiedText(false);
    revokeActiveBlob();
    if (!file || file.encryption_mode === "passphrase") return;
    void loadPreview(file, "");
  }, [file, loadPreview, revokeActiveBlob]);

  React.useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (copyTextTimerRef.current !== null) window.clearTimeout(copyTextTimerRef.current);
      if (blobURLRef.current) URL.revokeObjectURL(blobURLRef.current);
    };
  }, []);

  // Keyboard navigation (Left/Right) + Finder-style Space-to-close without hijacking media seeking.
  const isOpen = !!file;
  React.useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isFormInput =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.isContentEditable;
      const isMedia =
        target instanceof HTMLVideoElement ||
        target instanceof HTMLAudioElement ||
        Boolean(target?.closest?.("video, audio"));

      if (isFormInput || isMedia) return;

      const { index: cur, count, onIndexChange: change, onClose: close } = navStateRef.current;
      if (e.key === "ArrowLeft" && cur > 0) {
        e.preventDefault();
        change(cur - 1);
      } else if (e.key === "ArrowRight" && cur < count - 1) {
        e.preventDefault();
        change(cur + 1);
      } else if (e.code === "Space") {
        if (target instanceof HTMLButtonElement || target instanceof HTMLAnchorElement) return;
        e.preventDefault();
        close();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen]);

  if (!file) return null;

  const folderDisplay = file.folder_path ? formatFolderDisplay(file.folder_path) : null;

  return (
    <Dialog open={isOpen} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="fixed inset-0 left-0 top-0 flex h-[100dvh] max-h-[100dvh] w-full max-w-none translate-x-0 translate-y-0 flex-col gap-3 rounded-none border-0 p-3 pb-[calc(0.75rem+env(safe-area-inset-bottom,0px))] pt-[calc(0.75rem+env(safe-area-inset-top,0px))] sm:inset-auto sm:left-1/2 sm:top-1/2 sm:h-auto sm:max-h-[90dvh] sm:w-[calc(100%-2rem)] sm:max-w-4xl sm:-translate-x-1/2 sm:-translate-y-1/2 sm:rounded-xl sm:border sm:p-5">
        <DialogHeader className="min-w-0 shrink-0 pr-10">
          <div className="flex min-w-0 items-center gap-2">
            <DialogTitle className="min-w-0 flex-1 py-0.5 text-base sm:text-lg" title={privacyMode ? undefined : file.name}>
              <MiddleTruncate text={file.name} tailLength={14} className={cn(privacyMode && "select-none blur-[5px]")} />
            </DialogTitle>
            <Badge variant={file.encryption_mode === "none" ? "secondary" : "default"} className="shrink-0">
              {file.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
              {formatEncryptionLabel(file.encryption_mode)}
            </Badge>
          </div>
          <DialogDescription className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 break-words text-xs tabular-nums sm:text-sm">
            {folderDisplay?.label && (
              <>
                <span
                  className={cn(
                    "inline-flex max-w-[220px] items-center gap-1 text-foreground/80",
                    privacyMode && "select-none blur-[4px]"
                  )}
                  title={privacyMode ? undefined : folderDisplay.label}
                >
                  <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
                  <span className="truncate">{folderDisplay.label}</span>
                </span>
                <span aria-hidden="true">·</span>
              </>
            )}
            <span>
              {formatBytes(file.size)} · {file.content_type || "application/octet-stream"} · Modified{" "}
              {formatDateTime(file.updated_at)}
            </span>
          </DialogDescription>
        </DialogHeader>

        <div className="flex min-h-0 flex-1 items-center justify-center overflow-auto overscroll-contain rounded-xl border bg-muted/25 p-2 sm:min-h-[280px] sm:max-h-[64dvh] sm:p-3">
          {needsPassphrase && !blobURL && textContent === null ? (
            <form
              className="w-full max-w-sm space-y-3 py-6 text-center"
              onSubmit={(e) => {
                e.preventDefault();
                if (passphrase && !loading) void loadPreview(file, passphrase);
              }}
            >
              <Lock className="mx-auto h-6 w-6 text-muted-foreground" />
              <p className="text-sm font-medium">This File Is Locked</p>
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  type="password"
                  placeholder="Enter passphrase to unlock"
                  enterKeyHint="go"
                  className="h-11 min-w-0 flex-1 text-base sm:h-9 sm:text-sm"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
                <Button type="submit" disabled={!passphrase || loading} className="h-11 shrink-0 sm:h-9">
                  {loading ? <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> : "Unlock"}
                </Button>
              </div>
              {error && <p className="text-xs text-destructive">{error}</p>}
            </form>
          ) : loading ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
              <span>Opening preview…</span>
            </div>
          ) : error ? (
            <p className="px-4 text-center text-sm text-muted-foreground">{error}</p>
          ) : kind === "image" && blobURL ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img
              src={blobURL}
              alt={file.name}
              decoding="async"
              onError={() => setError("Could not decode image preview — use Download below.")}
              className="max-h-full max-w-full rounded-lg object-contain sm:max-h-[60dvh]"
            />
          ) : kind === "video" && (streamPath || blobURL) ? (
            <video
              src={streamPath || blobURL}
              controls
              playsInline
              preload="metadata"
              className="max-h-full w-full rounded-lg bg-black sm:max-h-[60dvh]"
            />
          ) : kind === "audio" && (streamPath || blobURL) ? (
            <div className="flex w-full max-w-md flex-col items-center gap-3 py-6">
              <Play className="h-8 w-8 text-muted-foreground" />
              <audio src={streamPath || blobURL} controls preload="metadata" className="w-full" />
            </div>
          ) : kind === "pdf" && blobURL ? (
            <div className="flex h-full w-full flex-col gap-2">
              <div className="flex items-center justify-between gap-2 rounded-lg border border-border/70 bg-card/80 px-3 py-2 sm:hidden">
                <span className="text-xs text-muted-foreground">Mobile browser PDF viewer</span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-9 shrink-0 text-xs"
                  onClick={() => window.open(blobURL, "_blank", "noopener,noreferrer")}
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Open PDF
                </Button>
              </div>
              <iframe
                src={blobURL}
                title={file.name}
                className="min-h-0 w-full flex-1 rounded-lg border-0 bg-white sm:h-[58dvh] sm:flex-none"
              />
            </div>
          ) : kind === "text" && textContent !== null ? (
            <pre className="h-full max-h-full w-full overflow-auto whitespace-pre-wrap break-words rounded-lg bg-background p-3 font-mono text-xs leading-relaxed sm:max-h-[60dvh]">
              {textContent}
            </pre>
          ) : (
            <div className="flex flex-col items-center gap-2 py-10 text-center text-muted-foreground">
              <FileText className="h-10 w-10 opacity-50" />
              <p className="text-sm font-medium text-foreground">Preview unavailable for this file type</p>
              <p className="text-xs">Download this file to open it on your device.</p>
            </div>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button
              variant="outline"
              size="icon"
              className="h-11 w-11 sm:h-8 sm:w-8"
              disabled={index <= 0}
              onClick={() => onIndexChange(index - 1)}
              title="Previous file (←)"
              aria-label="Previous file"
            >
              <ChevronLeft className="h-4 w-4" />
            </Button>
            <span className="px-1 font-mono text-xs text-muted-foreground tabular-nums">
              {index + 1} / {files.length}
            </span>
            <Button
              variant="outline"
              size="icon"
              className="h-11 w-11 sm:h-8 sm:w-8"
              disabled={index >= files.length - 1}
              onClick={() => onIndexChange(index + 1)}
              title="Next file (→)"
              aria-label="Next file"
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {kind === "text" && textContent !== null && (
              <Button
                variant="outline"
                size="sm"
                className="h-10 sm:h-8"
                onClick={() => {
                  void safeCopyText(textContent).then((ok) => {
                    if (!ok) {
                      toast.error("Clipboard unavailable on this origin");
                      return;
                    }
                    setCopiedText(true);
                    if (copyTextTimerRef.current !== null) window.clearTimeout(copyTextTimerRef.current);
                    copyTextTimerRef.current = window.setTimeout(() => setCopiedText(false), 1800);
                    toast.success("Copied file text to clipboard");
                  });
                }}
              >
                {copiedText ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                Copy Text
              </Button>
            )}
            {isStreamableMedia && streamShareURL && (
              <Button
                variant="outline"
                size="sm"
                className="h-10 sm:h-8"
                title="Paste into VLC or another video player"
                onClick={() => {
                  void safeCopyText(streamShareURL).then((ok) => {
                    if (!ok) {
                      toast.error("Clipboard unavailable on this origin");
                      return;
                    }
                    setCopiedStream(true);
                    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                    copyTimerRef.current = window.setTimeout(() => setCopiedStream(false), 1800);
                    toast.success("Copied video link (paste into VLC or another player)");
                  });
                }}
              >
                {copiedStream ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                Copy Video Link
              </Button>
            )}
            <Button variant="outline" size="sm" className="h-10 sm:h-8" onClick={() => onShare(file)}>
              <Share2 className="h-4 w-4" /> Share &amp; QR
            </Button>
            <Button size="sm" className="h-10 sm:h-8" onClick={() => onDownload(file)}>
              <Download className="h-4 w-4" /> Download
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
});
