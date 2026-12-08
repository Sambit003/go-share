"use client";

import * as React from "react";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FileText,
  Loader2,
  Lock,
  Play,
  Share2,
} from "lucide-react";
import { toast } from "sonner";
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
import { detectPreviewKind, isSafeHTTPURL, isSafeRelativePath, safeCopyText } from "@/lib/preview";
import { formatBytes, formatDateTime } from "@/lib/utils";

export { detectPreviewKind } from "@/lib/preview";

const MAX_INLINE_BLOB_BYTES = 32 * 1024 * 1024; // 32 MiB cap prevents mobile browser OOM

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
  const file = index >= 0 && index < files.length ? files[index] : null;
  const [passphrase, setPassphrase] = React.useState("");
  const [blobURL, setBlobURL] = React.useState("");
  const [streamPath, setStreamPath] = React.useState("");
  const [streamShareURL, setStreamShareURL] = React.useState("");
  const [copiedStream, setCopiedStream] = React.useState(false);
  const [textContent, setTextContent] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const abortRef = React.useRef<AbortController | null>(null);
  const reqGenRef = React.useRef(0);
  const copyTimerRef = React.useRef<number | null>(null);
  const blobURLRef = React.useRef("");
  blobURLRef.current = blobURL;

  const navStateRef = React.useRef({ index, count: files.length, onIndexChange });
  navStateRef.current = { index, count: files.length, onIndexChange };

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
        setError("Text file is larger than 512 KiB — download to inspect locally.");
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
          setError("File exceeds 32 MiB inline preview limit — use Download below to stream directly.");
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
              throw new Error("Invalid PDF signature — download to inspect locally.");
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
    revokeActiveBlob();
    if (!file || file.encryption_mode === "passphrase") return;
    void loadPreview(file, "");
  }, [file, loadPreview, revokeActiveBlob]);

  React.useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (blobURLRef.current) URL.revokeObjectURL(blobURLRef.current);
    };
  }, []);

  // Keyboard arrow stepping (Left/Right) inside Quick Look without listener churn
  const isOpen = !!file;
  React.useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      const { index: cur, count, onIndexChange: change } = navStateRef.current;
      if (e.key === "ArrowLeft" && cur > 0) {
        e.preventDefault();
        change(cur - 1);
      } else if (e.key === "ArrowRight" && cur < count - 1) {
        e.preventDefault();
        change(cur + 1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen]);

  if (!file) return null;

  return (
    <Dialog open={isOpen} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-3xl gap-4 p-4 sm:p-5">
        <DialogHeader className="min-w-0 pr-8">
          <div className="flex min-w-0 items-center gap-2">
            <DialogTitle className="min-w-0 truncate">{file.name}</DialogTitle>
            <Badge variant={file.encryption_mode === "none" ? "secondary" : "default"} className="shrink-0">
              {file.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
              {file.encryption_mode}
            </Badge>
          </div>
          <DialogDescription className="break-words tabular-nums">
            {formatBytes(file.size)} · {file.content_type || "application/octet-stream"} · Modified{" "}
            {formatDateTime(file.updated_at)}
          </DialogDescription>
        </DialogHeader>

        <div className="flex min-h-[240px] max-h-[60dvh] items-center justify-center overflow-auto overscroll-contain rounded-xl border bg-muted/25 p-3">
          {needsPassphrase && !blobURL && textContent === null ? (
            <form
              className="w-full max-w-sm space-y-3 py-6 text-center"
              onSubmit={(e) => {
                e.preventDefault();
                if (passphrase && !loading) void loadPreview(file, passphrase);
              }}
            >
              <Lock className="mx-auto h-6 w-6 text-muted-foreground" />
              <p className="text-sm font-medium">Zero-Knowledge Passphrase Required</p>
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  type="password"
                  placeholder="Enter passphrase to decrypt"
                  enterKeyHint="go"
                  className="min-w-0 flex-1"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
                <Button type="submit" disabled={!passphrase || loading} className="shrink-0">
                  {loading ? <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> : "Unlock"}
                </Button>
              </div>
              {error && <p className="text-xs text-destructive">{error}</p>}
            </form>
          ) : loading ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
              <span>Decrypting preview…</span>
            </div>
          ) : error ? (
            <p className="px-4 text-center text-sm text-muted-foreground">{error}</p>
          ) : kind === "image" && blobURL ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={blobURL} alt={file.name} decoding="async" className="max-h-[55dvh] rounded-lg object-contain" />
          ) : kind === "video" && (streamPath || blobURL) ? (
            <video src={streamPath || blobURL} controls playsInline preload="metadata" className="max-h-[55dvh] w-full rounded-lg bg-black" />
          ) : kind === "audio" && (streamPath || blobURL) ? (
            <div className="flex w-full max-w-md flex-col items-center gap-3 py-6">
              <Play className="h-8 w-8 text-muted-foreground" />
              <audio src={streamPath || blobURL} controls preload="metadata" className="w-full" />
            </div>
          ) : kind === "pdf" && blobURL ? (
            <iframe
              src={blobURL}
              title={file.name}
              className="h-[55dvh] w-full rounded-lg border-0 bg-white"
            />
          ) : kind === "text" && textContent !== null ? (
            <pre className="max-h-[55dvh] w-full overflow-auto whitespace-pre-wrap break-words rounded-lg bg-background p-3 font-mono text-xs leading-relaxed">
              {textContent}
            </pre>
          ) : (
            <div className="flex flex-col items-center gap-2 py-10 text-center text-muted-foreground">
              <FileText className="h-10 w-10 opacity-50" />
              <p className="text-sm font-medium text-foreground">Inline preview unavailable for this file type</p>
              <p className="text-xs">Use Download below to stream the decrypted file locally.</p>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button
              variant="outline"
              size="icon"
              className="h-8 w-8"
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
              className="h-8 w-8"
              disabled={index >= files.length - 1}
              onClick={() => onIndexChange(index + 1)}
              title="Next file (→)"
              aria-label="Next file"
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isStreamableMedia && streamShareURL && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  void safeCopyText(streamShareURL).then((ok) => {
                    if (!ok) {
                      toast.error("Clipboard unavailable on this origin");
                      return;
                    }
                    setCopiedStream(true);
                    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                    copyTimerRef.current = window.setTimeout(() => setCopiedStream(false), 1800);
                    toast.success("Copied direct stream URL (paste into VLC / MPV)");
                  });
                }}
              >
                {copiedStream ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                Stream URL (VLC)
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => onShare(file)}>
              <Share2 className="h-4 w-4" /> Share &amp; QR
            </Button>
            <Button size="sm" onClick={() => onDownload(file)}>
              <Download className="h-4 w-4" /> Download
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
});
