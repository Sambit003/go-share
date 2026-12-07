"use client";

import * as React from "react";
import {
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  Lock,
  Share2,
} from "lucide-react";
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
import { apiFetch, FileRecord } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/utils";

type PreviewKind = "image" | "video" | "audio" | "pdf" | "text" | "unsupported";

export function detectPreviewKind(file: FileRecord): PreviewKind {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  if (ct.startsWith("image/") || ["png", "jpg", "jpeg", "gif", "webp", "svg", "avif"].includes(ext)) {
    return "image";
  }
  if (ct.startsWith("video/") || ["mp4", "webm", "mov", "m4v"].includes(ext)) {
    return "video";
  }
  if (ct.startsWith("audio/") || ["mp3", "wav", "ogg", "m4a", "flac"].includes(ext)) {
    return "audio";
  }
  if (ct === "application/pdf" || ext === "pdf") {
    return "pdf";
  }
  if (
    ct.startsWith("text/") ||
    ct === "application/json" ||
    ct === "application/xml" ||
    ["txt", "md", "json", "yaml", "yml", "go", "ts", "tsx", "js", "jsx", "py", "sh", "rs", "css", "html", "log", "env", "csv"].includes(ext)
  ) {
    return "text";
  }
  return "unsupported";
}

interface QuickLookDialogProps {
  files: FileRecord[];
  index: number;
  onIndexChange: (idx: number) => void;
  onClose: () => void;
  onDownload: (f: FileRecord) => void;
  onShare: (f: FileRecord) => void;
}

export function QuickLookDialog({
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
  const [textContent, setTextContent] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const kind = file ? detectPreviewKind(file) : "unsupported";
  const needsPassphrase = file?.encryption_mode === "passphrase";

  const loadPreview = React.useCallback(
    async (target: FileRecord, pass: string) => {
      const k = detectPreviewKind(target);
      if (k === "unsupported") return;
      if (k === "text" && target.size > 512 * 1024) {
        setError("Text file is larger than 512 KiB — download to inspect locally.");
        return;
      }
      setLoading(true);
      setError("");
      setTextContent(null);
      try {
        const headers: Record<string, string> = {};
        if (pass) headers["X-File-Passphrase"] = pass;
        const resp = await apiFetch(`/api/v1/files/${encodeURIComponent(target.id)}/download`, { headers });
        if (!resp.ok) {
          const errBody = await resp.json().catch(() => ({}));
          throw new Error(errBody.error || `Preview unavailable (HTTP ${resp.status})`);
        }
        const blob = await resp.blob();
        if (k === "text") {
          setTextContent(await blob.text());
        } else {
          const url = URL.createObjectURL(blob);
          setBlobURL((prev) => {
            if (prev) URL.revokeObjectURL(prev);
            return url;
          });
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Preview failed");
      } finally {
        setLoading(false);
      }
    },
    []
  );

  React.useEffect(() => {
    setPassphrase("");
    setError("");
    setTextContent(null);
    setBlobURL((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return "";
    });
    if (!file || file.encryption_mode === "passphrase") return;
    void loadPreview(file, "");
  }, [file, loadPreview]);

  React.useEffect(() => {
    return () => {
      if (blobURL) URL.revokeObjectURL(blobURL);
    };
  }, [blobURL]);

  // Keyboard arrow stepping (Left/Right) inside Quick Look
  React.useEffect(() => {
    if (!file) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      if (e.key === "ArrowLeft" && index > 0) {
        e.preventDefault();
        onIndexChange(index - 1);
      } else if (e.key === "ArrowRight" && index < files.length - 1) {
        e.preventDefault();
        onIndexChange(index + 1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [file, index, files.length, onIndexChange]);

  if (!file) return null;

  return (
    <Dialog open={!!file} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-3xl gap-4 p-5">
        <DialogHeader className="pr-8">
          <div className="flex items-center gap-2">
            <DialogTitle className="truncate">{file.name}</DialogTitle>
            <Badge variant={file.encryption_mode === "none" ? "secondary" : "default"} className="shrink-0">
              {file.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
              {file.encryption_mode}
            </Badge>
          </div>
          <DialogDescription className="tabular-nums">
            {formatBytes(file.size)} · {file.content_type || "application/octet-stream"} · Modified{" "}
            {formatDateTime(file.updated_at)}
          </DialogDescription>
        </DialogHeader>

        <div className="flex min-h-[260px] max-h-[60dvh] items-center justify-center overflow-auto overscroll-contain rounded-xl border bg-muted/25 p-3">
          {needsPassphrase && !blobURL && textContent === null ? (
            <div className="w-full max-w-sm space-y-3 py-6 text-center">
              <Lock className="mx-auto h-6 w-6 text-muted-foreground" />
              <p className="text-sm font-medium">Zero-Knowledge Passphrase Required</p>
              <div className="flex gap-2">
                <Input
                  type="password"
                  placeholder="Enter passphrase to decrypt preview"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && passphrase && loadPreview(file, passphrase)}
                />
                <Button disabled={!passphrase || loading} onClick={() => loadPreview(file, passphrase)}>
                  Unlock
                </Button>
              </div>
              {error && <p className="text-xs text-destructive">{error}</p>}
            </div>
          ) : loading ? (
            <p className="text-sm text-muted-foreground">Decrypting preview...</p>
          ) : error ? (
            <p className="text-sm text-muted-foreground">{error}</p>
          ) : kind === "image" && blobURL ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={blobURL} alt={file.name} className="max-h-[55dvh] rounded-lg object-contain" />
          ) : kind === "video" && blobURL ? (
            <video src={blobURL} controls playsInline className="max-h-[55dvh] w-full rounded-lg" />
          ) : kind === "audio" && blobURL ? (
            <audio src={blobURL} controls className="w-full max-w-md" />
          ) : kind === "pdf" && blobURL ? (
            <iframe src={blobURL} title={file.name} className="h-[55dvh] w-full rounded-lg border-0 bg-white" />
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
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
          </div>

          <div className="flex items-center gap-2">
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
}
