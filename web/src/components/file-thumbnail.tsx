"use client";

import * as React from "react";
import {
  File as FileIcon,
  FileAudio,
  FileCode,
  FileImage,
  FileVideo,
  Lock,
  Play,
} from "lucide-react";
import { apiFetch, FileRecord } from "@/lib/api";

// Bounded in-memory objectURL cache so toggling List <-> Grid never re-fetches thumbnails.
const MAX_CACHE = 96;
const thumbCache = new Map<string, string | null>();

function cachePut(key: string, val: string | null) {
  if (thumbCache.has(key)) thumbCache.delete(key);
  thumbCache.set(key, val);
  if (thumbCache.size > MAX_CACHE) {
    const oldestKey = thumbCache.keys().next().value;
    if (oldestKey !== undefined) {
      const oldestVal = thumbCache.get(oldestKey);
      if (oldestVal) URL.revokeObjectURL(oldestVal);
      thumbCache.delete(oldestKey);
    }
  }
}

function isImageFile(file: FileRecord): boolean {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  return ct.startsWith("image/") || ["png", "jpg", "jpeg", "gif", "webp"].includes(ext);
}

function isVideoFile(file: FileRecord): boolean {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  return ct.startsWith("video/") || ["mp4", "webm", "mov", "m4v", "mkv"].includes(ext);
}

function isAudioFile(file: FileRecord): boolean {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  return ct.startsWith("audio/") || ["mp3", "wav", "ogg", "m4a", "flac"].includes(ext);
}

function FallbackGlyph({ file }: { file: FileRecord }) {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  if (isImageFile(file)) return <FileImage className="h-7 w-7 text-muted-foreground/70" />;
  if (isVideoFile(file)) return <FileVideo className="h-7 w-7 text-muted-foreground/70" />;
  if (isAudioFile(file)) return <FileAudio className="h-7 w-7 text-muted-foreground/70" />;
  if (ct.includes("json") || ct.startsWith("text/") || ["ts", "tsx", "go", "py", "md", "json", "yaml"].includes(ext)) {
    return <FileCode className="h-7 w-7 text-muted-foreground/70" />;
  }
  return <FileIcon className="h-7 w-7 text-muted-foreground/70" />;
}

export function FileThumbnail({ file, isLocal }: { file: FileRecord; isLocal: boolean }) {
  const canThumb = isLocal && isImageFile(file) && (file.encryption_mode === "managed" || file.encryption_mode === "none");
  const cacheKey = `${file.id}:${file.sha256 || file.updated_at}`;

  const [src, setSrc] = React.useState<string | null>(() => (canThumb && thumbCache.has(cacheKey) ? thumbCache.get(cacheKey) || null : null));

  React.useEffect(() => {
    if (!canThumb) {
      setSrc(null);
      return;
    }
    if (thumbCache.has(cacheKey)) {
      setSrc(thumbCache.get(cacheKey) || null);
      return;
    }
    let active = true;
    apiFetch(`/api/v1/files/${encodeURIComponent(file.id)}/thumbnail?w=360`)
      .then(async (resp) => {
        if (!active) return;
        if (resp.status !== 200) {
          cachePut(cacheKey, null);
          setSrc(null);
          return;
        }
        const blob = await resp.blob();
        if (!active) return;
        const url = URL.createObjectURL(blob);
        cachePut(cacheKey, url);
        setSrc(url);
      })
      .catch(() => {
        if (active) setSrc(null);
      });
    return () => {
      active = false;
    };
  }, [canThumb, cacheKey, file.id]);

  const video = isVideoFile(file);
  const audio = isAudioFile(file);

  return (
    <div className="relative flex aspect-[16/10] w-full items-center justify-center overflow-hidden bg-secondary/45">
      {src ? (
        /* eslint-disable-next-line @next/next/no-img-element */
        <img
          src={src}
          alt={file.name}
          loading="lazy"
          className="h-full w-full object-cover transition-transform duration-200 ease-out-quint group-hover:scale-[1.03]"
        />
      ) : (
        <div className="flex flex-col items-center gap-1.5">
          <FallbackGlyph file={file} />
          {file.encryption_mode === "passphrase" && (
            <span className="inline-flex items-center gap-1 text-[10px] text-muted-foreground">
              <Lock className="h-2.5 w-2.5" /> Locked
            </span>
          )}
        </div>
      )}

      {(video || audio) && (
        <span className="pointer-events-none absolute bottom-2 right-2 inline-flex items-center gap-1 rounded-full bg-background/85 px-2 py-0.5 text-[10px] font-medium text-foreground shadow-sm backdrop-blur-sm">
          <Play className="h-2.5 w-2.5 fill-current" /> {video ? "Stream" : "Audio"}
        </span>
      )}
    </div>
  );
}
