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

// Mobile-safe bounded LRU objectURL cache so toggling List <-> Grid doesn't re-fetch
// while preventing memory ballooning across large photo libraries.
const MAX_CACHE = 48;
const thumbCache = new Map<string, string | null>();
const inflightFetches = new Map<string, Promise<string | null>>();

function cachePut(key: string, val: string | null) {
  if (thumbCache.has(key)) {
    const prev = thumbCache.get(key);
    if (prev && prev !== val) URL.revokeObjectURL(prev);
    thumbCache.delete(key);
  }
  thumbCache.set(key, val);
  while (thumbCache.size > MAX_CACHE) {
    const oldestKey = thumbCache.keys().next().value;
    if (oldestKey === undefined) break;
    const oldestVal = thumbCache.get(oldestKey);
    if (oldestVal) URL.revokeObjectURL(oldestVal);
    thumbCache.delete(oldestKey);
  }
}

/** Revokes all cached thumbnail ObjectURLs (called on logout to free RAM & protect privacy). */
export function clearThumbnailCache(): void {
  for (const val of thumbCache.values()) {
    if (val) URL.revokeObjectURL(val);
  }
  thumbCache.clear();
  inflightFetches.clear();
}

function isImageFile(file: FileRecord): boolean {
  const ct = (file.content_type || "").toLowerCase();
  const ext = (file.name.split(".").pop() || "").toLowerCase();
  return (ct.startsWith("image/") && !ct.includes("svg")) || ["png", "jpg", "jpeg", "gif", "webp", "avif"].includes(ext);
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

export const FileThumbnail = React.memo(function FileThumbnail({
  file,
  isLocal,
}: {
  file: FileRecord;
  isLocal: boolean;
}) {
  const canThumb =
    isLocal && isImageFile(file) && (file.encryption_mode === "managed" || file.encryption_mode === "none");
  const cacheKey = `${file.id}:${file.sha256 || file.updated_at}`;

  const containerRef = React.useRef<HTMLSpanElement | null>(null);
  const [inView, setInView] = React.useState<boolean>(() => !canThumb || thumbCache.has(cacheKey));
  const [src, setSrc] = React.useState<string | null>(() =>
    canThumb && thumbCache.has(cacheKey) ? thumbCache.get(cacheKey) || null : null
  );
  const [loaded, setLoaded] = React.useState<boolean>(() => Boolean(src));

  // Lazy-trigger thumbnail fetches only when the card nears the viewport.
  React.useEffect(() => {
    if (!canThumb || inView) return;
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setInView(true);
          obs.disconnect();
        }
      },
      { rootMargin: "200px" }
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, [canThumb, inView]);

  React.useEffect(() => {
    if (!canThumb) {
      setSrc(null);
      setLoaded(false);
      return;
    }
    if (thumbCache.has(cacheKey)) {
      const cached = thumbCache.get(cacheKey) || null;
      setSrc(cached);
      setLoaded(Boolean(cached));
      return;
    }
    if (!inView) return;

    const controller = new AbortController();
    let active = true;

    let pending = inflightFetches.get(cacheKey);
    if (!pending) {
      pending = apiFetch(`/api/v1/files/${encodeURIComponent(file.id)}/thumbnail?w=360`, {
        signal: controller.signal,
      })
        .then(async (resp) => {
          if (resp.status !== 200) {
            cachePut(cacheKey, null);
            return null;
          }
          const blob = await resp.blob();
          const url = URL.createObjectURL(blob);
          cachePut(cacheKey, url);
          return url;
        })
        .catch(() => null)
        .finally(() => {
          inflightFetches.delete(cacheKey);
        });
      inflightFetches.set(cacheKey, pending);
    }

    pending.then((url) => {
      if (active) {
        setSrc(url);
      }
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [canThumb, cacheKey, file.id, inView]);

  const video = isVideoFile(file);
  const audio = isAudioFile(file);

  return (
    <span
      ref={containerRef}
      className="relative flex aspect-[16/10] w-full items-center justify-center overflow-hidden bg-secondary/45"
    >
      {src ? (
        /* eslint-disable-next-line @next/next/no-img-element */
        <img
          src={src}
          alt={file.name}
          loading="lazy"
          decoding="async"
          onLoad={() => setLoaded(true)}
          onError={() => {
            cachePut(cacheKey, null);
            setSrc(null);
            setLoaded(false);
          }}
          className={`h-full w-full object-cover transition-[transform,opacity] duration-200 ease-out-quint motion-reduce:transform-none [@media(hover:hover)_and_(pointer:fine)]:group-hover:scale-[1.03] ${
            loaded ? "opacity-100" : "opacity-0"
          }`}
        />
      ) : (
        <span className="flex flex-col items-center gap-1.5">
          <FallbackGlyph file={file} />
          {file.encryption_mode === "passphrase" && (
            <span className="inline-flex items-center gap-1 text-[10px] text-muted-foreground">
              <Lock className="h-2.5 w-2.5" /> Locked
            </span>
          )}
        </span>
      )}

      {(video || audio) && (
        <span className="pointer-events-none absolute bottom-2 right-2 inline-flex items-center gap-1 rounded-full border border-border/60 bg-background/85 px-2 py-0.5 text-[10px] font-medium text-foreground backdrop-blur-sm">
          <Play className="h-2.5 w-2.5 fill-current" /> {video ? "Stream" : "Audio"}
        </span>
      )}
    </span>
  );
});
