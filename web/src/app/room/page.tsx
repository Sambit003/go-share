"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import {
  ArrowLeft,
  Camera,
  Check,
  Code2,
  Copy,
  Download,
  ExternalLink,
  File as FileIcon,
  Loader2,
  Lock,
  Plus,
  QrCode,
  Radio,
  Send,
  Trash2,
  UploadCloud,
  Users,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { BrandLogo } from "@/components/brand-logo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, BroadcastRoom, RoomItem } from "@/lib/api";
import { isSafeHTTPURL, isSafeRelativePath, safeCopyText } from "@/lib/preview";
import { formatBytes, formatDateTime } from "@/lib/utils";

const QRScannerDialog = dynamic(
  () => import("@/components/qr-scanner-dialog").then((m) => m.QRScannerDialog),
  { ssr: false }
);

const MAX_ROOM_ITEMS = 250;

function extractRoomCode(): string {
  if (typeof window === "undefined") return "";
  const pathMatch = window.location.pathname.match(/^\/room\/([A-Za-z0-9-]+)\/?$/);
  if (pathMatch && pathMatch[1]) {
    return pathMatch[1].toUpperCase();
  }
  const q = new URLSearchParams(window.location.search).get("code");
  return q ? q.trim().toUpperCase() : "";
}

function appendBoundedRoomItem(prev: RoomItem[], item: RoomItem): RoomItem[] {
  if (prev.some((i) => i.id === item.id)) return prev;
  const next = [...prev, item];
  return next.length > MAX_ROOM_ITEMS ? next.slice(next.length - MAX_ROOM_ITEMS) : next;
}

type TextSegment =
  | { type: "text"; content: string }
  | { type: "code"; lang: string; content: string };

// Pure-React fenced-code parser (zero dangerouslySetInnerHTML, 100% XSS-safe).
function parseRoomMessageSegments(raw: string, explicitLang?: string): TextSegment[] {
  if (explicitLang) {
    return [{ type: "code", lang: explicitLang, content: raw }];
  }
  const segments: TextSegment[] = [];
  const regex = /```([a-zA-Z0-9_+#-]{0,24})\r?\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(raw)) !== null) {
    if (match.index > lastIndex) {
      const before = raw.slice(lastIndex, match.index).trim();
      if (before) segments.push({ type: "text", content: before });
    }
    segments.push({
      type: "code",
      lang: (match[1] || "code").toLowerCase(),
      content: match[2].replace(/\r?\n$/, ""),
    });
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < raw.length) {
    const tail = raw.slice(lastIndex).trim();
    if (tail) segments.push({ type: "text", content: tail });
  }
  if (segments.length === 0 && raw) {
    segments.push({ type: "text", content: raw });
  }
  return segments;
}

function renderInlineCodeText(text: string): React.ReactNode {
  const parts = text.split(/(`[^`\n]+`)/g);
  return parts.map((part, idx) => {
    if (part.length > 2 && part.startsWith("`") && part.endsWith("`")) {
      return (
        <code key={idx} className="rounded bg-secondary px-1 py-0.5 font-mono text-[12px] text-foreground">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

const RoomFeedItem = React.memo(function RoomFeedItem({
  item,
  roomCode,
  roomToken,
}: {
  item: RoomItem;
  roomCode: string;
  roomToken?: string;
}) {
  const safeItemUrl = isSafeHTTPURL(item.url) ? item.url : "";
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const copyPayload = (key: string, val: string, label: string) => {
    void safeCopyText(val).then((ok) => {
      if (!ok) return;
      setCopiedKey(key);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopiedKey(null), 1500);
      toast.success(label);
    });
  };

  const segments = React.useMemo(
    () => (item.text && item.text !== safeItemUrl ? parseRoomMessageSegments(item.text, item.language) : []),
    [item.text, item.language, safeItemUrl]
  );

  const downloadHref = `/api/v1/rooms/${encodeURIComponent(roomCode)}/items/${encodeURIComponent(item.id)}/download${
    roomToken ? `?rt=${encodeURIComponent(roomToken)}` : ""
  }`;

  return (
    <div className="gs-bar-enter flex flex-col justify-between gap-3 rounded-xl border border-border/80 bg-card px-4 py-3.5 sm:flex-row sm:items-start">
      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          <span className="max-w-[160px] truncate font-medium text-foreground">{item.author}</span>
          {item.is_host && <Badge variant="default" className="shrink-0">Host</Badge>}
          <span className="shrink-0 tabular-nums">{formatDateTime(item.created_at)}</span>
        </div>

        {item.kind === "file" ? (
          <div className="flex min-w-0 items-center gap-2">
            <FileIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
            <span className="min-w-0 truncate text-sm font-medium text-foreground">{item.file_name}</span>
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
              {formatBytes(item.size || 0)}
            </span>
          </div>
        ) : (
          <div className="min-w-0 space-y-2">
            {segments.map((seg, idx) =>
              seg.type === "code" ? (
                <div key={idx} className="overflow-hidden rounded-lg border border-border/80 bg-secondary/40">
                  <div className="flex items-center justify-between border-b border-border/60 px-3 py-1.5 text-[11px] text-muted-foreground">
                    <span className="font-mono uppercase tracking-wider">{seg.lang || "code"}</span>
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 text-xs text-foreground hover:opacity-80"
                      onClick={() => copyPayload(`code-${idx}`, seg.content, "Code snippet copied")}
                    >
                      {copiedKey === `code-${idx}` ? (
                        <Check className="gs-check-pop h-3 w-3 text-emerald-500" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}{" "}
                      Copy
                    </button>
                  </div>
                  <pre className="max-h-72 overflow-auto p-3 font-mono text-xs leading-relaxed text-foreground">
                    <code>{seg.content}</code>
                  </pre>
                </div>
              ) : (
                <p key={idx} className="whitespace-pre-wrap break-words text-sm text-foreground">
                  {renderInlineCodeText(seg.content)}
                </p>
              )
            )}
            {safeItemUrl && (
              <a
                href={safeItemUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex max-w-full items-center gap-1 font-mono text-xs text-foreground underline underline-offset-4"
              >
                <span className="min-w-0 truncate">{safeItemUrl}</span>
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            )}
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {item.kind === "file" ? (
          <Button size="sm" variant="outline" asChild>
            <a href={downloadHref} download={item.file_name || true}>
              <Download className="h-3.5 w-3.5" /> Download
            </a>
          </Button>
        ) : safeItemUrl ? (
          <>
            <Button
              size="sm"
              variant="ghost"
              aria-label="Copy link"
              onClick={() => copyPayload("main", safeItemUrl, "Link copied")}
            >
              {copiedKey === "main" ? (
                <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </Button>
            <Button size="sm" variant="outline" asChild>
              <a href={safeItemUrl} target="_blank" rel="noopener noreferrer">
                <ExternalLink className="h-3.5 w-3.5" /> Open
              </a>
            </Button>
          </>
        ) : (
          <Button
            size="sm"
            variant="outline"
            onClick={() => copyPayload("main", item.text || "", "Copied text")}
          >
            {copiedKey === "main" ? (
              <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}{" "}
            Copy
          </Button>
        )}
      </div>
    </div>
  );
});

const RoomComposer = React.memo(function RoomComposer({
  roomCode,
  roomToken,
  uploading,
  onUploaded,
  onUploadFiles,
}: {
  roomCode: string;
  roomToken?: string;
  uploading: boolean;
  onUploaded: (item: RoomItem) => void;
  onUploadFiles: (files: FileList | File[], author: string) => void;
}) {
  const [author, setAuthor] = React.useState("");
  const [message, setMessage] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const submitMessage = async () => {
    if (!message.trim() || sending) return;
    setSending(true);
    try {
      const item = await api.postRoomMessage(
        roomCode,
        {
          text: message.trim(),
          author: author.trim() || undefined,
        },
        undefined,
        roomToken
      );
      onUploaded(item);
      setMessage("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to send message");
    } finally {
      setSending(false);
    }
  };

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitMessage();
  };

  return (
    <form
      onSubmit={handleSendMessage}
      className="sticky bottom-[calc(0.75rem+env(safe-area-inset-bottom,0px))] space-y-2 rounded-xl border border-border bg-card/95 p-3 shadow-sm backdrop-blur"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Input
          placeholder="Your name (optional)"
          value={author}
          onChange={(e) => setAuthor(e.target.value)}
          className="min-h-9 w-40 text-xs"
        />
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            if (e.target.files?.length) {
              onUploadFiles(e.target.files, author.trim());
              e.target.value = "";
            }
          }}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-9 text-xs"
          disabled={uploading}
          onClick={() => fileInputRef.current?.click()}
        >
          {uploading ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
          ) : (
            <UploadCloud className="h-3.5 w-3.5" />
          )}
          {uploading ? "Uploading…" : "Drop File"}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-9 text-xs text-muted-foreground hover:text-foreground"
          onClick={() =>
            setMessage((prev) =>
              prev.includes("```") ? prev : prev.trim() ? `\`\`\`\n${prev.trim()}\n\`\`\`` : "```bash\n\n```"
            )
          }
          title="Insert fenced code block"
        >
          <Code2 className="h-3.5 w-3.5" /> Code
        </Button>
      </div>
      <div className="flex items-end gap-2">
        <Textarea
          rows={2}
          placeholder="Broadcast a link, note, or ```code snippet``` (Enter to send · Shift+Enter for newline)…"
          className="min-h-[44px] max-h-36 min-w-0 flex-1 resize-none text-sm"
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void submitMessage();
            }
          }}
        />
        <Button type="submit" disabled={sending || !message.trim()} className="h-10 shrink-0">
          <Send className="h-3.5 w-3.5" /> Send
        </Button>
      </div>
    </form>
  );
});

function LiveRoomSession({ initialCode }: { initialCode: string }) {
  const [code] = React.useState(initialCode);
  const [room, setRoom] = React.useState<BroadcastRoom | null>(null);
  const [roomToken, setRoomToken] = React.useState("");
  const [unlockPass, setUnlockPass] = React.useState("");
  const [unlockBusy, setUnlockBusy] = React.useState(false);
  const [items, setItems] = React.useState<RoomItem[]>([]);
  const [participants, setParticipants] = React.useState(1);
  const [loading, setLoading] = React.useState(true);
  const [closedMsg, setClosedMsg] = React.useState<string | null>(null);
  const [showQR, setShowQR] = React.useState(false);
  const [copiedLink, setCopiedLink] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);
  const uploadAbortRef = React.useRef<AbortController | null>(null);
  const feedEndRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      uploadAbortRef.current?.abort();
    };
  }, []);

  React.useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    api
      .getRoom(code, controller.signal)
      .then((r) => {
        if (controller.signal.aborted) return;
        setRoom(r);
        const initial = r.items || [];
        setItems(initial.length > MAX_ROOM_ITEMS ? initial.slice(initial.length - MAX_ROOM_ITEMS) : initial);
        setParticipants(Math.max(1, r.participants || 1));
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setClosedMsg(err instanceof Error ? err.message : "Broadcast room not found or expired");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [code]);

  const activeRoomCode = room && !room.locked ? room.code : "";
  React.useEffect(() => {
    if (!activeRoomCode || closedMsg) return;
    let es: EventSource | null = null;
    let retryTimer: number | null = null;
    let disposed = false;

    const connect = () => {
      if (disposed || (typeof document !== "undefined" && document.hidden)) return;
      if (es) {
        es.close();
        es = null;
      }
      const eventsURL = `/api/v1/rooms/${encodeURIComponent(activeRoomCode)}/events${
        roomToken ? `?rt=${encodeURIComponent(roomToken)}` : ""
      }`;
      const source = new EventSource(eventsURL);
      es = source;
      source.addEventListener("room.item", (ev) => {
        if (disposed || es !== source) return;
        try {
          const item = JSON.parse((ev as MessageEvent).data) as RoomItem;
          setItems((prev) => appendBoundedRoomItem(prev, item));
        } catch {
          // ignore malformed event
        }
      });
      source.addEventListener("room.participants", (ev) => {
        if (disposed || es !== source) return;
        try {
          const d = JSON.parse((ev as MessageEvent).data) as { participants?: number };
          if (typeof d.participants === "number") {
            setParticipants(Math.max(1, d.participants));
          }
        } catch {
          // ignore
        }
      });
      source.addEventListener("room.closed", () => {
        if (disposed) return;
        setClosedMsg("This broadcast room was closed by the host.");
        source.close();
        es = null;
      });
      source.onerror = () => {
        if (disposed || es !== source) return;
        source.close();
        es = null;
        if (typeof document !== "undefined" && document.hidden) return;
        if (retryTimer !== null) window.clearTimeout(retryTimer);
        retryTimer = window.setTimeout(connect, 2000);
      };
    };

    const onVisibility = () => {
      if (!document.hidden && !es && !disposed) {
        connect();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    connect();

    return () => {
      disposed = true;
      document.removeEventListener("visibilitychange", onVisibility);
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      if (es) es.close();
    };
  }, [activeRoomCode, closedMsg, roomToken]);

  const handleUnlockRoom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockPass.trim() || unlockBusy) return;
    setUnlockBusy(true);
    try {
      const res = await api.unlockRoom(code, unlockPass.trim());
      setRoomToken(res.room_token || "");
      setRoom(res.room);
      const initial = res.room.items || [];
      setItems(initial.length > MAX_ROOM_ITEMS ? initial.slice(initial.length - MAX_ROOM_ITEMS) : initial);
      setParticipants(Math.max(1, res.room.participants || 1));
      setUnlockPass("");
      toast.success("Room unlocked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Invalid room passphrase");
    } finally {
      setUnlockBusy(false);
    }
  };

  // Smoothly scroll newest room item into view
  React.useEffect(() => {
    if (items.length > 0) {
      feedEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }, [items.length]);

  const canPost = Boolean(room && !room.locked && (room.allow_guest_post || room.is_host));

  const handleAppendItem = React.useCallback((item: RoomItem) => {
    setItems((prev) => appendBoundedRoomItem(prev, item));
  }, []);

  const handleUploadFiles = React.useCallback(
    async (fileList: FileList | File[], authorName = "") => {
      if (!activeRoomCode || uploading) return;
      const list = Array.from(fileList);
      if (list.length === 0) return;
      uploadAbortRef.current?.abort();
      const controller = new AbortController();
      uploadAbortRef.current = controller;
      setUploading(true);
      try {
        for (const f of list) {
          if (controller.signal.aborted) break;
          const item = await api.postRoomFile(activeRoomCode, f, authorName || undefined, controller.signal, roomToken);
          setItems((prev) => appendBoundedRoomItem(prev, item));
        }
        toast.success(`Broadcasted ${list.length} file${list.length === 1 ? "" : "s"} to room`);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        toast.error(err instanceof Error ? err.message : "Upload failed");
      } finally {
        setUploading(false);
      }
    },
    [activeRoomCode, uploading, roomToken]
  );

  const handleCloseRoom = async () => {
    if (!room) return;
    try {
      await api.closeRoom(room.code);
      setClosedMsg("Broadcast room closed and ephemeral files wiped.");
      toast.success("Broadcast room closed");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to close room");
    }
  };

  const copyShareLink = () => {
    const url = room?.share_url || (typeof window !== "undefined" ? window.location.href : "");
    void safeCopyText(url).then((ok) => {
      if (!ok) return;
      setCopiedLink(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedLink(false), 1600);
      toast.success("Copied room link");
    });
  };

  const safeQRUrl = room?.qr_url && (isSafeRelativePath(room.qr_url) || isSafeHTTPURL(room.qr_url)) ? room.qr_url : "";

  return (
    <div
      className="flex min-h-[100svh] flex-col bg-background text-foreground"
      onDragOver={(e) => {
        if (!canPost) return;
        e.preventDefault();
        setDragActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget.contains(e.relatedTarget as Node)) return;
        setDragActive(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragActive(false);
        if (canPost && e.dataTransfer.files?.length) {
          void handleUploadFiles(e.dataTransfer.files);
        }
      }}
    >
      {/* Clean Monochrome Top Bar with Safe-Area Insets */}
      <header className="glass-chrome sticky top-0 z-20 border-b border-border/60 pb-3 pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(0.75rem+env(safe-area-inset-top,0px))] sm:px-6">
        <div className="mx-auto flex max-w-3xl items-center justify-between gap-2 sm:gap-3">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <Link
              href="/room"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.95]"
              title="All Rooms"
              aria-label="Back to Broadcast Rooms"
            >
              <ArrowLeft className="h-4 w-4" />
            </Link>
            <BrandLogo size={24} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <h1 className="max-w-[140px] truncate text-sm font-semibold tracking-tight sm:max-w-[260px]">
                  {room?.name || `Room ${code}`}
                </h1>
                <span className="shrink-0 rounded border border-border bg-secondary/70 px-1.5 py-0.5 font-mono text-[11px] font-medium tracking-wider tabular-nums">
                  {room?.code || code}
                </span>
              </div>
              {room && !closedMsg && (
                <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground tabular-nums">
                  <span className="inline-flex shrink-0 items-center gap-1">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                    <Users className="h-3 w-3" /> {participants} live
                  </span>
                  <span className="truncate">· Expires {formatDateTime(room.expires_at)}</span>
                </p>
              )}
            </div>
          </div>

          {room && !closedMsg && (
            <div className="flex shrink-0 items-center gap-1.5">
              <Button variant="outline" size="sm" onClick={() => setShowQR((v) => !v)} aria-label="Toggle room QR code">
                <QrCode className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">QR</span>
              </Button>
              <Button variant="outline" size="sm" onClick={copyShareLink} aria-label="Copy room link">
                {copiedLink ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span className="hidden sm:inline">Link</span>
              </Button>
              {room.is_host && (
                <HoldButton
                  onConfirm={handleCloseRoom}
                  holdingLabel={
                    <>
                      <Trash2 className="h-3.5 w-3.5" /> Closing…
                    </>
                  }
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Close</span>
                </HoldButton>
              )}
            </div>
          )}
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-6 py-6 pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] sm:px-6">
        {loading ? (
          <p className="py-16 text-center text-sm text-muted-foreground">Connecting to broadcast room…</p>
        ) : closedMsg || !room ? (
          <div className="my-auto flex flex-col items-center justify-center rounded-xl border border-border/80 bg-card px-6 py-14 text-center">
            <Radio className="h-8 w-8 text-muted-foreground" />
            <h2 className="mt-3 text-base font-semibold tracking-tight">Room Unavailable</h2>
            <p className="mt-1 max-w-sm text-xs text-muted-foreground">{closedMsg}</p>
            <Button variant="outline" size="sm" className="mt-5" asChild>
              <Link href="/room">Back to Broadcast Rooms</Link>
            </Button>
          </div>
        ) : room.locked ? (
          <form
            onSubmit={handleUnlockRoom}
            className="my-auto mx-auto w-full max-w-sm space-y-4 rounded-xl border border-border/80 bg-card p-6 text-center"
          >
            <Lock className="mx-auto h-7 w-7 text-muted-foreground" />
            <div className="space-y-1">
              <h2 className="text-base font-semibold tracking-tight">Passphrase Required</h2>
              <p className="text-xs text-muted-foreground">
                Room <span className="font-mono font-medium text-foreground">{room.code}</span> is protected by the host.
              </p>
            </div>
            <Input
              type="password"
              autoFocus
              placeholder="Enter room passphrase"
              value={unlockPass}
              onChange={(e) => setUnlockPass(e.target.value)}
            />
            <Button type="submit" className="w-full" disabled={unlockBusy || !unlockPass.trim()}>
              {unlockBusy ? "Unlocking…" : "Unlock Room"}
            </Button>
          </form>
        ) : (
          <>
            {showQR && safeQRUrl && (
              <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border border-border/80 bg-card p-5 text-center sm:flex-row sm:text-left">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={safeQRUrl}
                  alt={`QR code for room ${room.code}`}
                  className="h-36 w-36 shrink-0 rounded-lg border border-border bg-white p-2"
                />
                <div className="min-w-0 space-y-1.5">
                  <p className="text-sm font-semibold">Scan to join on any LAN device</p>
                  <p className="text-xs text-muted-foreground">
                    No login or pairing needed. Files and links stream live to everyone in this room and auto-wipe when closed.
                  </p>
                  <p className="break-all font-mono text-xs text-foreground">{room.share_url}</p>
                </div>
              </div>
            )}

            {/* Live Stream Feed */}
            <div className="flex-1 space-y-2.5">
              {items.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border/80 px-6 py-16 text-center">
                  <Radio className="h-7 w-7 text-muted-foreground" />
                  <p className="mt-3 text-sm font-medium">Room is live</p>
                  <p className="mt-1 max-w-xs text-xs text-muted-foreground">
                    {canPost
                      ? "Drop files anywhere on this page or paste a link/note below to broadcast instantly to everyone here."
                      : "Waiting for the host to broadcast files or links…"}
                  </p>
                </div>
              ) : (
                items.map((item) => <RoomFeedItem key={item.id} item={item} roomCode={room.code} roomToken={roomToken} />)
              )}
              <div ref={feedEndRef} />
            </div>

            {canPost && (
              <RoomComposer
                roomCode={room.code}
                roomToken={roomToken}
                uploading={uploading}
                onUploaded={handleAppendItem}
                onUploadFiles={(fl, authorName) => void handleUploadFiles(fl, authorName)}
              />
            )}
          </>
        )}
      </main>

      {dragActive && (
        <div
          data-state="open"
          className="gs-overlay pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-sm"
        >
          <div className="gs-bar-enter w-full max-w-sm rounded-2xl border-2 border-dashed border-foreground/40 bg-card px-6 py-8 text-center">
            <UploadCloud className="mx-auto h-9 w-9 text-foreground" />
            <p className="mt-2 text-sm font-semibold">Drop to broadcast to room {room?.code}</p>
          </div>
        </div>
      )}
    </div>
  );
}

function BroadcastRoomsHub() {
  const [rooms, setRooms] = React.useState<BroadcastRoom[]>([]);
  const [name, setName] = React.useState("");
  const [ttl, setTtl] = React.useState("3600");
  const [roomPassphrase, setRoomPassphrase] = React.useState("");
  const [allowGuestPost, setAllowGuestPost] = React.useState(true);
  const [joinCode, setJoinCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [scannerOpen, setScannerOpen] = React.useState(false);

  const handleScannedRoomQR = React.useCallback((raw: string) => {
    const trimmed = raw.trim();
    const m = trimmed.match(/\/room\/([A-Za-z0-9-]+)/i);
    const code = m?.[1] ? m[1].toUpperCase() : /^[A-Za-z0-9-]{4,8}$/.test(trimmed) ? trimmed.toUpperCase() : "";
    if (code) {
      window.location.href = `/room/${encodeURIComponent(code)}`;
      return;
    }
    toast.error("QR code did not contain a Broadcast Room link or code");
  }, []);

  const loadRooms = React.useCallback(async () => {
    try {
      const res = await api.listRooms();
      setRooms(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    void loadRooms();
  }, [loadRooms]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await api.createRoom({
        name: name.trim() || undefined,
        ttl_seconds: parseInt(ttl, 10) || 3600,
        allow_guest_post: allowGuestPost,
        passphrase: roomPassphrase.trim() || undefined,
      });
      setName("");
      setRoomPassphrase("");
      toast.success(`Broadcast room ${created.code} created`);
      window.location.href = `/room/${encodeURIComponent(created.code)}`;
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create room");
    } finally {
      setBusy(false);
    }
  };

  const handleClose = async (code: string) => {
    try {
      await api.closeRoom(code);
      toast.success(`Closed room ${code}`);
      void loadRooms();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Close failed");
    }
  };

  return (
    <div className="space-y-10">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Broadcast Room</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Ephemeral 1-to-many LAN sessions — scan a QR to stream files and links live without accounts or pairing
          </p>
        </div>
      </div>

      <section className="grid grid-cols-1 gap-8 border-b border-border/60 pb-8 lg:grid-cols-2 lg:gap-12">
        <form onSubmit={handleCreate} className="min-w-0 space-y-4">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Start a Live Broadcast Room</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Generates a 6-character code &amp; QR. Ephemeral files auto-wipe when the room closes or expires.
            </p>
          </div>
          <Input
            placeholder="Room name (e.g. Standup Notes, Photo Drop)"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Input
            type="password"
            placeholder="Optional room passphrase (min 4 chars)"
            value={roomPassphrase}
            onChange={(e) => setRoomPassphrase(e.target.value)}
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="w-36">
              <Select value={ttl} onValueChange={setTtl}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="900">Expires in 15m</SelectItem>
                  <SelectItem value="1800">Expires in 30m</SelectItem>
                  <SelectItem value="3600">Expires in 1h</SelectItem>
                  <SelectItem value="14400">Expires in 4h</SelectItem>
                  <SelectItem value="86400">Expires in 24h</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
              <Switch checked={allowGuestPost} onCheckedChange={setAllowGuestPost} />
              <span>Allow guests to post</span>
            </label>
          </div>
          <Button type="submit" disabled={busy}>
            <Plus className="h-3.5 w-3.5" /> {busy ? "Creating…" : "Create Room"}
          </Button>
        </form>

        <div className="min-w-0 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold tracking-tight">Join an Existing Room</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Scan a room QR or enter a 6-character code shared on this network.
              </p>
            </div>
            <Button variant="outline" size="sm" className="shrink-0" onClick={() => setScannerOpen(true)}>
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (joinCode.trim().length >= 4) {
                window.location.href = `/room/${encodeURIComponent(joinCode.trim())}`;
              }
            }}
          >
            <Input
              placeholder="e.g. K7M4PX"
              maxLength={8}
              enterKeyHint="go"
              value={joinCode}
              onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
              className="min-w-0 flex-1 font-mono uppercase tracking-widest"
            />
            <Button type="submit" variant="outline" className="shrink-0" disabled={joinCode.trim().length < 4}>
              Join
            </Button>
          </form>
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold tracking-tight">
          Active Rooms{" "}
          <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">{rooms.length}</span>
        </h2>
        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {rooms.length === 0 ? (
            <p className="px-6 py-12 text-center text-sm text-muted-foreground">
              No active broadcast rooms right now.
            </p>
          ) : (
            <div className="divide-y divide-border/60">
              {rooms.map((r) => (
                <div key={r.code} className="flex flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-5">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="shrink-0 font-mono text-sm font-semibold tracking-wider">{r.code}</span>
                      <span className="min-w-0 truncate text-sm font-medium text-foreground">{r.name}</span>
                      <Badge variant="default" className="shrink-0">
                        {r.allow_guest_post ? "Two-way" : "Host only"}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground tabular-nums">
                      {r.participants} live · {r.item_count} item{r.item_count === 1 ? "" : "s"} · Expires{" "}
                      {formatDateTime(r.expires_at)}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        void safeCopyText(r.share_url).then((ok) => {
                          if (ok) toast.success("Copied room link");
                        });
                      }}
                    >
                      <Copy className="h-3.5 w-3.5" /> Link
                    </Button>
                    <Button size="sm" asChild>
                      <a href={`/room/${encodeURIComponent(r.code)}`}>Open</a>
                    </Button>
                    <HoldButton
                      onConfirm={() => handleClose(r.code)}
                      holdingLabel={
                        <>
                          <Trash2 className="h-3.5 w-3.5" /> Closing…
                        </>
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Close
                    </HoldButton>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {scannerOpen && (
        <QRScannerDialog
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          title="Scan Broadcast Room QR"
          description="Point your camera at a Broadcast Room QR code to join live."
          onScan={handleScannedRoomQR}
        />
      )}
    </div>
  );
}

export default function RoomPage() {
  const [roomCode, setRoomCode] = React.useState<string | null>(null);

  React.useEffect(() => {
    setRoomCode(extractRoomCode());
  }, []);

  if (roomCode === null) {
    return null;
  }

  if (roomCode) {
    return <LiveRoomSession initialCode={roomCode} />;
  }

  return (
    <AppShell>
      <BroadcastRoomsHub />
    </AppShell>
  );
}
