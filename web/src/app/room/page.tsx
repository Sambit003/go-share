"use client";

import * as React from "react";
import Link from "next/link";
import {
  ArrowLeft,
  Camera,
  Check,
  Copy,
  Download,
  ExternalLink,
  File as FileIcon,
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
import { QRScannerDialog } from "@/components/qr-scanner-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api, BroadcastRoom, RoomItem } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/utils";

function extractRoomCode(): string {
  if (typeof window === "undefined") return "";
  const pathMatch = window.location.pathname.match(/^\/room\/([A-Za-z0-9-]+)\/?$/);
  if (pathMatch && pathMatch[1]) {
    return pathMatch[1].toUpperCase();
  }
  const q = new URLSearchParams(window.location.search).get("code");
  return q ? q.trim().toUpperCase() : "";
}

function LiveRoomSession({ initialCode }: { initialCode: string }) {
  const [code] = React.useState(initialCode);
  const [room, setRoom] = React.useState<BroadcastRoom | null>(null);
  const [items, setItems] = React.useState<RoomItem[]>([]);
  const [participants, setParticipants] = React.useState(1);
  const [loading, setLoading] = React.useState(true);
  const [closedMsg, setClosedMsg] = React.useState<string | null>(null);
  const [showQR, setShowQR] = React.useState(false);
  const [copiedLink, setCopiedLink] = React.useState(false);

  const [author, setAuthor] = React.useState("");
  const [message, setMessage] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .getRoom(code)
      .then((r) => {
        if (!active) return;
        setRoom(r);
        setItems(r.items || []);
        setParticipants(Math.max(1, r.participants || 1));
      })
      .catch((err) => {
        if (!active) return;
        setClosedMsg(err instanceof Error ? err.message : "Broadcast room not found or expired");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [code]);

  React.useEffect(() => {
    if (!room || closedMsg) return;
    const es = new EventSource(`/api/v1/rooms/${encodeURIComponent(room.code)}/events`);
    es.addEventListener("room.item", (ev) => {
      try {
        const item = JSON.parse((ev as MessageEvent).data) as RoomItem;
        setItems((prev) => (prev.some((i) => i.id === item.id) ? prev : [...prev, item]));
      } catch {
        // ignore malformed event
      }
    });
    es.addEventListener("room.participants", (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data) as { participants?: number };
        if (typeof d.participants === "number") {
          setParticipants(Math.max(1, d.participants));
        }
      } catch {
        // ignore
      }
    });
    es.addEventListener("room.closed", () => {
      setClosedMsg("This broadcast room was closed by the host.");
      es.close();
    });
    return () => {
      es.close();
    };
  }, [room, closedMsg]);

  const canPost = Boolean(room && (room.allow_guest_post || room.is_host));

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!room || !message.trim() || sending) return;
    setSending(true);
    try {
      const item = await api.postRoomMessage(room.code, {
        text: message.trim(),
        author: author.trim() || undefined,
      });
      setItems((prev) => (prev.some((i) => i.id === item.id) ? prev : [...prev, item]));
      setMessage("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to send message");
    } finally {
      setSending(false);
    }
  };

  const handleUploadFiles = async (fileList: FileList | File[]) => {
    if (!room || uploading) return;
    const list = Array.from(fileList);
    if (list.length === 0) return;
    setUploading(true);
    try {
      for (const f of list) {
        const item = await api.postRoomFile(room.code, f, author.trim() || undefined);
        setItems((prev) => (prev.some((i) => i.id === item.id) ? prev : [...prev, item]));
      }
      toast.success(`Broadcasted ${list.length} file${list.length === 1 ? "" : "s"} to room`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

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
    navigator.clipboard.writeText(url).catch(() => {});
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 1600);
    toast.success("Copied room link");
  };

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
      {/* Clean Monochrome Top Bar */}
      <header className="glass-chrome sticky top-0 z-20 border-b border-border/60 px-4 py-3 sm:px-6">
        <div className="mx-auto flex max-w-3xl items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <Link href="/room" className="text-muted-foreground transition-colors duration-150 hover:text-foreground" title="All Rooms">
              <ArrowLeft className="h-4 w-4" />
            </Link>
            <BrandLogo size={24} />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="truncate text-sm font-semibold tracking-tight">{room?.name || `Room ${code}`}</h1>
                <span className="rounded border border-border bg-secondary/70 px-1.5 py-0.5 font-mono text-[11px] font-medium tracking-wider tabular-nums">
                  {room?.code || code}
                </span>
              </div>
              {room && !closedMsg && (
                <p className="flex items-center gap-2 text-[11px] text-muted-foreground tabular-nums">
                  <span className="inline-flex items-center gap-1">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                    <Users className="h-3 w-3" /> {participants} live
                  </span>
                  <span>· Expires {formatDateTime(room.expires_at)}</span>
                </p>
              )}
            </div>
          </div>

          {room && !closedMsg && (
            <div className="flex shrink-0 items-center gap-1.5">
              <Button variant="outline" size="sm" onClick={() => setShowQR((v) => !v)}>
                <QrCode className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">QR</span>
              </Button>
              <Button variant="outline" size="sm" onClick={copyShareLink}>
                {copiedLink ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                <span className="hidden sm:inline">Link</span>
              </Button>
              {room.is_host && (
                <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive" onClick={handleCloseRoom}>
                  <Trash2 className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Close</span>
                </Button>
              )}
            </div>
          )}
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-6 px-4 py-6 sm:px-6">
        {loading ? (
          <p className="py-16 text-center text-sm text-muted-foreground">Connecting to broadcast room…</p>
        ) : closedMsg || !room ? (
          <div className="my-auto flex flex-col items-center justify-center rounded-xl border border-border/80 bg-card px-6 py-14 text-center">
            <Radio className="h-8 w-8 text-muted-foreground" />
            <h2 className="mt-3 text-base font-semibold tracking-tight">Room Unavailable</h2>
            <p className="mt-1 max-w-sm text-xs text-muted-foreground">{closedMsg}</p>
            <Link href="/room" className="mt-5">
              <Button variant="outline" size="sm">Back to Broadcast Rooms</Button>
            </Link>
          </div>
        ) : (
          <>
            {showQR && (
              <div className="flex flex-col items-center gap-3 rounded-xl border border-border/80 bg-card p-5 text-center sm:flex-row sm:text-left">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={room.qr_url}
                  alt={`QR code for room ${room.code}`}
                  className="h-36 w-36 rounded-lg border border-border bg-white p-2"
                />
                <div className="space-y-1.5">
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
                items.map((item) => {
                  const safeItemUrl = item.url && /^https?:\/\//i.test(item.url) ? item.url : "";
                  return (
                  <div
                    key={item.id}
                    className="flex flex-col justify-between gap-3 rounded-xl border border-border/80 bg-card px-4 py-3.5 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                        <span className="font-medium text-foreground">{item.author}</span>
                        {item.is_host && <Badge variant="default">Host</Badge>}
                        <span className="tabular-nums">{formatDateTime(item.created_at)}</span>
                      </div>

                      {item.kind === "file" ? (
                        <div className="flex items-center gap-2">
                          <FileIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                          <span className="truncate text-sm font-medium text-foreground">{item.file_name}</span>
                          <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                            {formatBytes(item.size || 0)}
                          </span>
                        </div>
                      ) : (
                        <div className="space-y-1">
                          {item.text && item.text !== safeItemUrl && (
                            <p className="whitespace-pre-wrap break-words text-sm text-foreground">{item.text}</p>
                          )}
                          {safeItemUrl && (
                            <a
                              href={safeItemUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex max-w-full items-center gap-1 truncate font-mono text-xs text-foreground underline underline-offset-4"
                            >
                              {safeItemUrl} <ExternalLink className="h-3 w-3 shrink-0" />
                            </a>
                          )}
                        </div>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {item.kind === "file" ? (
                        <a href={`/api/v1/rooms/${encodeURIComponent(room.code)}/items/${encodeURIComponent(item.id)}/download`}>
                          <Button size="sm" variant="outline">
                            <Download className="h-3.5 w-3.5" /> Download
                          </Button>
                        </a>
                      ) : safeItemUrl ? (
                        <>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              navigator.clipboard.writeText(safeItemUrl).catch(() => {});
                              toast.success("Link copied");
                            }}
                          >
                            <Copy className="h-3.5 w-3.5" />
                          </Button>
                          <a href={safeItemUrl} target="_blank" rel="noopener noreferrer">
                            <Button size="sm" variant="outline">
                              <ExternalLink className="h-3.5 w-3.5" /> Open
                            </Button>
                          </a>
                        </>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            navigator.clipboard.writeText(item.text || "").catch(() => {});
                            toast.success("Copied text");
                          }}
                        >
                          <Copy className="h-3.5 w-3.5" /> Copy
                        </Button>
                      )}
                    </div>
                  </div>
                  );
                })
              )}
            </div>

            {/* Composer */}
            {canPost && (
              <form
                onSubmit={handleSendMessage}
                className="sticky bottom-3 space-y-2 rounded-xl border border-border bg-card/95 p-3 shadow-sm backdrop-blur"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    placeholder="Your name (optional)"
                    value={author}
                    onChange={(e) => setAuthor(e.target.value)}
                    className="h-8 w-40 text-xs"
                  />
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      if (e.target.files?.length) {
                        void handleUploadFiles(e.target.files);
                        e.target.value = "";
                      }
                    }}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 text-xs"
                    disabled={uploading}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <UploadCloud className="h-3.5 w-3.5" /> {uploading ? "Uploading…" : "Drop File"}
                  </Button>
                </div>
                <div className="flex items-center gap-2">
                  <Input
                    placeholder="Broadcast a link (https://...) or note to everyone in this room…"
                    value={message}
                    onChange={(e) => setMessage(e.target.value)}
                  />
                  <Button type="submit" disabled={sending || !message.trim()}>
                    <Send className="h-3.5 w-3.5" /> Send
                  </Button>
                </div>
              </form>
            )}
          </>
        )}
      </main>

      {dragActive && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-background/80 backdrop-blur-sm">
          <div className="rounded-2xl border-2 border-dashed border-foreground/40 bg-card px-10 py-8 text-center">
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
  const [allowGuestPost, setAllowGuestPost] = React.useState(true);
  const [joinCode, setJoinCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [scannerOpen, setScannerOpen] = React.useState(false);

  const handleScannedRoomQR = (raw: string) => {
    const trimmed = raw.trim();
    const m = trimmed.match(/\/room\/([A-Za-z0-9-]+)/i);
    const code = m?.[1] ? m[1].toUpperCase() : /^[A-Za-z0-9-]{4,8}$/.test(trimmed) ? trimmed.toUpperCase() : "";
    if (code) {
      window.location.href = `/room/${encodeURIComponent(code)}`;
      return;
    }
    toast.error("QR code did not contain a Broadcast Room link or code");
  };

  const loadRooms = React.useCallback(async () => {
    try {
      const res = await api.listRooms();
      setRooms(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    loadRooms();
  }, [loadRooms]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await api.createRoom({
        name: name.trim() || undefined,
        ttl_seconds: parseInt(ttl, 10) || 3600,
        allow_guest_post: allowGuestPost,
      });
      setName("");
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
      loadRooms();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Close failed");
    }
  };

  return (
    <div className="space-y-10">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Broadcast Room</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Ephemeral 1-to-many LAN sessions — scan a QR to stream files and links live without accounts or pairing
          </p>
        </div>
      </div>

      <section className="grid grid-cols-1 gap-8 border-b border-border/60 pb-8 lg:grid-cols-2 lg:gap-12">
        <form onSubmit={handleCreate} className="space-y-4">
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
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="w-36">
              <Select value={ttl} onValueChange={setTtl}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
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

        <div className="space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold tracking-tight">Join an Existing Room</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Scan a room QR or enter a 6-character code shared on this network.
              </p>
            </div>
            <Button variant="outline" size="sm" onClick={() => setScannerOpen(true)}>
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>
          <div className="flex gap-2">
            <Input
              placeholder="e.g. K7M4PX"
              maxLength={8}
              value={joinCode}
              onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
              className="font-mono uppercase tracking-widest"
            />
            <Button
              variant="outline"
              disabled={joinCode.trim().length < 4}
              onClick={() => {
                window.location.href = `/room/${encodeURIComponent(joinCode.trim())}`;
              }}
            >
              Join
            </Button>
          </div>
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
                <div key={r.code} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold tracking-wider">{r.code}</span>
                      <span className="truncate text-sm font-medium text-foreground">{r.name}</span>
                      <Badge variant="default">
                        {r.allow_guest_post ? "Two-way" : "Host only"}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground tabular-nums">
                      {r.participants} live · {r.item_count} item{r.item_count === 1 ? "" : "s"} · Expires {formatDateTime(r.expires_at)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        navigator.clipboard.writeText(r.share_url).catch(() => {});
                        toast.success("Copied room link");
                      }}
                    >
                      <Copy className="h-3.5 w-3.5" /> Link
                    </Button>
                    <a href={`/room/${encodeURIComponent(r.code)}`}>
                      <Button size="sm">Open</Button>
                    </a>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 text-muted-foreground hover:text-destructive"
                      onClick={() => handleClose(r.code)}
                      title="Close room"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <QRScannerDialog
        open={scannerOpen}
        onOpenChange={setScannerOpen}
        title="Scan Broadcast Room QR"
        description="Point your camera at a Broadcast Room QR code to join live."
        onScan={handleScannedRoomQR}
      />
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
