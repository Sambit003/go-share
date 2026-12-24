"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  Camera,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  File as FileIcon,
  FolderUp,
  Globe,
  KeyRound,
  Link2,
  Loader2,
  MessageSquareText,
  Radio,
  Send,
  Settings2,
  Trash2,
  UploadCloud,
  Wifi,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { NearbyDevicesStrip } from "@/components/nearby-devices-strip";
import { useAuth, useSecurityUX, useSSE } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api, apiFetch, DropPinInfo, DropReceivedFile, DropSession, LocalSendStatus } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const QRScannerDialog = dynamic(
  () => import("@/components/qr-scanner-dialog").then((m) => m.QRScannerDialog),
  { ssr: false }
);

const DROP_TTL_PRESETS = [
  { label: "10m", seconds: 600 },
  { label: "30m", seconds: 1800 },
  { label: "1h", seconds: 3600 },
  { label: "24h", seconds: 86400 },
] as const;

interface GuestQueueItem {
  id: string;
  file: File;
  folderPath: string;
  loaded: number;
  total: number;
  status: "queued" | "uploading" | "done" | "error" | "cancelled";
  error?: string;
}

const FUNNEL_BANDWIDTH_NOTE =
  "Tailscale Funnel is best for quick guest drops/links; use Tailnet Overlay for multi-GB builds.";

function resolveDropScope(
  scope?: string,
  url?: string,
  wanMode?: string
): { kind: "public" | "overlay" | "lan"; label: string } {
  const s = (scope || "").toLowerCase();
  const mode = (wanMode || "").toLowerCase();
  const isTsNetURL = Boolean(url && /\.ts\.net(?:[:/?#]|$)/i.test(url));
  if (
    s === "public" ||
    s === "funnel" ||
    s === "guest-funnel" ||
    mode === "guest-funnel" ||
    (isTsNetURL && mode !== "overlay" && mode !== "tsnet")
  ) {
    return { kind: "public", label: "Public Internet Guest Link (Funnel)" };
  }
  if (
    s === "overlay" ||
    mode === "overlay" ||
    mode === "tsnet" ||
    (url && (/\.ts\.net\b|\.internal\b/i.test(url) || /\/\/100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(url)))
  ) {
    return { kind: "overlay", label: "Tailnet Overlay" };
  }
  return { kind: "lan", label: "Same Wi-Fi / LAN Only" };
}

function QuickDropWorkspace() {
  const { user, isAdmin, setupStatus, guestOnlyOrigin } = useAuth();
  const { eventTick, lastEvent } = useSSE();
  const { privacyMode } = useSecurityUX();
  const router = useRouter();

  const [urlPin, setUrlPin] = React.useState("");
  const [isTsNetHost, setIsTsNetHost] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState<"receive" | "send">(user ? "receive" : "send");

  // Guest / Send-to-PIN state
  const [guestPin, setGuestPin] = React.useState("");
  const [pinInfo, setPinInfo] = React.useState<DropPinInfo | null>(null);
  const [verifyingPin, setVerifyingPin] = React.useState(false);
  const [pinError, setPinError] = React.useState("");
  const [senderName, setSenderName] = React.useState("");
  const [dropNote, setDropNote] = React.useState("");
  const [guestDropTab, setGuestDropTab] = React.useState<"files" | "text">("files");
  const [guestText, setGuestText] = React.useState("");
  const [sendingText, setSendingText] = React.useState(false);
  const [queue, setQueue] = React.useState<GuestQueueItem[]>([]);
  const [dropActive, setDropActive] = React.useState(false);
  const [scannerOpen, setScannerOpen] = React.useState(false);

  // Host / Receive Inbox state
  const [ttlSeconds, setTtlSeconds] = React.useState<number>(1800);
  const [customTtlMode, setCustomTtlMode] = React.useState(false);
  const [customTtlInput, setCustomTtlInput] = React.useState("1800");
  const [maxFiles, setMaxFiles] = React.useState("50");
  const [inboxLabel, setInboxLabel] = React.useState("");
  const [createdSession, setCreatedSession] = React.useState<DropSession | null>(null);
  const [pinRevealed, setPinRevealed] = React.useState(!privacyMode);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [sessions, setSessions] = React.useState<DropSession[]>([]);
  const [liveReceived, setLiveReceived] = React.useState<DropReceivedFile[]>([]);
  const [uploadingHint, setUploadingHint] = React.useState<string>("");
  const [hostBusy, setHostBusy] = React.useState(false);
  const [downloadingId, setDownloadingId] = React.useState<string | null>(null);
  const [localSendStatus, setLocalSendStatus] = React.useState<LocalSendStatus | null>(null);
  const [enablingLocalSend, setEnablingLocalSend] = React.useState(false);

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const folderInputRef = React.useRef<HTMLInputElement | null>(null);
  const abortMapRef = React.useRef<Map<string, AbortController>>(new Map());
  const copyTimerRef = React.useRef<number | null>(null);
  const pinAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    const map = abortMapRef.current;
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      pinAbortRef.current?.abort();
      for (const ctrl of map.values()) ctrl.abort();
      map.clear();
    };
  }, []);

  React.useEffect(() => {
    if (user && !urlPin) {
      setActiveTab("receive");
    } else if (!user) {
      setActiveTab("send");
    }
  }, [user, urlPin]);

  const verifyPin = React.useCallback(async (pinDigits: string) => {
    const clean = pinDigits.replace(/\D/g, "").slice(0, 6);
    if (clean.length !== 6) {
      setPinInfo(null);
      setPinError("");
      return;
    }
    pinAbortRef.current?.abort();
    const ctrl = new AbortController();
    pinAbortRef.current = ctrl;
    setVerifyingPin(true);
    setPinError("");
    try {
      const info = await api.getDropPinInfo(clean, ctrl.signal);
      if (!ctrl.signal.aborted) {
        setPinInfo(info);
        setPinError("");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setPinInfo(null);
      setPinError(err instanceof Error ? err.message : "Invalid or expired 6-digit PIN");
    } finally {
      if (pinAbortRef.current === ctrl) setVerifyingPin(false);
    }
  }, []);

  // Read ?pin=XXXXXX from query string & detect .ts.net Funnel guest host on mount
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setIsTsNetHost(/\.ts\.net$/i.test(window.location.hostname));
    const pinParam = new URLSearchParams(window.location.search).get("pin");
    if (pinParam) {
      const digits = pinParam.replace(/\D/g, "").slice(0, 6);
      if (digits.length === 6) {
        setUrlPin(digits);
        setGuestPin(digits);
        setActiveTab("send");
        void verifyPin(digits);
      }
    }
  }, [verifyPin]);

  const singleFocusGuest = Boolean(!user && (urlPin.length === 6 || guestOnlyOrigin));
  const isFunnelGuestView = Boolean(
    guestOnlyOrigin ||
      setupStatus?.wan_mode === "guest-funnel" ||
      (!user && isTsNetHost)
  );

  const handleScannedDropQR = React.useCallback(
    (raw: string) => {
      const trimmed = raw.trim();
      if (/^\d{6}$/.test(trimmed)) {
        setGuestPin(trimmed);
        setActiveTab("send");
        void verifyPin(trimmed);
        toast.success(`Filled Quick-Drop PIN ${trimmed}`);
        return;
      }
      try {
        const u = new URL(trimmed);
        const pinParam = u.searchParams.get("pin");
        if (pinParam && /^\d{6}$/.test(pinParam.replace(/\D/g, ""))) {
          const digits = pinParam.replace(/\D/g, "");
          setGuestPin(digits);
          setActiveTab("send");
          void verifyPin(digits);
          toast.success(`Filled Quick-Drop PIN ${digits}`);
          return;
        }
        if (
          typeof window !== "undefined" &&
          u.origin === window.location.origin &&
          /^\/(room|s)\/[A-Za-z0-9_-]+$/.test(u.pathname)
        ) {
          router.push(u.pathname + u.search);
          return;
        }
      } catch {
        // not a URL
      }
      toast.error("QR code did not contain a 6-digit Quick-Drop PIN");
    },
    [router, verifyPin]
  );

  const loadSessions = React.useCallback(
    async (signal?: AbortSignal) => {
      if (!user) return;
      try {
        const res = await api.listDropSessions(signal);
        if (!signal?.aborted) {
          const items = res.items || [];
          setSessions(items);
          // Merge received_files across active sessions for live host feed
          const merged: DropReceivedFile[] = [];
          const seen = new Set<string>();
          for (const s of items) {
            for (const f of s.received_files || []) {
              if (!seen.has(f.id)) {
                seen.add(f.id);
                merged.push(f);
              }
            }
          }
          if (merged.length > 0) {
            setLiveReceived((prev) => {
              const byId = new Map<string, DropReceivedFile>();
              for (const item of merged) byId.set(item.id, item);
              for (const item of prev) if (!byId.has(item.id)) byId.set(item.id, item);
              return Array.from(byId.values()).sort(
                (a, b) => Date.parse(b.created_at || "") - Date.parse(a.created_at || "")
              );
            });
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
      }
    },
    [user]
  );

  const dropTick = eventTick["drop.received"] || 0;
  const localSendPeersTick = eventTick["localsend.peers_updated"] || 0;
  React.useEffect(() => {
    const controller = new AbortController();
    void loadSessions(controller.signal);
    return () => controller.abort();
  }, [loadSessions, dropTick]);

  // Query LocalSend bridge status for admins & keep synced with Admin Drawer toggles
  React.useEffect(() => {
    if (!user || !isAdmin || singleFocusGuest) {
      setLocalSendStatus(null);
      return;
    }
    const ctrl = new AbortController();
    api
      .getLocalSendStatus(ctrl.signal)
      .then((status) => {
        if (!ctrl.signal.aborted) setLocalSendStatus(status);
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, [user, isAdmin, singleFocusGuest, localSendPeersTick]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onLsUpdated = (e: Event) => {
      const updated = (e as CustomEvent<LocalSendStatus>)?.detail;
      if (updated && typeof updated.enabled === "boolean") {
        setLocalSendStatus(updated);
      }
    };
    window.addEventListener("goshare:localsend-updated", onLsUpdated);
    return () => window.removeEventListener("goshare:localsend-updated", onLsUpdated);
  }, []);

  const handleOpenLocalSendConfig = () => {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("goshare:open-admin-drawer", { detail: { tab: "mesh" } }));
    }
  };

  const handleEnableLocalSendQuick = async () => {
    setEnablingLocalSend(true);
    try {
      const updated = await api.updateLocalSendConfig({ enabled: true });
      setLocalSendStatus(updated);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("goshare:localsend-updated", { detail: updated }));
      }
      toast.success(`LocalSend Bridge enabled as "${updated.alias}" (port ${updated.port || 53317})`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not enable LocalSend Bridge");
    } finally {
      setEnablingLocalSend(false);
    }
  };

  // Listen to live drop.received & drop.uploading SSE payloads
  React.useEffect(() => {
    if (!lastEvent) return;
    if (lastEvent.type === "drop.uploading") {
      const fname = typeof lastEvent.data?.file_name === "string" ? lastEvent.data.file_name : "file";
      setUploadingHint(`Receiving "${fname}"…`);
      const timer = window.setTimeout(() => setUploadingHint(""), 5000);
      return () => window.clearTimeout(timer);
    }
    if (lastEvent.type === "drop.received" && lastEvent.data) {
      setUploadingHint("");
      const id = String(lastEvent.data.file_id || lastEvent.data.id || `drop-${Date.now()}`);
      const filename = String(lastEvent.data.file_name || lastEvent.data.name || "Dropped file");
      const sizeBytes = Number(lastEvent.data.size_bytes || lastEvent.data.size || 0);
      const sender = typeof lastEvent.data.sender_name === "string" ? lastEvent.data.sender_name : undefined;
      const createdAt = lastEvent.timestamp || new Date().toISOString();
      setLiveReceived((prev) => {
        if (prev.some((f) => f.id === id)) return prev;
        return [{ id, filename, size_bytes: sizeBytes, sender_name: sender, created_at: createdAt }, ...prev];
      });
    }
  }, [lastEvent]);

  // Auto-clear createdSession when expired; un-blur by default when !privacyMode
  React.useEffect(() => {
    if (!createdSession?.expires_at) return;
    setPinRevealed(!privacyMode);
    const delay = Date.parse(createdSession.expires_at) - Date.now();
    if (!Number.isFinite(delay) || delay <= 0) {
      setCreatedSession(null);
      return;
    }
    const timer = window.setTimeout(() => setCreatedSession(null), Math.min(delay, 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [createdSession?.expires_at, privacyMode]);

  React.useEffect(() => {
    setPinRevealed(!privacyMode);
  }, [privacyMode]);

  const createdQRSrc = React.useMemo(
    () => (createdSession?.qr_svg ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(createdSession.qr_svg)}` : ""),
    [createdSession?.qr_svg]
  );

  const enqueueGuestFiles = React.useCallback(
    async (entries: { file: File; relativeFolder: string }[]) => {
      const cleanPin = guestPin.trim();
      if (cleanPin.length !== 6) {
        toast.error("Enter a valid 6-digit PIN first");
        return;
      }
      if (entries.length === 0) return;

      const items: GuestQueueItem[] = entries.map((e) => ({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        file: e.file,
        folderPath: e.relativeFolder,
        loaded: 0,
        total: e.file.size || 1,
        status: "queued",
      }));
      setQueue((prev) => [...items, ...prev]);

      let succeeded = 0;
      for (const it of items) {
        const ctrl = new AbortController();
        abortMapRef.current.set(it.id, ctrl);
        setQueue((prev) => prev.map((q) => (q.id === it.id ? { ...q, status: "uploading" } : q)));
        try {
          await api.guestDropUpload(cleanPin, it.file, {
            dropToken: pinInfo?.drop_token,
            senderName: senderName.trim() || undefined,
            note: dropNote.trim() || undefined,
            folderPath: it.folderPath || undefined,
            onProgress: (loaded, total) => {
              setQueue((prev) =>
                prev.map((q) => (q.id === it.id ? { ...q, loaded, total: total || q.total } : q))
              );
            },
            signal: ctrl.signal,
          });
          setQueue((prev) =>
            prev.map((q) => (q.id === it.id ? { ...q, status: "done", loaded: q.total } : q))
          );
          succeeded++;
          setPinInfo((prev) =>
            prev ? { ...prev, remaining_files: Math.max(0, prev.remaining_files - 1) } : prev
          );
        } catch (err) {
          const isAbort = err instanceof DOMException && err.name === "AbortError";
          setQueue((prev) =>
            prev.map((q) =>
              q.id === it.id
                ? {
                    ...q,
                    status: isAbort ? "cancelled" : "error",
                    error: isAbort ? undefined : err instanceof Error ? err.message : "Upload failed",
                  }
                : q
            )
          );
        } finally {
          abortMapRef.current.delete(it.id);
        }
      }
      if (succeeded > 0) {
        toast.success(`Delivered ${succeeded} file${succeeded === 1 ? "" : "s"} — PIN stays active for more drops`);
      }
    },
    [guestPin, pinInfo?.drop_token, senderName, dropNote]
  );

  const handleCancelGuestItem = (id: string) => {
    abortMapRef.current.get(id)?.abort();
    abortMapRef.current.delete(id);
  };

  const handleGuestTextSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanPin = guestPin.trim();
    if (cleanPin.length !== 6 || !guestText.trim()) {
      toast.error("Enter a 6-digit PIN and text or link to drop");
      return;
    }
    setSendingText(true);
    try {
      await api.guestDropText(cleanPin, {
        text: guestText.trim(),
        sender_name: senderName.trim() || undefined,
        dropToken: pinInfo?.drop_token,
      });
      setGuestText("");
      toast.success("Dropped text note into recipient's inbox");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to drop text");
    } finally {
      setSendingText(false);
    }
  };

  const handleCreateSession = async () => {
    setHostBusy(true);
    try {
      const ttlNum = customTtlMode ? parseInt(customTtlInput, 10) || 1800 : ttlSeconds;
      const maxNum = parseInt(maxFiles, 10) || 50;
      const sess = await api.createDropSession(ttlNum, maxNum, inboxLabel.trim() || undefined);
      setCreatedSession(sess);
      setPinRevealed(!privacyMode);
      toast.success("6-digit Quick-Drop inbox opened");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create Quick-Drop session");
    } finally {
      setHostBusy(false);
    }
  };

  const handleCloseSession = async (id: string) => {
    try {
      await api.closeDropSession(id);
      setCreatedSession((prev) => (prev?.id === id ? null : prev));
      toast.success("Quick-Drop inbox closed");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to close session");
    }
  };

  const copyValue = async (key: string, val: string, label: string) => {
    if (!val) return;
    const ok = await safeCopyText(val);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1600);
    toast.success(label);
  };

  const handleDownloadReceived = async (f: DropReceivedFile, previewInTab = false) => {
    setDownloadingId(f.id);
    try {
      const resp = await apiFetch(`/api/v1/files/${encodeURIComponent(f.id)}/download`);
      if (!resp.ok) throw new Error(`Download failed (HTTP ${resp.status})`);
      const blob = await resp.blob();
      if (previewInTab) {
        const url = URL.createObjectURL(blob);
        window.open(url, "_blank", "noopener,noreferrer");
        window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
      } else {
        downloadBlobSafely(blob, f.filename);
        toast.success(`Downloaded ${f.filename}`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Download failed");
    } finally {
      setDownloadingId(null);
    }
  };

  const createdDropURL =
    createdSession?.drop_url ||
    (createdSession?.pin && typeof window !== "undefined"
      ? `${window.location.origin}/drop?pin=${encodeURIComponent(createdSession.pin)}`
      : "");
  const createdScope = resolveDropScope(createdSession?.scope, createdDropURL, setupStatus?.wan_mode);

  const renderGuestSenderPanel = () => (
    <section className="mx-auto w-full max-w-xl space-y-5">
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []);
          void enqueueGuestFiles(list.map((file) => ({ file, relativeFolder: "" })));
          e.target.value = "";
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []);
          const entries = list.map((file) => {
            const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
            const parts = rel.split("/");
            parts.pop();
            return { file, relativeFolder: parts.join("/") };
          });
          void enqueueGuestFiles(entries);
          e.target.value = "";
        }}
      />

      {isFunnelGuestView && (
        <div className="space-y-1 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3.5 py-2.5">
          <Badge variant="warning" className="gap-1">
            <Globe className="h-3 w-3" />
            Public Internet Guest Link (Funnel)
          </Badge>
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            {FUNNEL_BANDWIDTH_NOTE}
          </p>
        </div>
      )}

      {/* PIN Input or Verified Sticky PIN Banner */}
      {pinInfo ? (
        <div className="gs-bar-enter flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 px-4 py-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              <span className="text-sm font-semibold text-foreground">
                Drop to {pinInfo.host_name || "Go-Share"}
              </span>
              <Badge variant="outline" className="font-mono text-[11px] tabular-nums">
                PIN {guestPin.slice(0, 3)} {guestPin.slice(3)}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground tabular-nums">
              {pinInfo.remaining_files} slots left
              {pinInfo.max_file_bytes > 0 ? ` · max ${formatBytes(pinInfo.max_file_bytes)}/file` : ""}
              {pinInfo.description ? ` · ${pinInfo.description}` : ""}
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 shrink-0 text-xs"
            onClick={() => {
              setPinInfo(null);
              setGuestPin("");
              setUrlPin("");
              setPinError("");
            }}
          >
            Change PIN
          </Button>
        </div>
      ) : (
        <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold tracking-tight">Enter 6-Digit Inbox PIN</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Scan a Quick-Drop QR or type the recipient&apos;s PIN to drop multiple files, folders, or links.
              </p>
            </div>
            <Button variant="outline" size="sm" className="shrink-0" onClick={() => setScannerOpen(true)}>
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>

          <div className="relative">
            <Input
              maxLength={6}
              inputMode="numeric"
              autoComplete="one-time-code"
              enterKeyHint="done"
              placeholder="000000"
              className="h-14 text-center font-mono text-2xl tracking-[0.4em] tabular-nums"
              value={guestPin}
              onChange={(e) => {
                const digits = e.target.value.replace(/\D/g, "").slice(0, 6);
                setGuestPin(digits);
                setPinError("");
                if (digits.length === 6) {
                  void verifyPin(digits);
                } else {
                  setPinInfo(null);
                }
              }}
            />
            {verifyingPin && (
              <Loader2 className="absolute right-3.5 top-4 h-5 w-5 animate-spin text-muted-foreground motion-reduce:animate-none" />
            )}
          </div>

          {pinError && (
            <p role="alert" className="flex items-center gap-1.5 text-xs text-destructive">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              <span>{pinError}</span>
            </p>
          )}
        </div>
      )}

      {/* Optional Sender Metadata */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <Input
          placeholder="Your name (optional)"
          className="h-9 text-xs"
          value={senderName}
          onChange={(e) => setSenderName(e.target.value)}
        />
        <Input
          placeholder="Short note (optional)"
          className="h-9 text-xs"
          value={dropNote}
          onChange={(e) => setDropNote(e.target.value)}
        />
      </div>

      {/* Files vs Text/Link Drop Tabs */}
      <Tabs value={guestDropTab} onValueChange={(v) => setGuestDropTab(v as "files" | "text")}>
        <TabsList className="grid w-full grid-cols-2">
          <TabsTrigger value="files" className="gap-1.5 text-xs">
            <UploadCloud className="h-3.5 w-3.5" /> Photos, Files &amp; Folders
          </TabsTrigger>
          <TabsTrigger value="text" className="gap-1.5 text-xs">
            <MessageSquareText className="h-3.5 w-3.5" /> Text / Link
          </TabsTrigger>
        </TabsList>

        <TabsContent value="files" className="mt-3 space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDropActive(true);
            }}
            onDragLeave={() => setDropActive(false)}
            onDrop={async (e) => {
              e.preventDefault();
              setDropActive(false);
              if (e.dataTransfer) {
                const entries = await extractDroppedFiles(e.dataTransfer);
                void enqueueGuestFiles(entries);
              }
            }}
            className={cn(
              "flex flex-col items-center justify-center rounded-xl border border-dashed bg-card px-5 py-9 text-center transition-[border-color,background-color] duration-150",
              dropActive ? "border-emerald-500 bg-emerald-500/10" : "border-border hover:border-foreground/40"
            )}
          >
            <UploadCloud className="h-7 w-7 text-foreground" />
            <p className="mt-2.5 text-sm font-medium text-foreground">Drop files or folders here</p>
            <p className="mt-1 text-xs text-muted-foreground">
              Multi-file &amp; resumable chunked transfer · PIN stays sticky across batches
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <Button
                type="button"
                size="sm"
                disabled={guestPin.length !== 6}
                onClick={() => fileInputRef.current?.click()}
              >
                <UploadCloud className="h-3.5 w-3.5" /> Select Photos / Files
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={guestPin.length !== 6}
                onClick={() => folderInputRef.current?.click()}
              >
                <FolderUp className="h-3.5 w-3.5" /> Select Folder
              </Button>
            </div>
          </div>

          {/* Per-file Progress Queue */}
          {queue.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs text-muted-foreground tabular-nums">
                <span>
                  Transfer Queue ({queue.filter((q) => q.status === "done").length}/{queue.length} delivered)
                </span>
                <button
                  type="button"
                  onClick={() => setQueue((prev) => prev.filter((q) => q.status === "uploading" || q.status === "queued"))}
                  className="text-[11px] hover:text-foreground"
                >
                  Clear finished
                </button>
              </div>
              <div className="max-h-64 divide-y divide-border/60 overflow-y-auto rounded-xl border border-border/80 bg-card">
                {queue.map((item) => {
                  const pct = item.total > 0 ? Math.min(100, Math.round((item.loaded / item.total) * 100)) : 0;
                  return (
                    <div key={item.id} className="space-y-1.5 px-3.5 py-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="min-w-0 truncate font-medium text-foreground">
                          {item.folderPath ? `${item.folderPath}/` : ""}
                          {item.file.name}
                        </span>
                        <div className="flex shrink-0 items-center gap-1.5">
                          {item.status === "done" && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />}
                          {item.status === "error" && <AlertCircle className="h-3.5 w-3.5 text-destructive" />}
                          {item.status === "uploading" && (
                            <button
                              type="button"
                              onClick={() => handleCancelGuestItem(item.id)}
                              className="rounded p-0.5 text-muted-foreground hover:text-destructive"
                              aria-label={`Cancel ${item.file.name}`}
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                      {item.status === "uploading" && (
                        <>
                          <Progress value={pct} />
                          <p className="font-mono text-[10px] text-muted-foreground tabular-nums">
                            {pct}% · {formatBytes(item.loaded)} / {formatBytes(item.file.size)}
                          </p>
                        </>
                      )}
                      {item.status === "done" && (
                        <p className="font-mono text-[10px] text-emerald-600 tabular-nums dark:text-emerald-400">
                          Delivered · {formatBytes(item.file.size)}
                        </p>
                      )}
                      {item.status === "error" && (
                        <p className="text-[11px] text-destructive">{item.error || "Upload failed"}</p>
                      )}
                      {item.status === "cancelled" && (
                        <p className="text-[11px] text-muted-foreground">Cancelled</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </TabsContent>

        <TabsContent value="text" className="mt-3">
          <form onSubmit={(e) => void handleGuestTextSubmit(e)} className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
            <Textarea
              rows={4}
              placeholder="Paste a URL, Wi-Fi note, or message to drop straight into the recipient's inbox…"
              value={guestText}
              onChange={(e) => setGuestText(e.target.value)}
            />
            <Button type="submit" className="w-full" disabled={sendingText || guestPin.length !== 6 || !guestText.trim()}>
              {sendingText ? (
                <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
              ) : (
                <Send className="h-4 w-4" />
              )}
              {sendingText ? "Sending…" : "Drop Text / Link"}
            </Button>
          </form>
        </TabsContent>
      </Tabs>
    </section>
  );

  const renderHostInboxPanel = () => (
    <section className="mx-auto w-full max-w-2xl space-y-6">
      {!user ? (
        <div className="rounded-xl border border-border/80 bg-card p-6 text-center">
          <p className="text-sm text-muted-foreground">Sign in to open a receiving Quick-Drop PIN inbox on this node.</p>
          <Button size="sm" className="mt-3" asChild>
            <Link href="/">Sign In</Link>
          </Button>
        </div>
      ) : (
        <>
          {/* Create Inbox Card */}
          <div className="space-y-4 rounded-xl border border-border/80 bg-card p-5">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold tracking-tight">Open a Receiving PIN Inbox</h2>
                {setupStatus?.wan_mode === "guest-funnel" && (
                  <Badge variant="warning" className="gap-1">
                    <Globe className="h-3 w-3" />
                    Public Internet Guest Link (Funnel)
                  </Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground">
                Guests scan the QR or type the 6-digit PIN to send files straight into your encrypted vault.
              </p>
              {setupStatus?.wan_mode === "guest-funnel" && (
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {FUNNEL_BANDWIDTH_NOTE}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Inbox Expires After
              </label>
              <div className="flex flex-wrap items-center gap-1.5">
                {DROP_TTL_PRESETS.map((p) => {
                  const active = !customTtlMode && ttlSeconds === p.seconds;
                  return (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setCustomTtlMode(false);
                        setTtlSeconds(p.seconds);
                      }}
                      className={cn(
                        "rounded-md border px-2.5 py-1 font-mono text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                        active
                          ? "border-foreground bg-foreground text-background"
                          : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {p.label}
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => setCustomTtlMode(true)}
                  className={cn(
                    "rounded-md border px-2.5 py-1 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                    customTtlMode
                      ? "border-foreground bg-foreground text-background"
                      : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
                  )}
                >
                  Custom
                </button>
              </div>
              {customTtlMode && (
                <Input
                  type="number"
                  inputMode="numeric"
                  min={60}
                  max={86400}
                  value={customTtlInput}
                  onChange={(e) => setCustomTtlInput(e.target.value)}
                  placeholder="TTL in seconds"
                  className="mt-2 h-8 font-mono text-xs"
                />
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  Max Files
                </label>
                <Input
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={500}
                  value={maxFiles}
                  onChange={(e) => setMaxFiles(e.target.value)}
                  className="h-9 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  Folder Label <span className="font-normal normal-case">(optional)</span>
                </label>
                <Input
                  placeholder="e.g. Client Shoot, Team Handover"
                  value={inboxLabel}
                  onChange={(e) => setInboxLabel(e.target.value)}
                  className="h-9 text-xs"
                />
              </div>
            </div>

            <Button className="w-full" disabled={hostBusy} onClick={() => void handleCreateSession()}>
              <KeyRound className="h-4 w-4" /> Generate 6-Digit PIN &amp; QR
            </Button>
          </div>

          {/* Active Created Session Card (un-blurred when !privacyMode) */}
          {createdSession?.pin && (
            <div className="gs-bar-enter flex flex-col items-center gap-4 rounded-xl border border-emerald-500/30 bg-card p-5 text-center">
              <div className="flex w-full flex-wrap items-center justify-between gap-2">
                <Badge
                  variant={
                    createdScope.kind === "public"
                      ? "warning"
                      : createdScope.kind === "overlay"
                      ? "success"
                      : "outline"
                  }
                  className="gap-1"
                >
                  {createdScope.kind === "public" ? <Globe className="h-3 w-3" /> : <Wifi className="h-3 w-3" />}
                  {createdScope.label}
                </Badge>
                {createdSession.folder_path && (
                  <span className="font-mono text-[11px] text-muted-foreground">/{createdSession.folder_path}</span>
                )}
              </div>

              {createdScope.kind === "public" && (
                <p className="w-full text-left text-[11px] leading-relaxed text-muted-foreground">
                  {FUNNEL_BANDWIDTH_NOTE}
                </p>
              )}

              {createdQRSrc && (
                <div className="relative">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={createdQRSrc}
                    alt="Quick-Drop PIN QR code"
                    className={cn(
                      "h-40 w-40 rounded-xl border border-border bg-white p-2.5 shadow-sm transition-[filter] duration-150",
                      (!pinRevealed || privacyMode) && "select-none blur-md"
                    )}
                  />
                  {(!pinRevealed || privacyMode) && (
                    <button
                      type="button"
                      disabled={privacyMode}
                      onClick={() => setPinRevealed(true)}
                      className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-xl bg-background/60 text-xs font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
                    >
                      <Eye className="h-4 w-4" />
                      <span>{privacyMode ? "Masked" : "Reveal QR"}</span>
                    </button>
                  )}
                </div>
              )}

              <div className="space-y-2">
                <div className="flex items-center justify-center gap-2">
                  <p className="font-mono text-3xl font-semibold tracking-[0.28em] text-foreground tabular-nums">
                    {pinRevealed && !privacyMode
                      ? `${createdSession.pin.slice(0, 3)} ${createdSession.pin.slice(3)}`
                      : "••• •••"}
                  </p>
                  {!privacyMode && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 shrink-0"
                      onClick={() => setPinRevealed((v) => !v)}
                      title={pinRevealed ? "Hide PIN & QR" : "Reveal PIN & QR"}
                      aria-label={pinRevealed ? "Hide PIN & QR" : "Reveal PIN & QR"}
                    >
                      {pinRevealed ? (
                        <EyeOff className="h-4 w-4 text-muted-foreground" />
                      ) : (
                        <Eye className="h-4 w-4 text-muted-foreground" />
                      )}
                    </Button>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                  <Button
                    size="sm"
                    variant="secondary"
                    className="h-8 gap-1.5 text-xs"
                    onClick={() => void copyValue("pin", createdSession.pin!, `Copied PIN ${createdSession.pin}`)}
                  >
                    {copiedKey === "pin" ? <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                    Copy PIN
                  </Button>
                  {createdDropURL && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 gap-1.5 text-xs"
                      onClick={() => void copyValue("link", createdDropURL, "Copied Quick-Drop link")}
                    >
                      {copiedKey === "link" ? <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" /> : <Link2 className="h-3.5 w-3.5" />}
                      Copy Link
                    </Button>
                  )}
                </div>

                <p className="text-xs text-muted-foreground tabular-nums">
                  Up to {createdSession.max_files} files · Expires {formatDateTime(createdSession.expires_at)}
                </p>
              </div>
            </div>
          )}

          {/* Live Incoming Files Feed */}
          {(liveReceived.length > 0 || uploadingHint) && (
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  <span className="h-2 w-2 rounded-full bg-emerald-500" />
                  Live Received Files ({liveReceived.length})
                </h3>
                {uploadingHint && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400">
                    <Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" /> {uploadingHint}
                  </span>
                )}
              </div>
              <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                {liveReceived.map((f) => (
                  <div key={f.id} className="flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <FileIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                      <div className="min-w-0">
                        <p className={cn("truncate font-medium text-foreground", privacyMode && "select-none blur-[4px]")}>
                          {f.filename}
                        </p>
                        <p className="truncate font-mono text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(f.size_bytes)}
                          {f.sender_name ? ` · from ${f.sender_name}` : ""}
                          {f.created_at ? ` · ${formatDateTime(f.created_at)}` : ""}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 text-muted-foreground hover:text-foreground"
                        disabled={downloadingId === f.id}
                        title="Preview"
                        aria-label={`Preview ${f.filename}`}
                        onClick={() => void handleDownloadReceived(f, true)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 text-muted-foreground hover:text-foreground"
                        disabled={downloadingId === f.id}
                        title="Download"
                        aria-label={`Download ${f.filename}`}
                        onClick={() => void handleDownloadReceived(f, false)}
                      >
                        {downloadingId === f.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
                        ) : (
                          <Download className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Active Inboxes List */}
          {sessions.length > 0 && (
            <div className="space-y-2 border-t border-border/60 pt-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Active Inboxes ({sessions.length})
              </p>
              <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                {sessions.map((s) => {
                  const sScope = resolveDropScope(s.scope, s.drop_url, setupStatus?.wan_mode);
                  return (
                    <div key={s.id} className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                          <span className="font-medium text-foreground">{s.description || s.id.slice(0, 8)}</span>
                          <Badge variant={sScope.kind === "public" ? "warning" : "outline"} className="text-[10px]">
                            {sScope.kind === "lan" ? "LAN" : sScope.kind === "overlay" ? "Overlay" : "Public (Funnel)"}
                          </Badge>
                          <span className="text-muted-foreground">
                            {s.uploaded}/{s.max_files} files
                          </span>
                        </div>
                        <p className="truncate text-[11px] text-muted-foreground tabular-nums">
                          {s.folder_path ? `/${s.folder_path} · ` : ""}
                          Expires {formatDateTime(s.expires_at)}
                        </p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {s.drop_url && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
                            onClick={() => void copyValue(`sess-${s.id}`, s.drop_url!, "Copied inbox link")}
                          >
                            {copiedKey === `sess-${s.id}` ? (
                              <Check className="h-3 w-3 text-emerald-500" />
                            ) : (
                              <Link2 className="h-3 w-3" />
                            )}
                            Copy Link
                          </Button>
                        )}
                        <HoldButton
                          onConfirm={() => handleCloseSession(s.id)}
                          holdingLabel={
                            <>
                              <Trash2 className="h-3 w-3" /> Closing...
                            </>
                          }
                        >
                          <Trash2 className="h-3 w-3" /> Close
                        </HoldButton>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">
            {singleFocusGuest
              ? pinInfo?.host_name
                ? `Drop to ${pinInfo.host_name}`
                : "Quick Drop"
              : "Drop"}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {singleFocusGuest
              ? "Send photos, folders, or links directly into this encrypted inbox — no account required."
              : "Beam to nearby devices or share a 6-digit PIN inbox across your network."}
          </p>
        </div>

        {/* Secondary Live Broadcast Room pill under Drop (P1.5) */}
        {!singleFocusGuest && (
          <Button variant="outline" size="sm" className="shrink-0 gap-1.5" asChild>
            <Link href="/room">
              <Radio className="h-3.5 w-3.5 text-emerald-500" /> Live Room
            </Link>
          </Button>
        )}
      </div>

      {/* AirDrop / Quick Share-Style Nearby Devices Strip pinned at top for logged-in users */}
      {user && !singleFocusGuest && <NearbyDevicesStrip />}

      {/* Admin LocalSend v2 Interop Status Pill / Quick Enable Card */}
      {user && isAdmin && !singleFocusGuest && localSendStatus && (
        localSendStatus.enabled ? (
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-3.5 py-2.5 text-xs">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span
                className={cn(
                  "h-2 w-2 shrink-0 rounded-full",
                  localSendStatus.running ? "bg-emerald-500" : "bg-amber-500"
                )}
              />
              <span className="text-foreground">
                Visible to LocalSend apps on Wi-Fi as{" "}
                <strong className="font-mono font-semibold">{localSendStatus.alias || "Go-Share"}</strong>{" "}
                <span className="text-muted-foreground">(port {localSendStatus.port || 53317})</span>
              </span>
              {localSendStatus.pin_enabled && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  PIN
                </Badge>
              )}
              <Badge variant="secondary" className="text-[10px]">
                {localSendStatus.auto_accept ? "Auto-accept" : "Ask first"}
              </Badge>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 shrink-0 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground"
              onClick={handleOpenLocalSendConfig}
            >
              <Settings2 className="h-3.5 w-3.5" /> Configure
            </Button>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-border/70 bg-card/50 px-3.5 py-2 text-xs text-muted-foreground">
            <div className="flex min-w-0 items-center gap-2">
              <Radio className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="truncate">
                Receive from LocalSend app? Enable the LAN bridge on port 53317 without installing a CA.
              </span>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2.5 text-xs"
                disabled={enablingLocalSend}
                onClick={() => void handleEnableLocalSendQuick()}
              >
                {enablingLocalSend ? "Enabling…" : "Enable Bridge"}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                onClick={handleOpenLocalSendConfig}
              >
                Configure
              </Button>
            </div>
          </div>
        )
      )}

      {singleFocusGuest ? (
        renderGuestSenderPanel()
      ) : (
        <div className="space-y-6">
          {/* Clean Segmented Switch: Receive (My Inbox) vs Send to PIN */}
          <div className="mx-auto flex w-full max-w-sm rounded-xl border border-border/80 bg-secondary/40 p-1">
            <button
              type="button"
              onClick={() => setActiveTab("receive")}
              className={cn(
                "flex-1 rounded-lg py-2 text-center text-xs font-semibold transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                activeTab === "receive"
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              Receive (My Inbox)
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("send")}
              className={cn(
                "flex-1 rounded-lg py-2 text-center text-xs font-semibold transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                activeTab === "send"
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              Send to PIN
            </button>
          </div>

          {activeTab === "receive" ? renderHostInboxPanel() : renderGuestSenderPanel()}
        </div>
      )}

      {scannerOpen && (
        <QRScannerDialog
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          title="Scan Quick-Drop or Room QR"
          description="Point your camera at a Quick-Drop PIN QR, Broadcast Room QR, or share link QR."
          onScan={handleScannedDropQR}
        />
      )}
    </div>
  );
}

export default function DropPage() {
  return (
    <AppShell allowGuest>
      <QuickDropWorkspace />
    </AppShell>
  );
}
