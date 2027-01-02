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
  ChevronDown,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  File as FileIcon,
  FolderUp,
  Globe,
  Inbox,
  KeyRound,
  Link2,
  Loader2,
  MessageSquareText,
  Plus,
  QrCode,
  Radio,
  RotateCcw,
  Send,
  Settings2,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  UploadCloud,
  Wifi,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { BrandWordmark } from "@/components/brand-logo";
import { FolderKindIcon } from "@/components/folder-icon";
import { NearbyDevicesStrip } from "@/components/nearby-devices-strip";
import { useAuth, useSecurityUX, useSSE } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  api,
  APIError,
  apiFetch,
  DropPinInfo,
  DropReceivedFile,
  DropSession,
  LocalSendStatus,
} from "@/lib/api";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { extractDroppedFiles, formatSpeedDecimal } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";
import { acquireWakeLock, releaseWakeLock } from "@/lib/wake-lock";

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

const MAX_DROP_TEXT_BYTES = 256 * 1024;

interface GuestQueueItem {
  id: string;
  file: File;
  folderPath: string;
  loaded: number;
  total: number;
  speedBps: number;
  etaSeconds: number | null;
  status: "queued" | "uploading" | "done" | "error" | "cancelled";
  error?: string;
}

interface DeliveredTextNote {
  id: string;
  preview: string;
  sender?: string;
  bytes: number;
  sentAt: string;
}

const FUNNEL_BANDWIDTH_NOTE =
  "Public web links are best for quick drops and smaller files. For very large files (many GB), use your Private VPN.";

function formatPinDisplay(digits: string): string {
  const clean = digits.replace(/\D/g, "").slice(0, 6);
  if (clean.length <= 3) return clean;
  return `${clean.slice(0, 3)} · ${clean.slice(3)}`;
}

function truncateFilenameMiddle(name: string, maxChars = 36): string {
  const chars = Array.from(name);
  if (chars.length <= maxChars) return name;
  const lastDot = name.lastIndexOf(".");
  let ext = "";
  if (lastDot > 0 && lastDot < name.length - 1) {
    const candidateExt = name.slice(lastDot);
    if (Array.from(candidateExt).length <= 10 && !candidateExt.includes("/")) {
      ext = candidateExt;
    }
  }
  const extChars = Array.from(ext);
  const tailKeep = Math.min(extChars.length + 5, Math.floor(maxChars * 0.42));
  const headKeep = Math.max(6, maxChars - tailKeep - 1);
  return `${chars.slice(0, headKeep).join("")}…${chars.slice(-tailKeep).join("")}`;
}

function formatEta(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 1) return "";
  if (seconds < 60) return `~${Math.ceil(seconds)}s left`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.ceil(seconds % 60);
  return `~${mins}m ${secs}s left`;
}

function formatCountdown(expiresAt?: string, nowMs = Date.now()): string {
  if (!expiresAt) return "";
  const diff = Date.parse(expiresAt) - nowMs;
  if (!Number.isFinite(diff)) return "";
  if (diff <= 0) return "Expired";
  const totalMins = Math.ceil(diff / 60_000);
  if (totalMins < 60) return `Expires in ${totalMins}m`;
  const hrs = Math.floor(totalMins / 60);
  const mins = totalMins % 60;
  return mins > 0 ? `Expires in ${hrs}h ${mins}m` : `Expires in ${hrs}h`;
}

function extractPinFromDropURL(url?: string): string {
  if (!url) return "";
  try {
    const parsed = new URL(url, typeof window !== "undefined" ? window.location.origin : "http://localhost");
    const raw = parsed.searchParams.get("pin") || "";
    const digits = raw.replace(/\D/g, "").slice(0, 6);
    return digits.length === 6 ? digits : "";
  } catch {
    return "";
  }
}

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
    return { kind: "public", label: "Public web link" };
  }
  if (
    s === "overlay" ||
    mode === "overlay" ||
    mode === "tsnet" ||
    (url && (/\.ts\.net\b|\.internal\b/i.test(url) || /\/\/100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(url)))
  ) {
    return { kind: "overlay", label: "Private VPN" };
  }
  return { kind: "lan", label: "Same Wi-Fi only" };
}

function HoldActionButton({
  onConfirm,
  durationMs = 1200,
  disabled = false,
  className,
  ariaLabel,
  shortTapHint = "Hold for 1s to confirm",
  children,
  holdingLabel,
}: {
  onConfirm: () => void;
  durationMs?: number;
  disabled?: boolean;
  className?: string;
  ariaLabel: string;
  shortTapHint?: string;
  children: React.ReactNode;
  holdingLabel?: React.ReactNode;
}) {
  const [holding, setHolding] = React.useState(false);
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const confirmedRef = React.useRef(false);
  const startedAtRef = React.useRef(0);

  const cancelHold = React.useCallback((showHint = false) => {
    const wasHolding = timerRef.current !== null;
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setHolding(false);
    if (showHint && wasHolding && !confirmedRef.current && Date.now() - startedAtRef.current < 450) {
      toast.info(shortTapHint);
    }
  }, [shortTapHint]);

  const startHold = React.useCallback(
    (e: React.PointerEvent<HTMLButtonElement>) => {
      if (disabled || e.button !== 0) return;
      confirmedRef.current = false;
      startedAtRef.current = Date.now();
      e.currentTarget.setPointerCapture?.(e.pointerId);
      setHolding(true);
      timerRef.current = setTimeout(() => {
        confirmedRef.current = true;
        timerRef.current = null;
        setHolding(false);
        onConfirm();
      }, durationMs);
    },
    [disabled, durationMs, onConfirm]
  );

  React.useEffect(() => () => cancelHold(false), [cancelHold]);

  return (
    <button
      type="button"
      disabled={disabled}
      onContextMenu={(e) => e.preventDefault()}
      onPointerDown={startHold}
      onPointerUp={() => cancelHold(true)}
      onPointerCancel={() => cancelHold(false)}
      onKeyDown={(e) => {
        if ((e.key === "Enter" || e.key === " ") && !e.repeat && !disabled) {
          e.preventDefault();
          confirmedRef.current = false;
          startedAtRef.current = Date.now();
          setHolding(true);
          timerRef.current = setTimeout(() => {
            confirmedRef.current = true;
            timerRef.current = null;
            setHolding(false);
            onConfirm();
          }, durationMs);
        }
      }}
      onKeyUp={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          cancelHold(true);
        }
      }}
      className={cn(
        "relative inline-flex h-9 touch-none select-none items-center justify-center gap-1.5 overflow-hidden rounded-md border border-destructive/40 bg-destructive/10 px-3 text-xs font-medium text-destructive transition-[transform,border-color] duration-150 ease-out-quint active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 sm:h-8 [-webkit-touch-callout:none]",
        className
      )}
      aria-label={ariaLabel}
      title={ariaLabel}
    >
      <span className="relative z-10 inline-flex items-center gap-1.5">{children}</span>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-20 inline-flex items-center justify-center gap-1.5 bg-destructive text-destructive-foreground"
        style={{
          clipPath: holding ? "inset(0 0% 0 0)" : "inset(0 100% 0 0)",
          transition: holding
            ? `clip-path ${durationMs}ms linear`
            : "clip-path 200ms var(--ease-out)",
        }}
      >
        {holdingLabel || children}
      </span>
    </button>
  );
}

function QuickDropWorkspace({ standaloneGuest = false }: { standaloneGuest?: boolean }) {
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
  const [showSenderMeta, setShowSenderMeta] = React.useState(false);
  const [guestDropTab, setGuestDropTab] = React.useState<"files" | "text">("files");
  const [guestText, setGuestText] = React.useState("");
  const [sendingText, setSendingText] = React.useState(false);
  const [deliveredTexts, setDeliveredTexts] = React.useState<DeliveredTextNote[]>([]);
  const [queue, setQueue] = React.useState<GuestQueueItem[]>([]);
  const [dropActive, setDropActive] = React.useState(false);
  const [scannerOpen, setScannerOpen] = React.useState(false);

  // Host / Receive Inbox state
  const [ttlSeconds, setTtlSeconds] = React.useState<number>(1800);
  const [customTtlMode, setCustomTtlMode] = React.useState(false);
  const [customTtlInput, setCustomTtlInput] = React.useState("1800");
  const [maxFiles, setMaxFiles] = React.useState("50");
  const [inboxLabel, setInboxLabel] = React.useState("");
  const [showHostOptions, setShowHostOptions] = React.useState(false);
  const [showCreateWhenActive, setShowCreateWhenActive] = React.useState(false);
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
  const [nowMs, setNowMs] = React.useState(() => Date.now());

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const folderInputRef = React.useRef<HTMLInputElement | null>(null);
  const abortMapRef = React.useRef<Map<string, AbortController>>(new Map());
  const copyTimerRef = React.useRef<number | null>(null);
  const pinAbortRef = React.useRef<AbortController | null>(null);
  const sessionQrCacheRef = React.useRef<Map<string, string>>(new Map());

  const hasActiveGuestUpload = queue.some((q) => q.status === "uploading" || q.status === "queued");
  React.useEffect(() => {
    if (!hasActiveGuestUpload) return;
    acquireWakeLock();
    return () => {
      releaseWakeLock();
    };
  }, [hasActiveGuestUpload]);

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
    if (!createdSession?.expires_at) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [createdSession?.expires_at]);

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
      if (err instanceof APIError) {
        if (err.status === 429) {
          setPinError("Too many attempts — wait a moment and try again.");
        } else if (err.status === 410) {
          setPinError("This Quick-Drop PIN has expired or was closed by the host.");
        } else if (err.status === 401 || err.status === 403 || err.status === 404) {
          setPinError("Invalid or expired PIN — check the 6 digits on the host");
        } else {
          setPinError(err.message || "Invalid or expired PIN — check the 6 digits on the host");
        }
      } else {
        setPinError("Invalid or expired PIN — check the 6 digits on the host");
      }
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

  const singleFocusGuest = Boolean(standaloneGuest || (!user && (urlPin.length === 6 || guestOnlyOrigin)));
  const isFunnelGuestView = Boolean(
    guestOnlyOrigin ||
      setupStatus?.wan_mode === "guest-funnel" ||
      (!user && isTsNetHost)
  );

  const handlePinRawInput = React.useCallback(
    (raw: string) => {
      const digits = raw.replace(/\D/g, "").slice(0, 6);
      setGuestPin(digits);
      setPinError("");
      if (digits.length === 6) {
        void verifyPin(digits);
      } else {
        setPinInfo(null);
      }
    },
    [verifyPin]
  );

  const handleScannedDropQR = React.useCallback(
    (raw: string) => {
      const trimmed = raw.trim();
      const bareDigits = trimmed.replace(/\D/g, "");
      if (bareDigits.length === 6 && /^[\d\s·-]+$/.test(trimmed)) {
        setGuestPin(bareDigits);
        setActiveTab("send");
        void verifyPin(bareDigits);
        toast.success(`Filled Quick-Drop PIN ${formatPinDisplay(bareDigits)}`);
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
          toast.success(`Filled Quick-Drop PIN ${formatPinDisplay(digits)}`);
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
          const merged: DropReceivedFile[] = [];
          const seen = new Set<string>();
          for (const s of items) {
            for (const f of s.received_files || []) {
              if (!seen.has(f.id)) {
                seen.add(f.id);
                merged.push({
                  ...f,
                  folder_path: f.folder_path || s.folder_path,
                });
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
      toast.success(
        `Now visible to LocalSend apps as "${updated.alias}"${updated.port ? ` (port ${updated.port})` : ""}`
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Couldn't turn on LocalSend");
    } finally {
      setEnablingLocalSend(false);
    }
  };

  // Listen to live drop.received & drop.uploading SSE payloads
  React.useEffect(() => {
    if (!lastEvent) return;
    if (lastEvent.type === "drop.uploading") {
      const fname =
        typeof lastEvent.data?.file_name === "string"
          ? lastEvent.data.file_name
          : typeof lastEvent.data?.filename === "string"
          ? lastEvent.data.filename
          : "file";
      setUploadingHint(`Receiving "${truncateFilenameMiddle(fname, 28)}"…`);
      const timer = window.setTimeout(() => setUploadingHint(""), 5000);
      return () => window.clearTimeout(timer);
    }
    if (lastEvent.type === "drop.received" && lastEvent.data) {
      setUploadingHint("");
      const id = String(lastEvent.data.file_id || lastEvent.data.id || `drop-${Date.now()}`);
      const filename = String(lastEvent.data.file_name || lastEvent.data.name || "Dropped file");
      const sizeBytes = Number(lastEvent.data.size_bytes || lastEvent.data.size || 0);
      const sender = typeof lastEvent.data.sender_name === "string" ? lastEvent.data.sender_name : undefined;
      const note = typeof lastEvent.data.note === "string" ? lastEvent.data.note : undefined;
      const folderPath = typeof lastEvent.data.folder_path === "string" ? lastEvent.data.folder_path : undefined;
      const createdAt = lastEvent.timestamp || new Date().toISOString();
      setLiveReceived((prev) => {
        if (prev.some((f) => f.id === id)) return prev;
        return [
          {
            id,
            filename,
            size_bytes: sizeBytes,
            sender_name: sender,
            note,
            folder_path: folderPath,
            created_at: createdAt,
          },
          ...prev,
        ];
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

  const uploadSingleGuestItem = React.useCallback(
    async (it: GuestQueueItem, cleanPin: string, dropToken: string): Promise<boolean> => {
      const ctrl = new AbortController();
      abortMapRef.current.set(it.id, ctrl);
      const startedAt = performance.now();
      let lastLoaded = 0;
      let lastTick = startedAt;
      let smoothedBps = 0;

      setQueue((prev) =>
        prev.map((q) =>
          q.id === it.id
            ? { ...q, status: "uploading", loaded: 0, speedBps: 0, etaSeconds: null, error: undefined }
            : q
        )
      );

      try {
        await api.guestDropUpload(cleanPin, it.file, {
          dropToken,
          senderName: senderName.trim() || undefined,
          note: dropNote.trim() || undefined,
          folderPath: it.folderPath || undefined,
          onProgress: (loaded, total) => {
            const now = performance.now();
            const dtSec = Math.max(0.05, (now - lastTick) / 1000);
            const deltaBytes = Math.max(0, loaded - lastLoaded);
            if (deltaBytes > 0 && now - lastTick >= 80) {
              const instBps = deltaBytes / dtSec;
              smoothedBps = smoothedBps > 0 ? smoothedBps * 0.65 + instBps * 0.35 : instBps;
              lastLoaded = loaded;
              lastTick = now;
            } else if (smoothedBps === 0 && loaded > 0) {
              const elapsedSec = Math.max(0.05, (now - startedAt) / 1000);
              smoothedBps = loaded / elapsedSec;
            }
            const effTotal = total || it.file.size || 1;
            const remaining = Math.max(0, effTotal - loaded);
            const etaSeconds = smoothedBps > 0 && remaining > 0 ? remaining / smoothedBps : null;

            setQueue((prev) =>
              prev.map((q) =>
                q.id === it.id
                  ? { ...q, loaded, total: effTotal, speedBps: smoothedBps, etaSeconds }
                  : q
              )
            );
          },
          signal: ctrl.signal,
        });
        setQueue((prev) =>
          prev.map((q) =>
            q.id === it.id
              ? { ...q, status: "done", loaded: q.total, speedBps: 0, etaSeconds: null, error: undefined }
              : q
          )
        );
        setPinInfo((prev) =>
          prev ? { ...prev, remaining_files: Math.max(0, prev.remaining_files - 1) } : prev
        );
        return true;
      } catch (err) {
        const isAbort = err instanceof DOMException && err.name === "AbortError";
        setQueue((prev) =>
          prev.map((q) =>
            q.id === it.id
              ? {
                  ...q,
                  status: isAbort ? "cancelled" : "error",
                  speedBps: 0,
                  etaSeconds: null,
                  error: isAbort
                    ? undefined
                    : err instanceof APIError && err.status === 429
                    ? "Rate limited — tap Retry to send again"
                    : err instanceof Error
                    ? err.message
                    : "Upload failed",
                }
              : q
          )
        );
        return false;
      } finally {
        abortMapRef.current.delete(it.id);
      }
    },
    [senderName, dropNote]
  );

  const enqueueGuestFiles = React.useCallback(
    async (entries: { file: File; relativeFolder: string }[]) => {
      const cleanPin = guestPin.trim();
      if (!pinInfo || cleanPin.length !== 6) {
        toast.error("Verify a valid 6-digit PIN first");
        return;
      }
      if (entries.length === 0) return;

      const items: GuestQueueItem[] = entries.map((e) => ({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        file: e.file,
        folderPath: e.relativeFolder,
        loaded: 0,
        total: e.file.size || 1,
        speedBps: 0,
        etaSeconds: null,
        status: "queued",
      }));
      setQueue((prev) => [...items, ...prev]);

      let succeeded = 0;
      for (const it of items) {
        const ok = await uploadSingleGuestItem(it, cleanPin, pinInfo.drop_token);
        if (ok) succeeded++;
      }
      if (succeeded > 0) {
        toast.success(`Delivered ${succeeded} file${succeeded === 1 ? "" : "s"} — PIN stays active for more drops`);
      }
    },
    [guestPin, pinInfo, uploadSingleGuestItem]
  );

  const handleRetryGuestItem = async (item: GuestQueueItem) => {
    const cleanPin = guestPin.trim();
    if (!pinInfo || cleanPin.length !== 6) {
      toast.error("Verify a valid 6-digit PIN first");
      return;
    }
    const ok = await uploadSingleGuestItem(item, cleanPin, pinInfo.drop_token);
    if (ok) toast.success(`Delivered ${item.file.name}`);
  };

  const handleRetryFailedGuestItems = async () => {
    const cleanPin = guestPin.trim();
    if (!pinInfo || cleanPin.length !== 6) {
      toast.error("Verify a valid 6-digit PIN first");
      return;
    }
    const failed = queue.filter((q) => q.status === "error" || q.status === "cancelled");
    if (failed.length === 0) return;
    let succeeded = 0;
    for (const item of failed) {
      const ok = await uploadSingleGuestItem(item, cleanPin, pinInfo.drop_token);
      if (ok) succeeded++;
    }
    if (succeeded > 0) {
      toast.success(`Retried and delivered ${succeeded} file${succeeded === 1 ? "" : "s"}`);
    }
  };

  const handleCancelGuestItem = (id: string) => {
    abortMapRef.current.get(id)?.abort();
    abortMapRef.current.delete(id);
  };

  const guestTextBytes = React.useMemo(() => new TextEncoder().encode(guestText).length, [guestText]);

  const handleGuestTextSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanPin = guestPin.trim();
    const trimmed = guestText.trim();
    if (!pinInfo || cleanPin.length !== 6 || !trimmed) {
      toast.error("Verify the 6-digit PIN and enter text or a link to drop");
      return;
    }
    if (guestTextBytes > MAX_DROP_TEXT_BYTES) {
      toast.error("That note is too long (max 250 KB).");
      return;
    }
    setSendingText(true);
    try {
      await api.guestDropText(cleanPin, {
        text: trimmed,
        sender_name: senderName.trim() || undefined,
        dropToken: pinInfo.drop_token,
      });
      setDeliveredTexts((prev) => [
        {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          preview: trimmed.length > 140 ? `${trimmed.slice(0, 140)}…` : trimmed,
          sender: senderName.trim() || undefined,
          bytes: guestTextBytes,
          sentAt: new Date().toISOString(),
        },
        ...prev,
      ]);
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
      if (sess.qr_svg) {
        sessionQrCacheRef.current.set(sess.id, sess.qr_svg);
      }
      setCreatedSession(sess);
      setShowCreateWhenActive(false);
      setPinRevealed(!privacyMode);
      toast.success("6-digit Quick-Drop inbox opened");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create Quick-Drop session");
    } finally {
      setHostBusy(false);
    }
  };

  const handleReopenSession = (s: DropSession) => {
    const pin = s.pin || extractPinFromDropURL(s.drop_url);
    if (!pin) {
      toast.error("PIN unavailable for this session — copy the inbox link instead");
      return;
    }
    const cachedQr = s.qr_svg || sessionQrCacheRef.current.get(s.id);
    setCreatedSession({
      ...s,
      pin,
      qr_svg: cachedQr,
    });
    setShowCreateWhenActive(false);
    setPinRevealed(!privacyMode);
  };

  const handleCloseSession = async (id: string) => {
    try {
      await api.closeDropSession(id);
      sessionQrCacheRef.current.delete(id);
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
        const rawMime = (resp.headers.get("Content-Type") || blob.type || "")
          .toLowerCase()
          .split(";")[0]
          .trim();
        let safeBlob: Blob | null = null;
        if (
          rawMime === "image/png" ||
          rawMime === "image/jpeg" ||
          rawMime === "image/gif" ||
          rawMime === "image/webp" ||
          rawMime === "image/avif"
        ) {
          safeBlob = new Blob([blob], { type: rawMime });
        } else if (rawMime === "application/pdf") {
          const header = await blob.slice(0, 5).text();
          if (header.startsWith("%PDF-")) {
            safeBlob = new Blob([blob], { type: "application/pdf" });
          }
        } else if (rawMime === "text/plain") {
          safeBlob = new Blob([blob], { type: "text/plain;charset=utf-8" });
        }

        if (safeBlob) {
          const url = URL.createObjectURL(safeBlob);
          window.open(url, "_blank", "noopener,noreferrer");
          window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
        } else {
          // Never open untrusted HTML/SVG/XML/active blobs on same origin.
          downloadBlobSafely(blob, f.filename);
          toast.info(`Downloaded ${f.filename} — browser preview disabled for this file type`);
        }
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
  const createdCountdown = formatCountdown(createdSession?.expires_at, nowMs);

  const failedQueueCount = queue.filter((q) => q.status === "error" || q.status === "cancelled").length;
  const finishedQueueCount = queue.filter((q) => q.status === "done" || q.status === "error" || q.status === "cancelled").length;
  const pinVerified = Boolean(pinInfo);
  const canDropFiles = pinVerified && (pinInfo?.remaining_files ?? 0) > 0;

  const renderGuestSenderPanel = () => (
    <section className="mx-auto w-full max-w-xl space-y-4">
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
        <div className="space-y-1 rounded-xl border border-border/80 bg-secondary/40 px-3.5 py-2.5">
          <Badge variant="warning" className="gap-1">
            <Globe className="h-3 w-3" />
            Public web link
          </Badge>
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            {FUNNEL_BANDWIDTH_NOTE}
          </p>
        </div>
      )}

      {/* PIN Input or Verified Sticky PIN Banner */}
      {pinInfo ? (
        <div className="gs-bar-enter space-y-2.5 rounded-xl border border-signal/30 bg-signal/10 px-4 py-3">
          <div className="flex flex-wrap items-start justify-between gap-2.5">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
                <span className="min-w-0 break-words text-sm font-semibold text-foreground [overflow-wrap:anywhere]">
                  Drop to {pinInfo.host_name || "Go-Share"}
                </span>
                <Badge variant="outline" className="shrink-0 font-mono text-[11px] tabular-nums">
                  PIN {formatPinDisplay(guestPin)}
                </Badge>
              </div>
              <p className="min-w-0 break-words text-xs text-muted-foreground tabular-nums [overflow-wrap:anywhere]">
                <span>{pinInfo.remaining_files} slots left</span>
                {pinInfo.max_file_bytes > 0 && <span> · max {formatBytes(pinInfo.max_file_bytes)}/file</span>}
                {pinInfo.description && (
                  <span title={pinInfo.description}> · {pinInfo.description}</span>
                )}
              </p>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-9 shrink-0 px-3 text-xs sm:h-8"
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

          {/* Optional Sender Metadata tucked below verified banner */}
          <div className="border-t border-signal/20 pt-2">
            <button
              type="button"
              onClick={() => setShowSenderMeta((v) => !v)}
              className="inline-flex min-h-[36px] items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <ChevronDown
                className={cn(
                  "h-3.5 w-3.5 transition-transform duration-150",
                  showSenderMeta && "rotate-180"
                )}
              />
              <span>
                {senderName.trim() || dropNote.trim()
                  ? `Sender note attached${senderName.trim() ? ` (${senderName.trim()})` : ""}`
                  : "Add your name or note (optional)"}
              </span>
            </button>

            {showSenderMeta && (
              <div className="gs-bar-enter mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  maxLength={80}
                  placeholder="Your name (optional)"
                  className="h-10 text-base sm:h-9 sm:text-xs"
                  value={senderName}
                  onChange={(e) => setSenderName(e.target.value)}
                />
                <Input
                  maxLength={500}
                  placeholder="Short note (optional)"
                  className="h-10 text-base sm:h-9 sm:text-xs"
                  value={dropNote}
                  onChange={(e) => setDropNote(e.target.value)}
                />
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <h2 className="font-display text-sm font-semibold tracking-tight">Enter 6-Digit Inbox PIN</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Ask the receiver for the 6-digit code on their screen, or tap Scan QR to open your camera.
              </p>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="h-9 shrink-0 px-3 text-xs sm:h-8"
              onClick={() => setScannerOpen(true)}
            >
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>

          <div className="relative">
            <Input
              inputMode="numeric"
              pattern="[0-9 ·]*"
              autoComplete="one-time-code"
              enterKeyHint="done"
              placeholder="123 · 456"
              aria-label="6-digit inbox PIN"
              className="h-14 pl-[0.18em] pr-11 text-center font-pixel text-2xl font-semibold tracking-[0.18em] tabular-nums"
              value={formatPinDisplay(guestPin)}
              onChange={(e) => handlePinRawInput(e.target.value)}
              onPaste={(e) => {
                e.preventDefault();
                handlePinRawInput(e.clipboardData.getData("text"));
              }}
            />
            {verifyingPin ? (
              <Loader2 className="absolute right-3.5 top-4 h-5 w-5 animate-spin text-muted-foreground motion-reduce:animate-none" />
            ) : guestPin.length > 0 ? (
              <button
                type="button"
                onClick={() => {
                  setGuestPin("");
                  setPinInfo(null);
                  setPinError("");
                }}
                aria-label="Clear PIN"
                className="absolute right-2 top-2.5 inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground transition-colors hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            ) : null}
          </div>

          {pinError && (
            <p role="alert" className="flex items-start gap-1.5 text-xs text-destructive">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{pinError}</span>
            </p>
          )}
        </div>
      )}

      {/* Files vs Text/Link Drop Tabs */}
      <Tabs value={guestDropTab} onValueChange={(v) => setGuestDropTab(v as "files" | "text")}>
        <TabsList className="grid h-11 w-full grid-cols-2 p-1 sm:h-10">
          <TabsTrigger value="files" className="h-9 gap-1.5 text-xs sm:h-8">
            <UploadCloud className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">Files &amp; Photos</span>
          </TabsTrigger>
          <TabsTrigger value="text" className="h-9 gap-1.5 text-xs sm:h-8">
            <MessageSquareText className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">Text / Link</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="files" className="mt-3 space-y-4">
          <div
            role={canDropFiles ? "button" : undefined}
            tabIndex={canDropFiles ? 0 : -1}
            aria-disabled={!canDropFiles}
            onClick={() => {
              if (canDropFiles) fileInputRef.current?.click();
            }}
            onKeyDown={(e) => {
              if (canDropFiles && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            onDragOver={(e) => {
              if (!canDropFiles) return;
              e.preventDefault();
              setDropActive(true);
            }}
            onDragLeave={() => setDropActive(false)}
            onDrop={async (e) => {
              e.preventDefault();
              setDropActive(false);
              if (!canDropFiles) {
                toast.error("Verify a valid 6-digit PIN first");
                return;
              }
              if (e.dataTransfer) {
                const entries = await extractDroppedFiles(e.dataTransfer);
                void enqueueGuestFiles(entries);
              }
            }}
            className={cn(
              "group flex flex-col items-center justify-center rounded-xl border border-dashed bg-card px-5 py-8 text-center transition-[border-color,background-color,opacity,transform] duration-150 ease-out-quint",
              canDropFiles
                ? dropActive
                  ? "scale-[1.005] cursor-pointer border-signal bg-signal/10"
                  : "cursor-pointer border-border hover:border-foreground/40 active:scale-[0.99]"
                : "cursor-not-allowed border-border/60 opacity-60"
            )}
          >
            <UploadCloud className="gs-nudge-up h-7 w-7 text-foreground" />
            <p className="mt-2.5 text-sm font-medium text-foreground">
              {!pinVerified
                ? "Verify the 6-digit PIN above to drop files"
                : !canDropFiles
                ? "Inbox file limit reached"
                : "Tap or drop files and folders here"}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              {pinVerified
                ? "Connected! Drop photos, files, or folders below — you can send as many batches as you like."
                : "No account needed — files go straight to the receiver's inbox."}
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <Button
                type="button"
                size="sm"
                className="h-10 px-3.5 text-xs sm:h-9"
                disabled={!canDropFiles}
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                <UploadCloud className="h-3.5 w-3.5" /> Select Photos / Files
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-10 px-3.5 text-xs sm:h-9"
                disabled={!canDropFiles}
                onClick={(e) => {
                  e.stopPropagation();
                  folderInputRef.current?.click();
                }}
              >
                <FolderUp className="h-3.5 w-3.5" /> Select Folder
              </Button>
            </div>
          </div>

          {/* Per-file Progress Queue */}
          {queue.length > 0 && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums">
                <span>
                  Transfer Queue ({queue.filter((q) => q.status === "done").length}/{queue.length} delivered)
                </span>
                <div className="flex items-center gap-2">
                  {failedQueueCount > 0 && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-8 gap-1 px-2.5 text-[11px]"
                      disabled={!pinVerified}
                      onClick={() => void handleRetryFailedGuestItems()}
                    >
                      <RotateCcw className="h-3 w-3" /> Retry failed ({failedQueueCount})
                    </Button>
                  )}
                  {finishedQueueCount > 0 && (
                    <button
                      type="button"
                      onClick={() =>
                        setQueue((prev) => prev.filter((q) => q.status === "uploading" || q.status === "queued"))
                      }
                      className="min-h-[32px] px-1 text-[11px] transition-colors hover:text-foreground"
                    >
                      Clear finished
                    </button>
                  )}
                </div>
              </div>
              <div className="max-h-72 divide-y divide-border/60 overflow-y-auto overscroll-contain rounded-xl border border-border/80 bg-card">
                {queue.map((item) => {
                  const pct = item.total > 0 ? Math.min(100, Math.round((item.loaded / item.total) * 100)) : 100;
                  const folderDisplay = item.folderPath ? formatFolderDisplay(item.folderPath) : null;
                  const etaText = item.etaSeconds ? formatEta(item.etaSeconds) : "";
                  return (
                    <div key={item.id} className="gs-bar-enter space-y-1.5 px-3.5 py-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <span
                            className="block min-w-0 truncate font-medium text-foreground"
                            title={item.file.name}
                          >
                            {truncateFilenameMiddle(item.file.name, 38)}
                          </span>
                          {folderDisplay?.label && (
                            <span
                              className="mt-0.5 inline-flex max-w-full items-center gap-1 text-[11px] text-muted-foreground"
                              title={folderDisplay.label}
                            >
                              <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
                              <span className="truncate">{folderDisplay.label}</span>
                            </span>
                          )}
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {item.status === "done" && <CheckCircle2 className="h-4 w-4 text-signal-ink" />}
                          {(item.status === "error" || item.status === "cancelled") && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
                              disabled={!pinVerified}
                              onClick={() => void handleRetryGuestItem(item)}
                              aria-label={`Retry ${item.file.name}`}
                              title="Retry upload"
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                            </Button>
                          )}
                          {item.status === "uploading" && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              onClick={() => handleCancelGuestItem(item.id)}
                              className="-mr-1 h-9 w-9 text-muted-foreground hover:text-destructive sm:h-7 sm:w-7"
                              aria-label={`Cancel ${item.file.name}`}
                              title="Cancel upload"
                            >
                              <X className="h-4 w-4" />
                            </Button>
                          )}
                        </div>
                      </div>
                      {item.status === "uploading" && (
                        <div className="space-y-1.5">
                          {item.speedBps > 0 && (
                            <div className="flex items-baseline justify-between gap-2">
                              <span
                                className="font-pixel text-lg font-semibold leading-none tracking-tight text-foreground tabular-nums sm:text-xl"
                                aria-live="off"
                              >
                                {formatSpeedDecimal(item.speedBps)}
                              </span>
                              {etaText && (
                                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                                  {etaText}
                                </span>
                              )}
                            </div>
                          )}
                          <Progress value={pct} className="h-1 [&>div]:bg-signal" />
                          <p className="font-mono text-[10px] text-muted-foreground tabular-nums">
                            {pct}% · {formatBytes(item.loaded)} / {formatBytes(item.file.size)}
                            {item.speedBps <= 0 && " · Starting…"}
                          </p>
                        </div>
                      )}
                      {item.status === "done" && (
                        <p className="font-mono text-[10px] text-signal-ink tabular-nums">
                          Delivered · {formatBytes(item.file.size)}
                        </p>
                      )}
                      {item.status === "error" && (
                        <p className="text-[11px] text-destructive">{item.error || "Upload failed"}</p>
                      )}
                      {item.status === "cancelled" && (
                        <p className="text-[11px] text-muted-foreground">Cancelled — tap retry to resend</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </TabsContent>

        <TabsContent value="text" className="mt-3 space-y-3">
          <form onSubmit={(e) => void handleGuestTextSubmit(e)} className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
            <Textarea
              rows={4}
              disabled={!pinVerified}
              placeholder={
                pinVerified
                  ? "Paste a URL, Wi-Fi note, or message to drop straight into the recipient's inbox…"
                  : "Verify the 6-digit PIN above to send text or links…"
              }
              className="text-base sm:text-sm"
              value={guestText}
              onChange={(e) => setGuestText(e.target.value)}
            />
            <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground tabular-nums">
              <span className={cn(guestTextBytes > MAX_DROP_TEXT_BYTES && "font-medium text-destructive")}>
                {formatBytes(guestTextBytes)} / 256 KiB
              </span>
              {!pinVerified && <span>PIN verification required</span>}
            </div>
            <Button
              type="submit"
              className="h-10 w-full sm:h-9"
              disabled={sendingText || !pinVerified || !guestText.trim() || guestTextBytes > MAX_DROP_TEXT_BYTES}
            >
              {sendingText ? (
                <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
              ) : (
                <Send className="h-4 w-4" />
              )}
              {sendingText ? "Sending…" : "Drop Text / Link"}
            </Button>
          </form>

          {deliveredTexts.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Delivered Notes ({deliveredTexts.length})
              </p>
              <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                {deliveredTexts.map((note) => (
                  <div key={note.id} className="gs-bar-enter space-y-1 px-3.5 py-2.5 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <p className="min-w-0 flex-1 break-words text-foreground [overflow-wrap:anywhere]">
                        {note.preview}
                      </p>
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-signal-ink" />
                    </div>
                    <p className="font-mono text-[10px] text-muted-foreground tabular-nums">
                      Delivered · {formatBytes(note.bytes)}
                      {note.sender ? ` · as ${note.sender}` : ""}
                      {` · ${formatDateTime(note.sentAt)}`}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </TabsContent>
      </Tabs>
    </section>
  );

  const renderHostCreateForm = () => (
    <div className="space-y-3.5 rounded-xl border border-border/80 bg-card p-4 sm:p-5">
      <div className="space-y-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold tracking-tight">Open a Receiving PIN Inbox</h2>
          {setupStatus?.wan_mode === "guest-funnel" && (
            <Badge variant="warning" className="gap-1">
              <Globe className="h-3 w-3" />
              Public web link
            </Badge>
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          Need a file from someone nearby? Tap below for a temporary 6-digit PIN and QR code — they won&apos;t need an account.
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
                  "h-9 rounded-md border px-3 font-mono text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8 sm:px-2.5",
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
              "h-9 rounded-md border px-3 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8 sm:px-2.5",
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
            className="mt-2 h-10 font-mono text-base sm:h-9 sm:text-xs"
          />
        )}
      </div>

      {/* Collapsed Options disclosure so CTA sits comfortably above the fold */}
      <div className="space-y-2.5">
        <button
          type="button"
          onClick={() => setShowHostOptions((v) => !v)}
          className="inline-flex min-h-[36px] items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          <span className="truncate">
            Options ({maxFiles || "50"} files ·{" "}
            {inboxLabel.trim()
              ? `Instant Drop · ${inboxLabel.trim()}`
              : "Instant Drop"}
            )
          </span>
          <ChevronDown
            className={cn("h-3.5 w-3.5 transition-transform duration-150", showHostOptions && "rotate-180")}
          />
        </button>

        {showHostOptions && (
          <div className="gs-bar-enter grid grid-cols-1 gap-3 sm:grid-cols-2">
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
                className="h-10 text-base sm:h-9 sm:text-xs"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Folder Label <span className="font-normal normal-case">(optional)</span>
              </label>
              <Input
                maxLength={80}
                placeholder="e.g. Client Shoot, Team Handover"
                value={inboxLabel}
                onChange={(e) => setInboxLabel(e.target.value)}
                className="h-10 text-base sm:h-9 sm:text-xs"
              />
            </div>
          </div>
        )}
      </div>

      <Button className="h-10 w-full sm:h-9" disabled={hostBusy} onClick={() => void handleCreateSession()}>
        {hostBusy ? (
          <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
        ) : (
          <KeyRound className="h-4 w-4" />
        )}
        {hostBusy ? "Opening Inbox…" : "Open Receiving Inbox"}
      </Button>
    </div>
  );

  const renderHostInboxPanel = () => (
    <section className="mx-auto w-full max-w-2xl space-y-5">
      {!user ? (
        <div className="rounded-xl border border-border/80 bg-card p-6 text-center">
          <p className="text-sm text-muted-foreground">Sign in to open a receiving Quick-Drop PIN inbox on this node.</p>
          <Button size="sm" className="mt-3 h-10 sm:h-9" asChild>
            <Link href="/">Sign In</Link>
          </Button>
        </div>
      ) : (
        <>
          {/* Promoted Active PIN + QR Stage ABOVE the creation form once open */}
          {createdSession?.pin && (
            <div className="gs-bar-enter flex flex-col items-center gap-4 rounded-xl border border-signal/30 bg-card p-5 text-center">
              <div className="flex w-full min-w-0 items-center justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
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
                  {createdCountdown && (
                    <Badge
                      variant="secondary"
                      className="font-mono text-[10px] tabular-nums"
                      title={`Expires ${formatDateTime(createdSession.expires_at)}`}
                    >
                      {createdCountdown}
                    </Badge>
                  )}
                </div>

                {!privacyMode && (
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-9 w-9 shrink-0 sm:h-8 sm:w-8"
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

              {createdSession.folder_path && (() => {
                const fd = formatFolderDisplay(createdSession.folder_path);
                if (!fd.label) return null;
                return (
                  <p
                    className={cn(
                      "flex w-full min-w-0 max-w-full items-center gap-1.5 text-left text-[11px] text-muted-foreground",
                      privacyMode && "select-none blur-[4px]"
                    )}
                    title={privacyMode ? undefined : fd.label}
                  >
                    <FolderKindIcon kind={fd.kind} className="opacity-75" />
                    <span className="truncate">{fd.label}</span>
                  </p>
                );
              })()}

              {createdScope.kind === "public" && (
                <p className="w-full text-left text-[11px] leading-relaxed text-muted-foreground">
                  {FUNNEL_BANDWIDTH_NOTE}
                </p>
              )}

              {createdQRSrc && (
                <div className="relative rounded-xl border border-border bg-white p-3.5">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={createdQRSrc}
                    alt="Quick-Drop PIN QR code"
                    className={cn(
                      "h-40 w-40 transition-[filter] duration-150",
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

              <div className="w-full space-y-2.5">
                <p className="pl-[0.14em] text-center font-pixel text-3xl font-semibold tracking-[0.14em] text-foreground tabular-nums">
                  {pinRevealed && !privacyMode ? formatPinDisplay(createdSession.pin) : "••• · •••"}
                </p>

                <div className="flex flex-wrap items-center justify-center gap-2 pt-0.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    className={cn(
                      "h-10 gap-1.5 px-3.5 text-xs transition-[border-color,color,transform] duration-150 sm:h-9",
                      copiedKey === "pin" && "border border-signal/40 text-signal-ink"
                    )}
                    onClick={() =>
                      void copyValue("pin", createdSession.pin!, `Copied PIN ${formatPinDisplay(createdSession.pin!)}`)
                    }
                  >
                    {copiedKey === "pin" ? (
                      <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedKey === "pin" ? "PIN Copied" : "Copy PIN"}
                  </Button>
                  {createdDropURL && (
                    <Button
                      size="sm"
                      variant="outline"
                      className={cn(
                        "h-10 gap-1.5 px-3.5 text-xs transition-[border-color,color,transform] duration-150 sm:h-9",
                        copiedKey === "link" && "border-signal/40 text-signal-ink"
                      )}
                      onClick={() => void copyValue("link", createdDropURL, "Copied Quick-Drop link")}
                    >
                      {copiedKey === "link" ? (
                        <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                      ) : (
                        <Link2 className="h-3.5 w-3.5" />
                      )}
                      {copiedKey === "link" ? "Link Copied" : "Copy Link"}
                    </Button>
                  )}
                </div>

                <p className="text-xs text-muted-foreground">
                  Ask the other person to scan this code with their camera — files will appear right below.
                </p>

                <p className="text-[11px] text-muted-foreground tabular-nums">
                  Up to {createdSession.max_files} files · Expires {formatDateTime(createdSession.expires_at)}
                </p>
              </div>
            </div>
          )}

          {/* Create Form: primary when no active session, collapsed behind toggle when active */}
          {!createdSession?.pin ? (
            renderHostCreateForm()
          ) : (
            <div className="space-y-3">
              <div className="flex justify-end">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-9 gap-1.5 text-xs sm:h-8"
                  onClick={() => setShowCreateWhenActive((v) => !v)}
                >
                  <Plus className="h-3.5 w-3.5" />
                  {showCreateWhenActive ? "Hide New Inbox Form" : "New Inbox"}
                </Button>
              </div>
              {showCreateWhenActive && <div className="gs-bar-enter">{renderHostCreateForm()}</div>}
            </div>
          )}

          {/* Waiting state when active inbox has no files yet */}
          {createdSession?.pin && liveReceived.length === 0 && !uploadingHint && (
            <div className="flex items-center justify-center gap-2 rounded-xl border border-dashed border-border/80 bg-card/40 px-4 py-5 text-center text-xs text-muted-foreground">
              <Inbox className="h-4 w-4 shrink-0" />
              <span>Waiting for files… anything dropped using this PIN shows up here live.</span>
            </div>
          )}

          {/* Live Incoming Files Feed */}
          {(liveReceived.length > 0 || uploadingHint) && (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Received Files ({liveReceived.length})
                </h3>
                {uploadingHint && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-signal-ink">
                    <Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" /> {uploadingHint}
                  </span>
                )}
              </div>
              <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                {liveReceived.map((f) => {
                  const vaultHref = f.folder_path
                    ? `/?folder=${encodeURIComponent(f.folder_path)}`
                    : "/";
                  return (
                    <div key={f.id} className="gs-bar-enter flex items-start justify-between gap-2 px-3.5 py-2.5 text-xs transition-colors duration-150 hover:bg-secondary/25">
                      <div className="flex min-w-0 flex-1 items-start gap-2.5">
                        <FileIcon className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <p
                            className={cn(
                              "min-w-0 truncate font-medium text-foreground",
                              privacyMode && "select-none blur-[4px]"
                            )}
                            title={privacyMode ? undefined : f.filename}
                          >
                            {truncateFilenameMiddle(f.filename, 40)}
                          </p>
                          <p className="truncate font-mono text-[11px] text-muted-foreground tabular-nums">
                            {formatBytes(f.size_bytes)}
                            {f.sender_name && (
                              <>
                                {" · from "}
                                <span
                                  className={cn(privacyMode && "select-none blur-[4px]")}
                                  title={privacyMode ? undefined : f.sender_name}
                                >
                                  {f.sender_name}
                                </span>
                              </>
                            )}
                            {f.created_at ? ` · ${formatDateTime(f.created_at)}` : ""}
                          </p>
                          {f.note && (
                            <p
                              className={cn(
                                "break-words text-[11px] text-muted-foreground [overflow-wrap:anywhere]",
                                privacyMode && "select-none blur-[4px]"
                              )}
                              title={privacyMode ? undefined : f.note}
                            >
                              Note: {f.note}
                            </p>
                          )}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
                          title="Open in Vault"
                          aria-label={`Open ${f.filename} in Vault`}
                          asChild
                        >
                          <Link href={vaultHref}>
                            <ExternalLink className="h-3.5 w-3.5" />
                          </Link>
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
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
                          className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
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
                  );
                })}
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
                  const sessionPin = s.pin || extractPinFromDropURL(s.drop_url);
                  const rowLabel = s.description || s.id.slice(0, 8);
                  return (
                    <div key={s.id} className="flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5 text-xs transition-colors duration-150 hover:bg-secondary/25">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5 font-mono tabular-nums">
                          <span
                            className="min-w-0 max-w-full truncate font-medium text-foreground"
                            title={s.description || s.id}
                          >
                            {rowLabel}
                          </span>
                          <Badge variant={sScope.kind === "public" ? "warning" : "outline"} className="shrink-0 text-[10px]">
                            {sScope.kind === "lan" ? "Wi-Fi" : sScope.kind === "overlay" ? "VPN" : "Public link"}
                          </Badge>
                          <span className="shrink-0 text-muted-foreground">
                            {s.uploaded}/{s.max_files} files
                          </span>
                        </div>
                        {(() => {
                          const fd = s.folder_path ? formatFolderDisplay(s.folder_path) : null;
                          return (
                            <div className="flex min-w-0 max-w-full flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-muted-foreground tabular-nums">
                              {fd?.label && (
                                <>
                                  <span
                                    className={cn(
                                      "inline-flex max-w-[200px] items-center gap-1",
                                      privacyMode && "select-none blur-[4px]"
                                    )}
                                    title={privacyMode ? undefined : fd.label}
                                  >
                                    <FolderKindIcon kind={fd.kind} className="opacity-75" />
                                    <span className="truncate">{fd.label}</span>
                                  </span>
                                  <span aria-hidden="true">·</span>
                                </>
                              )}
                              <span className="truncate">Expires {formatDateTime(s.expires_at)}</span>
                            </div>
                          );
                        })()}
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {sessionPin && (
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-9 gap-1 px-2.5 text-xs sm:h-8"
                            onClick={() => handleReopenSession(s)}
                          >
                            <QrCode className="h-3.5 w-3.5" />
                            Show PIN
                          </Button>
                        )}
                        {s.drop_url && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-9 gap-1 px-2.5 text-xs text-muted-foreground hover:text-foreground sm:h-8"
                            onClick={() => void copyValue(`sess-${s.id}`, s.drop_url!, "Copied inbox link")}
                          >
                            {copiedKey === `sess-${s.id}` ? (
                              <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                            ) : (
                              <Link2 className="h-3.5 w-3.5" />
                            )}
                            {copiedKey === `sess-${s.id}` ? "Copied" : "Copy Link"}
                          </Button>
                        )}
                        <HoldActionButton
                          onConfirm={() => void handleCloseSession(s.id)}
                          ariaLabel={`Hold to close inbox ${rowLabel}`}
                          shortTapHint="Hold for 1s to close inbox"
                          holdingLabel={
                            <>
                              <Trash2 className="h-3 w-3" /> Closing…
                            </>
                          }
                        >
                          <Trash2 className="h-3 w-3" /> Hold to Close
                        </HoldActionButton>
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
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-border/60 pb-4">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">
            {singleFocusGuest
              ? pinInfo?.host_name
                ? `Drop to ${pinInfo.host_name}`
                : "Instant Drop"
              : "Drop"}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {singleFocusGuest
              ? "Send photos, folders, or links straight to this inbox — no account needed."
              : "Get a 6-digit code to receive files from anyone — or send directly to nearby devices."}
          </p>
        </div>

        {/* Secondary Live Broadcast Room pill under Drop */}
        {!singleFocusGuest && (
          <Button variant="outline" size="sm" className="h-9 shrink-0 gap-1.5 sm:h-8" asChild>
            <Link href="/room">
              <Radio className="h-3.5 w-3.5 text-muted-foreground" /> Live Room
            </Link>
          </Button>
        )}
      </div>

      {singleFocusGuest ? (
        renderGuestSenderPanel()
      ) : (
        <div className="space-y-5">
          {/* Clean Segmented Switch: Receive (My Inbox) vs Send to PIN */}
          <div className="mx-auto flex w-full max-w-sm rounded-xl border border-border/80 bg-secondary/40 p-1">
            <button
              type="button"
              onClick={() => setActiveTab("receive")}
              className={cn(
                "min-h-[38px] flex-1 rounded-lg border py-2 text-center text-xs font-semibold transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                activeTab === "receive"
                  ? "border-border/80 bg-background text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              Receive (My Inbox)
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("send")}
              className={cn(
                "min-h-[38px] flex-1 rounded-lg border py-2 text-center text-xs font-semibold transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                activeTab === "send"
                  ? "border-border/80 bg-background text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              Send to PIN
            </button>
          </div>

          {activeTab === "receive" ? renderHostInboxPanel() : renderGuestSenderPanel()}

          {/* Nearby Devices Strip below primary Quick-Drop workspace so primary CTA stays above the fold */}
          {user && <NearbyDevicesStrip collapsible />}

          {/* Admin LocalSend v2 Interop Status Pill / Quick Enable Card */}
          {user && isAdmin && localSendStatus && (
            localSendStatus.enabled ? (
              <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-border/80 bg-card px-3.5 py-2.5 text-xs">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <Radio
                    className={cn(
                      "h-3.5 w-3.5 shrink-0",
                      localSendStatus.running ? "text-signal-ink" : "text-muted-foreground"
                    )}
                  />
                  <span className="min-w-0 leading-snug text-foreground">
                    Visible to LocalSend apps on Wi-Fi as{" "}
                    <strong className="font-mono font-semibold">{localSendStatus.alias || "Go-Share"}</strong>
                    {localSendStatus.port ? (
                      <span className="text-muted-foreground"> (port {localSendStatus.port})</span>
                    ) : null}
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
                  className="h-9 shrink-0 gap-1.5 px-2.5 text-xs text-muted-foreground hover:text-foreground sm:h-8"
                  onClick={handleOpenLocalSendConfig}
                >
                  <Settings2 className="h-3.5 w-3.5" /> Configure
                </Button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-border/70 bg-card/50 px-3.5 py-2.5 text-xs text-muted-foreground">
                <div className="flex min-w-0 flex-1 items-start gap-2">
                  <Radio className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  <span className="min-w-0 leading-snug">
                    Want to receive from the LocalSend app? Turn it on — no setup profile needed.
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-9 px-3 text-xs sm:h-8"
                    disabled={enablingLocalSend}
                    onClick={() => void handleEnableLocalSendQuick()}
                  >
                    {enablingLocalSend ? "Turning on…" : "Turn On LocalSend"}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-9 px-2.5 text-xs text-muted-foreground hover:text-foreground sm:h-8"
                    onClick={handleOpenLocalSendConfig}
                  >
                    Configure
                  </Button>
                </div>
              </div>
            )
          )}
        </div>
      )}

      {scannerOpen && (
        <QRScannerDialog
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          title="Scan Drop or Room QR"
          description="Point your camera at a Drop PIN QR, Live Room QR, or share link QR."
          onScan={handleScannedDropQR}
        />
      )}
    </div>
  );
}

export default function DropPage() {
  const { user, authLoading } = useAuth();

  // Render clean single-focus standalone guest shell matching /quick when unauthenticated
  if (!user && !authLoading) {
    return (
      <div className="min-h-[100svh] bg-background pb-[calc(2rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1rem+env(safe-area-inset-top,0px))]">
        <header className="mx-auto mb-6 flex w-full max-w-xl items-center justify-between gap-3">
          <Link href="/" className="inline-flex items-center">
            <BrandWordmark size={24} />
          </Link>
          <Button variant="ghost" size="sm" className="h-9 px-3 text-xs text-muted-foreground hover:text-foreground sm:h-8" asChild>
            <Link href="/">Sign In</Link>
          </Button>
        </header>
        <main className="mx-auto w-full max-w-xl">
          <QuickDropWorkspace standaloneGuest />
        </main>
      </div>
    );
  }

  return (
    <AppShell allowGuest>
      <QuickDropWorkspace />
    </AppShell>
  );
}
