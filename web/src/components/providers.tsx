"use client";

import * as React from "react";
import { usePathname, useRouter } from "next/navigation";
import { ThemeProvider, useTheme } from "next-themes";
import { Toaster, toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { TooltipProvider } from "@/components/ui/tooltip";
import { clearThumbnailCache } from "@/components/file-thumbnail";
import { SudoConfirmDialog, SudoPromptState } from "@/components/security-dialogs";
import {
  api,
  APIError,
  clearTokens,
  ConnectedDevice,
  EncryptionMode,
  getAccessToken,
  getOrCreateClientDeviceInfo,
  NodeInfo,
  refreshAccessToken,
  saveTokens,
  SetupStatus,
  SyncPolicy,
  TokenPair,
  User,
} from "@/lib/api";
import { resolveClientDeviceIdentity } from "@/lib/device-identity";
import {
  extractSelfHostIPs,
  filterAndSortOtherDevices,
  getDeviceDisplayMeta,
  isSameHostDesktopDevice,
  isViewerOnSelfHost,
  parseDeviceEventPayload,
} from "@/lib/devices";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { friendlyErrorMessage } from "@/lib/friendly-error";
import { downloadBlobSafely, isSafeHTTPURL, isSafeRelativePath, safeCopyText } from "@/lib/preview";
import { SSEMessage, SSEStatus, useEventStream } from "@/lib/sse";
import { QueuedUploadItem, runResumableUpload } from "@/lib/uploader";
import { formatBytes } from "@/lib/utils";

const MAX_FINISHED_UPLOADS = 20;
const PRIVACY_MODE_KEY = "goshare_privacy_mode";
const VAULT_LOCKED_KEY = "goshare_vault_locked";
const IDLE_LOCK_MIN_KEY = "goshare_idle_lock_min";
const AUTH_HINT_KEY = "goshare_has_session";
const VALID_IDLE_OPTIONS = [0, 5, 15, 30] as const;

function isQuickPathname(pathname: string | null | undefined): boolean {
  if (!pathname) return false;
  return pathname === "/quick" || pathname.startsWith("/quick/") || pathname === "/quick.html";
}

function isPublicSharePathname(pathname: string | null | undefined): boolean {
  if (!pathname) return false;
  return pathname === "/s" || pathname.startsWith("/s/") || pathname === "/s.html";
}

function isDropPathname(pathname: string | null | undefined): boolean {
  if (!pathname) return false;
  return pathname === "/drop" || pathname === "/drop/" || pathname === "/drop.html";
}

function isClipboardPathname(pathname: string | null | undefined): boolean {
  if (!pathname) return false;
  return pathname === "/clipboard" || pathname.startsWith("/clipboard/") || pathname === "/clipboard.html";
}

function isGuestPinDropLocation(): boolean {
  if (typeof window === "undefined") return false;
  const p = window.location.pathname;
  if (!isDropPathname(p)) return false;
  return new URLSearchParams(window.location.search).has("pin");
}

function hasAuthHint(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return Boolean(localStorage.getItem(AUTH_HINT_KEY) || localStorage.getItem("goshare_refresh_token"));
  } catch {
    return false;
  }
}

function setAuthHint(active: boolean): void {
  if (typeof window === "undefined") return;
  try {
    if (active) localStorage.setItem(AUTH_HINT_KEY, "1");
    else localStorage.removeItem(AUTH_HINT_KEY);
  } catch {
    // ignore storage errors
  }
}

export interface SecurityUXContextValue {
  privacyMode: boolean;
  setPrivacyMode: (on: boolean) => void;
  togglePrivacyMode: () => void;
  vaultLocked: boolean;
  lockVault: () => void;
  unlockVaultWithPassword: (password: string) => Promise<void>;
  idleMinutes: number;
  setIdleMinutes: (minutes: number) => void;
  sudoActive: boolean;
  requestSudo: (opts: { title: string; description?: string; forcePrompt?: boolean }) => Promise<string | null>;
  clearSudo: () => void;
}

export interface AuthContextValue {
  user: User | null;
  isAdmin: boolean;
  authLoading: boolean;
  token: string;
  setupStatus: SetupStatus | null;
  guestOnlyOrigin: boolean;
  refreshSetupStatus: () => Promise<SetupStatus | null>;
  mobileClaimError: string;
  clearMobileClaimError: () => void;
  loginWithTokens: (user: User, tokens: TokenPair, sudoToken?: string) => void;
  logout: () => void;
}

export interface DevicesContextValue {
  connectedDevices: ConnectedDevice[];
  otherDevices: ConnectedDevice[];
  selfDeviceId: string;
  refreshConnectedDevices: () => Promise<void>;
  patchConnectedDevice: (device: ConnectedDevice) => void;
  lastDeviceConnected: { device_id?: string; device_name?: string; platform?: string; at: number } | null;
}

export interface MeshContextValue {
  selfNode: NodeInfo | null;
  peers: NodeInfo[];
  refreshPeers: () => Promise<void>;
  peerDisplayName: (nodeId?: string, fallback?: string) => string;
}

export interface SSEContextValue {
  sseStatus: SSEStatus;
  eventTick: Record<string, number>;
  lastEvent: SSEMessage | null;
  availableUpdate?: { version: string; release_url?: string; at: number } | null;
}

export interface UploadActionsValue {
  enqueueUploads: (
    files: { file: File; folderPath: string }[],
    opts: { encryptionMode: EncryptionMode; passphrase: string; description: string; syncPolicy: SyncPolicy }
  ) => void;
  togglePauseUpload: (clientId: string) => void;
  cancelUpload: (clientId: string) => void;
  retryUpload: (clientId: string) => void;
  dismissUpload: (clientId: string) => void;
  clearFinishedUploads: () => void;
}

export interface UploadContextValue extends UploadActionsValue {
  uploads: QueuedUploadItem[];
}

interface BeforeInstallPromptEvent extends Event {
  readonly platforms?: string[];
  readonly userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
  prompt: () => Promise<void>;
}

interface NavigatorWithBadge {
  setAppBadge?: (contents?: number) => Promise<void>;
  clearAppBadge?: () => Promise<void>;
  standalone?: boolean;
}

export interface PWAContextValue {
  isStandalone: boolean;
  canInstallPrompt: boolean;
  isIOS: boolean;
  installGuideOpen: boolean;
  setInstallGuideOpen: (open: boolean) => void;
  promptInstall: () => Promise<void>;
  isOnline: boolean;
  serverUnreachable: boolean;
  retryingConnection: boolean;
  retryConnection: () => Promise<void>;
  updateReady: boolean;
  applyUpdate: () => void;
}

export interface AppContextValue
  extends AuthContextValue,
    MeshContextValue,
    SSEContextValue,
    UploadContextValue {}

const AuthContext = React.createContext<AuthContextValue | null>(null);
const DevicesContext = React.createContext<DevicesContextValue | null>(null);
const MeshContext = React.createContext<MeshContextValue | null>(null);
const SSEContext = React.createContext<SSEContextValue | null>(null);
const UploadActionsContext = React.createContext<UploadActionsValue | null>(null);
const UploadContext = React.createContext<UploadContextValue | null>(null);
const SecurityUXContext = React.createContext<SecurityUXContextValue | null>(null);
const PWAContext = React.createContext<PWAContextValue | null>(null);

export function usePWA(): PWAContextValue {
  const ctx = React.useContext(PWAContext);
  if (!ctx) throw new Error("usePWA must be used inside <Providers>");
  return ctx;
}

export function useDevices(): DevicesContextValue {
  const ctx = React.useContext(DevicesContext);
  if (!ctx) throw new Error("useDevices must be used inside <Providers>");
  return ctx;
}

export function useSecurityUX(): SecurityUXContextValue {
  const ctx = React.useContext(SecurityUXContext);
  if (!ctx) throw new Error("useSecurityUX must be used inside <Providers>");
  return ctx;
}

export function useAuth(): AuthContextValue {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <Providers>");
  return ctx;
}

export function useMesh(): MeshContextValue {
  const ctx = React.useContext(MeshContext);
  if (!ctx) throw new Error("useMesh must be used inside <Providers>");
  return ctx;
}

export function useSSE(): SSEContextValue {
  const ctx = React.useContext(SSEContext);
  if (!ctx) throw new Error("useSSE must be used inside <Providers>");
  return ctx;
}

export function useUploadActions(): UploadActionsValue {
  const ctx = React.useContext(UploadActionsContext);
  if (!ctx) throw new Error("useUploadActions must be used inside <Providers>");
  return ctx;
}

export function useUploads(): UploadContextValue {
  const ctx = React.useContext(UploadContext);
  if (!ctx) throw new Error("useUploads must be used inside <Providers>");
  return ctx;
}

/**
 * Backward-compatible combined hook. Prefer granular useAuth/useMesh/useSSE/useUploads
 * to avoid unnecessary re-renders during high-frequency upload progress updates.
 */
export function useApp(): AppContextValue {
  const auth = useAuth();
  const mesh = useMesh();
  const sse = useSSE();
  const uploads = useUploads();
  return React.useMemo(
    () => ({ ...auth, ...mesh, ...sse, ...uploads }),
    [auth, mesh, sse, uploads]
  );
}

function capFinishedUploads(list: QueuedUploadItem[]): QueuedUploadItem[] {
  let finished = 0;
  return list.filter((u) => {
    if (u.status === "uploading" || u.status === "queued" || u.status === "paused") {
      return true;
    }
    finished++;
    return finished <= MAX_FINISHED_UPLOADS;
  });
}

function LocalSendIncomingToast({
  sessionId,
  senderAlias,
  senderModel,
  senderIp,
  fileCount,
  totalBytes,
  firstFileName,
  privacyMode,
  onDismiss,
}: {
  sessionId: string;
  senderAlias: string;
  senderModel?: string;
  senderIp?: string;
  fileCount: number;
  totalBytes: number;
  firstFileName?: string;
  privacyMode: boolean;
  onDismiss: () => void;
}) {
  const [submitting, setSubmitting] = React.useState<"accept" | "decline" | null>(null);

  const handleDecision = async (accept: boolean) => {
    setSubmitting(accept ? "accept" : "decline");
    try {
      await api.decideLocalSendSession(sessionId, accept);
      onDismiss();
      if (accept) {
        toast.success(`Accepted LocalSend transfer from ${senderAlias}`);
      } else {
        toast.info(`Declined LocalSend transfer from ${senderAlias}`);
      }
    } catch (err) {
      toast.error(friendlyErrorMessage(err, "Couldn't send your response. Please try again."));
      setSubmitting(null);
    }
  };

  const metaParts = [senderModel, senderIp].filter(Boolean);

  return (
    <div className="w-[340px] max-w-[calc(100vw-2rem)] rounded-xl border border-border bg-card p-3.5 text-card-foreground shadow-lg">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="truncate text-xs font-semibold text-foreground">
            LocalSend from {senderAlias}
          </p>
          {metaParts.length > 0 && (
            <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
              {metaParts.join(" · ")}
            </p>
          )}
        </div>
        <Badge variant="outline" className="shrink-0 px-1.5 py-0.5 font-mono text-[10px]">
          LocalSend
        </Badge>
      </div>

      <p className="mt-2 text-xs text-muted-foreground tabular-nums">
        {fileCount} file{fileCount === 1 ? "" : "s"}
        {totalBytes > 0 ? ` · ${formatBytes(totalBytes)}` : ""}
        {!privacyMode && firstFileName ? (
          <span className="text-foreground">
            {" "}
            — {firstFileName}
            {fileCount > 1 ? ` +${fileCount - 1} more` : ""}
          </span>
        ) : null}
      </p>

      <div className="mt-3 flex items-center justify-end gap-2">
        <button
          type="button"
          disabled={submitting !== null}
          onClick={() => void handleDecision(false)}
          className="inline-flex h-7 items-center justify-center rounded-md border border-border bg-background px-2.5 text-xs font-medium text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50"
        >
          {submitting === "decline" ? "Declining…" : "Decline"}
        </button>
        <button
          type="button"
          disabled={submitting !== null}
          onClick={() => void handleDecision(true)}
          className="inline-flex h-7 items-center justify-center rounded-md bg-signal px-3 text-xs font-semibold text-signal-foreground transition-[background-color,transform] duration-150 ease-out-quint hover:bg-signal/90 active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50"
        >
          {submitting === "accept" ? "Accepting…" : "Accept"}
        </button>
      </div>
    </div>
  );
}

function AppStateProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const pathnameRef = React.useRef<string | null>(pathname);
  pathnameRef.current = pathname;
  const routerRef = React.useRef(router);
  routerRef.current = router;
  const lastLocalClipboardWriteAtRef = React.useRef<number>(0);
  const isQuickRoute = isQuickPathname(pathname);
  const isShareRoute = isPublicSharePathname(pathname);
  const isDropRoute = isDropPathname(pathname);
  const authHydratedRef = React.useRef(false);

  const [token, setToken] = React.useState<string>("");
  const [user, setUser] = React.useState<User | null>(null);
  const [authLoading, setAuthLoading] = React.useState(true);
  const [setupStatus, setSetupStatus] = React.useState<SetupStatus | null>(null);
  const [guestOnlyOrigin, setGuestOnlyOrigin] = React.useState(false);
  const [mobileClaimError, setMobileClaimError] = React.useState<string>("");
  const [selfNode, setSelfNode] = React.useState<NodeInfo | null>(null);
  const selfNodeRef = React.useRef<NodeInfo | null>(null);
  selfNodeRef.current = selfNode;
  const [peers, setPeers] = React.useState<NodeInfo[]>([]);
  const [connectedDevices, setConnectedDevices] = React.useState<ConnectedDevice[]>([]);
  const connectedDevicesRef = React.useRef<ConnectedDevice[]>([]);
  connectedDevicesRef.current = connectedDevices;
  const [lastDeviceConnected, setLastDeviceConnected] = React.useState<{
    device_id?: string;
    device_name?: string;
    platform?: string;
    at: number;
  } | null>(null);
  const [eventTick, setEventTick] = React.useState<Record<string, number>>({});
  const [lastEvent, setLastEvent] = React.useState<SSEMessage | null>(null);
  const [availableUpdate, setAvailableUpdate] = React.useState<{
    version: string;
    release_url?: string;
    at: number;
  } | null>(null);
  const [uploads, setUploads] = React.useState<QueuedUploadItem[]>([]);
  const [selfDeviceId, setSelfDeviceId] = React.useState<string>("");

  // PWA install, SW update, offline recovery & hidden-tab badge state
  const [isStandalone, setIsStandalone] = React.useState(false);
  const [canInstallPrompt, setCanInstallPrompt] = React.useState(false);
  const [isIOS, setIsIOS] = React.useState(false);
  const [installGuideOpen, setInstallGuideOpen] = React.useState(false);
  const [isOnline, setIsOnline] = React.useState(true);
  const [serverUnreachable, setServerUnreachable] = React.useState(false);
  const [retryingConnection, setRetryingConnection] = React.useState(false);
  const [updateReady, setUpdateReady] = React.useState(false);

  const deferredInstallPromptRef = React.useRef<BeforeInstallPromptEvent | null>(null);
  const waitingWorkerRef = React.useRef<ServiceWorker | null>(null);
  const reloadingForSWRef = React.useRef(false);
  const hiddenBadgeCountRef = React.useRef(0);

  const bumpHiddenAppBadge = React.useCallback(() => {
    if (typeof document === "undefined" || typeof navigator === "undefined") return;
    if (!document.hidden) return;
    const nav = navigator as NavigatorWithBadge;
    if (typeof nav.setAppBadge !== "function") return;
    hiddenBadgeCountRef.current += 1;
    void nav.setAppBadge(hiddenBadgeCountRef.current).catch(() => {});
  }, []);

  const clearHiddenAppBadge = React.useCallback(() => {
    if (typeof navigator === "undefined") return;
    hiddenBadgeCountRef.current = 0;
    const nav = navigator as NavigatorWithBadge;
    if (typeof nav.clearAppBadge === "function") {
      void nav.clearAppBadge().catch(() => {});
    }
  }, []);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const nav = navigator as NavigatorWithBadge;
    const standaloneMQ =
      typeof window.matchMedia === "function"
        ? window.matchMedia("(display-mode: standalone)")
        : null;
    const updateStandalone = () => {
      const next = Boolean(standaloneMQ?.matches || nav.standalone === true);
      setIsStandalone(next);
      if (next) {
        deferredInstallPromptRef.current = null;
        setCanInstallPrompt(false);
        setInstallGuideOpen(false);
      }
    };
    updateStandalone();

    const ua = navigator.userAgent || "";
    const iosDetected =
      /iPad|iPhone|iPod/i.test(ua) ||
      (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    setIsIOS(iosDetected);

    const onBeforeInstallPrompt = (e: Event) => {
      e.preventDefault();
      deferredInstallPromptRef.current = e as BeforeInstallPromptEvent;
      setCanInstallPrompt(true);
    };
    const onAppInstalled = () => {
      deferredInstallPromptRef.current = null;
      setCanInstallPrompt(false);
      setIsStandalone(true);
      setInstallGuideOpen(false);
    };

    window.addEventListener("beforeinstallprompt", onBeforeInstallPrompt);
    window.addEventListener("appinstalled", onAppInstalled);
    standaloneMQ?.addEventListener("change", updateStandalone);

    return () => {
      window.removeEventListener("beforeinstallprompt", onBeforeInstallPrompt);
      window.removeEventListener("appinstalled", onAppInstalled);
      standaloneMQ?.removeEventListener("change", updateStandalone);
    };
  }, []);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusOrVisible = () => {
      if (!document.hidden) {
        clearHiddenAppBadge();
      }
    };
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);
    return () => {
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
    };
  }, [clearHiddenAppBadge]);

  const promptInstall = React.useCallback(async () => {
    const prompt = deferredInstallPromptRef.current;
    if (prompt) {
      try {
        await prompt.prompt();
        const choice = await prompt.userChoice;
        if (choice.outcome === "accepted") {
          deferredInstallPromptRef.current = null;
          setCanInstallPrompt(false);
        }
      } catch {
        // user dismissed or browser blocked duplicate prompt
      }
      return;
    }
    if (!isStandalone) {
      setInstallGuideOpen(true);
    }
  }, [isStandalone]);

  const applyUpdate = React.useCallback(() => {
    const waiting = waitingWorkerRef.current;
    if (waiting) {
      waiting.postMessage({ type: "SKIP_WAITING" });
    } else if (typeof window !== "undefined") {
      window.location.reload();
    }
  }, []);

  const probeServerHealth = React.useCallback(async (): Promise<boolean> => {
    if (typeof window === "undefined") return true;
    if (!navigator.onLine) {
      setIsOnline(false);
      setServerUnreachable(true);
      return false;
    }
    setIsOnline(true);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch("/api/v1/mesh/self", {
        cache: "no-store",
        credentials: "same-origin",
        signal: controller.signal,
      });
      // HTTP 404 on guest-funnel still means the host is reachable.
      const ok = resp.ok || resp.status === 404 || resp.status < 500;
      setServerUnreachable(!ok);
      return ok;
    } catch {
      setServerUnreachable(true);
      return false;
    } finally {
      window.clearTimeout(timer);
    }
  }, []);

  React.useEffect(() => {
    if (typeof window !== "undefined") {
      setSelfDeviceId(getOrCreateClientDeviceInfo().deviceId);
    }
  }, []);

  // Security UX state: Privacy/Screen-Share Mode, Vault Lock + Idle Timer, Sudo Step-Up
  const [privacyMode, setPrivacyModeState] = React.useState<boolean>(false);
  const [vaultLocked, setVaultLockedState] = React.useState<boolean>(false);
  const [idleMinutes, setIdleMinutesState] = React.useState<number>(15);
  const [sudoExpiresAt, setSudoExpiresAt] = React.useState<number>(0);
  const [sudoPrompt, setSudoPrompt] = React.useState<SudoPromptState>({ open: false, title: "" });

  const privacyModeRef = React.useRef(false);
  privacyModeRef.current = privacyMode;
  const vaultLockedRef = React.useRef(false);
  vaultLockedRef.current = vaultLocked;
  const isAdminRef = React.useRef(false);
  isAdminRef.current = Boolean(user && (!user.role || user.role === "admin"));
  const sudoTokenRef = React.useRef<{ token: string; expiresAt: number } | null>(null);
  const sudoResolverRef = React.useRef<((token: string | null) => void) | null>(null);
  const lastActivityRef = React.useRef<number>(Date.now());

  const pausedRef = React.useRef<Set<string>>(new Set());
  const cancelledRef = React.useRef<Set<string>>(new Set());
  const controllersRef = React.useRef<Map<string, AbortController>>(new Map());
  const uploadsRef = React.useRef<QueuedUploadItem[]>([]);
  uploadsRef.current = uploads;

  // Hydrate Privacy Mode, Vault Lock, and Idle Auto-Lock preference on client mount
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    try {
      if (sessionStorage.getItem(PRIVACY_MODE_KEY) === "1") {
        setPrivacyModeState(true);
      }
      if (sessionStorage.getItem(VAULT_LOCKED_KEY) === "1") {
        setVaultLockedState(true);
      }
      const savedIdle = Number(localStorage.getItem(IDLE_LOCK_MIN_KEY));
      if (!Number.isNaN(savedIdle) && (VALID_IDLE_OPTIONS as readonly number[]).includes(savedIdle)) {
        setIdleMinutesState(savedIdle);
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  const setPrivacyMode = React.useCallback((on: boolean) => {
    setPrivacyModeState(on);
    try {
      if (on) sessionStorage.setItem(PRIVACY_MODE_KEY, "1");
      else sessionStorage.removeItem(PRIVACY_MODE_KEY);
    } catch {
      // ignore
    }
  }, []);

  const togglePrivacyMode = React.useCallback(() => {
    setPrivacyMode(!privacyModeRef.current);
  }, [setPrivacyMode]);

  const clearSudo = React.useCallback(() => {
    sudoTokenRef.current = null;
    setSudoExpiresAt(0);
  }, []);

  const lockVault = React.useCallback(() => {
    clearSudo();
    clearThumbnailCache();
    // Scrub retryable File handles and plaintext zero-knowledge passphrases from memory on lock.
    const scrubUploads = (items: QueuedUploadItem[]): QueuedUploadItem[] =>
      items.map((it) => {
        if (it.status === "error" || it.status === "completed" || it.status === "cancelled") {
          return { ...it, file: undefined, passphrase: "" };
        }
        if (it.status === "paused" || it.status === "queued") {
          return { ...it, passphrase: "" };
        }
        return it;
      });
    uploadsRef.current = scrubUploads(uploadsRef.current);
    setUploads((prev) => {
      const next = scrubUploads(prev);
      uploadsRef.current = next;
      return next;
    });
    setVaultLockedState(true);
    try {
      sessionStorage.setItem(VAULT_LOCKED_KEY, "1");
    } catch {
      // ignore
    }
  }, [clearSudo]);

  const setIdleMinutes = React.useCallback((minutes: number) => {
    const clean = (VALID_IDLE_OPTIONS as readonly number[]).includes(minutes) ? minutes : 15;
    setIdleMinutesState(clean);
    lastActivityRef.current = Date.now();
    try {
      localStorage.setItem(IDLE_LOCK_MIN_KEY, String(clean));
    } catch {
      // ignore
    }
  }, []);

  const unlockVaultWithPassword = React.useCallback(async (password: string) => {
    const res = await api.verifyPassword(password);
    const expMs = Date.parse(res.expires_at) || Date.now() + 3 * 60_000;
    sudoTokenRef.current = { token: res.sudo_token, expiresAt: expMs };
    setSudoExpiresAt(expMs);
    lastActivityRef.current = Date.now();
    setVaultLockedState(false);
    try {
      sessionStorage.removeItem(VAULT_LOCKED_KEY);
    } catch {
      // ignore
    }
  }, []);

  const requestSudo = React.useCallback(
    (opts: { title: string; description?: string; forcePrompt?: boolean }): Promise<string | null> => {
      const cached = sudoTokenRef.current;
      if (!opts.forcePrompt && cached && cached.expiresAt - Date.now() > 10_000) {
        return Promise.resolve(cached.token);
      }
      // Resolve any stale open prompt as cancelled before opening a new one.
      if (sudoResolverRef.current) {
        sudoResolverRef.current(null);
        sudoResolverRef.current = null;
      }
      return new Promise<string | null>((resolve) => {
        sudoResolverRef.current = resolve;
        setSudoPrompt({
          open: true,
          title: opts.title,
          description: opts.description,
        });
      });
    },
    []
  );

  const handleSudoVerify = React.useCallback(async (password: string) => {
    const res = await api.verifyPassword(password);
    const expMs = Date.parse(res.expires_at) || Date.now() + 3 * 60_000;
    sudoTokenRef.current = { token: res.sudo_token, expiresAt: expMs };
    setSudoExpiresAt(expMs);
    setSudoPrompt({ open: false, title: "" });
    const resolve = sudoResolverRef.current;
    sudoResolverRef.current = null;
    resolve?.(res.sudo_token);
  }, []);

  const handleSudoCancel = React.useCallback(() => {
    setSudoPrompt({ open: false, title: "" });
    const resolve = sudoResolverRef.current;
    sudoResolverRef.current = null;
    resolve?.(null);
  }, []);

  // Track user interaction for optional idle auto-lock (throttled to <=1 write/sec)
  React.useEffect(() => {
    if (!user || vaultLocked || idleMinutes <= 0 || typeof window === "undefined") return;
    lastActivityRef.current = Date.now();
    let lastTouch = 0;
    const bump = () => {
      const now = Date.now();
      if (now - lastTouch > 1000) {
        lastTouch = now;
        lastActivityRef.current = now;
      }
    };
    const events = ["pointerdown", "keydown", "touchstart", "mousemove", "scroll"] as const;
    for (const ev of events) {
      window.addEventListener(ev, bump, { passive: true });
    }
    const timer = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current >= idleMinutes * 60_000) {
        lockVault();
      }
    }, 15_000);
    return () => {
      for (const ev of events) {
        window.removeEventListener(ev, bump);
      }
      window.clearInterval(timer);
    };
  }, [user, vaultLocked, idleMinutes, lockVault]);

  // Clear sudoActive indicator cleanly when the 3-minute window expires
  React.useEffect(() => {
    if (!sudoExpiresAt) return;
    const remaining = sudoExpiresAt - Date.now();
    if (remaining <= 0) {
      clearSudo();
      return;
    }
    const timer = window.setTimeout(clearSudo, remaining);
    return () => window.clearTimeout(timer);
  }, [sudoExpiresAt, clearSudo]);

  // Register air-gapped Service Worker (skip on standalone plain-HTTP /quick and public /s/* links)
  // and prompt calmly when a newer shell version is ready to activate.
  React.useEffect(() => {
    if (typeof window === "undefined" || !("serviceWorker" in navigator)) return;
    if (
      isQuickRoute ||
      isShareRoute ||
      isQuickPathname(window.location.pathname) ||
      isPublicSharePathname(window.location.pathname)
    ) {
      return;
    }

    const notifyUpdateReady = (worker: ServiceWorker) => {
      waitingWorkerRef.current = worker;
      setUpdateReady(true);
      toast("Update ready", {
        id: "goshare-sw-update",
        description: "A newer version of Go-Share is ready on this device.",
        duration: Infinity,
        action: {
          label: "Reload",
          onClick: () => {
            waitingWorkerRef.current?.postMessage({ type: "SKIP_WAITING" });
          },
        },
      });
    };

    const onControllerChange = () => {
      if (reloadingForSWRef.current) return;
      reloadingForSWRef.current = true;
      window.location.reload();
    };

    navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);

    let cleanupReg: (() => void) | undefined;
    navigator.serviceWorker
      .register("/sw.js")
      .then((reg) => {
        if (reg.waiting && navigator.serviceWorker.controller) {
          notifyUpdateReady(reg.waiting);
        }
        const onUpdateFound = () => {
          const installing = reg.installing;
          if (!installing) return;
          const onStateChange = () => {
            if (installing.state === "installed" && navigator.serviceWorker.controller) {
              notifyUpdateReady(installing);
            }
          };
          installing.addEventListener("statechange", onStateChange);
        };
        reg.addEventListener("updatefound", onUpdateFound);
        cleanupReg = () => reg.removeEventListener("updatefound", onUpdateFound);
      })
      .catch(() => {});

    return () => {
      cleanupReg?.();
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
    };
  }, [isQuickRoute, isShareRoute]);

  // Monitor browser online/offline state and auto-recover silently on wake.
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setIsOnline(navigator.onLine);
    const onOnline = () => {
      setIsOnline(true);
      void probeServerHealth();
    };
    const onOffline = () => {
      setIsOnline(false);
      setServerUnreachable(true);
    };
    const onVisible = () => {
      if (!document.hidden) {
        void probeServerHealth();
      }
    };
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [probeServerHealth]);

  const refreshSetupStatus = React.useCallback(async (): Promise<SetupStatus | null> => {
    const res = await api.probeSetupStatus();
    if (res.notFound) {
      setGuestOnlyOrigin(true);
      return null;
    }
    if (res.status) {
      setGuestOnlyOrigin(false);
      setSetupStatus(res.status);
    }
    return res.status;
  }, []);

  const refreshConnectedDevices = React.useCallback(async () => {
    if (!getAccessToken()) return;
    try {
      const list = await api.listConnectedDevices();
      setConnectedDevices(list);
    } catch {
      // ignore transient or unsupported endpoint errors
    }
  }, []);

  const patchConnectedDevice = React.useCallback((device: ConnectedDevice) => {
    const dId = device.device_id || device.id || "";
    if (!dId) return;
    setConnectedDevices((prev) => {
      const idx = prev.findIndex((d) => (d.device_id || d.id) === dId);
      if (idx === -1) return [...prev, { ...device, device_id: dId }];
      const next = prev.slice();
      next[idx] = {
        ...prev[idx],
        ...device,
        device_id: dId,
        device_model: device.device_model || prev[idx].device_model,
        ip: device.ip || prev[idx].ip,
        connected_at: device.connected_at || prev[idx].connected_at,
      };
      return next;
    });
  }, []);

  // Fetch public self node identity immediately (skip on /quick, /s/*, and unauthenticated guest /drop to avoid 404 noise on --wan=guest-funnel)
  React.useEffect(() => {
    if (typeof window !== "undefined") {
      const locPath = window.location.pathname;
      if (isQuickPathname(locPath) || isPublicSharePathname(locPath)) return;
      if (isDropPathname(locPath) && !user && (guestOnlyOrigin || isGuestPinDropLocation() || !hasAuthHint())) {
        return;
      }
    }
    if (isQuickRoute || isShareRoute || guestOnlyOrigin) {
      return;
    }
    api
      .getSelfNode()
      .then((n) => {
        if (n) setSelfNode(n);
      })
      .catch(() => {});
  }, [isQuickRoute, isShareRoute, isDropRoute, guestOnlyOrigin, user]);

  const refreshPeers = React.useCallback(async () => {
    if (!getAccessToken()) return;
    try {
      const data = await api.listPeers();
      if (data.self) setSelfNode(data.self);
      setPeers(data.peers || []);
    } catch {
      // ignore transient network errors
    }
  }, []);

  // Hydrate auth on mount: skip on standalone /quick and public /s/* routes, handle 1-scan Mobile QR
  // (?mobile_login=1#t=<token>) or local CLI (#src=cli&t=<token>) handoff first, check setup-status
  // before attempting HttpOnly cookie refresh (silently tolerating 404 on --wan=guest-funnel where
  // /api/v1/auth/* & /api/v1/mesh/* are unmounted), and skip unsolicited refresh on guest /drop routes
  // without an auth hint.
  const redeemFragmentClaim = React.useCallback(
    async (claimToken: string, isCLIClaim: boolean, isActive: () => boolean, alreadySignedIn: boolean): Promise<boolean> => {
      // Immediately scrub secret token from address bar before network round-trip.
      try {
        window.history.replaceState(null, "", "/");
      } catch {
        // ignore
      }
      const dev = await resolveClientDeviceIdentity(250);
      if (!isActive()) return false;
      try {
        const res = await api.claimMobileQR({
          token: claimToken,
          device_id: dev.deviceId,
          device_name: dev.deviceName,
          device_model: dev.deviceModel,
          platform: dev.platform,
        });
        if (!isActive()) return false;
        saveTokens(res.tokens);
        setAuthHint(true);
        authHydratedRef.current = true;
        clearSudo();
        setToken(res.tokens.access_token);
        setUser(res.user);
        setMobileClaimError("");
        setVaultLockedState(false);
        lastActivityRef.current = Date.now();
        try {
          sessionStorage.removeItem(VAULT_LOCKED_KEY);
        } catch {
          // ignore
        }
        toast.success(privacyModeRef.current ? "Signed in" : `Signed in as ${res.user.email}`, {
          id: "auth-signin",
          duration: 3000,
        });
        void refreshPeers();
        void refreshConnectedDevices();
        void refreshSetupStatus();
        setAuthLoading(false);
        return true;
      } catch (err) {
        if (!isActive()) return false;
        const expiredMsg = isCLIClaim
          ? "Sign-in link expired or already used — run go-share open again"
          : "QR code expired or already used — scan a fresh code on your laptop";
        const isExpiredStatus =
          err instanceof APIError && (err.status === 401 || err.status === 404 || err.status === 410);
        const rawMsg = err instanceof Error && err.message ? err.message : "";
        const lower = rawMsg.toLowerCase();
        const isExpiredText =
          !rawMsg ||
          lower.includes("authentication") ||
          lower.includes("expired") ||
          lower.includes("invalid") ||
          lower.includes("used");
        const msg = isExpiredStatus || isExpiredText ? expiredMsg : rawMsg;
        if (!alreadySignedIn) {
          setMobileClaimError(msg);
        } else {
          toast.error(msg, { id: "auth-signin", duration: 4000 });
        }
        return false;
      }
    },
    [clearSudo, refreshPeers, refreshConnectedDevices, refreshSetupStatus]
  );

  React.useEffect(() => {
    if (
      isQuickRoute ||
      isShareRoute ||
      (typeof window !== "undefined" &&
        (isQuickPathname(window.location.pathname) || isPublicSharePathname(window.location.pathname)))
    ) {
      setAuthLoading(false);
      return;
    }
    if (authHydratedRef.current) return;

    let active = true;
    (async () => {
      if (typeof window !== "undefined") {
        const params = new URLSearchParams(window.location.search);
        const hash = window.location.hash || "";
        const hashParams = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
        const claimToken = hashParams.get("t") || "";
        const isCLIClaim = hashParams.get("src") === "cli";
        const isMobileLogin = params.get("mobile_login") === "1" || Boolean(claimToken);

        if (isMobileLogin && claimToken) {
          const claimed = await redeemFragmentClaim(claimToken, isCLIClaim, () => active, false);
          if (claimed || !active) return;
        }
      }

      const probe = await api.probeSetupStatus();
      if (!active) return;

      // On --wan=guest-funnel, /api/v1/auth/* is strictly unmounted (404): stay silent, never trigger AuthGate or refresh.
      if (probe.notFound) {
        setGuestOnlyOrigin(true);
        setAuthLoading(false);
        return;
      }

      const status = probe.status;
      if (status) {
        setGuestOnlyOrigin(false);
        setSetupStatus(status);
      }

      let current = getAccessToken();
      if (!current) {
        // Skip unauthenticated POST /api/v1/auth/refresh on first-run setup or fresh visits
        // with no prior session hint so browsers never emit noisy 401 console errors.
        if (status?.needs_setup) {
          setAuthHint(false);
          authHydratedRef.current = true;
          setAuthLoading(false);
          return;
        }
        const onDropPage =
          isDropRoute || (typeof window !== "undefined" && isDropPathname(window.location.pathname));
        if (!hasAuthHint()) {
          if (!onDropPage && !isGuestPinDropLocation()) {
            authHydratedRef.current = true;
          }
          setAuthLoading(false);
          return;
        }
        current = await refreshAccessToken();
      }
      if (!active) return;
      authHydratedRef.current = true;
      if (!current) {
        setAuthHint(false);
        setAuthLoading(false);
        return;
      }
      setToken(current);
      try {
        const u = await api.me();
        if (!active) return;
        setAuthHint(true);
        setUser(u);
        setMobileClaimError("");
        setToken(getAccessToken());
        void refreshPeers();
        void refreshConnectedDevices();
      } catch {
        if (!active) return;
        setAuthHint(false);
        clearTokens(false);
        setToken("");
        setUser(null);
      } finally {
        if (active) setAuthLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [isQuickRoute, isShareRoute, isDropRoute, pathname, redeemFragmentClaim, refreshPeers, refreshConnectedDevices]);

  // Handle #src=cli&t=<token> (or QR #t=<token>) arriving via hashchange in an already-hydrated tab
  // (e.g. when the browser/PWA reuses an existing tab on `go-share open`). Raw visits without #t= are untouched.
  React.useEffect(() => {
    if (typeof window === "undefined" || isQuickRoute || isShareRoute) return;
    let active = true;
    const onHashChange = () => {
      if (!authHydratedRef.current) return;
      if (isQuickPathname(window.location.pathname) || isPublicSharePathname(window.location.pathname)) {
        return;
      }
      const hash = window.location.hash || "";
      const hashParams = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
      const claimToken = hashParams.get("t") || "";
      if (!claimToken) return;
      const isCLIClaim = hashParams.get("src") === "cli";
      void redeemFragmentClaim(claimToken, isCLIClaim, () => active, Boolean(user));
    };
    window.addEventListener("hashchange", onHashChange);
    return () => {
      active = false;
      window.removeEventListener("hashchange", onHashChange);
    };
  }, [isQuickRoute, isShareRoute, redeemFragmentClaim, user]);

  // Track local WebUI clipboard writes to suppress redundant self-toasts across tabs/events
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onLocalClipWrite = () => {
      lastLocalClipboardWriteAtRef.current = Date.now();
    };
    window.addEventListener("goshare:clipboard-local-write", onLocalClipWrite);
    return () => {
      window.removeEventListener("goshare:clipboard-local-write", onLocalClipWrite);
    };
  }, []);

  // Keep in-memory token React state aligned whenever silent cookie refresh rotates tokens
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onUpdated = () => setToken(getAccessToken());
    const onStorage = (e: StorageEvent) => {
      if (e.key === "goshare_logout_at") {
        setAuthHint(false);
        clearTokens(false);
        clearSudo();
        setVaultLockedState(false);
        setToken("");
        setUser(null);
        setPeers([]);
      }
    };
    window.addEventListener("goshare:tokens-updated", onUpdated);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("goshare:tokens-updated", onUpdated);
      window.removeEventListener("storage", onStorage);
    };
  }, [clearSudo]);

  const bumpEvent = React.useCallback((type: string) => {
    setEventTick((prev) => ({ ...prev, [type]: (prev[type] || 0) + 1 }));
  }, []);

  const handleSSE = React.useCallback(
    (msg: SSEMessage) => {
      bumpEvent(msg.type);
      setLastEvent(msg);

      if (msg.type === "device.connected" || msg.type === "device.disconnected" || msg.type === "device.updated") {
        const parsedDev = parseDeviceEventPayload(msg.data);
        if (msg.type === "device.disconnected") {
          const dId = parsedDev?.device_id || (typeof msg.data?.device_id === "string" ? msg.data.device_id : "");
          if (dId) {
            setConnectedDevices((prev) => prev.filter((d) => (d.device_id || d.id) !== dId));
          }
        } else if (parsedDev) {
          setConnectedDevices((prev) => {
            const idx = prev.findIndex((d) => (d.device_id || d.id) === parsedDev.device_id);
            if (idx === -1) {
              return [
                ...prev,
                {
                  ...parsedDev,
                  connected_at: parsedDev.connected_at || new Date().toISOString(),
                },
              ];
            }
            const next = prev.slice();
            next[idx] = {
              ...prev[idx],
              ...parsedDev,
              device_model: parsedDev.device_model || prev[idx].device_model,
              ip: parsedDev.ip || prev[idx].ip,
              connected_at: parsedDev.connected_at || prev[idx].connected_at,
            };
            return next;
          });
        }

        void refreshConnectedDevices();

        if (msg.type === "device.connected") {
          const dId = parsedDev?.device_id;
          const dName = parsedDev ? getDeviceDisplayMeta(parsedDev).title : "Device";
          const dPlat = parsedDev?.platform || "web";
          const myId = typeof window !== "undefined" ? getOrCreateClientDeviceInfo().deviceId : "";
          const selfHostIPs = extractSelfHostIPs(selfNodeRef.current?.urls);
          const viewerLocal = isViewerOnSelfHost(connectedDevicesRef.current, myId, selfHostIPs);
          const isSameHostTab = Boolean(
            parsedDev && isSameHostDesktopDevice(parsedDev, viewerLocal, selfHostIPs)
          );
          if (!isSameHostTab) {
            setLastDeviceConnected({ device_id: dId, device_name: dName, platform: dPlat, at: Date.now() });
          }
          if (!vaultLockedRef.current && !isSameHostTab && (!dId || dId !== myId)) {
            toast.success(privacyModeRef.current ? "Device connected" : `${dName} connected`, {
              description: "Ready to send files & share your clipboard",
            });
          }
        }
        return;
      }

      if (msg.type === "mesh.peer_offline" || msg.type === "mesh.peer_updated") {
        void refreshPeers();
        return;
      }

      if (msg.type === "localsend.peers_updated" || msg.type === "clipboard.bridge_updated") {
        return;
      }

      if (msg.type === "update.progress") {
        return;
      }

      if (msg.type === "update.available") {
        const rawVer =
          typeof msg.data?.latest_version === "string" && msg.data.latest_version
            ? msg.data.latest_version
            : typeof msg.data?.version === "string" && msg.data.version
            ? msg.data.version
            : "";
        const rawReleaseURL =
          typeof msg.data?.release_url === "string" && isSafeHTTPURL(msg.data.release_url)
            ? msg.data.release_url
            : undefined;
        if (rawVer) {
          setAvailableUpdate({ version: rawVer, release_url: rawReleaseURL, at: Date.now() });
        }
        if (!vaultLockedRef.current && isAdminRef.current && rawVer) {
          const verLabel = rawVer.startsWith("v") ? rawVer : `v${rawVer}`;
          toast(`Go-Share ${verLabel} is available`, {
            id: `goshare-app-update-${rawVer}`,
            description: "Review and install from Software Updates.",
            duration: 12000,
            action: {
              label: "View",
              onClick: () => {
                routerRef.current.push("/nodes#software-updates");
              },
            },
          });
        }
        return;
      }

      if (msg.type === "update.completed") {
        setAvailableUpdate(null);
        if (!vaultLockedRef.current) {
          const rawVer =
            typeof msg.data?.target_version === "string" && msg.data.target_version
              ? msg.data.target_version
              : typeof msg.data?.version === "string" && msg.data.version
              ? msg.data.version
              : "";
          const verLabel = rawVer ? (rawVer.startsWith("v") ? rawVer : `v${rawVer}`) : "";
          toast.success(verLabel ? `Updated to ${verLabel}` : "Software update completed", {
            id: "goshare-app-update-completed",
          });
        }
        return;
      }

      if (msg.type === "update.failed") {
        if (!vaultLockedRef.current && isAdminRef.current) {
          toast.error("Update paused for safety", {
            id: "goshare-app-update-failed",
            description: "Remaining devices were paused automatically to keep your network safe.",
            duration: 12000,
            action: {
              label: "View",
              onClick: () => {
                routerRef.current.push("/nodes#software-updates");
              },
            },
          });
        }
        return;
      }

      if (msg.type === "localsend.completed") {
        bumpEvent("file.created");
        bumpHiddenAppBadge();
        const sessionId = typeof msg.data?.session_id === "string" ? msg.data.session_id : "";
        if (sessionId) {
          toast.dismiss(`localsend-incoming-${sessionId}`);
        }
        if (!vaultLockedRef.current) {
          const count =
            typeof msg.data?.file_count === "number" && msg.data.file_count > 0
              ? msg.data.file_count
              : 1;
          const sender =
            typeof msg.data?.sender_alias === "string" && msg.data.sender_alias
              ? msg.data.sender_alias
              : "LocalSend device";
          const rawFolder =
            typeof msg.data?.folder_path === "string" && msg.data.folder_path
              ? msg.data.folder_path
              : "LocalSend Inbox";
          const folderDisplay = formatFolderDisplay(rawFolder);
          const isDefaultLocalSend =
            rawFolder.trim().replace(/^\/+|\/+$/g, "").toLowerCase() === "localsend inbox";
          toast.success(
            privacyModeRef.current
              ? `Received ${count} LocalSend file${count === 1 ? "" : "s"} (hidden)`
              : isDefaultLocalSend
              ? `Received ${count} file${count === 1 ? "" : "s"} from ${sender} via LocalSend`
              : `Received ${count} file${count === 1 ? "" : "s"} from ${sender} → ${folderDisplay.label}`
          );
        }
        return;
      }

      // Never leak filenames, URLs, or notes in toast popups while the vault is locked.
      if (vaultLockedRef.current) {
        if (msg.type === "mesh.peer_online") {
          void refreshPeers();
        }
        return;
      }
      const isPrivate = privacyModeRef.current;
      if (msg.type === "localsend.incoming") {
        const requiresApproval = msg.data?.requires_approval === true;
        const sessionId = typeof msg.data?.session_id === "string" ? msg.data.session_id : "";
        if (!requiresApproval || !sessionId || !isAdminRef.current) {
          return;
        }
        const senderAlias =
          typeof msg.data?.sender_alias === "string" && msg.data.sender_alias
            ? msg.data.sender_alias
            : "LocalSend device";
        const senderModel =
          typeof msg.data?.sender_model === "string" ? msg.data.sender_model : undefined;
        const senderIp =
          typeof msg.data?.sender_ip === "string" ? msg.data.sender_ip : undefined;
        const fileCount =
          typeof msg.data?.file_count === "number" && msg.data.file_count > 0
            ? msg.data.file_count
            : 1;
        const totalBytes =
          typeof msg.data?.total_bytes === "number" && msg.data.total_bytes >= 0
            ? msg.data.total_bytes
            : 0;
        const rawFiles = Array.isArray(msg.data?.files)
          ? (msg.data.files as Array<{ name?: unknown }>)
          : [];
        const firstFileName =
          rawFiles.length > 0 && typeof rawFiles[0]?.name === "string"
            ? rawFiles[0].name
            : undefined;
        const expiresAtMs =
          typeof msg.data?.expires_at === "string" ? Date.parse(msg.data.expires_at) : NaN;
        const duration = Number.isFinite(expiresAtMs)
          ? Math.min(120_000, Math.max(10_000, expiresAtMs - Date.now()))
          : 60_000;
        const toastId = `localsend-incoming-${sessionId}`;

        toast.custom(
          (t) => (
            <LocalSendIncomingToast
              sessionId={sessionId}
              senderAlias={senderAlias}
              senderModel={senderModel}
              senderIp={senderIp}
              fileCount={fileCount}
              totalBytes={totalBytes}
              firstFileName={firstFileName}
              privacyMode={isPrivate}
              onDismiss={() => toast.dismiss(t)}
            />
          ),
          { id: toastId, duration }
        );
      } else if (msg.type === "drop.received") {
        bumpHiddenAppBadge();
        const name =
          typeof msg.data?.file_name === "string"
            ? msg.data.file_name
            : typeof msg.data?.name === "string"
            ? msg.data.name
            : "a new file";
        const sender = typeof msg.data?.sender_name === "string" && msg.data.sender_name ? ` from ${msg.data.sender_name}` : "";
        toast.success(isPrivate ? "Quick-Drop file received (hidden)" : `Quick-Drop received: ${name}${sender}`);
      } else if (msg.type === "mesh.peer_online") {
        const name = typeof msg.data?.name === "string" ? msg.data.name : "Nearby device";
        toast.info(`${name} is nearby`);
        void refreshPeers();
      } else if (msg.type === "clipboard.updated") {
        const data = msg.data || {};
        if (typeof data.deleted_id === "string" && data.deleted_id) {
          return;
        }
        const currentPath =
          pathnameRef.current || (typeof window !== "undefined" ? window.location.pathname : "");
        if (isClipboardPathname(currentPath)) {
          return;
        }
        const recentlyWrittenLocally = Date.now() - lastLocalClipboardWriteAtRef.current < 2500;
        const source = typeof data.source === "string" ? data.source : "";
        const originDeviceName =
          typeof data.origin_device_name === "string" ? data.origin_device_name.trim() : "";
        const myDeviceName =
          typeof window !== "undefined" ? getOrCreateClientDeviceInfo().deviceName : "";
        if (recentlyWrittenLocally || (source === "api" && originDeviceName && originDeviceName === myDeviceName)) {
          return;
        }
        if (data.cleared === true) {
          toast.info("Shared Clipboard cleared", { id: "clipboard-updated", duration: 2500 });
          return;
        }
        const kind = typeof data.kind === "string" ? data.kind : "text";
        const isSensitive = data.sensitive === true || data.category === "secret";
        const title = isPrivate
          ? "Clipboard updated"
          : originDeviceName
          ? kind === "image"
            ? `Screenshot from ${originDeviceName}`
            : `Clipboard from ${originDeviceName}`
          : kind === "image"
          ? "Screenshot received"
          : "Shared Clipboard updated";
        const description = isPrivate
          ? "Content hidden in Privacy Mode"
          : isSensitive
          ? "Sensitive item masked — open to view or copy"
          : kind === "image"
          ? "Ready to view or copy on your clipboard"
          : "Ready to copy on your clipboard";
        toast(title, {
          id: "clipboard-updated",
          description,
          duration: 5000,
          action: {
            label: "Open",
            onClick: () => {
              routerRef.current.push("/clipboard");
            },
          },
        });
      } else if (msg.type === "device.file_offer") {
        const targetDeviceId = typeof msg.data?.device_id === "string" ? msg.data.device_id : "";
        const myDeviceId = typeof window !== "undefined" ? getOrCreateClientDeviceInfo().deviceId : "";
        if (targetDeviceId && myDeviceId && targetDeviceId !== myDeviceId) {
          return;
        }
        bumpHiddenAppBadge();
        const fileName =
          typeof msg.data?.file_name === "string"
            ? msg.data.file_name
            : typeof msg.data?.filename === "string"
            ? msg.data.filename
            : "Shared file";
        const downloadUrl =
          typeof msg.data?.download_url === "string"
            ? msg.data.download_url
            : typeof msg.data?.url === "string"
            ? msg.data.url
            : "";
        const safeOfferURL = isSafeHTTPURL(downloadUrl) || isSafeRelativePath(downloadUrl) ? downloadUrl : "";
        const from =
          (typeof msg.data?.from_device === "string" && msg.data.from_device) ||
          (typeof msg.data?.from_device_name === "string" && msg.data.from_device_name) ||
          "Your computer";
        if (safeOfferURL) {
          toast(`Incoming file from ${from}`, {
            description: isPrivate ? "Filename hidden in Privacy Mode" : fileName,
            duration: 20000,
            action: {
              label: "Save / Open",
              onClick: () => {
                void fetch(safeOfferURL, { credentials: "same-origin" })
                  .then((r) => {
                    if (!r.ok) throw new Error(`HTTP ${r.status}`);
                    return r.blob();
                  })
                  .then((blob) => {
                    downloadBlobSafely(blob, fileName);
                    toast.success(`Saved ${fileName}`);
                  })
                  .catch(() => {
                    window.open(safeOfferURL, "_blank", "noopener,noreferrer");
                  });
              },
            },
          });
        }
      } else if (msg.type === "mesh.beam") {
        const rawURL = typeof msg.data?.url === "string" ? msg.data.url : "";
        const safeURL = isSafeHTTPURL(rawURL) ? rawURL : "";
        const title = typeof msg.data?.title === "string" && msg.data.title ? msg.data.title : "";
        const note = typeof msg.data?.note === "string" ? msg.data.note : "";
        const from =
          typeof msg.data?.from_node_name === "string" && msg.data.from_node_name
            ? msg.data.from_node_name
            : "Paired device";

        if (safeURL) {
          toast(`Link sent from ${from}`, {
            description: isPrivate
              ? "URL hidden in Privacy Mode — click Open to visit"
              : title
              ? `${title} — ${safeURL}`
              : safeURL,
            duration: 15000,
            action: {
              label: "Open",
              onClick: () => {
                window.open(safeURL, "_blank", "noopener,noreferrer");
              },
            },
          });
        } else if (note) {
          // Never flash raw beamed note contents (often tokens/passwords) on screen.
          toast(`Note sent from ${from}`, {
            description: `Hidden (${note.length} chars) — click Copy without revealing`,
            duration: 12000,
            action: {
              label: "Copy",
              onClick: () => {
                void safeCopyText(note).then((ok) => {
                  if (ok) toast.success("Copied note");
                });
              },
            },
          });
        }
      }
    },
    [bumpEvent, bumpHiddenAppBadge, refreshPeers, refreshConnectedDevices]
  );

  const sseStatus = useEventStream(user ? token : "", handleSSE);

  // Hydrate live connected devices immediately whenever SSE connects or reconnects so
  // phones that joined during a reload or brief network blip appear right away.
  React.useEffect(() => {
    if (user && sseStatus === "connected") {
      setServerUnreachable(false);
      void refreshConnectedDevices();
    }
  }, [user, sseStatus, refreshConnectedDevices]);

  // If authenticated SSE stays disconnected past a brief grace window, probe host health.
  React.useEffect(() => {
    if (!user || sseStatus === "connected") return;
    if (!isOnline) {
      setServerUnreachable(true);
      return;
    }
    const timer = window.setTimeout(() => {
      void probeServerHealth();
    }, 3500);
    return () => window.clearTimeout(timer);
  }, [user, sseStatus, isOnline, probeServerHealth]);

  const retryConnection = React.useCallback(async () => {
    setRetryingConnection(true);
    try {
      const ok = await probeServerHealth();
      if (ok && typeof window !== "undefined") {
        window.dispatchEvent(new Event("online"));
        if (user) {
          void refreshPeers();
          void refreshConnectedDevices();
        }
      }
    } finally {
      setRetryingConnection(false);
    }
  }, [probeServerHealth, user, refreshPeers, refreshConnectedDevices]);

  // Refresh LAN peer & connected device status immediately when returning to the tab or waking from sleep.
  React.useEffect(() => {
    if (!user || typeof window === "undefined") return;
    const onWake = () => {
      if (!document.hidden) {
        void refreshPeers();
        void refreshConnectedDevices();
      }
    };
    window.addEventListener("online", onWake);
    document.addEventListener("visibilitychange", onWake);
    return () => {
      window.removeEventListener("online", onWake);
      document.removeEventListener("visibilitychange", onWake);
    };
  }, [user, refreshPeers, refreshConnectedDevices]);

  const loginWithTokens = React.useCallback(
    (u: User, tokens: TokenPair, sudoToken?: string) => {
      saveTokens(tokens);
      setAuthHint(true);
      authHydratedRef.current = true;
      setToken(tokens.access_token);
      setUser(u);
      setMobileClaimError("");
      setVaultLockedState(false);
      lastActivityRef.current = Date.now();
      if (sudoToken) {
        const expMs = Date.now() + 5 * 60_000;
        sudoTokenRef.current = { token: sudoToken, expiresAt: expMs };
        setSudoExpiresAt(expMs);
      }
      try {
        sessionStorage.removeItem(VAULT_LOCKED_KEY);
      } catch {
        // ignore
      }
      void refreshPeers();
      void refreshConnectedDevices();
      void refreshSetupStatus();
    },
    [refreshPeers, refreshConnectedDevices, refreshSetupStatus]
  );

  const clearMobileClaimError = React.useCallback(() => setMobileClaimError(""), []);

  const logout = React.useCallback(() => {
    // Abort any active uploads and scrub in-memory thumbnail & upload caches.
    for (const ctrl of controllersRef.current.values()) {
      ctrl.abort();
    }
    controllersRef.current.clear();
    pausedRef.current.clear();
    cancelledRef.current.clear();
    setUploads([]);
    clearThumbnailCache();

    clearSudo();
    setVaultLockedState(false);
    try {
      sessionStorage.removeItem(VAULT_LOCKED_KEY);
    } catch {
      // ignore
    }
    void api.logout();
    setAuthHint(false);
    clearTokens(true);
    setToken("");
    setUser(null);
    setPeers([]);
    setConnectedDevices([]);
    setAvailableUpdate(null);
  }, [clearSudo]);

  const peerDisplayName = React.useCallback(
    (nodeId?: string, fallback?: string): string => {
      if (!nodeId) return fallback || "This Device";
      if (selfNode && nodeId === selfNode.node_id) return selfNode.name || fallback || "This Device";
      const match = peers.find((p) => p.node_id === nodeId);
      if (match) return match.name || match.hostname || fallback || nodeId.slice(0, 8);
      return fallback || nodeId.slice(0, 8);
    },
    [peers, selfNode]
  );

  const patchUpload = React.useCallback((clientId: string, patch: Partial<QueuedUploadItem>) => {
    setUploads((prev) =>
      capFinishedUploads(prev.map((it) => (it.clientId === clientId ? { ...it, ...patch } : it)))
    );
  }, []);

  const runItem = React.useCallback(
    async (item: QueuedUploadItem) => {
      const ctrl = new AbortController();
      controllersRef.current.set(item.clientId, ctrl);
      try {
        const res = await runResumableUpload(
          item,
          () => pausedRef.current.has(item.clientId),
          () => cancelledRef.current.has(item.clientId),
          (patch) => patchUpload(item.clientId, patch),
          ctrl.signal
        );
        if (res) {
          bumpEvent("file.created");
        }
      } catch (err) {
        const message = friendlyErrorMessage(err, "The upload ran into a problem. Check your Wi-Fi and tap Retry.", "upload");
        // Retain retryable file & passphrase refs while status === "error";
        // scrubbed on retry completion, cancel, dismiss, clearFinishedUploads, or logout.
        patchUpload(item.clientId, {
          status: "error",
          error: message,
          speedBps: 0,
        });
        toast.error(`Upload failed (${item.fileName}): ${message}`);
      } finally {
        controllersRef.current.delete(item.clientId);
        if (!pausedRef.current.has(item.clientId)) {
          cancelledRef.current.delete(item.clientId);
        }
      }
    },
    [bumpEvent, patchUpload]
  );

  const enqueueUploads = React.useCallback(
    (
      files: { file: File; folderPath: string }[],
      opts: { encryptionMode: EncryptionMode; passphrase: string; description: string; syncPolicy: SyncPolicy }
    ) => {
      const items: QueuedUploadItem[] = files.map(({ file, folderPath }) => ({
        clientId: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
        file,
        fileName: file.name,
        folderPath,
        description: opts.description,
        encryptionMode: opts.encryptionMode,
        passphrase: opts.passphrase,
        syncPolicy: opts.syncPolicy,
        offset: 0,
        totalSize: file.size,
        speedBps: 0,
        status: "queued",
      }));

      setUploads((prev) => capFinishedUploads([...items, ...prev]));

      // Pump sequentially to keep LAN bandwidth saturated without overwhelming disk I/O
      (async () => {
        for (const it of items) {
          if (cancelledRef.current.has(it.clientId)) continue;
          await runItem(it);
        }
      })();
    },
    [runItem]
  );

  const togglePauseUpload = React.useCallback(
    (clientId: string) => {
      const current = uploadsRef.current.find((u) => u.clientId === clientId);
      if (!current) return;
      if (pausedRef.current.has(clientId)) {
        if (current.encryptionMode === "passphrase" && !current.passphrase) {
          toast.error("Passphrase was cleared when the vault locked — please re-upload this file.");
          return;
        }
        pausedRef.current.delete(clientId);
        void runItem({ ...current, status: "uploading" });
      } else {
        pausedRef.current.add(clientId);
        patchUpload(clientId, { status: "paused" });
      }
    },
    [patchUpload, runItem]
  );

  const cancelUpload = React.useCallback(
    (clientId: string) => {
      cancelledRef.current.add(clientId);
      pausedRef.current.delete(clientId);
      controllersRef.current.get(clientId)?.abort();
      controllersRef.current.delete(clientId);
      patchUpload(clientId, { status: "cancelled", passphrase: "", file: undefined, speedBps: 0 });
    },
    [patchUpload]
  );

  const retryUpload = React.useCallback(
    (clientId: string) => {
      const current = uploadsRef.current.find((u) => u.clientId === clientId);
      if (!current || current.status !== "error") return;
      if (!current.file) {
        toast.error("File handle is no longer available — please select the file again.");
        return;
      }
      cancelledRef.current.delete(clientId);
      pausedRef.current.delete(clientId);
      const staleSession =
        !current.sessionId ||
        current.offset === 0 ||
        current.syncPolicy === "replicate" ||
        /404|not found|expired|conflict/i.test(current.error || "");
      const retryItem: QueuedUploadItem = {
        ...current,
        sessionId: staleSession ? undefined : current.sessionId,
        offset: staleSession ? 0 : current.offset,
        speedBps: 0,
        error: undefined,
        status: "uploading",
      };
      patchUpload(clientId, {
        sessionId: retryItem.sessionId,
        offset: retryItem.offset,
        speedBps: 0,
        error: undefined,
        status: "uploading",
      });
      void runItem(retryItem);
    },
    [patchUpload, runItem]
  );

  const dismissUpload = React.useCallback((clientId: string) => {
    cancelledRef.current.add(clientId);
    pausedRef.current.delete(clientId);
    controllersRef.current.get(clientId)?.abort();
    controllersRef.current.delete(clientId);
    setUploads((prev) => prev.filter((u) => u.clientId !== clientId));
  }, []);

  const clearFinishedUploads = React.useCallback(() => {
    setUploads((prev) =>
      prev.filter((u) => u.status === "uploading" || u.status === "queued" || u.status === "paused")
    );
  }, []);

  const isAdmin = !user?.role || user.role === "admin";

  const authValue = React.useMemo<AuthContextValue>(
    () => ({
      user,
      isAdmin,
      authLoading,
      token,
      setupStatus,
      guestOnlyOrigin,
      refreshSetupStatus,
      mobileClaimError,
      clearMobileClaimError,
      loginWithTokens,
      logout,
    }),
    [
      user,
      isAdmin,
      authLoading,
      token,
      setupStatus,
      guestOnlyOrigin,
      refreshSetupStatus,
      mobileClaimError,
      clearMobileClaimError,
      loginWithTokens,
      logout,
    ]
  );

  const otherDevices = React.useMemo(
    () => filterAndSortOtherDevices(connectedDevices, selfDeviceId, selfNode?.urls),
    [connectedDevices, selfDeviceId, selfNode?.urls]
  );

  const devicesValue = React.useMemo<DevicesContextValue>(
    () => ({
      connectedDevices,
      otherDevices,
      selfDeviceId,
      refreshConnectedDevices,
      patchConnectedDevice,
      lastDeviceConnected,
    }),
    [connectedDevices, otherDevices, selfDeviceId, refreshConnectedDevices, patchConnectedDevice, lastDeviceConnected]
  );

  const meshValue = React.useMemo<MeshContextValue>(
    () => ({ selfNode, peers, refreshPeers, peerDisplayName }),
    [selfNode, peers, refreshPeers, peerDisplayName]
  );

  const sseValue = React.useMemo<SSEContextValue>(
    () => ({ sseStatus, eventTick, lastEvent, availableUpdate }),
    [sseStatus, eventTick, lastEvent, availableUpdate]
  );

  const uploadActionsValue = React.useMemo<UploadActionsValue>(
    () => ({
      enqueueUploads,
      togglePauseUpload,
      cancelUpload,
      retryUpload,
      dismissUpload,
      clearFinishedUploads,
    }),
    [enqueueUploads, togglePauseUpload, cancelUpload, retryUpload, dismissUpload, clearFinishedUploads]
  );

  const uploadValue = React.useMemo<UploadContextValue>(
    () => ({
      uploads,
      ...uploadActionsValue,
    }),
    [uploads, uploadActionsValue]
  );

  const sudoActive = sudoExpiresAt > Date.now();

  const securityUXValue = React.useMemo<SecurityUXContextValue>(
    () => ({
      privacyMode,
      setPrivacyMode,
      togglePrivacyMode,
      vaultLocked,
      lockVault,
      unlockVaultWithPassword,
      idleMinutes,
      setIdleMinutes,
      sudoActive,
      requestSudo,
      clearSudo,
    }),
    [
      privacyMode,
      setPrivacyMode,
      togglePrivacyMode,
      vaultLocked,
      lockVault,
      unlockVaultWithPassword,
      idleMinutes,
      setIdleMinutes,
      sudoActive,
      requestSudo,
      clearSudo,
    ]
  );

  const pwaValue = React.useMemo<PWAContextValue>(
    () => ({
      isStandalone,
      canInstallPrompt,
      isIOS,
      installGuideOpen,
      setInstallGuideOpen,
      promptInstall,
      isOnline,
      serverUnreachable,
      retryingConnection,
      retryConnection,
      updateReady,
      applyUpdate,
    }),
    [
      isStandalone,
      canInstallPrompt,
      isIOS,
      installGuideOpen,
      promptInstall,
      isOnline,
      serverUnreachable,
      retryingConnection,
      retryConnection,
      updateReady,
      applyUpdate,
    ]
  );

  return (
    <PWAContext.Provider value={pwaValue}>
      <AuthContext.Provider value={authValue}>
        <DevicesContext.Provider value={devicesValue}>
          <MeshContext.Provider value={meshValue}>
            <SSEContext.Provider value={sseValue}>
              <SecurityUXContext.Provider value={securityUXValue}>
                <UploadActionsContext.Provider value={uploadActionsValue}>
                  <UploadContext.Provider value={uploadValue}>
                    {children}
                    <SudoConfirmDialog
                      state={sudoPrompt}
                      userEmail={user?.email}
                      onVerify={handleSudoVerify}
                      onCancel={handleSudoCancel}
                    />
                  </UploadContext.Provider>
                </UploadActionsContext.Provider>
              </SecurityUXContext.Provider>
            </SSEContext.Provider>
          </MeshContext.Provider>
        </DevicesContext.Provider>
      </AuthContext.Provider>
    </PWAContext.Provider>
  );
}

function ThemedToaster() {
  const { resolvedTheme } = useTheme();
  const [isMobileViewport, setIsMobileViewport] = React.useState(false);

  React.useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(max-width: 1023px)");
    const update = () => setIsMobileViewport(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const theme = resolvedTheme === "light" ? "light" : resolvedTheme === "dark" ? "dark" : "system";
  return (
    <Toaster
      theme={theme}
      richColors
      expand
      gap={8}
      visibleToasts={isMobileViewport ? 3 : 4}
      position={isMobileViewport ? "bottom-center" : "bottom-right"}
      offset={isMobileViewport ? undefined : 20}
      mobileOffset={{
        bottom: "calc(5.25rem + env(safe-area-inset-bottom, 0px))",
        left: 16,
        right: 16,
      }}
      toastOptions={{
        className: "max-w-[calc(100vw-2rem)]",
        style: {
          fontFamily: "inherit",
        },
      }}
    />
  );
}

export function Providers({ children }: { children: React.ReactNode }) {
  return (
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem>
      <TooltipProvider delayDuration={350} skipDelayDuration={250}>
        <AppStateProvider>
          {children}
          <ThemedToaster />
        </AppStateProvider>
      </TooltipProvider>
    </ThemeProvider>
  );
}
