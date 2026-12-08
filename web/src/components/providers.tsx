"use client";

import * as React from "react";
import { ThemeProvider, useTheme } from "next-themes";
import { Toaster, toast } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { clearThumbnailCache } from "@/components/file-thumbnail";
import {
  api,
  clearTokens,
  EncryptionMode,
  getAccessToken,
  NodeInfo,
  saveTokens,
  SyncPolicy,
  TokenPair,
  User,
} from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { SSEMessage, SSEStatus, useEventStream } from "@/lib/sse";
import { QueuedUploadItem, runResumableUpload } from "@/lib/uploader";

const MAX_FINISHED_UPLOADS = 20;

export interface AuthContextValue {
  user: User | null;
  authLoading: boolean;
  token: string;
  loginWithTokens: (user: User, tokens: TokenPair) => void;
  logout: () => void;
}

export interface MeshContextValue {
  selfNode: NodeInfo | null;
  peers: NodeInfo[];
  refreshPeers: () => Promise<void>;
  peerDisplayName: (nodeId?: string) => string;
}

export interface SSEContextValue {
  sseStatus: SSEStatus;
  eventTick: Record<string, number>;
}

export interface UploadActionsValue {
  enqueueUploads: (
    files: { file: File; folderPath: string }[],
    opts: { encryptionMode: EncryptionMode; passphrase: string; description: string; syncPolicy: SyncPolicy }
  ) => void;
  togglePauseUpload: (clientId: string) => void;
  cancelUpload: (clientId: string) => void;
  clearFinishedUploads: () => void;
}

export interface UploadContextValue extends UploadActionsValue {
  uploads: QueuedUploadItem[];
}

export interface AppContextValue
  extends AuthContextValue,
    MeshContextValue,
    SSEContextValue,
    UploadContextValue {}

const AuthContext = React.createContext<AuthContextValue | null>(null);
const MeshContext = React.createContext<MeshContextValue | null>(null);
const SSEContext = React.createContext<SSEContextValue | null>(null);
const UploadActionsContext = React.createContext<UploadActionsValue | null>(null);
const UploadContext = React.createContext<UploadContextValue | null>(null);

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

function AppStateProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = React.useState<string>("");
  const [user, setUser] = React.useState<User | null>(null);
  const [authLoading, setAuthLoading] = React.useState(true);
  const [selfNode, setSelfNode] = React.useState<NodeInfo | null>(null);
  const [peers, setPeers] = React.useState<NodeInfo[]>([]);
  const [eventTick, setEventTick] = React.useState<Record<string, number>>({});
  const [uploads, setUploads] = React.useState<QueuedUploadItem[]>([]);

  const pausedRef = React.useRef<Set<string>>(new Set());
  const cancelledRef = React.useRef<Set<string>>(new Set());
  const controllersRef = React.useRef<Map<string, AbortController>>(new Map());
  const uploadsRef = React.useRef<QueuedUploadItem[]>([]);
  uploadsRef.current = uploads;

  // Register air-gapped Service Worker
  React.useEffect(() => {
    if (typeof window !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  }, []);

  // Fetch public self node identity immediately
  React.useEffect(() => {
    api
      .getSelfNode()
      .then((n) => {
        if (n) setSelfNode(n);
      })
      .catch(() => {});
  }, []);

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

  // Hydrate auth on mount
  React.useEffect(() => {
    const existing = getAccessToken();
    if (!existing) {
      setAuthLoading(false);
      return;
    }
    setToken(existing);
    api
      .me()
      .then((u) => {
        setUser(u);
        setToken(getAccessToken());
        refreshPeers();
      })
      .catch(() => {
        clearTokens();
        setToken("");
        setUser(null);
      })
      .finally(() => setAuthLoading(false));
  }, [refreshPeers]);

  const bumpEvent = React.useCallback((type: string) => {
    setEventTick((prev) => ({ ...prev, [type]: (prev[type] || 0) + 1 }));
  }, []);

  const handleSSE = React.useCallback(
    (msg: SSEMessage) => {
      bumpEvent(msg.type);
      if (msg.type === "drop.received") {
        const name = typeof msg.data?.name === "string" ? msg.data.name : "a new file";
        toast.success(`Quick-Drop received: ${name}`);
      } else if (msg.type === "mesh.peer_online") {
        const name = typeof msg.data?.name === "string" ? msg.data.name : "LAN peer";
        toast.info(`LAN peer online: ${name}`);
        refreshPeers();
      } else if (msg.type === "clipboard.updated") {
        toast.info("LAN Clipboard updated");
      } else if (msg.type === "mesh.beam") {
        const rawURL = typeof msg.data?.url === "string" ? msg.data.url : "";
        const safeURL = isSafeHTTPURL(rawURL) ? rawURL : "";
        const title = typeof msg.data?.title === "string" && msg.data.title ? msg.data.title : "";
        const note = typeof msg.data?.note === "string" ? msg.data.note : "";
        const from =
          typeof msg.data?.from_node_name === "string" && msg.data.from_node_name
            ? msg.data.from_node_name
            : "Paired node";

        if (safeURL) {
          toast(`Beamed from ${from}`, {
            description: title ? `${title} — ${safeURL}` : safeURL,
            duration: 15000,
            action: {
              label: "Open",
              onClick: () => {
                window.open(safeURL, "_blank", "noopener,noreferrer");
              },
            },
          });
        } else if (note) {
          toast(`Note from ${from}`, {
            description: note.length > 140 ? `${note.slice(0, 140)}…` : note,
            duration: 12000,
            action: {
              label: "Copy",
              onClick: () => {
                void safeCopyText(note).then((ok) => {
                  if (ok) toast.success("Copied beamed note");
                });
              },
            },
          });
        }
      }
    },
    [bumpEvent, refreshPeers]
  );

  const sseStatus = useEventStream(user ? token : "", handleSSE);

  // Refresh LAN peer status immediately when returning to the tab or waking from sleep.
  React.useEffect(() => {
    if (!user || typeof window === "undefined") return;
    const onWake = () => {
      if (!document.hidden) {
        void refreshPeers();
      }
    };
    window.addEventListener("online", onWake);
    document.addEventListener("visibilitychange", onWake);
    return () => {
      window.removeEventListener("online", onWake);
      document.removeEventListener("visibilitychange", onWake);
    };
  }, [user, refreshPeers]);

  const loginWithTokens = React.useCallback(
    (u: User, tokens: TokenPair) => {
      saveTokens(tokens);
      setToken(tokens.access_token);
      setUser(u);
      refreshPeers();
    },
    [refreshPeers]
  );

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

    clearTokens();
    setToken("");
    setUser(null);
    setPeers([]);
  }, []);

  const peerDisplayName = React.useCallback(
    (nodeId?: string): string => {
      if (!nodeId) return "This Node";
      if (selfNode && nodeId === selfNode.node_id) return selfNode.name || "This Node";
      const match = peers.find((p) => p.node_id === nodeId);
      return match ? match.name || match.hostname || nodeId.slice(0, 8) : nodeId.slice(0, 8);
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
        const message = err instanceof Error ? err.message : "Upload failed";
        patchUpload(item.clientId, {
          status: "error",
          error: message,
          passphrase: "",
          file: undefined,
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
      patchUpload(clientId, { status: "cancelled", passphrase: "", file: undefined });
    },
    [patchUpload]
  );

  const clearFinishedUploads = React.useCallback(() => {
    setUploads((prev) =>
      prev.filter((u) => u.status === "uploading" || u.status === "queued" || u.status === "paused")
    );
  }, []);

  const authValue = React.useMemo<AuthContextValue>(
    () => ({ user, authLoading, token, loginWithTokens, logout }),
    [user, authLoading, token, loginWithTokens, logout]
  );

  const meshValue = React.useMemo<MeshContextValue>(
    () => ({ selfNode, peers, refreshPeers, peerDisplayName }),
    [selfNode, peers, refreshPeers, peerDisplayName]
  );

  const sseValue = React.useMemo<SSEContextValue>(
    () => ({ sseStatus, eventTick }),
    [sseStatus, eventTick]
  );

  const uploadActionsValue = React.useMemo<UploadActionsValue>(
    () => ({
      enqueueUploads,
      togglePauseUpload,
      cancelUpload,
      clearFinishedUploads,
    }),
    [enqueueUploads, togglePauseUpload, cancelUpload, clearFinishedUploads]
  );

  const uploadValue = React.useMemo<UploadContextValue>(
    () => ({
      uploads,
      ...uploadActionsValue,
    }),
    [uploads, uploadActionsValue]
  );

  return (
    <AuthContext.Provider value={authValue}>
      <MeshContext.Provider value={meshValue}>
        <SSEContext.Provider value={sseValue}>
          <UploadActionsContext.Provider value={uploadActionsValue}>
            <UploadContext.Provider value={uploadValue}>{children}</UploadContext.Provider>
          </UploadActionsContext.Provider>
        </SSEContext.Provider>
      </MeshContext.Provider>
    </AuthContext.Provider>
  );
}

function ThemedToaster() {
  const { resolvedTheme } = useTheme();
  const theme = resolvedTheme === "light" ? "light" : resolvedTheme === "dark" ? "dark" : "system";
  return (
    <Toaster
      theme={theme}
      richColors
      position="bottom-left"
      mobileOffset={{
        bottom: "calc(4.75rem + env(safe-area-inset-bottom, 0px))",
        left: 16,
        right: 16,
      }}
      toastOptions={{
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
