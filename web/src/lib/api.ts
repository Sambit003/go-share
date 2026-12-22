"use client";

export interface User {
  id: string;
  email: string;
  name: string;
  created_at: string;
  updated_at: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

export interface AuthResult {
  user: User;
  tokens: TokenPair;
}

export type EncryptionMode = "none" | "managed" | "passphrase" | "pqc";
export type SyncPolicy = "local" | "replicate";

export interface FileRecord {
  id: string;
  owner_id: string;
  name: string;
  folder_path?: string;
  content_type: string;
  size: number;
  sha256: string;
  sha384?: string;
  description: string;
  encryption_mode: EncryptionMode;
  origin_node_id?: string;
  replicas?: string[];
  sync_policy?: SyncPolicy;
  version?: number;
  parent_file_id?: string;
  deleted_at?: string;
  created_at: string;
  updated_at: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface NodeInfo {
  node_id: string;
  name: string;
  hostname: string;
  os: string;
  arch: string;
  version?: string;
  urls?: string[];
  tls?: boolean;
  signing_key_fp?: string;
  paired?: boolean;
  online?: boolean;
  last_seen_at?: string;
}

export interface PairingOffer {
  node_id: string;
  name: string;
  code: string;
  url?: string;
  fingerprint_sha384: string;
  root_ca_fingerprint_sha256?: string;
  root_ca_fingerprint_short?: string;
  qr_payload?: string;
  qr_svg?: string;
  expires_at: string;
}

export interface MeshPKICertInfo {
  ca_fingerprint_sha256: string;
  ca_fingerprint_sha384: string;
  ca_fingerprint_short?: string;
  hierarchy_version: number;
  legacy_v1_root?: boolean;
  subca_subject_cn?: string;
  subca_not_after?: string;
  has_cross_cert?: boolean;
  cross_cert_not_after?: string;
  allow_cgnat?: boolean;
  san_hostnames: string[];
  san_ips: string[];
  preferred_groups: string[];
  not_after: string;
}

export interface MeshPKIStatus {
  mesh_id: string;
  epoch: number;
  role: "founder" | "standby" | "member" | string;
  primary_node_id?: string;
  standby_node_id?: string;
  has_standby_cross_cert?: boolean;
  standby_cross_not_after?: string;
  ca_exported_at?: number;
  active_bridge_mesh_id?: string;
  cloned_node_detected?: boolean;
  hierarchy_version: number;
  can_sign_subca: boolean;
  can_sign_cross_cert: boolean;
  needs_renewal: boolean;
  clock_offset_sec: number;
  high_water_utc: number;
  cert_info?: MeshPKICertInfo;
}

export interface RotateRootResult {
  old_fingerprint_sha256: string;
  new_fingerprint_sha256: string;
  new_fingerprint_short: string;
  has_transition_cross_cert: boolean;
  upgraded_from_v1: boolean;
}

export interface MeshTransferJob {
  id: string;
  owner_id: string;
  file_id: string;
  file_name?: string;
  file_sha384?: string;
  target_node_id: string;
  status: "pending" | "in_progress" | "completed" | "failed" | "cancelled";
  attempts: number;
  next_retry_at: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface ShareLink {
  id: string;
  file_id: string;
  has_password: boolean;
  expires_at?: string;
  max_downloads?: number;
  download_count: number;
  revoked_at?: string;
  created_at: string;
}

export interface PublicLinkPreview {
  file_name: string;
  size: number;
  content_type: string;
  sha256: string;
  sha384?: string;
  encryption_mode: EncryptionMode;
  has_password?: boolean;
  requires_link_password?: boolean;
  requires_file_passphrase?: boolean;
  expires_at?: string;
  remaining_downloads?: number;
}

export interface ClipboardSnippet {
  id: string;
  kind?: "text" | "image";
  mime_type?: string;
  category?: "text" | "link" | "code" | "color" | "secret" | "image";
  sensitive?: boolean;
  pinned?: boolean;
  text: string;
  size: number;
  sha256?: string;
  origin_node_id?: string;
  seq?: number;
  updated_at_ms?: number;
  created_at: string;
  expires_at: string;
}

export interface ClipboardBridgeStatus {
  available: boolean;
  running: boolean;
  paused: boolean;
  adapter: string;
  owner_id?: string;
  synced_out: number;
  synced_in: number;
  skipped_concealed: number;
  last_sync_at?: string;
  last_error?: string;
}

export interface ClipboardShortcutToken {
  id: string;
  label: string;
  prefix: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string;
}

export interface DropSession {
  id: string;
  owner_id: string;
  pin?: string;
  description?: string;
  max_files: number;
  uploaded: number;
  expires_at: string;
  created_at: string;
  drop_url?: string;
  qr_svg?: string;
}

export interface RoomItem {
  id: string;
  kind: "message" | "file";
  author: string;
  is_host?: boolean;
  text?: string;
  language?: string;
  url?: string;
  file_name?: string;
  content_type?: string;
  size?: number;
  sha384?: string;
  created_at: string;
}

export interface BroadcastRoom {
  code: string;
  name: string;
  allow_guest_post: boolean;
  has_passphrase?: boolean;
  locked?: boolean;
  participants: number;
  item_count: number;
  created_at: string;
  expires_at: string;
  items?: RoomItem[];
  share_url: string;
  qr_url: string;
  is_host?: boolean;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor_id?: string;
  node_id?: string;
  action: string;
  target_id?: string;
  remote_ip?: string;
  detail?: string;
  prev_hash_sha384: string;
  entry_hash_sha384: string;
  algorithm: string;
  key_id: string;
  signature: string;
}

export interface StorageSummary {
  user_used_bytes: number;
  user_quota_bytes: number;
  node_used_bytes: number;
  node_quota_bytes: number;
  local_files: number;
  remote_only_files: number;
  trash_files: number;
  trash_bytes: number;
  version_files: number;
  version_bytes: number;
  reclaimable_files: number;
  reclaimable_bytes: number;
}

export interface FileManifest {
  version: number;
  file_id?: string;
  name: string;
  size: number;
  sha256: string;
  sha384?: string;
  encryption_mode: string;
  signed_at: string;
  algorithm: string;
  key_id: string;
  signature: string;
}

const LEGACY_ACCESS_TOKEN_KEY = "goshare_access_token";
const LEGACY_REFRESH_TOKEN_KEY = "goshare_refresh_token";
const LEGACY_SESSION_TOKEN_KEY = "goshare_token";
const LOGOUT_SYNC_KEY = "goshare_logout_at";

// Keep short-lived access tokens strictly in JS memory; long-lived refresh tokens
// live exclusively in an HttpOnly, SameSite=Strict cookie set by /api/v1/auth/*.
let memoryAccessToken = "";

function purgeLegacyTokenStorage(): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem(LEGACY_ACCESS_TOKEN_KEY);
    localStorage.removeItem(LEGACY_REFRESH_TOKEN_KEY);
    sessionStorage.removeItem(LEGACY_SESSION_TOKEN_KEY);
  } catch {
    // ignore storage quota/privacy mode errors
  }
}

function consumeLegacyRefreshToken(): string {
  if (typeof window === "undefined") return "";
  try {
    const legacy = localStorage.getItem(LEGACY_REFRESH_TOKEN_KEY) || "";
    if (legacy) {
      purgeLegacyTokenStorage();
    }
    return legacy;
  } catch {
    return "";
  }
}

export function getAccessToken(): string {
  return memoryAccessToken;
}

export function saveTokens(tokens: TokenPair): void {
  memoryAccessToken = tokens.access_token || "";
  purgeLegacyTokenStorage();
  if (typeof window !== "undefined") {
    // Never broadcast raw JWTs on window CustomEvent.detail.
    window.dispatchEvent(new Event("goshare:tokens-updated"));
  }
}

export function isAccessTokenExpiringSoon(token: string, leewaySeconds = 30): boolean {
  if (!token) return true;
  try {
    const parts = token.split(".");
    if (parts.length < 2) return false;
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded)) as { exp?: number };
    if (typeof payload.exp !== "number") return false;
    return Date.now() >= (payload.exp - leewaySeconds) * 1000;
  } catch {
    return false;
  }
}

export function clearTokens(broadcastLogout = false): void {
  memoryAccessToken = "";
  purgeLegacyTokenStorage();
  if (typeof window !== "undefined") {
    if (broadcastLogout) {
      try {
        localStorage.setItem(LOGOUT_SYNC_KEY, String(Date.now()));
      } catch {
        // ignore
      }
    }
    window.dispatchEvent(new Event("goshare:tokens-cleared"));
  }
}

export class APIError extends Error {
  status: number;
  code: string;
  field?: string;
  constructor(status: number, code: string, message: string, field?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.field = field;
  }
}

let refreshPromise: Promise<boolean> | null = null;

async function tryRefreshTokens(): Promise<boolean> {
  if (refreshPromise) return refreshPromise;
  const legacyRT = consumeLegacyRefreshToken();
  refreshPromise = (async () => {
    try {
      const resp = await fetch("/api/v1/auth/refresh", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-GoShare-Client": "web",
        },
        body: legacyRT ? JSON.stringify({ refresh_token: legacyRT }) : "{}",
      });
      if (!resp.ok) {
        if (resp.status === 401 || resp.status === 403) {
          clearTokens(false);
        }
        return false;
      }
      const data = await resp.json();
      if (data?.tokens?.access_token) {
        saveTokens(data.tokens);
        return true;
      }
      return false;
    } catch {
      return false;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

export async function refreshAccessToken(): Promise<string> {
  const ok = await tryRefreshTokens();
  return ok ? getAccessToken() : "";
}

function formatNetworkUnreachableMessage(): string {
  if (typeof window === "undefined") {
    return "Cannot reach Go-Share server — verify 'go-share serve' is running.";
  }
  const { protocol, hostname, port, host } = window.location;
  if (hostname.toLowerCase().endsWith(".local")) {
    const localFallback = `${protocol}//localhost${port ? `:${port}` : ""}`;
    return `Cannot reach ${host} (.local mDNS did not resolve). Open ${localFallback} on this PC or use the node's LAN IP.`;
  }
  return `Cannot reach Go-Share server at ${host} — verify 'go-share serve' is running.`;
}

export async function apiFetch(path: string, init: RequestInit = {}, retryAuth = true): Promise<Response> {
  const headers = new Headers(init.headers);
  if (!headers.has("X-GoShare-Client")) {
    headers.set("X-GoShare-Client", "web");
  }
  const token = getAccessToken();
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const reqInit: RequestInit = { ...init, headers, credentials: "same-origin" };
  let resp: Response;
  try {
    resp = await fetch(path, reqInit);
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new APIError(0, "network_unreachable", formatNetworkUnreachableMessage());
  }
  // Do not auto-refresh on credential/refresh endpoints to avoid loops or masking bad passwords.
  const skipAutoRefresh =
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/register" ||
    path === "/api/v1/auth/refresh" ||
    path === "/api/v1/auth/logout" ||
    path === "/api/v1/auth/verify-password";
  if (resp.status === 401 && retryAuth && !skipAutoRefresh) {
    void resp.body?.cancel().catch(() => {});
    const ok = await tryRefreshTokens();
    if (ok) {
      headers.set("Authorization", `Bearer ${getAccessToken()}`);
      try {
        return await fetch(path, { ...init, headers, credentials: "same-origin" });
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          throw err;
        }
        throw new APIError(0, "network_unreachable", formatNetworkUnreachableMessage());
      }
    }
  }
  return resp;
}

export async function apiJSON<T>(path: string, init: RequestInit = {}): Promise<T> {
  const resp = await apiFetch(path, init);
  if (resp.status === 204) {
    return undefined as T;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new APIError(resp.status, data.code || "api_error", data.error || `HTTP ${resp.status}`, data.field);
  }
  return data as T;
}

export const api = {
  // Public node identity
  getSelfNode: () => fetch("/api/v1/mesh/self").then((r) => (r.ok ? (r.json() as Promise<NodeInfo>) : null)),

  // Auth
  login: (email: string, password: string) =>
    apiJSON<AuthResult>("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    }),
  register: (email: string, name: string, password: string) =>
    apiJSON<AuthResult>("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, name, password }),
    }),
  me: async (): Promise<User> => {
    const res = await apiJSON<{ user: User } | User>("/api/v1/auth/me");
    return "user" in res ? res.user : res;
  },
  logout: async (): Promise<void> => {
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-GoShare-Client": "web" },
      });
    } catch {
      // ignore network failure on logout
    }
  },
  verifyPassword: async (password: string) => {
    if (isAccessTokenExpiringSoon(getAccessToken(), 15)) {
      await tryRefreshTokens();
    }
    return apiJSON<{ verified: boolean; sudo_token: string; expires_at: string }>("/api/v1/auth/verify-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
  },

  // Files & Folders
  listFiles: (
    params: { q?: string; folder?: string; scope?: "mesh" | "local"; limit?: number; offset?: number },
    signal?: AbortSignal
  ) => {
    const qs = new URLSearchParams();
    qs.set("limit", String(params.limit ?? 100));
    if (params.offset) qs.set("offset", String(params.offset));
    if (params.q) qs.set("q", params.q);
    if (params.folder) qs.set("folder", params.folder);
    if (params.scope === "local") qs.set("scope", "local");
    return apiJSON<Page<FileRecord>>(`/api/v1/files?${qs.toString()}`, { signal });
  },
  updateFile: (id: string, body: { name?: string; description?: string }) =>
    apiJSON<FileRecord>(`/api/v1/files/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  deleteFile: (id: string) => apiJSON<void>(`/api/v1/files/${encodeURIComponent(id)}`, { method: "DELETE" }),
  moveToTrash: (id: string) =>
    apiJSON<FileRecord>(`/api/v1/files/${encodeURIComponent(id)}/trash`, { method: "POST" }),
  restoreFromTrash: (id: string) =>
    apiJSON<FileRecord>(`/api/v1/files/${encodeURIComponent(id)}/restore`, { method: "POST" }),
  listTrash: (signal?: AbortSignal) =>
    apiJSON<{ items: FileRecord[]; total: number; retention_days: number }>("/api/v1/files/trash", { signal }),
  emptyTrash: (sudoToken?: string) => {
    const headers: Record<string, string> = {};
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<{ purged: number }>("/api/v1/files/trash", { method: "DELETE", headers });
  },
  listVersions: (id: string) =>
    apiJSON<{ items: FileRecord[]; total: number }>(`/api/v1/files/${encodeURIComponent(id)}/versions`),
  restoreVersion: (id: string, versionId: string) =>
    apiJSON<FileRecord>(`/api/v1/files/${encodeURIComponent(id)}/versions/${encodeURIComponent(versionId)}/restore`, {
      method: "POST",
    }),
  evictLocalCopy: (id: string) =>
    apiJSON<FileRecord>(`/api/v1/files/${encodeURIComponent(id)}/evict`, { method: "POST" }),
  getStorageSummary: () => apiJSON<StorageSummary>("/api/v1/system/storage"),
  createStreamToken: (id: string, ttl_seconds = 14400) =>
    apiJSON<{ token: string; stream_path: string; stream_url: string; expires_at: string }>(
      `/api/v1/files/${encodeURIComponent(id)}/stream-token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ttl_seconds }),
      }
    ),
  getManifest: (id: string) => apiJSON<FileManifest>(`/api/v1/files/${encodeURIComponent(id)}/manifest`),
  dedupCheck: (payload: { sha256?: string[]; sha384?: string[] }, signal?: AbortSignal) =>
    apiJSON<{ existing_sha256: string[]; existing_sha384: string[] }>("/api/v1/files/dedup-check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    }),
  downloadSelectedArchive: (file_ids: string[], archive_name?: string) =>
    apiFetch("/api/v1/files/archive", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file_ids, archive_name }),
    }),

  // Sharing
  createShareLink: (
    fileId: string,
    body: { expires_in_seconds?: number; max_downloads?: number; password?: string }
  ) =>
    apiJSON<{ link: ShareLink; token: string; share_url?: string }>(`/api/v1/files/${encodeURIComponent(fileId)}/links`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  listShareLinks: (fileId: string) =>
    apiJSON<{ items: ShareLink[] }>(`/api/v1/files/${encodeURIComponent(fileId)}/links`),
  revokeShareLink: (linkId: string) =>
    apiJSON<void>(`/api/v1/links/${encodeURIComponent(linkId)}`, { method: "DELETE" }),
  shareWithUser: (fileId: string, email: string, role: "viewer" | "editor") =>
    apiJSON<unknown>(`/api/v1/files/${encodeURIComponent(fileId)}/shares`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, role }),
    }),

  // Public share link
  inspectPublicLink: async (token: string, signal?: AbortSignal): Promise<PublicLinkPreview> => {
    const resp = await fetch(`/api/v1/s/${encodeURIComponent(token)}`, { signal });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "link_error", data.error || `HTTP ${resp.status}`);
    return data as PublicLinkPreview;
  },
  getPublicManifest: async (token: string, signal?: AbortSignal): Promise<FileManifest> => {
    const resp = await fetch(`/api/v1/s/${encodeURIComponent(token)}/manifest`, { signal });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "manifest_error", data.error || `HTTP ${resp.status}`);
    return data as FileManifest;
  },

  // LAN Mesh
  listPeers: () => apiJSON<{ self: NodeInfo; peers: NodeInfo[] }>("/api/v1/mesh/peers"),
  startPairing: (ttlSeconds = 300, sudoToken?: string) => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<PairingOffer>("/api/v1/mesh/pair/start", {
      method: "POST",
      headers,
      body: JSON.stringify({ ttl_seconds: ttlSeconds }),
    });
  },
  cancelPairing: () =>
    apiJSON<void>("/api/v1/mesh/pair/start", {
      method: "DELETE",
    }),
  acceptPairing: (
    peer_url: string,
    code: string,
    expected_fingerprint?: string,
    expected_root_ca_fp?: string
  ) =>
    apiJSON<NodeInfo>("/api/v1/mesh/pair/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        peer_url,
        code,
        expected_fingerprint: expected_fingerprint || undefined,
        expected_root_ca_fp: expected_root_ca_fp || undefined,
      }),
    }),
  getPKIStatus: (signal?: AbortSignal) => apiJSON<MeshPKIStatus>("/api/v1/mesh/pki/status", { signal }),
  rotateRootCA: (sudoToken?: string) => {
    const headers: Record<string, string> = {};
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<RotateRootResult>("/api/v1/mesh/pki/rotate-root", {
      method: "POST",
      headers,
    });
  },
  unpairPeer: (nodeId: string, sudoToken?: string) => {
    const headers: Record<string, string> = {};
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<void>(`/api/v1/mesh/peers/${encodeURIComponent(nodeId)}`, {
      method: "DELETE",
      headers,
    });
  },
  pushFile: async (
    file_id: string,
    target_node_id: string
  ): Promise<{ queued: boolean; file?: FileRecord; job?: MeshTransferJob }> => {
    const resp = await apiFetch("/api/v1/mesh/push", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file_id, target_node_id, queue_if_offline: true }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "push_error", data.error || `HTTP ${resp.status}`);
    if (resp.status === 202) return { queued: true, job: data.job };
    return { queued: false, file: data as FileRecord };
  },
  broadcastFile: async (
    file_id: string
  ): Promise<{
    broadcast: boolean;
    file_id: string;
    total_peers: number;
    pushed: string[];
    queued: string[];
    skipped: string[];
    failed: Array<{ node_id: string; name?: string; error: string }>;
    jobs: MeshTransferJob[];
    file?: FileRecord;
  }> => {
    const resp = await apiFetch("/api/v1/mesh/broadcast", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file_id, queue_if_offline: true }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "broadcast_error", data.error || `HTTP ${resp.status}`);
    return data;
  },
  beamToNodes: (payload: {
    url?: string;
    title?: string;
    note?: string;
    target_node_id?: string;
    all?: boolean;
  }) =>
    apiJSON<{
      id: string;
      total_peers: number;
      delivered: string[];
      failed: Array<{ node_id: string; name?: string; error: string }>;
    }>("/api/v1/mesh/beam", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  listTransfers: () => apiJSON<{ items: MeshTransferJob[] }>("/api/v1/mesh/transfers"),
  cancelTransfer: (id: string) =>
    apiJSON<void>(`/api/v1/mesh/transfers/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // RAM Clipboard v2 (history ring, images, native OS bridge, scoped shortcut tokens)
  getClipboard: async (signal?: AbortSignal): Promise<ClipboardSnippet | null> => {
    const resp = await apiFetch("/api/v1/clipboard", { signal });
    if (resp.status === 404) return null;
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "clipboard_error", data.error || `HTTP ${resp.status}`);
    return data as ClipboardSnippet;
  },
  listClipboardHistory: (signal?: AbortSignal) =>
    apiJSON<{ items: ClipboardSnippet[]; max_items: number; max_ram_bytes: number }>("/api/v1/clipboard/history", { signal }),
  setClipboard: (text: string, ttl_seconds: number, gossip: boolean, target_node_id?: string) =>
    apiJSON<ClipboardSnippet>("/api/v1/clipboard", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        ttl_seconds,
        gossip,
        target_node_id: target_node_id || undefined,
      }),
    }),
  setClipboardImage: async (
    blob: Blob,
    ttl_seconds: number,
    gossip: boolean,
    target_node_id?: string
  ): Promise<ClipboardSnippet> => {
    const fd = new FormData();
    const ext = blob.type === "image/jpeg" ? "jpg" : blob.type === "image/webp" ? "webp" : "png";
    fd.append("image", blob, `clipboard.${ext}`);
    fd.append("ttl_seconds", String(ttl_seconds));
    fd.append("gossip", String(gossip));
    if (target_node_id) fd.append("target_node_id", target_node_id);
    const resp = await apiFetch("/api/v1/clipboard/image", { method: "POST", body: fd });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "clipboard_image_error", data.error || `HTTP ${resp.status}`);
    return data as ClipboardSnippet;
  },
  fetchClipboardItemBlob: async (id: string, signal?: AbortSignal): Promise<Blob> => {
    const resp = await apiFetch(`/api/v1/clipboard/items/${encodeURIComponent(id)}/content`, { signal });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw new APIError(resp.status, data.code || "clipboard_content_error", data.error || `HTTP ${resp.status}`);
    }
    return resp.blob();
  },
  pinClipboardItem: (id: string, pinned: boolean) =>
    apiJSON<ClipboardSnippet>(`/api/v1/clipboard/items/${encodeURIComponent(id)}/pin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pinned }),
    }),
  deleteClipboardItem: (id: string) =>
    apiJSON<void>(`/api/v1/clipboard/items/${encodeURIComponent(id)}`, { method: "DELETE" }),
  deleteClipboard: () => apiJSON<void>("/api/v1/clipboard", { method: "DELETE" }),
  getClipboardBridge: (signal?: AbortSignal) =>
    apiJSON<ClipboardBridgeStatus>("/api/v1/clipboard/bridge", { signal }),
  toggleClipboardBridge: (enabled: boolean) =>
    apiJSON<ClipboardBridgeStatus>("/api/v1/clipboard/bridge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),
  listShortcutTokens: (signal?: AbortSignal) =>
    apiJSON<{ items: ClipboardShortcutToken[] }>("/api/v1/clipboard/shortcut-tokens", { signal }),
  createShortcutToken: (label: string, ttl_days: number, sudoToken?: string) => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<{ item: ClipboardShortcutToken; token: string }>("/api/v1/clipboard/shortcut-tokens", {
      method: "POST",
      headers,
      body: JSON.stringify({ label, ttl_days }),
    });
  },
  revokeShortcutToken: (id: string) =>
    apiJSON<void>(`/api/v1/clipboard/shortcut-tokens/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Quick-Drop PIN
  createDropSession: (ttl_seconds: number, max_files: number) =>
    apiJSON<DropSession>("/api/v1/drop-sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ttl_seconds, max_files }),
    }),
  listDropSessions: (signal?: AbortSignal) => apiJSON<{ items: DropSession[] }>("/api/v1/drop-sessions", { signal }),
  closeDropSession: (id: string) =>
    apiJSON<void>(`/api/v1/drop-sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  guestDropUpload: async (pin: string, file: File): Promise<FileRecord> => {
    const fd = new FormData();
    fd.append("file", file, file.name);
    const resp = await fetch(`/api/v1/drop/${encodeURIComponent(pin)}`, { method: "POST", body: fd });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "drop_error", data.error || `HTTP ${resp.status}`);
    return data as FileRecord;
  },

  // Live LAN Broadcast Rooms
  createRoom: (payload: { name?: string; ttl_seconds?: number; allow_guest_post?: boolean; passphrase?: string }) =>
    apiJSON<BroadcastRoom>("/api/v1/rooms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  listRooms: () => apiJSON<{ items: BroadcastRoom[] }>("/api/v1/rooms"),
  closeRoom: (code: string) =>
    apiJSON<void>(`/api/v1/rooms/${encodeURIComponent(code)}`, { method: "DELETE" }),
  getRoom: async (code: string, signal?: AbortSignal, roomToken?: string): Promise<BroadcastRoom> => {
    const headers: Record<string, string> = {};
    if (roomToken) headers["X-Room-Token"] = roomToken;
    const resp = await apiFetch(`/api/v1/rooms/${encodeURIComponent(code)}`, { signal, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "room_error", data.error || `HTTP ${resp.status}`);
    return data as BroadcastRoom;
  },
  unlockRoom: async (code: string, passphrase: string): Promise<{ room: BroadcastRoom; room_token: string }> => {
    const resp = await apiFetch(`/api/v1/rooms/${encodeURIComponent(code)}/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "room_error", data.error || `HTTP ${resp.status}`);
    return data as { room: BroadcastRoom; room_token: string };
  },
  postRoomMessage: async (
    code: string,
    payload: { text?: string; url?: string; author?: string; language?: string },
    signal?: AbortSignal,
    roomToken?: string
  ): Promise<RoomItem> => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (roomToken) headers["X-Room-Token"] = roomToken;
    const resp = await apiFetch(`/api/v1/rooms/${encodeURIComponent(code)}/messages`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "room_error", data.error || `HTTP ${resp.status}`);
    return data as RoomItem;
  },
  postRoomFile: async (
    code: string,
    file: File,
    author?: string,
    signal?: AbortSignal,
    roomToken?: string
  ): Promise<RoomItem> => {
    const fd = new FormData();
    if (author) fd.append("author", author);
    fd.append("file", file, file.name);
    const headers: Record<string, string> = {};
    if (roomToken) headers["X-Room-Token"] = roomToken;
    const resp = await apiFetch(`/api/v1/rooms/${encodeURIComponent(code)}/files`, {
      method: "POST",
      headers,
      body: fd,
      signal,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new APIError(resp.status, data.code || "room_error", data.error || `HTTP ${resp.status}`);
    return data as RoomItem;
  },

  // System & Audit
  getNetworkInfo: (signal?: AbortSignal) => apiJSON<Record<string, unknown>>("/api/v1/system/network", { signal }),
  getCryptoInfo: (signal?: AbortSignal) => apiJSON<Record<string, unknown>>("/api/v1/system/crypto", { signal }),
  getAuditLog: (limit = 50, offset = 0, signal?: AbortSignal) =>
    apiJSON<Page<AuditEntry>>(`/api/v1/system/audit?limit=${limit}&offset=${offset}`, { signal }),
};
