"use client";

import {
  ClientDeviceIdentity,
  getCachedClientDeviceIdentity,
  resolveClientDeviceIdentity,
} from "./device-identity";
import { translateAPIError } from "./friendly-error";

export interface User {
  id: string;
  email: string;
  name: string;
  role?: "admin" | "member" | string;
  created_at: string;
  updated_at: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token?: string;
  token_type?: string;
  expires_in: number;
}

export interface AuthResult {
  user: User;
  tokens: TokenPair;
  sudo_token?: string;
  access_token?: string;
  expires_in?: number;
}

export interface SetupStatus {
  needs_setup: boolean;
  registration_open: boolean;
  quick_mode: boolean;
  tls_mode: "auto" | "off" | "custom" | string;
  wan_mode: "off" | "overlay" | "tsnet" | "guest-funnel" | string;
  trust_url?: string;
  quick_drop_url?: string;
  mdns_url?: string;
}

export interface DiscoveryTelemetry {
  mdns_active: boolean;
  backend: "bonjour" | "multicast" | "off" | string;
  hostname?: string;
  interface?: string;
  ip?: string;
  last_error?: string;
}

export interface ConnectedDevice {
  id?: string;
  device_id: string;
  device_name: string;
  device_model?: string;
  platform: string;
  ip?: string;
  user_agent?: string;
  connected_at?: string;
  last_seen?: string;
  last_seen_at?: string;
  tabs?: number;
  tab_count?: number;
  online?: boolean;
}

export interface NearbyDevice {
  id: string;
  kind: "mesh_node" | "client_device" | "localsend_device";
  name: string;
  custom_name?: string;
  device_model?: string;
  platform?: string;
  os?: string;
  paired?: boolean;
  online: boolean;
  url?: string;
  ip?: string;
  transport?: "lan" | "overlay" | "lan_direct" | "wan_overlay" | string;
  overlay_fqdn?: string;
  last_seen?: string;
}

export interface GuestFunnelStatus {
  enabled: boolean;
  running: boolean;
  public_url: string;
  max_upload_bytes: number;
  rate_limit_rps: number;
  last_error?: string;
}

export type AutoUpdateMode = "off" | "check" | "apply" | "mesh";
export type RolloutState = "idle" | "running" | "completed" | "failed" | "halted";
export type NodeRolloutState =
  | "pending"
  | "downloading"
  | "relaying"
  | "draining"
  | "verifying"
  | "restarting"
  | "healthy"
  | "skipped"
  | "rolled_back"
  | "failed";

export interface NodeRolloutStatus {
  node_id: string;
  name: string;
  self: boolean;
  goos: string;
  goarch: string;
  from_version: string;
  target_version: string;
  state: NodeRolloutState;
  message?: string;
  updated_at?: string;
}

export interface UpdateRolloutStatus {
  id: string;
  state: RolloutState;
  target_version?: string;
  scope?: "self" | "mesh";
  started_at?: string;
  finished_at?: string;
  error?: string;
  nodes: NodeRolloutStatus[];
}

export interface UpdateStatus {
  current_version: string;
  goos: string;
  goarch: string;
  mode: AutoUpdateMode;
  interval_seconds: number;
  repo: string;
  allow_mesh: boolean;
  has_pinned_key: boolean;
  can_self_update: boolean;
  last_checked_at?: string;
  latest_version?: string;
  release_url?: string;
  update_available: boolean;
  check_error?: string;
  rollout?: UpdateRolloutStatus | null;
}

export interface UpdateConfigPatch {
  mode?: AutoUpdateMode;
  interval_seconds?: number;
  allow_mesh?: boolean;
}

export interface UpdateRolloutRequest {
  scope: "self" | "mesh";
  target_version?: string;
  force?: boolean;
  peer_ids?: string[];
}

export interface NearbyResponse {
  discovery?: DiscoveryTelemetry;
  devices: NearbyDevice[];
}

export interface LocalSendStatus {
  enabled: boolean;
  running: boolean;
  alias: string;
  port: number;
  fingerprint: string;
  pin_enabled: boolean;
  auto_accept: boolean;
  target_folder: string;
  discovered_count: number;
  last_error?: string;
}

export interface LocalSendConfigUpdate {
  enabled?: boolean;
  alias?: string;
  pin?: string;
  clear_pin?: boolean;
  auto_accept?: boolean;
  target_folder?: string;
}

export interface LocalSendDecisionResult {
  status: "accepted" | "declined";
}

export interface LocalSendSendResult {
  status: "sent";
}

export interface MobileQRHandoff {
  handoff_id: string;
  claim_url: string;
  trust_claim_url?: string;
  qr_svg?: string;
  trust_qr_svg?: string;
  mdns_url?: string;
  mdns_qr_svg?: string;
  mdns_trust_url?: string;
  mdns_trust_qr_svg?: string;
  expires_at: string;
  ttl_seconds?: number;
}

export interface MobileClaimResult {
  access_token: string;
  expires_in: number;
  tokens?: TokenPair;
  user: User;
  device_id?: string;
}

export interface QuickStagedFile {
  id: string;
  name: string;
  size_bytes: number;
}

export interface QuickSessionInfo {
  active: boolean;
  host_name: string;
  verification_code?: string;
  expires_at?: string;
  staged_files?: QuickStagedFile[];
}

export interface QuickVerifyResult {
  token: string;
  expires_at?: string;
  staged_files?: QuickStagedFile[];
}

export interface DropReceivedFile {
  id: string;
  filename: string;
  size_bytes: number;
  sender_name?: string;
  note?: string;
  folder_path?: string;
  created_at: string;
}

export interface DropPinInfo {
  session_id: string;
  host_name: string;
  description?: string;
  folder_path?: string;
  remaining_files: number;
  remaining_bytes: number;
  max_file_bytes: number;
  expires_at: string;
  drop_token: string;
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
  custom_name?: string;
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
  discovery?: DiscoveryTelemetry;
}

export type MeshNodeInfo = NodeInfo;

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
  url?: string;
  token?: string;
  scope?: "lan" | "overlay" | "public" | string;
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
  origin_device_name?: string;
  seq?: number;
  updated_at_ms?: number;
  created_at: string;
  expires_at: string;
}

export interface ClipboardBridgeStatus {
  available: boolean;
  running: boolean;
  paused: boolean;
  enabled?: boolean;
  bound?: boolean;
  default_on?: boolean;
  adapter: string;
  owner_id?: string;
  synced_out: number;
  synced_in: number;
  pushed_count?: number;
  applied_count?: number;
  skipped_concealed: number;
  last_sync_at?: string;
  last_synced_at?: string;
  last_direction?: "pushed" | "applied" | "";
  last_peer?: string;
  last_error?: string;
  password_safe?: boolean;
  warning?: string;
  state_reason?: string;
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
  folder_path?: string;
  max_files: number;
  uploaded: number;
  expires_at: string;
  created_at: string;
  drop_url?: string;
  qr_svg?: string;
  received_files?: DropReceivedFile[];
  scope?: "lan" | "overlay" | "public" | string;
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

export type ClientDeviceInfo = ClientDeviceIdentity;

export function getOrCreateClientDeviceInfo(): ClientDeviceInfo {
  return getCachedClientDeviceIdentity();
}

function normalizeAuthResult(raw: Record<string, unknown>): AuthResult {
  const user = raw.user as User;
  const nested = raw.tokens as TokenPair | undefined;
  const accessToken =
    (nested && typeof nested.access_token === "string" && nested.access_token) ||
    (typeof raw.access_token === "string" ? raw.access_token : "");
  const expiresIn =
    (nested && typeof nested.expires_in === "number" ? nested.expires_in : undefined) ??
    (typeof raw.expires_in === "number" ? raw.expires_in : 900);
  const tokens: TokenPair = nested?.access_token
    ? nested
    : {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
      };
  return {
    user,
    tokens,
    access_token: accessToken,
    expires_in: expiresIn,
    sudo_token: typeof raw.sudo_token === "string" ? raw.sudo_token : undefined,
  };
}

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

function notifyLocalClipboardWrite(): void {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event("goshare:clipboard-local-write"));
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
  detail?: string;
  constructor(status: number, code: string, message: string, field?: string, detail?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.field = field;
    this.detail = detail;
  }
}

function makeAPIError(
  status: number,
  code: string | undefined,
  rawMessage: string | undefined,
  field?: string,
  context: "upload" | "download" | "auth" | "general" = "general"
): APIError {
  const translated = translateAPIError(status, code, rawMessage, context);
  return new APIError(status, code || "api_error", translated.message, field, translated.detail);
}

function isGuestOptionalProbePath(path: string): boolean {
  return (
    path === "/api/v1/mesh/self" ||
    path === "/api/v1/auth/setup-status" ||
    path === "/api/v1/auth/refresh"
  );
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
        // 404 means /api/v1/auth/* is intentionally unmounted (e.g. --wan=guest-funnel): stay completely silent.
        if (resp.status === 404) {
          return false;
        }
        if (resp.status === 401 || resp.status === 403) {
          clearTokens(false);
        }
        return false;
      }
      const data = await resp.json();
      const accessTok = data?.tokens?.access_token || data?.access_token;
      if (accessTok) {
        saveTokens(
          data?.tokens?.access_token
            ? data.tokens
            : { access_token: accessTok, token_type: "Bearer", expires_in: data?.expires_in || 900 }
        );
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
    return "Can't reach Go-Share right now — make sure it's still running and you're on the same Wi-Fi.";
  }
  const { protocol, hostname, port, host } = window.location;
  if (hostname.toLowerCase().endsWith(".local")) {
    const localFallback = `${protocol}//localhost${port ? `:${port}` : ""}`;
    return `Can't reach this device at ${host}. Try opening ${localFallback} on this computer or use its Wi-Fi address.`;
  }
  return `Can't reach Go-Share right now at ${host} — make sure it's still running and you're on the same Wi-Fi.`;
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
  // Do not auto-refresh on credential/refresh/guest-probe endpoints to avoid loops or masking bad passwords.
  const skipAutoRefresh =
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/register" ||
    path === "/api/v1/auth/refresh" ||
    path === "/api/v1/auth/logout" ||
    path === "/api/v1/auth/verify-password" ||
    isGuestOptionalProbePath(path);
  if (resp.status === 404 && isGuestOptionalProbePath(path)) {
    return resp;
  }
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
    throw makeAPIError(resp.status, data.code || "api_error", data.error, data.field);
  }
  return data as T;
}

export const api = {
  // Public node identity & setup status (404-tolerant on --wan=guest-funnel)
  getSelfNode: () =>
    fetch("/api/v1/mesh/self")
      .then((r) => (r.ok ? (r.json() as Promise<NodeInfo>) : null))
      .catch(() => null),
  probeSetupStatus: (signal?: AbortSignal): Promise<{ status: SetupStatus | null; notFound: boolean }> =>
    fetch("/api/v1/auth/setup-status", { signal })
      .then(async (r) => {
        if (r.status === 404) {
          return { status: null, notFound: true };
        }
        if (!r.ok) {
          return { status: null, notFound: false };
        }
        const data = (await r.json().catch(() => null)) as SetupStatus | null;
        return { status: data, notFound: false };
      })
      .catch(() => ({ status: null, notFound: false })),
  getSetupStatus: (signal?: AbortSignal) =>
    fetch("/api/v1/auth/setup-status", { signal })
      .then((r) => (r.ok ? (r.json() as Promise<SetupStatus>) : null))
      .catch(() => null),

  // Auth
  login: async (email: string, password: string): Promise<AuthResult> => {
    const raw = await apiJSON<Record<string, unknown>>("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    return normalizeAuthResult(raw);
  },
  register: async (email: string, name: string, password: string): Promise<AuthResult> => {
    const raw = await apiJSON<Record<string, unknown>>("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, name, password }),
    });
    return normalizeAuthResult(raw);
  },
  me: async (): Promise<User> => {
    const res = await apiJSON<{ user: User } | User>("/api/v1/auth/me");
    return "user" in res ? res.user : res;
  },

  // Admin User Management
  listAdminUsers: (signal?: AbortSignal) =>
    apiJSON<{ items: User[] }>("/api/v1/admin/users", { signal }),
  createAdminUser: (payload: { email: string; name: string; password: string; role: "admin" | "member" }) =>
    apiJSON<User>("/api/v1/admin/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  updateAdminUserRole: (id: string, role: "admin" | "member") =>
    apiJSON<User>(`/api/v1/admin/users/${encodeURIComponent(id)}/role`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ role }),
    }),

  // Mobile QR Sign-In & Connected Devices
  createMobileQR: (forTrustOnboarding = false) =>
    apiJSON<MobileQRHandoff>("/api/v1/auth/mobile-qr", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ for_trust_onboarding: forTrustOnboarding }),
    }),
  claimMobileQR: async (payload: {
    token: string;
    device_id?: string;
    device_name?: string;
    device_model?: string;
    platform?: string;
  }): Promise<AuthResult & { device_id?: string }> => {
    const identity = await resolveClientDeviceIdentity(250);
    const body = {
      token: payload.token,
      device_id: payload.device_id || identity.deviceId,
      device_name: payload.device_name || identity.deviceName,
      device_model: payload.device_model ?? identity.deviceModel,
      platform: payload.platform || identity.platform,
    };
    const resp = await fetch("/api/v1/auth/mobile-claim", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-GoShare-Client": "web" },
      body: JSON.stringify(body),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw makeAPIError(resp.status, data.code || "claim_error", data.error, undefined, "auth");
    }
    return {
      ...normalizeAuthResult(data),
      device_id: typeof data.device_id === "string" ? data.device_id : body.device_id,
    };
  },
  cancelMobileQR: (handoffId: string) =>
    apiJSON<void>(`/api/v1/auth/mobile-qr/${encodeURIComponent(handoffId)}`, { method: "DELETE" }),
  listConnectedDevices: (signal?: AbortSignal) =>
    apiJSON<{ devices?: ConnectedDevice[]; items?: ConnectedDevice[] }>("/api/v1/devices", { signal }).then(
      (res) => res.devices || res.items || []
    ),
  renameDevice: (deviceId: string, deviceName: string) =>
    apiJSON<ConnectedDevice>(`/api/v1/devices/${encodeURIComponent(deviceId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_name: deviceName }),
    }),
  disconnectDevice: (deviceId: string) =>
    apiJSON<void>(`/api/v1/devices/${encodeURIComponent(deviceId)}`, { method: "DELETE" }),
  beamFileToDevice: (deviceId: string, fileId: string) =>
    apiJSON<{ offered?: boolean; download_url?: string }>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/beam-file`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file_id: fileId }),
      }
    ),

  // Unified Nearby Devices & Discovery
  getNearby: (signal?: AbortSignal) => apiJSON<NearbyResponse>("/api/v1/nearby", { signal }),
  scanNearby: () => apiJSON<NearbyResponse>("/api/v1/nearby/scan", { method: "POST" }),

  // LocalSend v2 Interop Bridge
  getLocalSendStatus: (signal?: AbortSignal) =>
    apiJSON<LocalSendStatus>("/api/v1/system/compat/localsend", { signal }),
  updateLocalSendConfig: (payload: LocalSendConfigUpdate) =>
    apiJSON<LocalSendStatus>("/api/v1/system/compat/localsend", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  decideLocalSendSession: (sessionId: string, accept: boolean) =>
    apiJSON<LocalSendDecisionResult>(
      `/api/v1/compat/localsend/sessions/${encodeURIComponent(sessionId)}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ accept }),
      }
    ),
  sendToLocalSendPeer: async (
    peerId: string,
    fileId: string,
    pin?: string
  ): Promise<LocalSendSendResult> => {
    if (isAccessTokenExpiringSoon(getAccessToken(), 15)) {
      await tryRefreshTokens();
    }
    const doSend = () =>
      apiFetch(
        "/api/v1/compat/localsend/send",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            peer_id: peerId,
            file_id: fileId,
            pin: pin || undefined,
          }),
        },
        false
      );
    let resp = await doSend();
    let data = await resp.json().catch(() => ({}));
    // Only refresh-and-retry on Go-Share JWT auth failure, never on remote LocalSend 401 PIN required.
    if (resp.status === 401 && data?.code !== "pin_required") {
      const ok = await tryRefreshTokens();
      if (ok) {
        resp = await doSend();
        data = await resp.json().catch(() => ({}));
      }
    }
    if (!resp.ok) {
      throw makeAPIError(resp.status, data.code || "localsend_send_error", data.error, data.field);
    }
    return data as LocalSendSendResult;
  },

  // Zero-CA Quick Drop (--quick)
  getQuickInfo: async (nonce: string, signal?: AbortSignal): Promise<QuickSessionInfo> => {
    const resp = await fetch(`/api/v1/quick/info?s=${encodeURIComponent(nonce)}`, { signal });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "quick_error", data.error);
    return data as QuickSessionInfo;
  },
  verifyQuickPin: async (nonce: string, pin: string): Promise<QuickVerifyResult> => {
    const resp = await fetch("/api/v1/quick/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nonce, pin }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "quick_verify_error", data.error);
    return data as QuickVerifyResult;
  },
  uploadQuickFile: (
    quickToken: string,
    file: File,
    onProgress?: (loaded: number, total: number) => void,
    signal?: AbortSignal
  ): Promise<FileRecord> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/v1/quick/upload", true);
      xhr.setRequestHeader("X-GoShare-Quick-Token", quickToken);
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) onProgress(ev.loaded, ev.total);
      };
      const onAbort = () => xhr.abort();
      if (signal) {
        if (signal.aborted) {
          xhr.abort();
          reject(new DOMException("Aborted", "AbortError"));
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }
      xhr.onload = () => {
        signal?.removeEventListener("abort", onAbort);
        let data: Record<string, unknown> = {};
        try {
          data = JSON.parse(xhr.responseText || "{}");
        } catch {
          // ignore
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data as unknown as FileRecord);
        } else {
          reject(
            makeAPIError(
              xhr.status,
              String(data.code || "quick_upload_error"),
              typeof data.error === "string" ? data.error : undefined,
              undefined,
              "upload"
            )
          );
        }
      };
      xhr.onerror = () => {
        signal?.removeEventListener("abort", onAbort);
        reject(new APIError(0, "network_error", "Network error during upload"));
      };
      xhr.onabort = () => {
        signal?.removeEventListener("abort", onAbort);
        reject(new DOMException("Upload cancelled", "AbortError"));
      };
      const fd = new FormData();
      fd.append("file", file, file.name);
      xhr.send(fd);
    }),
  logout: async (): Promise<void> => {
    const token = getAccessToken();
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "X-GoShare-Client": "web",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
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
    params: {
      q?: string;
      folder?: string;
      scope?: "mesh" | "local";
      sort_by?: "created_at" | "name" | "size";
      order?: "asc" | "desc";
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal
  ) => {
    const qs = new URLSearchParams();
    qs.set("limit", String(params.limit ?? 100));
    if (params.offset) qs.set("offset", String(params.offset));
    if (params.q) qs.set("q", params.q);
    if (params.folder) qs.set("folder", params.folder);
    if (params.scope === "local") qs.set("scope", "local");
    if (params.sort_by) qs.set("sort_by", params.sort_by);
    if (params.order) qs.set("order", params.order);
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
    apiJSON<{ link: ShareLink; token: string; share_url?: string; url?: string; scope?: string }>(
      `/api/v1/files/${encodeURIComponent(fileId)}/links`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }
    ),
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "link_error", data.error);
    return data as PublicLinkPreview;
  },
  getPublicManifest: async (token: string, signal?: AbortSignal): Promise<FileManifest> => {
    const resp = await fetch(`/api/v1/s/${encodeURIComponent(token)}/manifest`, { signal });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "manifest_error", data.error);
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
  renameMeshPeer: (nodeId: string, name: string, reset = false) =>
    apiJSON<MeshNodeInfo>(`/api/v1/mesh/peers/${encodeURIComponent(nodeId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, reset }),
    }),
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "push_error", data.error);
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "broadcast_error", data.error);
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "clipboard_error", data.error);
    return data as ClipboardSnippet;
  },
  listClipboardHistory: (signal?: AbortSignal) =>
    apiJSON<{ items: ClipboardSnippet[]; max_items: number; max_ram_bytes: number }>("/api/v1/clipboard/history", { signal }),
  setClipboard: (text: string, ttl_seconds: number, gossip: boolean, target_node_id?: string) => {
    notifyLocalClipboardWrite();
    const deviceName = getOrCreateClientDeviceInfo().deviceName;
    return apiJSON<ClipboardSnippet>("/api/v1/clipboard", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        ttl_seconds,
        gossip,
        target_node_id: target_node_id || undefined,
        origin_device_name: deviceName,
      }),
    });
  },
  setClipboardImage: async (
    blob: Blob,
    ttl_seconds: number,
    gossip: boolean,
    target_node_id?: string
  ): Promise<ClipboardSnippet> => {
    notifyLocalClipboardWrite();
    const deviceName = getOrCreateClientDeviceInfo().deviceName;
    const fd = new FormData();
    const ext = blob.type === "image/jpeg" ? "jpg" : blob.type === "image/webp" ? "webp" : "png";
    fd.append("image", blob, `clipboard.${ext}`);
    fd.append("ttl_seconds", String(ttl_seconds));
    fd.append("gossip", String(gossip));
    fd.append("origin_device_name", deviceName);
    if (target_node_id) fd.append("target_node_id", target_node_id);
    const resp = await apiFetch("/api/v1/clipboard/image", { method: "POST", body: fd });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "clipboard_image_error", data.error, undefined, "upload");
    return data as ClipboardSnippet;
  },
  fetchClipboardItemBlob: async (id: string, signal?: AbortSignal): Promise<Blob> => {
    const resp = await apiFetch(`/api/v1/clipboard/items/${encodeURIComponent(id)}/content`, { signal });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw makeAPIError(resp.status, data.code || "clipboard_content_error", data.error, undefined, "download");
    }
    return resp.blob();
  },
  pinClipboardItem: (id: string, pinned: boolean) =>
    apiJSON<ClipboardSnippet>(`/api/v1/clipboard/items/${encodeURIComponent(id)}/pin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pinned }),
    }),
  deleteClipboardItem: (id: string) => {
    notifyLocalClipboardWrite();
    return apiJSON<void>(`/api/v1/clipboard/items/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
  deleteClipboard: () => {
    notifyLocalClipboardWrite();
    return apiJSON<void>("/api/v1/clipboard", { method: "DELETE" });
  },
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
  createDropSession: (ttl_seconds: number, max_files: number, description?: string) =>
    apiJSON<DropSession>("/api/v1/drop-sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ttl_seconds,
        max_files,
        description: description?.trim() || undefined,
      }),
    }),
  listDropSessions: (signal?: AbortSignal) => apiJSON<{ items: DropSession[] }>("/api/v1/drop-sessions", { signal }),
  closeDropSession: (id: string) =>
    apiJSON<void>(`/api/v1/drop-sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  getDropPinInfo: async (pin: string, signal?: AbortSignal): Promise<DropPinInfo> => {
    const resp = await fetch(`/api/v1/drop/${encodeURIComponent(pin)}/info`, { signal });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "drop_error", data.error);
    return data as DropPinInfo;
  },
  guestDropText: async (
    pin: string,
    payload: { text: string; sender_name?: string; dropToken?: string }
  ): Promise<FileRecord> => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (payload.dropToken) headers["X-GoShare-Drop-Token"] = payload.dropToken;
    const resp = await fetch(`/api/v1/drop/${encodeURIComponent(pin)}/text`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        text: payload.text,
        sender_name: payload.sender_name?.trim() || undefined,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "drop_error", data.error);
    return data as FileRecord;
  },
  guestDropUpload: (
    pin: string,
    file: File,
    opts?: {
      dropToken?: string;
      senderName?: string;
      note?: string;
      folderPath?: string;
      onProgress?: (loaded: number, total: number) => void;
      signal?: AbortSignal;
    }
  ): Promise<FileRecord> => {
    const CHUNK_SIZE = 4 * 1024 * 1024;
    const sleepAbortable = (ms: number, signal?: AbortSignal) =>
      new Promise<void>((resolve, reject) => {
        if (signal?.aborted) {
          reject(new DOMException("Upload cancelled", "AbortError"));
          return;
        }
        const timer = window.setTimeout(() => {
          signal?.removeEventListener("abort", onAbort);
          resolve();
        }, ms);
        const onAbort = () => {
          window.clearTimeout(timer);
          reject(new DOMException("Upload cancelled", "AbortError"));
        };
        signal?.addEventListener("abort", onAbort, { once: true });
      });

    const fetchWith429Retry = async (url: string, init: RequestInit): Promise<Response> => {
      for (let attempt = 0; attempt < 3; attempt++) {
        opts?.signal?.throwIfAborted();
        const resp = await fetch(url, init);
        if (resp.status !== 429 || attempt === 2) return resp;
        const retryAfterRaw = parseInt(resp.headers.get("Retry-After") || "", 10);
        const waitMs = Number.isFinite(retryAfterRaw) && retryAfterRaw > 0
          ? Math.min(retryAfterRaw * 1000, 3000)
          : 800 * (attempt + 1);
        await sleepAbortable(waitMs, opts?.signal);
      }
      throw new APIError(429, "rate_limited", "Too many requests — please retry in a moment");
    };

    const patchChunkXHR = (
      url: string,
      chunk: Blob,
      offset: number,
      dropToken: string
    ): Promise<{ status: number; uploadOffsetHeader: string | null; retryAfterHeader: string | null; bodyText: string }> =>
      new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("PATCH", url, true);
        xhr.setRequestHeader("Content-Type", "application/offset+octet-stream");
        xhr.setRequestHeader("Upload-Offset", String(offset));
        xhr.setRequestHeader("X-GoShare-Drop-Token", dropToken);
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable && opts?.onProgress) {
            opts.onProgress(Math.min(file.size, offset + ev.loaded), file.size);
          }
        };
        const onAbort = () => xhr.abort();
        if (opts?.signal) {
          if (opts.signal.aborted) {
            xhr.abort();
            reject(new DOMException("Upload cancelled", "AbortError"));
            return;
          }
          opts.signal.addEventListener("abort", onAbort, { once: true });
        }
        xhr.onload = () => {
          opts?.signal?.removeEventListener("abort", onAbort);
          resolve({
            status: xhr.status,
            uploadOffsetHeader: xhr.getResponseHeader("Upload-Offset"),
            retryAfterHeader: xhr.getResponseHeader("Retry-After"),
            bodyText: xhr.responseText || "",
          });
        };
        xhr.onerror = () => {
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(new APIError(0, "network_error", "Network error during drop upload"));
        };
        xhr.onabort = () => {
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(new DOMException("Upload cancelled", "AbortError"));
        };
        xhr.send(chunk);
      });

    // Whenever dropToken is present, route ALL files (including <= 4 MiB and 0-byte files)
    // through /api/v1/drop/{pin}/uploads so batches bypass the 5/min PIN brute-force limiter
    // and deliver sender_name / note / folder_path reliably in JSON metadata upfront.
    if (opts?.dropToken) {
      const dropToken = opts.dropToken;
      return (async () => {
        const dropHeaders: Record<string, string> = {
          "Content-Type": "application/json",
          "X-GoShare-Drop-Token": dropToken,
        };
        const initResp = await fetchWith429Retry(`/api/v1/drop/${encodeURIComponent(pin)}/uploads`, {
          method: "POST",
          headers: dropHeaders,
          body: JSON.stringify({
            file_name: file.name,
            content_type: file.type || "application/octet-stream",
            total_size: file.size,
            sender_name: opts.senderName?.trim() || undefined,
            note: opts.note?.trim() || undefined,
            folder_path: opts.folderPath || undefined,
          }),
          signal: opts.signal,
        });
        const initData = await initResp.json().catch(() => ({}));
        if (!initResp.ok) {
          throw makeAPIError(initResp.status, initData.code || "drop_error", initData.error, undefined, "upload");
        }
        const uploadId = String(initData.id || initData.upload_id || "");
        const abortStagedUpload = () => {
          if (!uploadId) return;
          void fetch(
            `/api/v1/drop/${encodeURIComponent(pin)}/uploads/${encodeURIComponent(uploadId)}`,
            {
              method: "DELETE",
              headers: { "X-GoShare-Drop-Token": dropToken },
            }
          ).catch(() => {});
        };

        try {
          if (file.size === 0) {
            opts.onProgress?.(0, 0);
          } else {
            let offset = 0;
            const patchURL = `/api/v1/drop/${encodeURIComponent(pin)}/uploads/${encodeURIComponent(uploadId)}`;
            while (offset < file.size) {
              opts.signal?.throwIfAborted();
              const end = Math.min(offset + CHUNK_SIZE, file.size);
              const chunk = file.slice(offset, end);
              let patchResult: Awaited<ReturnType<typeof patchChunkXHR>> | null = null;
              for (let attempt = 0; attempt < 3; attempt++) {
                patchResult = await patchChunkXHR(patchURL, chunk, offset, dropToken);
                if (patchResult.status !== 429 || attempt === 2) break;
                const retryAfterRaw = parseInt(patchResult.retryAfterHeader || "", 10);
                const waitMs = Number.isFinite(retryAfterRaw) && retryAfterRaw > 0
                  ? Math.min(retryAfterRaw * 1000, 3000)
                  : 800 * (attempt + 1);
                await sleepAbortable(waitMs, opts.signal);
              }
              if (!patchResult) {
                throw new APIError(0, "network_error", "Upload interrupted");
              }
              if (patchResult.status === 409) {
                const serverOff = parseInt(patchResult.uploadOffsetHeader || "0", 10);
                if (Number.isFinite(serverOff) && serverOff >= 0) {
                  offset = serverOff;
                  continue;
                }
              }
              if (patchResult.status < 200 || patchResult.status >= 300) {
                let errData: Record<string, unknown> = {};
                try {
                  errData = JSON.parse(patchResult.bodyText || "{}");
                } catch {
                  // ignore
                }
                throw makeAPIError(
                  patchResult.status,
                  String(errData.code || "drop_error"),
                  typeof errData.error === "string" ? errData.error : undefined,
                  undefined,
                  "upload"
                );
              }
              offset = end;
              opts.onProgress?.(offset, file.size);
            }
          }

          const doneResp = await fetchWith429Retry(
            `/api/v1/drop/${encodeURIComponent(pin)}/uploads/${encodeURIComponent(uploadId)}/complete`,
            {
              method: "POST",
              headers: { "X-GoShare-Drop-Token": dropToken },
              signal: opts.signal,
            }
          );
          const doneData = await doneResp.json().catch(() => ({}));
          if (!doneResp.ok) {
            throw makeAPIError(doneResp.status, doneData.code || "drop_error", doneData.error, undefined, "upload");
          }
          opts.onProgress?.(file.size, file.size);
          return doneData as FileRecord;
        } catch (err) {
          if (err instanceof DOMException && err.name === "AbortError") {
            abortStagedUpload();
          }
          throw err;
        }
      })();
    }

    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/api/v1/drop/${encodeURIComponent(pin)}`, true);
      if (opts?.senderName?.trim()) xhr.setRequestHeader("X-Drop-Sender-Name", opts.senderName.trim());
      if (opts?.note?.trim()) xhr.setRequestHeader("X-Drop-Note", opts.note.trim());
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && opts?.onProgress) opts.onProgress(ev.loaded, ev.total);
      };
      const onAbort = () => xhr.abort();
      if (opts?.signal) {
        if (opts.signal.aborted) {
          xhr.abort();
          reject(new DOMException("Upload cancelled", "AbortError"));
          return;
        }
        opts.signal.addEventListener("abort", onAbort, { once: true });
      }
      xhr.onload = () => {
        opts?.signal?.removeEventListener("abort", onAbort);
        let data: Record<string, unknown> = {};
        try {
          data = JSON.parse(xhr.responseText || "{}");
        } catch {
          // ignore
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          opts?.onProgress?.(file.size, file.size);
          resolve(data as unknown as FileRecord);
        } else {
          reject(
            makeAPIError(
              xhr.status,
              String(data.code || "drop_error"),
              typeof data.error === "string" ? data.error : undefined,
              undefined,
              "upload"
            )
          );
        }
      };
      xhr.onerror = () => {
        opts?.signal?.removeEventListener("abort", onAbort);
        reject(new APIError(0, "network_error", "Network error during drop upload"));
      };
      xhr.onabort = () => {
        opts?.signal?.removeEventListener("abort", onAbort);
        reject(new DOMException("Upload cancelled", "AbortError"));
      };
      const fd = new FormData();
      // Append metadata BEFORE file so Go's streaming MultipartReader captures it before reading the file stream.
      if (opts?.senderName?.trim()) fd.append("sender_name", opts.senderName.trim());
      if (opts?.note?.trim()) fd.append("note", opts.note.trim());
      if (opts?.folderPath) fd.append("folder_path", opts.folderPath);
      fd.append("file", file, file.name);
      xhr.send(fd);
    });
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "room_error", data.error);
    return data as BroadcastRoom;
  },
  unlockRoom: async (code: string, passphrase: string): Promise<{ room: BroadcastRoom; room_token: string }> => {
    const resp = await apiFetch(`/api/v1/rooms/${encodeURIComponent(code)}/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "room_error", data.error);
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "room_error", data.error);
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
    if (!resp.ok) throw makeAPIError(resp.status, data.code || "room_error", data.error);
    return data as RoomItem;
  },

  // System & Audit
  getNetworkInfo: (signal?: AbortSignal) => apiJSON<Record<string, unknown>>("/api/v1/system/network", { signal }),
  getCryptoInfo: (signal?: AbortSignal) => apiJSON<Record<string, unknown>>("/api/v1/system/crypto", { signal }),
  getAuditLog: (limit = 50, offset = 0, signal?: AbortSignal) =>
    apiJSON<Page<AuditEntry>>(`/api/v1/system/audit?limit=${limit}&offset=${offset}`, { signal }),

  // WAN & Guest Funnel (Admin only)
  getGuestFunnelStatus: (signal?: AbortSignal) =>
    apiJSON<GuestFunnelStatus>("/api/v1/system/wan/guest-funnel", { signal }),
  setGuestFunnelEnabled: (enabled: boolean) =>
    apiJSON<GuestFunnelStatus>("/api/v1/system/wan/guest-funnel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),

  // Orchestrated Auto-Update
  getUpdateStatus: (signal?: AbortSignal) =>
    apiJSON<UpdateStatus>("/api/v1/system/update", { signal }),
  updateUpdateConfig: (patch: UpdateConfigPatch) =>
    apiJSON<UpdateStatus>("/api/v1/system/update/config", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    }),
  checkForUpdate: () =>
    apiJSON<UpdateStatus>("/api/v1/system/update/check", {
      method: "POST",
    }),
  startUpdateRollout: (payload: UpdateRolloutRequest, sudoToken?: string) => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (sudoToken) headers["X-GoShare-Sudo"] = sudoToken;
    return apiJSON<UpdateRolloutStatus>("/api/v1/system/update/rollout", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
  },
};
