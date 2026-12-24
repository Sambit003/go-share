"use client";

import * as React from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Flame,
  Globe,
  KeyRound,
  Link2,
  Plus,
  QrCode,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserPlus,
  Wifi,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileManifest, FileRecord, ShareLink } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

const TTL_PRESETS = [
  { label: "15m", seconds: 900 },
  { label: "1h", seconds: 3600 },
  { label: "4h", seconds: 14400 },
  { label: "24h", seconds: 86400 },
  { label: "7d", seconds: 604800 },
] as const;

const DOWNLOAD_LIMIT_PRESETS = [
  { key: "unlimited", label: "Unlimited", value: "" },
  { key: "burn", label: "Burn after 1", value: "1" },
  { key: "five", label: "5", value: "5" },
] as const;

const PASSPHRASE_WORDS = [
  "amber",
  "cedar",
  "cobalt",
  "ember",
  "flint",
  "grove",
  "harbor",
  "linen",
  "maple",
  "onyx",
  "pine",
  "quartz",
  "river",
  "slate",
  "spruce",
  "timber",
] as const;

function generateMemorablePassword(): string {
  const bytes = new Uint32Array(3);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    bytes[0] = Math.floor(Math.random() * 10000);
    bytes[1] = Math.floor(Math.random() * 10000);
    bytes[2] = Math.floor(Math.random() * 10000);
  }
  const w1 = PASSPHRASE_WORDS[bytes[0] % PASSPHRASE_WORDS.length];
  const w2 = PASSPHRASE_WORDS[bytes[1] % PASSPHRASE_WORDS.length];
  const num = (bytes[2] % 90) + 10;
  return `${w1}-${w2}-${num}`;
}

function truncateFilenameMiddle(name: string, maxChars = 40): string {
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

function formatRelativeAge(iso?: string): string {
  if (!iso) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (!Number.isFinite(diffSec)) return "";
  if (diffSec < 60) return "just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatRelativeExpiry(iso?: string): string {
  if (!iso) return "No expiration";
  const diffMs = Date.parse(iso) - Date.now();
  if (!Number.isFinite(diffMs)) return `Expires ${formatDateTime(iso)}`;
  if (diffMs <= 0) return "Expired";
  const mins = Math.ceil(diffMs / 60_000);
  if (mins < 60) return `Expires in ${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `Expires in ${hrs}h`;
  const days = Math.floor(hrs / 24);
  return `Expires in ${days}d`;
}

function maskShareURL(rawURL: string): string {
  if (!rawURL) return "";
  try {
    const u = new URL(rawURL);
    if (u.pathname.startsWith("/s/")) {
      return `${u.origin}/s/••••••••••••`;
    }
    return `${u.origin}/••••••••`;
  } catch {
    return "https://••••/s/••••••••••••";
  }
}

const FUNNEL_BANDWIDTH_NOTE =
  "Tailscale Funnel is best for quick guest drops/links; use Tailnet Overlay for multi-GB builds.";

function resolveLinkScope(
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

function HoldRevokeButton({
  onConfirm,
  ariaLabel,
  durationMs = 1100,
}: {
  onConfirm: () => void;
  ariaLabel: string;
  durationMs?: number;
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
      toast.info("Hold for 1s to revoke link");
    }
  }, []);

  const startHold = React.useCallback(
    (e: React.PointerEvent<HTMLButtonElement>) => {
      if (e.button !== 0) return;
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
    [durationMs, onConfirm]
  );

  React.useEffect(() => () => cancelHold(false), [cancelHold]);

  return (
    <button
      type="button"
      onContextMenu={(e) => e.preventDefault()}
      onPointerDown={startHold}
      onPointerUp={() => cancelHold(true)}
      onPointerCancel={() => cancelHold(false)}
      onKeyDown={(e) => {
        if ((e.key === "Enter" || e.key === " ") && !e.repeat) {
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
        if (e.key === "Enter" || e.key === " ") cancelHold(true);
      }}
      className="relative inline-flex h-9 shrink-0 touch-none select-none items-center justify-center gap-1 overflow-hidden rounded-md border border-destructive/35 bg-destructive/10 px-2.5 text-[11px] font-medium text-destructive transition-[transform,border-color] duration-150 ease-out-quint active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:h-8 [-webkit-touch-callout:none]"
      aria-label={ariaLabel}
      title={ariaLabel}
    >
      <span className="relative z-10 inline-flex items-center gap-1">
        <Trash2 className="h-3 w-3" />
        <span>Revoke</span>
      </span>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-20 inline-flex items-center justify-center gap-1 bg-destructive text-destructive-foreground"
        style={{
          clipPath: holding ? "inset(0 0% 0 0)" : "inset(0 100% 0 0)",
          transition: holding
            ? `clip-path ${durationMs}ms linear`
            : "clip-path 200ms var(--ease-out)",
        }}
      >
        <Trash2 className="h-3 w-3" />
        <span>Revoking…</span>
      </span>
    </button>
  );
}

export const ShareDialog = React.memo(function ShareDialog({
  file,
  onClose,
}: {
  file: FileRecord | null;
  onClose: () => void;
}) {
  const { setupStatus } = useAuth();
  const { privacyMode } = useSecurityUX();

  const [ttlSeconds, setTtlSeconds] = React.useState<number>(3600);
  const [customTtlMode, setCustomTtlMode] = React.useState(false);
  const [customTtlInput, setCustomTtlInput] = React.useState("3600");
  const [dlMode, setDlMode] = React.useState<"unlimited" | "burn" | "five" | "custom">("unlimited");
  const [maxDl, setMaxDl] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);

  const [createdLinkId, setCreatedLinkId] = React.useState("");
  const [createdToken, setCreatedToken] = React.useState("");
  const [createdShareURL, setCreatedShareURL] = React.useState("");
  const [createdHasPassword, setCreatedHasPassword] = React.useState(false);
  const [createdPassword, setCreatedPassword] = React.useState("");
  const [createdScope, setCreatedScope] = React.useState<string | undefined>(undefined);
  const [linkRevealed, setLinkRevealed] = React.useState(!privacyMode);
  const [showCreateAnother, setShowCreateAnother] = React.useState(false);

  const [links, setLinks] = React.useState<ShareLink[]>([]);
  const [manifest, setManifest] = React.useState<FileManifest | null>(null);
  const [shareEmail, setShareEmail] = React.useState("");
  const [shareRole, setShareRole] = React.useState<"viewer" | "editor">("viewer");
  const [copiedId, setCopiedId] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    setLinkRevealed(!privacyMode);
  }, [privacyMode]);

  React.useEffect(() => {
    if (!file) return;
    let active = true;
    setCreatedLinkId("");
    setCreatedToken("");
    setCreatedShareURL("");
    setCreatedHasPassword(false);
    setCreatedPassword("");
    setCreatedScope(undefined);
    setLinkRevealed(!privacyMode);
    setShowCreateAnother(false);
    setDlMode("unlimited");
    setMaxDl("");
    setPassword("");
    setShowPassword(false);
    setCopiedId(null);
    setLinks([]);
    setManifest(null);
    api
      .listShareLinks(file.id)
      .then((res) => {
        if (active) setLinks(res.items || []);
      })
      .catch(() => {
        if (active) setLinks([]);
      });
    api
      .getManifest(file.id)
      .then((m) => {
        if (active) setManifest(m);
      })
      .catch(() => {
        if (active) setManifest(null);
      });
    return () => {
      active = false;
    };
  }, [file, privacyMode]);

  if (!file) return null;

  const shareURL =
    createdShareURL ||
    (createdToken && typeof window !== "undefined"
      ? `${window.location.origin}/s/${encodeURIComponent(createdToken)}`
      : "");

  const activeScope = resolveLinkScope(createdScope, shareURL, setupStatus?.wan_mode);

  const handleCreateLink = async () => {
    setBusy(true);
    try {
      const body: { expires_in_seconds?: number; max_downloads?: number; password?: string } = {};
      const ttlNum = customTtlMode ? parseInt(customTtlInput, 10) : ttlSeconds;
      const maxNum =
        dlMode === "burn" ? 1 : dlMode === "five" ? 5 : dlMode === "custom" ? parseInt(maxDl, 10) : 0;
      if (ttlNum > 0) body.expires_in_seconds = ttlNum;
      if (maxNum > 0) body.max_downloads = maxNum;
      const enteredPassword = password;
      const hadPassword = enteredPassword.length > 0;
      if (hadPassword) body.password = enteredPassword;
      const res = await api.createShareLink(file.id, body);
      setCreatedLinkId(res.link?.id || "");
      setCreatedToken(res.token);
      setCreatedShareURL(res.share_url || "");
      setCreatedHasPassword(hadPassword);
      setCreatedPassword(hadPassword ? enteredPassword : "");
      setCreatedScope(res.scope ?? res.link?.scope);
      setLinkRevealed(!privacyMode);
      setShowCreateAnother(false);
      setPassword("");
      setShowPassword(false);
      toast.success("Share link & QR ready");
      const updated = await api.listShareLinks(file.id);
      setLinks(updated.items || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create share link");
    } finally {
      setBusy(false);
    }
  };

  const extractTokenFromLink = (l: ShareLink): string => {
    if (l.token) return l.token;
    if (l.url) {
      try {
        const u = new URL(l.url);
        const parts = u.pathname.split("/").filter(Boolean);
        if (parts[0] === "s" && parts[1]) return decodeURIComponent(parts[1]);
      } catch {
        // ignore
      }
    }
    return "";
  };

  const handleRevoke = async (link: ShareLink) => {
    try {
      await api.revokeShareLink(link.id);
      setLinks((prev) => prev.filter((l) => l.id !== link.id));
      const revokedToken = extractTokenFromLink(link);
      if (
        (createdLinkId && createdLinkId === link.id) ||
        (revokedToken && createdToken && revokedToken === createdToken) ||
        (link.url && createdShareURL && link.url === createdShareURL)
      ) {
        setCreatedLinkId("");
        setCreatedToken("");
        setCreatedShareURL("");
        setCreatedHasPassword(false);
        setCreatedPassword("");
        setCreatedScope(undefined);
        setShowCreateAnother(false);
      }
      toast.success("Share link revoked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Revoke failed");
    }
  };

  const handleShareUser = async () => {
    if (!shareEmail.trim()) return;
    setBusy(true);
    try {
      await api.shareWithUser(file.id, shareEmail.trim(), shareRole);
      toast.success(`Shared with ${shareEmail.trim()} (${shareRole})`);
      setShareEmail("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Share failed");
    } finally {
      setBusy(false);
    }
  };

  const copyValue = async (key: string, text: string, toastMsg = "Share URL copied") => {
    if (!text) return;
    const ok = await safeCopyText(text);
    if (!ok) {
      toast.error("Clipboard unavailable on this origin");
      return;
    }
    setCopiedId(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedId(null), 1800);
    toast.success(toastMsg);
  };

  const resolveActiveLinkURL = (l: ShareLink): string => {
    if (l.url) return l.url;
    if (l.token && typeof window !== "undefined") {
      return `${window.location.origin}/s/${encodeURIComponent(l.token)}`;
    }
    return "";
  };

  const handleShowExistingQR = (l: ShareLink) => {
    const url = resolveActiveLinkURL(l);
    const tok = extractTokenFromLink(l);
    if (!url && !tok) return;
    setCreatedLinkId(l.id);
    setCreatedShareURL(url);
    setCreatedToken(tok);
    setCreatedHasPassword(l.has_password);
    setCreatedPassword("");
    setCreatedScope(l.scope);
    setLinkRevealed(!privacyMode);
    setShowCreateAnother(false);
  };

  const renderCreationForm = () => (
    <div className="space-y-3.5">
      {setupStatus?.wan_mode === "guest-funnel" && !shareURL && (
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

      {/* Friendly TTL Preset Chips */}
      <div className="space-y-1.5">
        <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
          Expires After
        </label>
        <div className="flex flex-wrap items-center gap-1.5">
          {TTL_PRESETS.map((p) => {
            const selected = !customTtlMode && ttlSeconds === p.seconds;
            return (
              <button
                key={p.label}
                type="button"
                onClick={() => {
                  setCustomTtlMode(false);
                  setTtlSeconds(p.seconds);
                }}
                className={cn(
                  "h-9 rounded-md border px-2.5 font-mono text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8",
                  selected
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
              "h-9 rounded-md border px-2.5 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8",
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
            value={customTtlInput}
            onChange={(e) => setCustomTtlInput(e.target.value)}
            placeholder="Custom TTL in seconds"
            className="mt-2 h-10 font-mono text-base sm:h-9 sm:text-xs"
          />
        )}
      </div>

      {/* 1-Click Download Limit Chips */}
      <div className="space-y-1.5">
        <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
          Download Limit
        </label>
        <div className="flex flex-wrap items-center gap-1.5">
          {DOWNLOAD_LIMIT_PRESETS.map((preset) => {
            const selected = dlMode === preset.key;
            return (
              <button
                key={preset.key}
                type="button"
                onClick={() => {
                  setDlMode(preset.key);
                  setMaxDl(preset.value);
                }}
                className={cn(
                  "inline-flex h-9 items-center gap-1 rounded-md border px-2.5 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8",
                  selected
                    ? "border-foreground bg-foreground text-background"
                    : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
                )}
              >
                {preset.key === "burn" && <Flame className="h-3 w-3" />}
                <span>{preset.label}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => {
              setDlMode("custom");
              if (!maxDl) setMaxDl("10");
            }}
            className={cn(
              "h-9 rounded-md border px-2.5 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:h-8",
              dlMode === "custom"
                ? "border-foreground bg-foreground text-background"
                : "border-border bg-secondary/40 text-muted-foreground hover:text-foreground"
            )}
          >
            Custom
          </button>
        </div>
        {dlMode === "custom" && (
          <Input
            type="number"
            inputMode="numeric"
            min={1}
            value={maxDl}
            onChange={(e) => setMaxDl(e.target.value)}
            placeholder="Max downloads (e.g. 10)"
            className="mt-2 h-10 font-mono text-base sm:h-9 sm:text-xs"
          />
        )}
      </div>

      {/* Password input with Show/Hide + Generate helper */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            Link Password <span className="font-normal normal-case">(optional)</span>
          </label>
          <button
            type="button"
            onClick={() => {
              setPassword(generateMemorablePassword());
              setShowPassword(true);
            }}
            className="inline-flex min-h-[28px] items-center gap-1 text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            <Sparkles className="h-3 w-3 text-emerald-500" /> Generate
          </button>
        </div>
        <div className="relative">
          <Input
            type={showPassword ? "text" : "password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Optional password (min 4 chars)"
            className="h-10 pr-10 text-base sm:h-9 sm:text-sm"
          />
          <button
            type="button"
            onClick={() => setShowPassword((v) => !v)}
            aria-label={showPassword ? "Hide password" : "Show password"}
            title={showPassword ? "Hide password" : "Show password"}
            className="absolute right-1 top-0.5 inline-flex h-9 w-9 items-center justify-center rounded-md text-muted-foreground transition-colors hover:text-foreground sm:top-0 sm:h-9 sm:w-9"
          >
            {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        </div>
      </div>

      <Button onClick={() => void handleCreateLink()} disabled={busy} className="h-10 w-full sm:h-9">
        <QrCode className="h-4 w-4" /> Generate Share Link &amp; QR Code
      </Button>
    </div>
  );

  return (
    <Dialog open={!!file} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl p-4 sm:p-6">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle>Share</DialogTitle>
          <p
            className={cn(
              "min-w-0 max-w-full truncate font-mono text-xs text-muted-foreground",
              privacyMode && "select-none blur-[4px]"
            )}
            title={privacyMode ? undefined : file.name}
          >
            {truncateFilenameMiddle(file.name, 46)}
          </p>
          <DialogDescription className="sr-only">
            Create expiring QR links, share with LAN accounts, or inspect the FIPS 204 ML-DSA-87 signature.
          </DialogDescription>
        </DialogHeader>

        <Tabs defaultValue="links" className="min-w-0">
          <TabsList className="grid h-11 w-full grid-cols-3 p-1 sm:h-10">
            <TabsTrigger value="links" className="h-9 gap-1.5 px-2 text-xs sm:h-8 sm:px-3">
              <Link2 className="h-3.5 w-3.5 shrink-0" />
              <span>Link</span>
            </TabsTrigger>
            <TabsTrigger value="users" className="h-9 gap-1.5 px-2 text-xs sm:h-8 sm:px-3">
              <UserPlus className="h-3.5 w-3.5 shrink-0" />
              <span>Users</span>
            </TabsTrigger>
            <TabsTrigger value="manifest" className="h-9 gap-1.5 px-2 text-xs sm:h-8 sm:px-3">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              <span>Signature</span>
            </TabsTrigger>
          </TabsList>

          <TabsContent value="links" className="space-y-4">
            {/* Promoted Created Link + QR Card ABOVE creation form */}
            {shareURL && (
              <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border border-emerald-500/25 bg-muted/30 p-4">
                <div className="flex w-full min-w-0 items-center justify-between gap-2">
                  <Badge
                    variant={
                      activeScope.kind === "public"
                        ? "warning"
                        : activeScope.kind === "overlay"
                        ? "success"
                        : "outline"
                    }
                    className="gap-1"
                  >
                    {activeScope.kind === "public" ? (
                      <Globe className="h-3 w-3" />
                    ) : (
                      <Wifi className="h-3 w-3" />
                    )}
                    {activeScope.label}
                  </Badge>
                  {!privacyMode && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-9 w-9 shrink-0 sm:h-8 sm:w-8"
                      onClick={() => setLinkRevealed((v) => !v)}
                      aria-label={linkRevealed ? "Hide share link & QR" : "Reveal share link & QR"}
                      title={linkRevealed ? "Hide share link & QR" : "Reveal share link & QR"}
                    >
                      {linkRevealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </Button>
                  )}
                </div>

                {activeScope.kind === "public" && (
                  <p className="w-full text-[11px] leading-relaxed text-muted-foreground">
                    {FUNNEL_BANDWIDTH_NOTE}
                  </p>
                )}

                {!createdHasPassword && (
                  <div className="flex w-full items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    <span>No password set — anyone who can reach this link can download.</span>
                  </div>
                )}

                {createdToken && (
                  <div className="relative rounded-xl bg-white p-3 shadow-sm ring-1 ring-border/20">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={`/api/v1/s/${encodeURIComponent(createdToken)}/qr`}
                      alt="Share QR code"
                      className={cn(
                        "h-36 w-36 transition-[filter] duration-150 sm:h-40 sm:w-40",
                        (!linkRevealed || privacyMode) && "select-none blur-md"
                      )}
                    />
                    {(!linkRevealed || privacyMode) && (
                      <button
                        type="button"
                        disabled={privacyMode}
                        onClick={() => setLinkRevealed(true)}
                        className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-xl bg-background/60 text-xs font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
                      >
                        <Eye className="h-4 w-4" />
                        <span>{privacyMode ? "Masked in Privacy Mode" : "Click to Reveal QR"}</span>
                      </button>
                    )}
                  </div>
                )}

                <div className="flex w-full min-w-0 flex-col gap-2 sm:flex-row sm:items-center">
                  <Input
                    readOnly
                    value={linkRevealed && !privacyMode ? shareURL : maskShareURL(shareURL)}
                    className="h-10 min-w-0 flex-1 font-mono text-base sm:h-9 sm:text-xs"
                  />
                  <Button
                    variant="default"
                    className={cn(
                      "h-10 shrink-0 gap-1.5 px-3.5 text-xs transition-[background-color,color,transform] duration-150 sm:h-9",
                      copiedId === "created" && "bg-emerald-600 text-white hover:bg-emerald-600"
                    )}
                    onClick={() => void copyValue("created", shareURL, "Share URL copied")}
                  >
                    {copiedId === "created" ? (
                      <Check className="gs-check-pop h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedId === "created" ? "Copied!" : "Copy Link"}
                  </Button>
                </div>

                {createdPassword && (
                  <div className="flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border border-border/80 bg-background/70 px-3 py-2 text-xs">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <KeyRound className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                      <span className="text-muted-foreground">Password:</span>
                      <span className="truncate font-mono font-medium text-foreground">
                        {linkRevealed && !privacyMode ? createdPassword : "••••••••"}
                      </span>
                    </div>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      className="h-8 shrink-0 gap-1 px-2.5 text-[11px]"
                      onClick={() =>
                        void copyValue(
                          "created-both",
                          `${shareURL}\nPassword: ${createdPassword}`,
                          "Copied link & password"
                        )
                      }
                    >
                      {copiedId === "created-both" ? (
                        <Check className="gs-check-pop h-3 w-3 text-emerald-500" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedId === "created-both" ? "Copied!" : "Copy Link & Password"}
                    </Button>
                  </div>
                )}
              </div>
            )}

            {/* Creation Form: primary when no active link, collapsible toggle once active */}
            {!shareURL ? (
              renderCreationForm()
            ) : (
              <div className="space-y-3">
                <div className="flex justify-end">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-9 gap-1.5 text-xs sm:h-8"
                    onClick={() => setShowCreateAnother((v) => !v)}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {showCreateAnother ? "Hide Form" : "Create another link"}
                  </Button>
                </div>
                {showCreateAnother && <div className="gs-bar-enter">{renderCreationForm()}</div>}
              </div>
            )}

            {links.length > 0 && (
              <div className="space-y-2">
                <Separator />
                <p className="text-xs font-medium text-muted-foreground">Active Share Links ({links.length})</p>
                <div className="max-h-48 space-y-1.5 overflow-y-auto overscroll-contain">
                  {links.map((l) => {
                    const existingURL = resolveActiveLinkURL(l);
                    const hasReconstructible = Boolean(existingURL);
                    const linkScope = resolveLinkScope(l.scope, existingURL, setupStatus?.wan_mode);
                    return (
                      <div key={l.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5 tabular-nums">
                            <span className="font-medium text-foreground">
                              {formatRelativeExpiry(l.expires_at)}
                            </span>
                            <span className="font-mono text-[11px] text-muted-foreground">
                              #{l.id.slice(0, 6)}
                            </span>
                            <Badge variant={linkScope.kind === "public" ? "warning" : "outline"} className="text-[10px]">
                              {linkScope.kind === "lan" ? "LAN" : linkScope.kind === "overlay" ? "Overlay" : "Public"}
                            </Badge>
                            {l.has_password && <Badge variant="secondary">Password</Badge>}
                            {!hasReconstructible && (
                              <Badge variant="warning" className="text-[10px]">
                                Legacy
                              </Badge>
                            )}
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {l.download_count}
                              {l.max_downloads ? ` / ${l.max_downloads}` : ""} dl
                            </Badge>
                          </div>
                          <p className="truncate text-[11px] text-muted-foreground tabular-nums">
                            Created {formatRelativeAge(l.created_at)}
                            {l.expires_at ? ` · ${formatDateTime(l.expires_at)}` : ""}
                          </p>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {hasReconstructible && (
                            <>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
                                onClick={() => void copyValue(l.id, existingURL)}
                                title="Copy link"
                                aria-label={`Copy link ${l.id.slice(0, 8)}`}
                              >
                                {copiedId === l.id ? (
                                  <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
                                onClick={() => handleShowExistingQR(l)}
                                title="Show QR"
                                aria-label={`Show QR for ${l.id.slice(0, 8)}`}
                              >
                                <QrCode className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          )}
                          <HoldRevokeButton
                            onConfirm={() => void handleRevoke(l)}
                            ariaLabel={`Hold to revoke link ${l.id.slice(0, 8)}`}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </TabsContent>

          <TabsContent value="users" className="space-y-3">
            <p className="text-xs text-muted-foreground">
              Grant direct access to another account registered on this node or any paired LAN node.
            </p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                type="email"
                placeholder="collaborator@lan.local"
                className="h-10 min-w-0 flex-1 text-base sm:h-9 sm:text-sm"
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
              />
              <Select value={shareRole} onValueChange={(v) => setShareRole(v as "viewer" | "editor")}>
                <SelectTrigger className="h-10 w-full sm:h-9 sm:w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="viewer">Viewer</SelectItem>
                  <SelectItem value="editor">Editor</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Button onClick={() => void handleShareUser()} disabled={busy || !shareEmail.trim()} className="h-10 w-full sm:h-9">
              Share With User
            </Button>
          </TabsContent>

          <TabsContent value="manifest" className="space-y-3">
            {manifest ? (
              <div className="space-y-2.5 rounded-lg border bg-muted/30 p-3.5 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Algorithm</span>
                  <Badge variant="success" className="shrink-0">{manifest.algorithm}</Badge>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Key ID</span>
                  <span className="min-w-0 truncate" title={manifest.key_id}>{manifest.key_id}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">SHA-384</span>
                  <div className="flex min-w-0 items-center gap-1">
                    <span className="min-w-0 truncate" title={manifest.sha384 || manifest.sha256}>
                      {truncateHash(manifest.sha384 || manifest.sha256, 12, 10)}
                    </span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 shrink-0"
                      onClick={() => void copyValue("manifest-sha", manifest.sha384 || manifest.sha256, "Copied SHA-384")}
                      aria-label="Copy SHA-384 digest"
                      title="Copy SHA-384"
                    >
                      {copiedId === "manifest-sha" ? (
                        <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </Button>
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">Signed At</span>
                  <span className="min-w-0 truncate tabular-nums">{formatDateTime(manifest.signed_at)}</span>
                </div>
                <Separator />
                <Button
                  variant="outline"
                  size="sm"
                  className="h-10 w-full sm:h-9"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: "application/json" });
                    downloadBlobSafely(blob, `${file.name}.manifest.json`);
                  }}
                >
                  Download Signed Manifest (.json)
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">Manifest unavailable for this file.</p>
            )}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
});
