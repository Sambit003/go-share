"use client";

import * as React from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  EyeOff,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Network,
  Power,
  Radio,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { DiscoveryStatusPill } from "@/components/nearby-devices-strip";
import { useAuth, useMesh, useSecurityUX } from "@/components/providers";
import { SoftwareUpdatesCard } from "@/components/software-updates-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  api,
  AuditEntry,
  DiscoveryTelemetry,
  GuestFunnelStatus,
  LocalSendStatus,
  MeshPKIStatus,
  StorageSummary,
  User,
} from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime, truncateHash } from "@/lib/utils";

function formatWanModeLabel(mode?: string): string {
  switch ((mode || "off").toLowerCase()) {
    case "off":
      return "Wi-Fi Only";
    case "overlay":
      return "Private VPN";
    case "tsnet":
      return "Built-in VPN";
    case "guest-funnel":
      return "Public Guest Links";
    default:
      return mode || "Wi-Fi Only";
  }
}

function wanModeBadgeVariant(mode?: string): "outline" | "success" | "warning" {
  switch ((mode || "off").toLowerCase()) {
    case "guest-funnel":
      return "warning";
    case "overlay":
    case "tsnet":
      return "success";
    default:
      return "outline";
  }
}

export function AdminDrawer({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { user, isAdmin, setupStatus, refreshSetupStatus } = useAuth();
  const { selfNode, peers } = useMesh();
  const { privacyMode, setPrivacyMode, lockVault, idleMinutes, setIdleMinutes, sudoActive, requestSudo } =
    useSecurityUX();

  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [activeTab, setActiveTab] = React.useState<"trust" | "users" | "mesh" | "audit">("trust");
  const [cryptoInfo, setCryptoInfo] = React.useState<Record<string, unknown> | null>(null);
  const [netInfo, setNetInfo] = React.useState<Record<string, unknown> | null>(null);
  const [pkiStatus, setPkiStatus] = React.useState<MeshPKIStatus | null>(null);
  const [storage, setStorage] = React.useState<StorageSummary | null>(null);
  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [adminUsers, setAdminUsers] = React.useState<User[]>([]);
  const [rotatingRoot, setRotatingRoot] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  // WAN & Guest Funnel state (admin only)
  const [funnelStatus, setFunnelStatus] = React.useState<GuestFunnelStatus | null>(null);
  const [funnelSaving, setFunnelSaving] = React.useState(false);

  // LocalSend v2 bridge state (admin only)
  const [lsStatus, setLsStatus] = React.useState<LocalSendStatus | null>(null);
  const [lsAlias, setLsAlias] = React.useState("");
  const [lsFolder, setLsFolder] = React.useState("LocalSend Inbox");
  const [lsPinInput, setLsPinInput] = React.useState("");
  const [lsSaving, setLsSaving] = React.useState(false);

  // Add-user form state (admin only)
  const [newEmail, setNewEmail] = React.useState("");
  const [newName, setNewName] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [newRole, setNewRole] = React.useState<"member" | "admin">("member");
  const [creatingUser, setCreatingUser] = React.useState(false);

  const syncLocalSendForm = React.useCallback((status: LocalSendStatus) => {
    setLsStatus(status);
    setLsAlias(status.alias || "");
    setLsFolder(status.target_folder || "LocalSend Inbox");
  }, []);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onOpenAdmin = (e: Event) => {
      const tab = (e as CustomEvent<{ tab?: string }>)?.detail?.tab;
      if (tab === "trust" || tab === "users" || tab === "mesh" || tab === "audit") {
        setActiveTab(tab);
      }
    };
    const onLsUpdated = (e: Event) => {
      const updated = (e as CustomEvent<LocalSendStatus>)?.detail;
      if (updated && typeof updated.enabled === "boolean") {
        syncLocalSendForm(updated);
      }
    };
    const onFunnelUpdated = (e: Event) => {
      const updated = (e as CustomEvent<GuestFunnelStatus>)?.detail;
      if (updated && typeof updated.enabled === "boolean") {
        setFunnelStatus(updated);
      }
    };
    window.addEventListener("goshare:open-admin-drawer", onOpenAdmin);
    window.addEventListener("goshare:localsend-updated", onLsUpdated);
    window.addEventListener("goshare:guest-funnel-updated", onFunnelUpdated);
    return () => {
      window.removeEventListener("goshare:open-admin-drawer", onOpenAdmin);
      window.removeEventListener("goshare:localsend-updated", onLsUpdated);
      window.removeEventListener("goshare:guest-funnel-updated", onFunnelUpdated);
    };
  }, [syncLocalSendForm]);

  const loadDrawerData = React.useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      const results = await Promise.allSettled([
        api.getCryptoInfo(),
        api.getStorageSummary(),
        isAdmin ? api.getNetworkInfo() : Promise.resolve(null),
        isAdmin && setupStatus?.tls_mode !== "off" ? api.getPKIStatus() : Promise.resolve(null),
        isAdmin ? api.getAuditLog(25, 0) : Promise.resolve(null),
        isAdmin ? api.listAdminUsers() : Promise.resolve(null),
        isAdmin ? api.getLocalSendStatus() : Promise.resolve(null),
        isAdmin ? api.getGuestFunnelStatus() : Promise.resolve(null),
      ]);

      const [cRes, sRes, nRes, pRes, aRes, uRes, lsRes, gfRes] = results;
      if (cRes.status === "fulfilled") setCryptoInfo(cRes.value);
      if (sRes.status === "fulfilled") setStorage(sRes.value);
      if (nRes.status === "fulfilled" && nRes.value) setNetInfo(nRes.value);
      if (pRes.status === "fulfilled" && pRes.value) setPkiStatus(pRes.value);
      else if (setupStatus?.tls_mode === "off") setPkiStatus(null);
      if (aRes.status === "fulfilled" && aRes.value) setAuditEntries(aRes.value.items || []);
      if (uRes.status === "fulfilled" && uRes.value) setAdminUsers(uRes.value.items || []);
      if (lsRes.status === "fulfilled" && lsRes.value) syncLocalSendForm(lsRes.value);
      if (gfRes.status === "fulfilled" && gfRes.value) setFunnelStatus(gfRes.value);

      if (cRes.status === "rejected" && sRes.status === "rejected") {
        setError("Could not load system telemetry from this node.");
      }
    } finally {
      setLoading(false);
    }
  }, [user, isAdmin, setupStatus?.tls_mode, syncLocalSendForm]);

  React.useEffect(() => {
    if (open) {
      void loadDrawerData();
    }
  }, [open, loadDrawerData]);

  const copyItem = (key: string, val: string, label: string) => {
    void safeCopyText(val).then((ok) => {
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      setCopiedKey(key);
      toast.success(label);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1600);
    });
  };

  const handleRotateRoot = async () => {
    const sudoToken = await requestSudo({
      title: "Confirm Password to Renew Security Key",
      description:
        "Creates a new 5-year security key. Existing phones and computers stay connected automatically for 90 days.",
    });
    if (!sudoToken) return;
    setRotatingRoot(true);
    try {
      const res = await api.rotateRootCA(sudoToken);
      toast.success(`Renewed security key (${res.new_fingerprint_short})`);
      await loadDrawerData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Security key renewal failed");
    } finally {
      setRotatingRoot(false);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEmail.trim() || newPassword.length < 8) {
      toast.error("Valid email and 8+ character password required");
      return;
    }
    setCreatingUser(true);
    try {
      const created = await api.createAdminUser({
        email: newEmail.trim(),
        name: newName.trim() || newEmail.split("@")[0] || "Member",
        password: newPassword,
        role: newRole,
      });
      setAdminUsers((prev) => [...prev, created]);
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNewRole("member");
      toast.success(`Created ${created.role || newRole} account ${created.email}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create user");
    } finally {
      setCreatingUser(false);
    }
  };

  const handleToggleRole = async (target: User) => {
    const nextRole: "admin" | "member" = target.role === "admin" ? "member" : "admin";
    try {
      const updated = await api.updateAdminUserRole(target.id, nextRole);
      setAdminUsers((prev) => prev.map((u) => (u.id === target.id ? { ...u, role: updated.role || nextRole } : u)));
      toast.success(`Updated ${target.email} to ${nextRole}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to change role");
    }
  };

  const handleToggleGuestFunnel = async () => {
    const nextEnabled = !(funnelStatus?.enabled ?? false);
    setFunnelSaving(true);
    try {
      const updated = await api.setGuestFunnelEnabled(nextEnabled);
      setFunnelStatus(updated);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("goshare:guest-funnel-updated", { detail: updated }));
      }
      void refreshSetupStatus();
      toast.success(
        updated.enabled
          ? "Guest Funnel enabled — public /drop & /s/<token> active"
          : "Guest Funnel disabled — public guest routes closed"
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update Guest Funnel state");
    } finally {
      setFunnelSaving(false);
    }
  };

  const broadcastLocalSendStatus = (updated: LocalSendStatus) => {
    syncLocalSendForm(updated);
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("goshare:localsend-updated", { detail: updated }));
    }
  };

  const handleToggleLocalSend = async (enabled: boolean) => {
    setLsSaving(true);
    try {
      const updated = await api.updateLocalSendConfig({ enabled });
      broadcastLocalSendStatus(updated);
      toast.success(
        updated.enabled
          ? `Nearby LocalSend Apps turned on (port ${updated.port || 53317})`
          : "Nearby LocalSend Apps turned off"
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Couldn't turn on LocalSend");
    } finally {
      setLsSaving(false);
    }
  };

  const handleToggleLocalSendPolicy = async (autoAccept: boolean) => {
    setLsSaving(true);
    try {
      const updated = await api.updateLocalSendConfig({ auto_accept: autoAccept });
      broadcastLocalSendStatus(updated);
      toast.success(
        updated.auto_accept
          ? "LocalSend policy set to Auto-accept to inbox"
          : "LocalSend policy set to Ask before accepting"
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update receive policy");
    } finally {
      setLsSaving(false);
    }
  };

  const handleSaveLocalSendConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setLsSaving(true);
    try {
      const updated = await api.updateLocalSendConfig({
        alias: lsAlias.trim() || undefined,
        target_folder: lsFolder.trim() || "LocalSend Inbox",
        pin: lsPinInput.trim() || undefined,
      });
      broadcastLocalSendStatus(updated);
      setLsPinInput("");
      toast.success("Saved LocalSend settings");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to save LocalSend settings");
    } finally {
      setLsSaving(false);
    }
  };

  const handleClearLocalSendPin = async () => {
    setLsSaving(true);
    try {
      const updated = await api.updateLocalSendConfig({ clear_pin: true });
      broadcastLocalSendStatus(updated);
      setLsPinInput("");
      toast.success("Cleared LocalSend PIN");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to clear LocalSend PIN");
    } finally {
      setLsSaving(false);
    }
  };

  const trustURL =
    setupStatus?.trust_url ||
    (typeof netInfo?.trust_url === "string" && netInfo.trust_url) ||
    (typeof window !== "undefined" && window.location.protocol === "https:"
      ? `http://${window.location.hostname}:8080/trust`
      : "/trust");

  const davURL = React.useMemo(() => {
    const urls = Array.isArray(netInfo?.reachable_urls)
      ? (netInfo.reachable_urls as string[])
      : selfNode?.urls || [];
    const candidate = urls.find((u) => !u.includes("localhost") && !u.includes("127.0.0.1")) || urls[0];
    if (candidate) return `${candidate.replace(/\/+$/, "")}/dav/`;
    if (typeof window !== "undefined") return `${window.location.origin}/dav/`;
    return "https://localhost:8443/dav/";
  }, [netInfo, selfNode?.urls]);

  const userEmail = user?.email || "you@lan.local";
  const winMountCmd = `net use Z: "${davURL}" /user:${userEmail} *`;
  const discovery = (netInfo?.discovery as DiscoveryTelemetry | undefined) || selfNode?.discovery || null;
  const pairedPeers = peers.filter((p) => p.paired);

  const headerRow = (
    <div className="flex items-center justify-between gap-2 pr-8">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 shrink-0 text-foreground" />
          <h2 className="truncate font-display text-base font-semibold tracking-tight text-foreground">
            {isAdmin ? "Settings & Security" : "Settings & Phone Setup"}
          </h2>
          <Badge variant={isAdmin ? "default" : "secondary"}>{isAdmin ? "Admin" : "Member"}</Badge>
        </div>
        <p
          className="mt-0.5 truncate text-xs text-muted-foreground"
          title={privacyMode ? undefined : `${selfNode?.name || "This Device"} · ${userEmail}`}
        >
          {selfNode?.name || "This Device"} ·{" "}
          <span className={cn(privacyMode && "select-none blur-[4px]")}>{userEmail}</span>
        </p>
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-9 w-9 shrink-0 p-0 text-xs sm:h-7 sm:w-auto sm:gap-1.5 sm:px-2.5"
        disabled={loading}
        aria-label="Refresh system status"
        title="Refresh"
        onClick={() => void loadDrawerData()}
      >
        <RefreshCw className={cn("h-3.5 w-3.5 sm:h-3 sm:w-3", loading && "animate-spin motion-reduce:animate-none")} />
        <span className="hidden sm:inline">Refresh</span>
      </Button>
    </div>
  );

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full max-w-[95vw] sm:max-w-xl">
        {!isAdmin ? (
          /* Non-admin Member view: Personal Settings, Device Trust, WebDAV & Storage only */
          <div className="space-y-5">
            <div className="sticky top-0 z-10 -mx-5 -mt-1 border-b border-border/60 bg-background/95 px-5 pb-3.5 pt-1 backdrop-blur-sm">
              {headerRow}
            </div>

            {error && (
              <div className="flex items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                <span>{error}</span>
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void loadDrawerData()}>
                  Retry
                </Button>
              </div>
            )}

            <section className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-display text-xs font-semibold text-foreground">Privacy &amp; App Lock</h3>
                <Button size="sm" variant="outline" className="h-8 text-xs sm:h-7" onClick={lockVault}>
                  <Lock className="h-3 w-3" /> Lock App
                </Button>
              </div>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <p className="text-xs font-medium text-foreground">Privacy / Screen-Share Mode</p>
                  <p className="text-[11px] text-muted-foreground">Blur filenames, PINs &amp; secrets (⇧⌘P)</p>
                </div>
                <Switch checked={privacyMode} onCheckedChange={setPrivacyMode} aria-label="Privacy Mode" />
              </div>
              <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-3">
                <p className="text-xs font-medium text-foreground">Idle Auto-Lock</p>
                <Select value={String(idleMinutes)} onValueChange={(v) => setIdleMinutes(Number(v))}>
                  <SelectTrigger className="h-8 w-24 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="0">Off</SelectItem>
                    <SelectItem value="5">5 min</SelectItem>
                    <SelectItem value="15">15 min</SelectItem>
                    <SelectItem value="30">30 min</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </section>

            <section className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-display text-xs font-semibold text-foreground">Phone Setup &amp; Computer Drive</h3>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-8 gap-1 px-2 text-xs sm:h-7"
                  onClick={() => copyItem("dav-url-member", davURL, "Copied drive URL")}
                >
                  {copiedKey === "dav-url-member" ? (
                    <Check className="gs-check-pop h-3 w-3 text-signal-ink" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  Copy Drive URL
                </Button>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" asChild>
                  <a href={trustURL}>Device Setup Guide</a>
                </Button>
                <Button size="sm" asChild>
                  <a href="/ca.crt">
                    <Download className="h-3.5 w-3.5" /> Download Certificate
                  </a>
                </Button>
              </div>
              <div className="rounded-lg border border-border/70 bg-background/60 p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <code
                    className={cn(
                      "truncate font-mono text-[11px] text-foreground",
                      privacyMode && "select-none blur-[4px]"
                    )}
                    title={privacyMode ? undefined : winMountCmd}
                  >
                    {winMountCmd}
                  </code>
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="h-9 w-9 shrink-0 sm:h-7 sm:w-7"
                    aria-label="Copy Windows drive command"
                    onClick={() => copyItem("dav-member", winMountCmd, "Copied Windows drive command")}
                  >
                    {copiedKey === "dav-member" ? (
                      <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>
              </div>
              <div className="flex justify-end">
                <Link
                  href="/security"
                  onClick={() => onOpenChange(false)}
                  className="text-[11px] font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
                >
                  macOS &amp; iPhone steps →
                </Link>
              </div>
            </section>

            {storage && (
              <section className="space-y-2 rounded-xl border border-border/80 bg-card p-4 text-xs">
                <p className="flex items-center gap-1.5 font-semibold text-foreground">
                  <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Your Vault Storage
                </p>
                <p className="font-mono text-muted-foreground tabular-nums">
                  {formatBytes(storage.user_used_bytes)}
                  {storage.user_quota_bytes > 0 ? ` / ${formatBytes(storage.user_quota_bytes)}` : " used"} ·{" "}
                  {storage.local_files} local files
                </p>
              </section>
            )}

            <SoftwareUpdatesCard compact onNavigate={() => onOpenChange(false)} />
          </div>
        ) : (
          /* Admin Full Tabbed Console with sticky header + tabs */
          <Tabs
            value={activeTab}
            onValueChange={(v) => setActiveTab(v as "trust" | "users" | "mesh" | "audit")}
            className="space-y-4"
          >
            <div className="sticky top-0 z-10 -mx-5 -mt-1 space-y-3 border-b border-border/60 bg-background/95 px-5 pb-3 pt-1 backdrop-blur-sm">
              {headerRow}
              <TabsList className="grid w-full grid-cols-4">
                <TabsTrigger value="trust" className="px-1.5 text-[11px] sm:px-3 sm:text-xs">
                  Security
                </TabsTrigger>
                <TabsTrigger value="users" className="px-1.5 text-[11px] sm:px-3 sm:text-xs">
                  People
                </TabsTrigger>
                <TabsTrigger value="mesh" className="px-1.5 text-[11px] sm:px-3 sm:text-xs">
                  Network
                </TabsTrigger>
                <TabsTrigger value="audit" className="px-1.5 text-[11px] sm:px-3 sm:text-xs">
                  Activity
                </TabsTrigger>
              </TabsList>
            </div>

            {error && (
              <div className="flex items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                <span>{error}</span>
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void loadDrawerData()}>
                  Retry
                </Button>
              </div>
            )}

              {/* Tab 1: Trust, Dual-CA PKI, WebDAV & Privacy */}
              <TabsContent value="trust" className="space-y-4">
                {pkiStatus?.cloned_node_detected && (
                  <div className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>Warning: another device is using a copied identity from this machine.</span>
                  </div>
                )}

                <div className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="h-4 w-4 text-muted-foreground" />
                      <span className="font-display text-xs font-semibold text-foreground">Private HTTPS &amp; Encryption</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {sudoActive && <Badge variant="success">Unlocked (3m)</Badge>}
                      <Badge variant="outline">{String(cryptoInfo?.tls_mode || setupStatus?.tls_mode || "auto") === "auto" ? "On" : "Off"}</Badge>
                    </div>
                  </div>
                  <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
                    <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
                      <span>Technical details</span>
                      <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
                      <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
                    </summary>
                    <dl className="mt-2 grid grid-cols-2 gap-3 pb-1 text-xs">
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">Cipher</dt>
                        <dd className="font-mono text-foreground">
                          {String(cryptoInfo?.symmetric_cipher || cryptoInfo?.stream_cipher || "—")}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">CA SHA-256</dt>
                        <dd className="truncate font-mono text-foreground">
                          {pkiStatus?.cert_info?.ca_fingerprint_short || "—"}
                        </dd>
                      </div>
                    </dl>
                  </details>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                      <a href={trustURL}>Device Setup Guide</a>
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                      <a href="/ca.crt">
                        <Download className="h-3 w-3" /> Certificate
                      </a>
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
                      <a href="/ca.mobileconfig">iOS Profile</a>
                    </Button>
                    {pkiStatus && (
                      <HoldButton
                        disabled={rotatingRoot}
                        onConfirm={handleRotateRoot}
                        holdingLabel={
                          <>
                            <RotateCw className="h-3 w-3 animate-spin motion-reduce:animate-none" /> Renewing…
                          </>
                        }
                      >
                        <RotateCw className="h-3 w-3" /> Renew Security Key
                      </HoldButton>
                    )}
                  </div>
                </div>

                {/* Open as a Computer Drive */}
                <div className="space-y-2.5 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                      <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Open as a Computer Drive
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 gap-1 px-2 text-xs"
                      onClick={() => copyItem("dav-url", davURL, "Copied drive URL")}
                    >
                      {copiedKey === "dav-url" ? <Check className="h-3 w-3 text-signal-ink" /> : <Copy className="h-3 w-3" />}
                      Copy URL
                    </Button>
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-border/70 bg-background/60 px-2.5 py-2">
                    <code
                      className={cn(
                        "truncate font-mono text-[11px] text-foreground",
                        privacyMode && "select-none blur-[4px]"
                      )}
                      title={privacyMode ? undefined : winMountCmd}
                    >
                      {winMountCmd}
                    </code>
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      className="h-9 w-9 shrink-0 sm:h-6 sm:w-6"
                      aria-label="Copy Windows drive command"
                      onClick={() => copyItem("dav-win", winMountCmd, "Copied Windows drive command")}
                    >
                      {copiedKey === "dav-win" ? <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink sm:h-3 sm:w-3" /> : <Copy className="h-3.5 w-3.5 sm:h-3 sm:w-3" />}
                    </Button>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span>Windows Explorer command</span>
                    <Link
                      href="/security"
                      onClick={() => onOpenChange(false)}
                      className="font-medium underline-offset-4 hover:text-foreground hover:underline"
                    >
                      macOS &amp; iPhone steps →
                    </Link>
                  </div>
                </div>

                {/* Session & Privacy */}
                <div className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex items-center justify-between">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                      <EyeOff className="h-3.5 w-3.5 text-muted-foreground" /> Session &amp; Vault Lock
                    </span>
                    <Button size="sm" variant="outline" className="h-7 text-xs" onClick={lockVault}>
                      <Lock className="h-3 w-3" /> Lock Now
                    </Button>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-xs text-muted-foreground">Privacy / Screen-Share Mode (⇧⌘P)</span>
                    <Switch checked={privacyMode} onCheckedChange={setPrivacyMode} aria-label="Privacy Mode" />
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-xs text-muted-foreground">Idle Auto-Lock</span>
                    <Select value={String(idleMinutes)} onValueChange={(v) => setIdleMinutes(Number(v))}>
                      <SelectTrigger className="h-7 w-24 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="0">Off</SelectItem>
                        <SelectItem value="5">5 min</SelectItem>
                        <SelectItem value="15">15 min</SelectItem>
                        <SelectItem value="30">30 min</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="flex justify-end">
                  <Button size="sm" variant="ghost" className="h-7 gap-1 text-xs text-muted-foreground" asChild>
                    <Link href="/security" onClick={() => onOpenChange(false)}>
                      Open Full Security Page <ExternalLink className="h-3 w-3" />
                    </Link>
                  </Button>
                </div>
              </TabsContent>

              {/* Tab 2: Admin User Management */}
              <TabsContent value="users" className="space-y-4">
                <form
                  onSubmit={(e) => void handleCreateUser(e)}
                  className="space-y-2.5 rounded-xl border border-border/80 bg-card p-4"
                >
                  <p className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                    <UserPlus className="h-3.5 w-3.5 text-muted-foreground" /> Add Person
                  </p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <Input
                      type="email"
                      autoCapitalize="none"
                      autoCorrect="off"
                      autoComplete="email"
                      enterKeyHint="next"
                      placeholder="teammate@lan.local"
                      className="h-9 text-base sm:h-8 sm:text-xs"
                      value={newEmail}
                      onChange={(e) => setNewEmail(e.target.value)}
                    />
                    <Input
                      enterKeyHint="next"
                      placeholder="Display name"
                      className="h-9 text-base sm:h-8 sm:text-xs"
                      value={newName}
                      onChange={(e) => setNewName(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <Input
                      type="password"
                      autoComplete="new-password"
                      enterKeyHint="done"
                      placeholder="Password (8+ chars)"
                      className="h-9 w-full text-base sm:h-8 sm:flex-1 sm:text-xs"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                    />
                    <div className="flex gap-2 sm:shrink-0">
                      <Select value={newRole} onValueChange={(v) => setNewRole(v as "admin" | "member")}>
                        <SelectTrigger className="h-9 flex-1 text-base sm:h-8 sm:w-28 sm:flex-none sm:text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="member">Member</SelectItem>
                          <SelectItem value="admin">Admin</SelectItem>
                        </SelectContent>
                      </Select>
                      <Button type="submit" size="sm" className="h-9 shrink-0 px-4 text-xs sm:h-8 sm:px-3" disabled={creatingUser}>
                        Add
                      </Button>
                    </div>
                  </div>
                </form>

                <div className="space-y-2">
                  <p className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                    <Users className="h-3.5 w-3.5" /> Accounts ({adminUsers.length})
                  </p>
                  <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                    {adminUsers.length === 0 ? (
                      <p className="px-4 py-6 text-center text-xs text-muted-foreground">
                        No additional accounts found.
                      </p>
                    ) : (
                      adminUsers.map((u) => {
                        const isSelf = u.id === user?.id;
                        return (
                          <div
                            key={u.id}
                            className="flex flex-col gap-2 px-3.5 py-3 text-xs sm:flex-row sm:items-center sm:justify-between sm:py-2.5"
                          >
                            <div className="min-w-0 flex-1">
                              <p
                                className={cn(
                                  "truncate font-medium text-foreground",
                                  privacyMode && "select-none blur-[4px]"
                                )}
                                title={privacyMode ? undefined : u.name || u.email}
                              >
                                {u.name || u.email} {isSelf && <span className="text-muted-foreground">(you)</span>}
                              </p>
                              <p
                                className={cn(
                                  "break-all font-mono text-[11px] text-muted-foreground sm:truncate",
                                  privacyMode && "select-none blur-[4px]"
                                )}
                                title={privacyMode ? undefined : u.email}
                              >
                                {u.email}
                              </p>
                            </div>
                            <div className="flex shrink-0 items-center justify-between gap-2 sm:justify-end">
                              <Badge variant={u.role === "admin" ? "default" : "secondary"}>
                                {u.role || "member"}
                              </Badge>
                              {!isSelf &&
                                (u.role === "admin" ? (
                                  <HoldButton
                                    onConfirm={() => void handleToggleRole(u)}
                                    holdingLabel="Demoting…"
                                    className="h-8 px-2.5 text-[11px] sm:h-7 sm:px-2"
                                  >
                                    Hold to Demote
                                  </HoldButton>
                                ) : (
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-8 px-2.5 text-[11px] sm:h-7 sm:px-2"
                                    onClick={() => void handleToggleRole(u)}
                                  >
                                    Make Admin
                                  </Button>
                                ))}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </TabsContent>

              {/* Tab 3: Mesh Nodes, Discovery & Network/WAN */}
              <TabsContent value="mesh" className="space-y-4">
                <div className="space-y-3 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                      <Network className="h-3.5 w-3.5 text-muted-foreground" /> Network &amp; Reach
                    </span>
                    <Badge variant={wanModeBadgeVariant(setupStatus?.wan_mode)}>
                      {formatWanModeLabel(setupStatus?.wan_mode)}
                    </Badge>
                  </div>
                  <DiscoveryStatusPill discovery={discovery} />
                  <p className="text-xs text-muted-foreground tabular-nums">
                    {pairedPeers.length} connected · {peers.length} found nearby
                  </p>
                  <Button size="sm" variant="outline" className="w-full gap-1.5 text-xs" asChild>
                    <Link href="/nodes" onClick={() => onOpenChange(false)}>
                      Manage Devices &amp; Transfers <ExternalLink className="h-3 w-3" />
                    </Link>
                  </Button>
                </div>

                {/* Software Updates Summary (Admin Only) */}
                <SoftwareUpdatesCard
                  compact
                  pairedCount={pairedPeers.length}
                  onNavigate={() => onOpenChange(false)}
                />

                {/* Public Guest Links Toggle (Admin Only) */}
                <div className="space-y-3.5 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                          <Globe
                            className={cn(
                              "h-3.5 w-3.5 shrink-0",
                              funnelStatus?.running ? "text-amber-500" : "text-muted-foreground"
                            )}
                          />
                          Public Guest Links
                        </span>
                        {funnelStatus && (
                          funnelStatus.running ? (
                            <Badge variant="warning">Public (On)</Badge>
                          ) : funnelStatus.enabled ? (
                            <Badge variant="warning">Starting</Badge>
                          ) : (
                            <Badge variant="secondary">Off</Badge>
                          )
                        )}
                      </div>
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Shares ONLY <code className="font-mono text-foreground">/drop</code> and{" "}
                        <code className="font-mono text-foreground">/s/&lt;token&gt;</code> — Computer Drive, Clipboard, Vault
                        &amp; Settings stay private.
                      </p>
                    </div>
                  </div>

                  {funnelStatus?.running && funnelStatus.public_url && (
                    <div className="space-y-1.5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex min-w-0 items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-amber-700 dark:text-amber-400">
                          <Globe className="h-3 w-3 shrink-0" />
                          <span className="truncate">Active Public Funnel URL</span>
                        </span>
                        <div className="flex shrink-0 items-center gap-1">
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            className="h-9 gap-1 px-2.5 text-[11px] sm:h-6 sm:px-2"
                            onClick={() =>
                              copyItem("funnel-url", funnelStatus.public_url, "Copied Guest Funnel public URL")
                            }
                          >
                            {copiedKey === "funnel-url" ? (
                              <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink sm:h-3 sm:w-3" />
                            ) : (
                              <Copy className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                            )}
                            Copy
                          </Button>
                          {isSafeHTTPURL(funnelStatus.public_url) && (
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              className="h-9 w-9 sm:h-6 sm:w-6"
                              aria-label="Open Funnel public URL"
                              asChild
                            >
                              <a href={funnelStatus.public_url} target="_blank" rel="noopener noreferrer">
                                <ExternalLink className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                              </a>
                            </Button>
                          )}
                        </div>
                      </div>
                      <code
                        className={cn(
                          "block truncate font-mono text-[11px] text-foreground",
                          privacyMode && "select-none blur-[4px]"
                        )}
                        title={privacyMode ? undefined : funnelStatus.public_url}
                      >
                        {funnelStatus.public_url}
                      </code>
                    </div>
                  )}

                  {funnelStatus && (funnelStatus.max_upload_bytes > 0 || funnelStatus.rate_limit_rps > 0) && (
                    <dl className="grid grid-cols-2 gap-3 rounded-lg border border-border/60 bg-background/50 p-2.5 text-xs tabular-nums">
                      <div className="min-w-0">
                        <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                          Guest Upload Cap
                        </dt>
                        <dd className="mt-0.5 truncate font-mono text-[11px] text-foreground">
                          {funnelStatus.max_upload_bytes > 0
                            ? formatBytes(funnelStatus.max_upload_bytes)
                            : "Default"}
                        </dd>
                      </div>
                      <div className="min-w-0">
                        <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                          Per-IP Rate Limit
                        </dt>
                        <dd className="mt-0.5 truncate font-mono text-[11px] text-foreground">
                          {funnelStatus.rate_limit_rps > 0 ? `${funnelStatus.rate_limit_rps} req/s` : "Default"}
                        </dd>
                      </div>
                    </dl>
                  )}

                  {funnelStatus?.last_error && (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-[11px] text-destructive"
                    >
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span className="min-w-0 break-words">{funnelStatus.last_error}</span>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                    <span className="text-[11px] text-muted-foreground">
                      Quickly turn public internet sharing on or off
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant={funnelStatus?.enabled ? "destructive" : "outline"}
                      className="h-8 gap-1.5 text-xs"
                      disabled={funnelSaving || !funnelStatus}
                      onClick={() => void handleToggleGuestFunnel()}
                    >
                      <Power className="h-3.5 w-3.5" />
                      {funnelSaving
                        ? "Updating…"
                        : funnelStatus?.enabled
                        ? "Turn Off Public Links"
                        : "Turn On Public Links"}
                    </Button>
                  </div>

                  <p className="text-[10px] leading-relaxed text-muted-foreground">
                    Public links are best for quick drops and smaller files. Use Private VPN for very large files.
                  </p>
                </div>

                {/* Nearby LocalSend Apps (Admin Only) */}
                <div className="space-y-3.5 rounded-xl border border-border/80 bg-card p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="flex items-center gap-1.5 font-display text-xs font-semibold text-foreground">
                          <Radio className="h-3.5 w-3.5 text-muted-foreground" /> Nearby LocalSend Apps
                        </span>
                        {lsStatus?.running ? (
                          <Badge variant="success">On</Badge>
                        ) : lsStatus?.enabled ? (
                          <Badge variant="warning">Starting</Badge>
                        ) : (
                          <Badge variant="secondary">Off</Badge>
                        )}
                      </div>
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Let phones &amp; laptops using the LocalSend app send files straight to you over Wi-Fi.
                      </p>
                    </div>
                    <Switch
                      checked={Boolean(lsStatus?.enabled)}
                      disabled={lsSaving || !lsStatus}
                      onCheckedChange={(checked) => void handleToggleLocalSend(checked)}
                      aria-label="Enable Nearby LocalSend Apps"
                    />
                  </div>

                  {lsStatus?.last_error && (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300"
                    >
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span className="min-w-0 break-words">{lsStatus.last_error}</span>
                    </div>
                  )}

                  {lsStatus && (
                    <>
                      <details className="group rounded-lg border border-border/60 bg-background/50 px-3 py-2 text-[11px] text-muted-foreground">
                        <summary className="flex min-h-[32px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[24px]">
                          <span>Technical details</span>
                          <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
                          <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
                        </summary>
                        <dl className="mt-2 grid grid-cols-1 gap-3 border-t border-border/60 pt-2 text-xs sm:grid-cols-2">
                          <div className="min-w-0">
                            <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                              Active Alias &amp; Port (UDP/HTTPS)
                            </dt>
                            <dd
                              className="mt-0.5 flex min-w-0 items-baseline font-mono text-[11px] text-foreground"
                              title={`${lsStatus.alias || "Go-Share"}:${lsStatus.port || 53317}`}
                            >
                              <span className="min-w-0 truncate">{lsStatus.alias || "Go-Share"}</span>
                              <span className="shrink-0 text-muted-foreground">:{lsStatus.port || 53317}</span>
                            </dd>
                          </div>
                          <div className="min-w-0">
                            <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                              SHA-256 Fingerprint
                            </dt>
                            <dd className="mt-0.5 flex items-center justify-between gap-1 sm:justify-start">
                              <span
                                className="min-w-0 truncate font-mono text-[11px] text-foreground"
                                title={lsStatus.fingerprint || undefined}
                              >
                                {lsStatus.fingerprint ? truncateHash(lsStatus.fingerprint, 6, 4) : "—"}
                              </span>
                              {lsStatus.fingerprint && (
                                <Button
                                  type="button"
                                  size="icon"
                                  variant="ghost"
                                  className="h-9 w-9 shrink-0 sm:h-6 sm:w-6"
                                  aria-label="Copy LocalSend fingerprint"
                                  onClick={() =>
                                    copyItem("ls-fp", lsStatus.fingerprint, "Copied LocalSend SHA-256 fingerprint")
                                  }
                                >
                                  {copiedKey === "ls-fp" ? (
                                    <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink sm:h-3 sm:w-3" />
                                  ) : (
                                    <Copy className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                                  )}
                                </Button>
                              )}
                            </dd>
                          </div>
                        </dl>
                      </details>

                      {/* Receive Policy Segmented Toggle */}
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-medium text-foreground">Receive Policy</span>
                          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                            {lsStatus.discovered_count} peer{lsStatus.discovered_count === 1 ? "" : "s"} nearby
                          </span>
                        </div>
                        <div className="grid grid-cols-2 gap-1 rounded-lg border border-border/80 bg-secondary/40 p-1">
                          <button
                            type="button"
                            disabled={lsSaving}
                            onClick={() => {
                              if (lsStatus.auto_accept) void handleToggleLocalSendPolicy(false);
                            }}
                            className={cn(
                              "min-h-[36px] rounded-md px-2 py-1.5 text-[11px] font-medium leading-tight transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                              !lsStatus.auto_accept
                                ? "border border-border/80 bg-background text-foreground"
                                : "text-muted-foreground hover:text-foreground"
                            )}
                          >
                            Ask before accepting
                          </button>
                          <button
                            type="button"
                            disabled={lsSaving}
                            onClick={() => {
                              if (!lsStatus.auto_accept) void handleToggleLocalSendPolicy(true);
                            }}
                            className={cn(
                              "min-h-[36px] rounded-md px-2 py-1.5 text-[11px] font-medium leading-tight transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                              lsStatus.auto_accept
                                ? "border border-border/80 bg-background text-foreground"
                                : "text-muted-foreground hover:text-foreground"
                            )}
                          >
                            Auto-accept to inbox
                          </button>
                        </div>
                      </div>

                      {/* Alias, Target Folder & Optional PIN Form */}
                      <form onSubmit={(e) => void handleSaveLocalSendConfig(e)} className="space-y-2.5 border-t border-border/60 pt-3">
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <div className="space-y-1">
                            <label className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                              Broadcast Alias
                            </label>
                            <Input
                              placeholder="Go-Share"
                              className="h-9 text-base sm:h-8 sm:text-xs"
                              value={lsAlias}
                              onChange={(e) => setLsAlias(e.target.value)}
                            />
                          </div>
                          <div className="space-y-1">
                            <label className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                              Target Vault Folder
                            </label>
                            <Input
                              placeholder="LocalSend Inbox"
                              className="h-9 text-base sm:h-8 sm:text-xs"
                              value={lsFolder}
                              onChange={(e) => setLsFolder(e.target.value)}
                            />
                          </div>
                        </div>

                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <label className="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                              <KeyRound className="h-3 w-3" /> Optional Sender PIN
                            </label>
                            {lsStatus.pin_enabled ? (
                              <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                PIN Active
                              </Badge>
                            ) : (
                              <span className="text-[10px] text-muted-foreground">None set</span>
                            )}
                          </div>
                          <div className="flex gap-2">
                            <Input
                              type="password"
                              autoComplete="new-password"
                              placeholder={
                                lsStatus.pin_enabled
                                  ? "Enter new PIN to replace…"
                                  : "Optional PIN required from senders"
                              }
                              className="h-9 flex-1 font-mono text-base sm:h-8 sm:text-xs"
                              value={lsPinInput}
                              onChange={(e) => setLsPinInput(e.target.value)}
                            />
                            {lsStatus.pin_enabled && (
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="h-9 shrink-0 gap-1 px-2 text-xs text-destructive hover:text-destructive sm:h-8"
                                disabled={lsSaving}
                                onClick={() => void handleClearLocalSendPin()}
                              >
                                <X className="h-3 w-3" /> Clear PIN
                              </Button>
                            )}
                          </div>
                        </div>

                        <div className="flex justify-end pt-0.5">
                          <Button type="submit" size="sm" className="h-8 text-xs" disabled={lsSaving}>
                            {lsSaving ? "Saving…" : "Save Bridge Settings"}
                          </Button>
                        </div>
                      </form>
                    </>
                  )}
                </div>

                {netInfo && (
                  <details className="group rounded-xl border border-border/80 bg-card px-3.5 py-2.5 text-[11px] text-muted-foreground">
                    <summary className="flex min-h-[32px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[24px]">
                      <span>Technical details (Raw network JSON)</span>
                      <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
                      <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
                    </summary>
                    <pre
                      className={cn(
                        "mt-2 max-h-60 overflow-auto rounded-lg border border-border/60 bg-background/60 p-3 font-mono text-[11px] text-muted-foreground",
                        privacyMode && "select-none blur-[5px]"
                      )}
                    >
                      {JSON.stringify(netInfo, null, 2)}
                    </pre>
                  </details>
                )}
              </TabsContent>

              {/* Tab 4: Storage & Audit Log */}
              <TabsContent value="audit" className="space-y-4">
                {storage && (
                  <div className="grid grid-cols-2 gap-3 rounded-xl border border-border/80 bg-card p-4 text-xs tabular-nums">
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">User Storage</p>
                      <p className="mt-0.5 font-mono font-medium text-foreground">
                        {formatBytes(storage.user_used_bytes)}
                        {storage.user_quota_bytes > 0 ? ` / ${formatBytes(storage.user_quota_bytes)}` : ""}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Node Total</p>
                      <p className="mt-0.5 font-mono font-medium text-foreground">
                        {formatBytes(storage.node_used_bytes)} · {storage.local_files} local
                      </p>
                    </div>
                  </div>
                )}

                <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                  {auditEntries.length === 0 ? (
                    <p className="px-4 py-8 text-center text-xs text-muted-foreground">No audit entries recorded yet.</p>
                  ) : (
                    auditEntries.slice(0, 15).map((e) => (
                      <div key={e.seq} className="flex items-center justify-between gap-2 px-3.5 py-2 text-xs">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-[10px] text-muted-foreground">#{e.seq}</span>
                            <Badge variant={e.action.includes("delete") || e.action.includes("unpair") ? "destructive" : "default"}>
                              {e.action}
                            </Badge>
                          </div>
                          <p className={cn("mt-0.5 truncate text-[11px] text-muted-foreground", privacyMode && "select-none blur-[4px]")}>
                            {e.detail || (e.target_id ? truncateHash(e.target_id, 8, 6) : "—")}
                          </p>
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                          {formatDateTime(e.timestamp)}
                        </span>
                      </div>
                    ))
                  )}
                </div>

                <div className="flex justify-end">
                  <Button size="sm" variant="ghost" className="h-7 gap-1 text-xs text-muted-foreground" asChild>
                    <Link href="/security" onClick={() => onOpenChange(false)}>
                      Full Audit Log &amp; CLI Verification <ExternalLink className="h-3 w-3" />
                    </Link>
                  </Button>
                </div>
              </TabsContent>
            </Tabs>
          )}
      </SheetContent>
    </Sheet>
  );
}
