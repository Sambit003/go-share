"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  AlertCircle,
  Clipboard,
  Download,
  Eye,
  EyeOff,
  FileText,
  FolderOpen,
  HardDrive,
  HelpCircle,
  Inbox,
  Lock,
  LogOut,
  Moon,
  Network,
  Play,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  Smartphone,
  Sun,
  User as UserIcon,
  WifiOff,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AdminDrawer } from "@/components/admin-drawer";
import { BrandLogo, BrandWordmark } from "@/components/brand-logo";
import { ConnectPhoneDialog } from "@/components/connect-phone-dialog";
import { ConnectedDevicesPopover } from "@/components/connected-devices-popover";
import { ProductTour } from "@/components/product-tour";
import { useAuth, useDevices, useMesh, usePWA, useSecurityUX, useSSE, useUploads } from "@/components/providers";
import { PWAInstallDialog } from "@/components/pwa-install-banner";
import { QuickGuideDialog } from "@/components/quick-guide-dialog";
import { PasswordInput, VaultLockScreen } from "@/components/security-dialogs";
import {
  readSetupCheckpoint,
  SetupCheckpoint,
  SetupWizard,
  writeSetupCheckpoint,
} from "@/components/setup-wizard";
import { SidebarPhoneSection } from "@/components/sidebar-phone-card";
import { UploadDock } from "@/components/upload-dock";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileRecord, StorageSummary } from "@/lib/api";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { friendlyErrorMessage } from "@/lib/friendly-error";
import { isSafeHTTPURL } from "@/lib/preview";
import { cn, formatBytes } from "@/lib/utils";

const useIsomorphicLayoutEffect =
  typeof window !== "undefined" ? React.useLayoutEffect : React.useEffect;

const PERSISTENT_SHELL_ROUTES = new Set([
  "/",
  "/app",
  "/drop",
  "/clipboard",
  "/nodes",
  "/room",
  "/security",
]);

function normalizePathname(p: string | null | undefined): string {
  if (!p) return "/";
  const stripped = p.replace(/\.html$/, "").replace(/\/+$/, "");
  return stripped || "/";
}

/**
 * Primary 3-action navigation across desktop & mobile:
 * Drop, Vault, Clipboard (+ Admin Drawer trigger for full mobile parity).
 */
const NAV_ITEMS = [
  { href: "/drop", label: "Drop", shortLabel: "Drop", icon: Inbox },
  { href: "/", label: "Vault", shortLabel: "Vault", icon: FolderOpen },
  { href: "/clipboard", label: "Clipboard", shortLabel: "Clipboard", icon: Clipboard },
] as const;

const PALETTE_NAV_ITEMS = [
  { href: "/drop", label: "Drop & Nearby Devices", icon: Inbox },
  { href: "/", label: "My Files (Vault)", icon: FolderOpen },
  { href: "/clipboard", label: "Shared Clipboard", icon: Clipboard },
  { href: "/room", label: "Live Room", icon: Radio },
  { href: "/nodes", label: "My Devices", icon: Network },
  { href: "/security", label: "Settings & Security", icon: ShieldCheck },
] as const;

function preferredNodeURL(urls?: string[]): string {
  if (!urls || urls.length === 0) return "";
  const safe = urls.filter((u) => isSafeHTTPURL(u));
  if (safe.length === 0) return "";
  const direct = safe.find((u) => !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
  return direct || safe[0];
}

function AuthGate() {
  const { loginWithTokens, setupStatus, mobileClaimError, clearMobileClaimError } = useAuth();
  const { selfNode } = useMesh();
  const [email, setEmail] = React.useState("");
  const [name, setName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [emailError, setEmailError] = React.useState("");
  const [passwordError, setPasswordError] = React.useState("");
  const [formError, setFormError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [unreachable, setUnreachable] = React.useState(false);
  const [localhostURL, setLocalhostURL] = React.useState("");
  const [currentHost, setCurrentHost] = React.useState("");
  const [isHTTPS, setIsHTTPS] = React.useState(false);
  const [fallbackTrustHref, setFallbackTrustHref] = React.useState("/trust");

  const registrationOpen = setupStatus ? setupStatus.registration_open : false;

  const probeReachability = React.useCallback(async () => {
    try {
      const node = await api.getSelfNode();
      setUnreachable(!node);
    } catch {
      setUnreachable(true);
    }
  }, []);

  React.useEffect(() => {
    if (typeof window !== "undefined") {
      setCurrentHost(window.location.host);
      const https = window.location.protocol === "https:";
      setIsHTTPS(https);
      setFallbackTrustHref(https ? `http://${window.location.hostname}:8080/trust` : "/trust");
      if (window.location.hostname.toLowerCase().endsWith(".local")) {
        const portSuffix = window.location.port ? `:${window.location.port}` : "";
        setLocalhostURL(`${window.location.protocol}//localhost${portSuffix}`);
      }
    }
    if (selfNode) {
      setUnreachable(false);
      return;
    }
    void probeReachability();
  }, [selfNode, probeReachability]);

  // Fix Catch-22 CA trust link: derive from setup-status.trust_url or plain-HTTP :8080/trust fallback
  const trustHref = setupStatus?.trust_url || fallbackTrustHref;
  const showTrustLink = Boolean(
    setupStatus?.trust_url || setupStatus?.tls_mode === "auto" || selfNode?.tls || isHTTPS
  );

  const handleSubmit = async (mode: "login" | "register") => {
    setEmailError("");
    setPasswordError("");
    setFormError("");
    let bad = false;
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setEmailError("Enter a valid email address");
      bad = true;
    }
    if (!password) {
      setPasswordError("Password is required");
      bad = true;
    } else if (mode === "register" && password.length < 8) {
      setPasswordError("Password must be at least 8 characters");
      bad = true;
    }
    if (bad) return;

    setBusy(true);
    try {
      const res =
        mode === "login"
          ? await api.login(email.trim(), password)
          : await api.register(email.trim(), name.trim(), password);
      setUnreachable(false);
      loginWithTokens(res.user, res.tokens, res.sudo_token);
      toast.success(`Signed in as ${res.user.email}`);
    } catch (err) {
      const msg = friendlyErrorMessage(err, "Couldn't sign you in. Please check your email and password.", "auth");
      setFormError(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-[380px] space-y-6">
        <div className="flex flex-col items-center text-center">
          <BrandLogo size={40} />
          <h1 className="mt-5 font-display text-2xl font-semibold tracking-[-0.035em]">Sign in to Go-Share</h1>
          <p
            className="mt-1.5 max-w-full truncate text-sm text-muted-foreground"
            title={selfNode ? `${selfNode.name} · ${selfNode.hostname}` : undefined}
          >
            {selfNode ? `${selfNode.name} · ${selfNode.hostname}` : "Private file sharing for your own network"}
          </p>
        </div>

        {/* Expired Mobile QR Recovery Banner */}
        {mobileClaimError && (
          <div
            role="alert"
            className="gs-bar-enter relative flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 pr-10 text-xs text-amber-800 dark:text-amber-300"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <div className="space-y-0.5">
              <p className="font-semibold">{mobileClaimError}</p>
              <p className="text-[11px] opacity-90">
                Click <strong>Connect Phone</strong> on your laptop to generate a fresh single-use QR, or sign in with
                your email &amp; password below.
              </p>
            </div>
            <button
              type="button"
              onClick={clearMobileClaimError}
              aria-label="Dismiss message"
              className="absolute right-1.5 top-1.5 flex h-8 w-8 items-center justify-center rounded-md opacity-70 transition-[opacity,transform] duration-150 ease-out-quint hover:opacity-100 active:scale-95"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {unreachable && !selfNode && (
          <div className="gs-bar-enter space-y-2.5 rounded-xl border border-border bg-muted/40 p-3.5 text-xs">
            <p className="font-medium text-foreground">
              Server unreachable at <span className="break-all font-mono">{currentHost || "this address"}</span>
            </p>
            <p className="text-muted-foreground">
              {localhostURL
                ? "Can't reach this device over its Wi-Fi name right now. Try opening localhost on this computer, use its network address, or make sure Go-Share is still running."
                : "Can't reach Go-Share right now. Make sure it's still running and you're on the same Wi-Fi."}
            </p>
            {localhostURL && (
              <details className="text-[11px] text-muted-foreground">
                <summary className="cursor-pointer hover:text-foreground">Technical details</summary>
                <p className="mt-1 font-mono">
                  mDNS .local name failed to resolve; restart &apos;go-share serve&apos;.
                </p>
              </details>
            )}
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              {localhostURL && (
                <a
                  href={localhostURL}
                  className="inline-flex h-8 items-center rounded-md bg-foreground px-3 text-xs font-medium text-background transition-[opacity,transform] duration-150 ease-out-quint hover:opacity-90 active:scale-[0.97]"
                >
                  Open localhost
                </a>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 px-2.5 text-xs"
                onClick={() => void probeReachability()}
              >
                <RefreshCw className="mr-1.5 h-3 w-3" />
                Retry
              </Button>
            </div>
          </div>
        )}

        <div className="rounded-xl border border-border bg-card p-5 sm:p-6">
          {registrationOpen ? (
            <Tabs defaultValue="login" className="w-full">
              <TabsList className="grid w-full grid-cols-2">
                <TabsTrigger value="login">Sign In</TabsTrigger>
                <TabsTrigger value="register">Create Account</TabsTrigger>
              </TabsList>

              <TabsContent value="login" className="mt-4 space-y-3.5">
                <div className="space-y-1.5">
                  <label htmlFor="auth-login-email" className="text-xs font-medium text-foreground">
                    Email
                  </label>
                  <Input
                    id="auth-login-email"
                    type="email"
                    placeholder="you@lan.local"
                    autoComplete="username"
                    autoCapitalize="none"
                    autoCorrect="off"
                    enterKeyHint="next"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      setEmailError("");
                      setFormError("");
                    }}
                  />
                  {emailError && <p className="text-xs text-destructive">{emailError}</p>}
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="auth-login-password" className="text-xs font-medium text-foreground">
                    Password
                  </label>
                  <PasswordInput
                    id="auth-login-password"
                    placeholder="Password"
                    autoComplete="current-password"
                    enterKeyHint="go"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setPasswordError("");
                      setFormError("");
                    }}
                    onKeyDown={(e) => e.key === "Enter" && void handleSubmit("login")}
                  />
                  {passwordError && <p className="text-xs text-destructive">{passwordError}</p>}
                </div>
                {formError && <p role="alert" className="text-xs text-destructive">{formError}</p>}
                <Button className="w-full" disabled={busy} onClick={() => void handleSubmit("login")}>
                  {busy ? "Signing in..." : "Continue"}
                </Button>
              </TabsContent>

              <TabsContent value="register" className="mt-4 space-y-3.5">
                <div className="space-y-1.5">
                  <label htmlFor="auth-reg-email" className="text-xs font-medium text-foreground">
                    Email
                  </label>
                  <Input
                    id="auth-reg-email"
                    type="email"
                    placeholder="you@lan.local"
                    autoComplete="email"
                    autoCapitalize="none"
                    autoCorrect="off"
                    enterKeyHint="next"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      setEmailError("");
                      setFormError("");
                    }}
                  />
                  {emailError && <p className="text-xs text-destructive">{emailError}</p>}
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="auth-reg-name" className="text-xs font-medium text-foreground">
                    Display name
                  </label>
                  <Input
                    id="auth-reg-name"
                    type="text"
                    placeholder="Display name"
                    autoComplete="name"
                    enterKeyHint="next"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="auth-reg-password" className="text-xs font-medium text-foreground">
                    Password
                  </label>
                  <PasswordInput
                    id="auth-reg-password"
                    placeholder="Password (min 8 characters)"
                    autoComplete="new-password"
                    enterKeyHint="go"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setPasswordError("");
                      setFormError("");
                    }}
                    onKeyDown={(e) => e.key === "Enter" && void handleSubmit("register")}
                  />
                  {passwordError && <p className="text-xs text-destructive">{passwordError}</p>}
                </div>
                {formError && <p role="alert" className="text-xs text-destructive">{formError}</p>}
                <Button className="w-full" disabled={busy} onClick={() => void handleSubmit("register")}>
                  {busy ? "Creating account..." : "Create Account"}
                </Button>
              </TabsContent>
            </Tabs>
          ) : (
            <form
              className="space-y-3.5"
              onSubmit={(e) => {
                e.preventDefault();
                void handleSubmit("login");
              }}
              noValidate
            >
              <div className="space-y-1.5">
                <label htmlFor="auth-email" className="text-xs font-medium text-foreground">
                  Email
                </label>
                <Input
                  id="auth-email"
                  type="email"
                  placeholder="you@lan.local"
                  autoComplete="username"
                  autoCapitalize="none"
                  autoCorrect="off"
                  enterKeyHint="next"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setEmailError("");
                    setFormError("");
                  }}
                />
                {emailError && <p className="text-xs text-destructive">{emailError}</p>}
              </div>
              <div className="space-y-1.5">
                <label htmlFor="auth-password" className="text-xs font-medium text-foreground">
                  Password
                </label>
                <PasswordInput
                  id="auth-password"
                  placeholder="Password"
                  autoComplete="current-password"
                  enterKeyHint="go"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setPasswordError("");
                    setFormError("");
                  }}
                />
                {passwordError && <p className="text-xs text-destructive">{passwordError}</p>}
              </div>
              {formError && (
                <p role="alert" className="text-xs text-destructive">
                  {formError}
                </p>
              )}
              <Button type="submit" className="w-full" disabled={busy}>
                {busy ? "Signing in..." : "Sign In"}
              </Button>
            </form>
          )}
        </div>

        <div className="space-y-1 border-t border-border/60 pt-4 text-center text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center justify-center gap-x-1 gap-y-0.5">
            <Link
              href="/drop"
              className="inline-flex min-h-[40px] items-center px-1.5 font-medium text-foreground underline underline-offset-4"
            >
              Drop with PIN
            </Link>
            <span aria-hidden="true">·</span>
            <Link
              href="/room"
              className="inline-flex min-h-[40px] items-center px-1.5 font-medium text-foreground underline underline-offset-4"
            >
              Live Room
            </Link>
          </div>
          {showTrustLink && (
            <div className="flex items-center justify-center">
              <span>New device?</span>
              <a
                href={trustHref}
                className="inline-flex min-h-[40px] items-center px-1.5 font-medium text-foreground underline underline-offset-4"
              >
                Turn on private HTTPS (1-time setup)
              </a>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

interface PaletteEntry {
  id: string;
  group: "Navigate" | "Files" | "Nearby Devices" | "Actions";
  label: string;
  meta?: string;
  online?: boolean;
  icon: React.ReactNode;
  run: () => void;
}

const CommandPalette = React.memo(function CommandPalette({
  open,
  onOpenChange,
  onToggleTheme,
  onOpenAdmin,
  onOpenConnectPhone,
  onOpenHelp,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onToggleTheme: () => void;
  onOpenAdmin: () => void;
  onOpenConnectPhone: () => void;
  onOpenHelp: () => void;
}) {
  const { user, logout } = useAuth();
  const { peers, refreshPeers } = useMesh();
  const { privacyMode, togglePrivacyMode, lockVault } = useSecurityUX();
  const router = useRouter();
  const { resolvedTheme } = useTheme();
  const [cmdQuery, setCmdQuery] = React.useState("");
  const [cmdIndex, setCmdIndex] = React.useState(0);
  const [recentFiles, setRecentFiles] = React.useState<FileRecord[]>([]);
  const listRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    if (!open) {
      setCmdQuery("");
      setCmdIndex(0);
      setRecentFiles([]);
      return;
    }
    if (!user) return;
    const controller = new AbortController();
    api
      .listFiles({ limit: 12 }, controller.signal)
      .then((res) => setRecentFiles(res.items || []))
      .catch(() => {});
    return () => controller.abort();
  }, [open, user]);

  const paletteEntries = React.useMemo<PaletteEntry[]>(() => {
    if (!open) return [];
    const q = cmdQuery.trim().toLowerCase();
    const items: PaletteEntry[] = [];

    for (const nav of PALETTE_NAV_ITEMS) {
      if (!q || nav.label.toLowerCase().includes(q) || nav.href.includes(q)) {
        const Icon = nav.icon;
        items.push({
          id: `nav:${nav.href}`,
          group: "Navigate",
          label: nav.label,
          icon: <Icon className="h-4 w-4 text-muted-foreground" />,
          run: () => {
            if (nav.href === "/security" && user) {
              onOpenAdmin();
            } else {
              router.push(nav.href);
            }
          },
        });
      }
    }

    if (!privacyMode) {
      for (const f of recentFiles) {
        const folderLabel = f.folder_path ? formatFolderDisplay(f.folder_path).label : "";
        const searchable = f.folder_path ? `${f.folder_path}/${f.name} ${folderLabel}` : f.name;
        if (!q || searchable.toLowerCase().includes(q)) {
          items.push({
            id: `file:${f.id}`,
            group: "Files",
            label: f.name,
            meta: `${folderLabel ? `${folderLabel} · ` : ""}${formatBytes(f.size)}`,
            icon: <FileText className="h-4 w-4 text-muted-foreground" />,
            run: () => router.push(f.folder_path ? `/?folder=${encodeURIComponent(f.folder_path)}` : "/"),
          });
        }
      }
    }

    for (const p of peers) {
      const display = p.name || p.hostname;
      if (!q || display.toLowerCase().includes(q) || p.hostname.toLowerCase().includes(q)) {
        const target = preferredNodeURL(p.urls);
        items.push({
          id: `peer:${p.node_id}`,
          group: "Nearby Devices",
          label: display,
          meta: target || p.hostname,
          online: p.online,
          icon: <Network className="h-4 w-4 text-muted-foreground" />,
          run: () => {
            if (target) window.open(target, "_blank", "noopener,noreferrer");
          },
        });
      }
    }

    const actions: PaletteEntry[] = [];
    if (user) {
      actions.push({
        id: "act:connect-phone",
        group: "Actions",
        label: "Connect Phone (QR Scan)",
        icon: <Smartphone className="h-4 w-4 text-muted-foreground" />,
        run: onOpenConnectPhone,
      });
      actions.push({
        id: "act:start-tour",
        group: "Actions",
        label: "Start 45-Second Product Tour",
        icon: <Play className="h-4 w-4 text-muted-foreground" />,
        run: () => window.dispatchEvent(new Event("goshare:start-tour")),
      });
      actions.push({
        id: "act:quick-guide",
        group: "Actions",
        label: "Quick Tour & Help",
        icon: <HelpCircle className="h-4 w-4 text-muted-foreground" />,
        run: onOpenHelp,
      });
      actions.push({
        id: "act:admin-drawer",
        group: "Actions",
        label: "Open Settings & Security",
        icon: <ShieldCheck className="h-4 w-4 text-muted-foreground" />,
        run: onOpenAdmin,
      });
    }
    actions.push(
      {
        id: "act:privacy",
        group: "Actions",
        label: privacyMode ? "Show Private Details" : "Hide Private Details",
        meta: "⇧⌘P",
        icon: privacyMode ? (
          <Eye className="h-4 w-4 text-amber-500" />
        ) : (
          <EyeOff className="h-4 w-4 text-muted-foreground" />
        ),
        run: () => {
          togglePrivacyMode();
          toast.info(privacyMode ? "Privacy Mode off" : "Privacy Mode on — sensitive data masked");
        },
      },
      {
        id: "act:theme",
        group: "Actions",
        label: resolvedTheme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode",
        icon:
          resolvedTheme === "dark" ? (
            <Sun className="h-4 w-4 text-muted-foreground" />
          ) : (
            <Moon className="h-4 w-4 text-muted-foreground" />
          ),
        run: onToggleTheme,
      },
      {
        id: "act:refresh-mesh",
        group: "Actions",
        label: "Refresh Nearby Devices",
        icon: <RefreshCw className="h-4 w-4 text-muted-foreground" />,
        run: () => {
          void refreshPeers();
          toast.success("Refreshed nearby devices");
        },
      }
    );
    if (user) {
      actions.push(
        {
          id: "act:lock",
          group: "Actions",
          label: "Lock App",
          meta: "⇧⌘L",
          icon: <Lock className="h-4 w-4 text-foreground" />,
          run: lockVault,
        },
        {
          id: "act:logout",
          group: "Actions",
          label: "Sign Out",
          icon: <LogOut className="h-4 w-4 text-destructive" />,
          run: logout,
        }
      );
    }
    for (const act of actions) {
      if (!q || act.label.toLowerCase().includes(q)) {
        items.push(act);
      }
    }

    return items;
  }, [
    open,
    cmdQuery,
    recentFiles,
    peers,
    resolvedTheme,
    onToggleTheme,
    onOpenAdmin,
    onOpenConnectPhone,
    onOpenHelp,
    refreshPeers,
    user,
    logout,
    router,
    privacyMode,
    togglePrivacyMode,
    lockVault,
  ]);

  React.useEffect(() => {
    setCmdIndex(0);
  }, [cmdQuery]);

  React.useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>(`[data-palette-idx="${cmdIndex}"]`);
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [open, cmdIndex]);

  const executeEntry = (entry?: PaletteEntry) => {
    if (!entry) return;
    onOpenChange(false);
    setCmdQuery("");
    entry.run();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent instant className="max-w-lg gap-3 p-3.5">
        <DialogHeader className="sr-only">
          <DialogTitle>Quick Navigation &amp; Command Palette</DialogTitle>
        </DialogHeader>
        <div className="flex items-center gap-2 border-b border-border/60 pb-2.5 pr-6">
          <Search className="h-4 w-4 shrink-0 text-muted-foreground" />
          <input
            autoFocus
            type="text"
            enterKeyHint="go"
            placeholder="Jump to Drop, Files, Clipboard, Room, Devices..."
            value={cmdQuery}
            onChange={(e) => setCmdQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setCmdIndex((i) => (paletteEntries.length ? (i + 1) % paletteEntries.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setCmdIndex((i) =>
                  paletteEntries.length ? (i - 1 + paletteEntries.length) % paletteEntries.length : 0
                );
              } else if (e.key === "Enter") {
                e.preventDefault();
                executeEntry(paletteEntries[cmdIndex]);
              }
            }}
            className="w-full bg-transparent text-base outline-none placeholder:text-muted-foreground sm:text-sm"
          />
        </div>

        <div ref={listRef} className="max-h-[45dvh] space-y-0.5 overflow-y-auto overscroll-contain sm:max-h-72">
          {paletteEntries.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">No matching workspaces, files, or nodes.</p>
          ) : (
            paletteEntries.map((entry, idx) => {
              const prevGroup = idx > 0 ? paletteEntries[idx - 1].group : null;
              const selected = idx === cmdIndex;
              return (
                <React.Fragment key={entry.id}>
                  {entry.group !== prevGroup && (
                    <p className="px-2.5 pb-1 pt-2.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground first:pt-0">
                      {entry.group}
                    </p>
                  )}
                  <button
                    type="button"
                    data-palette-idx={idx}
                    onPointerMove={(e) => {
                      if (e.pointerType === "mouse") setCmdIndex(idx);
                    }}
                    onClick={() => executeEntry(entry)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-sm transition-colors duration-75",
                      selected ? "bg-secondary text-foreground" : "text-foreground/85"
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <span className="shrink-0">{entry.icon}</span>
                      <span className="truncate font-medium">{entry.label}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2">
                      {entry.meta && (
                        <span className="hidden max-w-[160px] truncate font-mono text-[11px] text-muted-foreground tabular-nums sm:inline">
                          {entry.meta}
                        </span>
                      )}
                      {typeof entry.online === "boolean" && (
                        <span
                          className={cn(
                            "font-mono text-[11px]",
                            entry.online ? "text-foreground" : "text-muted-foreground"
                          )}
                        >
                          {entry.online ? "Online" : "Offline"}
                        </span>
                      )}
                    </span>
                  </button>
                </React.Fragment>
              );
            })
          )}
        </div>

        <div className="hidden items-center justify-between border-t border-border/60 pt-2 text-[11px] text-muted-foreground sm:flex">
          <span>↑↓ Navigate · ↵ Open · Esc Close</span>
          <span className="font-mono tabular-nums">{paletteEntries.length}</span>
        </div>
      </DialogContent>
    </Dialog>
  );
});

export function AppShell({
  children,
  allowGuest = false,
}: {
  children: React.ReactNode;
  allowGuest?: boolean;
}) {
  const { user, isAdmin, authLoading, setupStatus, logout } = useAuth();
  const { otherDevices } = useDevices();
  const { selfNode } = useMesh();
  const { sseStatus, eventTick } = useSSE();
  const {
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
  } = usePWA();
  const { privacyMode, togglePrivacyMode, vaultLocked, lockVault, unlockVaultWithPassword } = useSecurityUX();
  const { uploads } = useUploads();
  const pathname = usePathname();
  const router = useRouter();
  const { resolvedTheme, setTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [adminOpen, setAdminOpen] = React.useState(false);
  const [connectPhoneOpen, setConnectPhoneOpen] = React.useState(false);
  const [helpOpen, setHelpOpen] = React.useState(false);
  const [wizardActive, setWizardActive] = React.useState(false);
  const [wizardInitialStep, setWizardInitialStep] = React.useState<1 | 2 | 3>(1);
  const [wizardResumeMode, setWizardResumeMode] = React.useState(false);
  const [setupCheckpoint, setSetupCheckpoint] = React.useState<SetupCheckpoint | null>(null);
  const [storage, setStorage] = React.useState<StorageSummary | null>(null);
  const [showConnectionStrip, setShowConnectionStrip] = React.useState(false);

  const normPathname = normalizePathname(pathname);
  const activeNavIndex = NAV_ITEMS.findIndex(
    (item) => normPathname === item.href || (item.href === "/" && normPathname === "/app")
  );
  const mobileActiveIndex = adminOpen && user ? 3 : activeNavIndex;

  const desktopNavRef = React.useRef<HTMLDivElement | null>(null);
  const desktopItemRefs = React.useRef<Array<HTMLAnchorElement | null>>([]);
  const [desktopIndicator, setDesktopIndicator] = React.useState<{ y: number; visible: boolean }>(() =>
    activeNavIndex >= 0 ? { y: activeNavIndex * 40 + 8, visible: true } : { y: 48, visible: false }
  );

  const mobileNavRef = React.useRef<HTMLDivElement | null>(null);
  const mobileItemRefs = React.useRef<Array<HTMLElement | null>>([]);
  const [mobileIndicator, setMobileIndicator] = React.useState<{
    x: number;
    visible: boolean;
    measured: boolean;
  }>({ x: 0, visible: mobileActiveIndex >= 0, measured: false });

  // Measure real DOM positions for both desktop & mobile Signal indicators so pitch never drifts under zoom/font-scaling
  useIsomorphicLayoutEffect(() => {
    const syncDesktop = () => {
      if (activeNavIndex < 0) {
        setDesktopIndicator((prev) => (prev.visible ? { ...prev, visible: false } : prev));
        return;
      }
      const el = desktopItemRefs.current[activeNavIndex];
      const y = el ? el.offsetTop + Math.round((el.offsetHeight - 20) / 2) : activeNavIndex * 40 + 8;
      setDesktopIndicator((prev) => (prev.y === y && prev.visible ? prev : { y, visible: true }));
    };

    const syncMobile = () => {
      if (mobileActiveIndex < 0) {
        setMobileIndicator((prev) => (prev.visible ? { ...prev, visible: false } : prev));
        return;
      }
      const el = mobileItemRefs.current[mobileActiveIndex];
      if (el && el.offsetWidth > 0) {
        const x = el.offsetLeft + Math.round((el.offsetWidth - 28) / 2);
        setMobileIndicator((prev) =>
          prev.x === x && prev.visible && prev.measured ? prev : { x, visible: true, measured: true }
        );
      } else {
        setMobileIndicator((prev) => (prev.visible ? prev : { ...prev, visible: true }));
      }
    };

    syncDesktop();
    syncMobile();

    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      syncDesktop();
      syncMobile();
    });
    if (desktopNavRef.current) ro.observe(desktopNavRef.current);
    if (mobileNavRef.current) ro.observe(mobileNavRef.current);
    return () => ro.disconnect();
  }, [activeNavIndex, mobileActiveIndex, user, authLoading, vaultLocked, wizardActive]);

  // Show immediately when offline or health probe fails; debounce SSE-only blips by 2.5s.
  React.useEffect(() => {
    if (!isOnline || serverUnreachable) {
      setShowConnectionStrip(true);
      return;
    }
    if (!user || sseStatus === "connected") {
      setShowConnectionStrip(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setShowConnectionStrip(true);
    }, 2500);
    return () => window.clearTimeout(timer);
  }, [user, isOnline, serverUnreachable, sseStatus]);

  const fileCreatedTick = eventTick["file.created"] || 0;
  const fileDeletedTick = eventTick["file.deleted"] || 0;
  const dropReceivedTick = eventTick["drop.received"] || 0;

  React.useEffect(() => {
    if (!user && setupStatus?.needs_setup) {
      setWizardInitialStep(1);
      setWizardResumeMode(false);
      setWizardActive(true);
    }
  }, [user, setupStatus?.needs_setup]);

  // Sync resumable first-time setup checkpoint for authenticated users
  React.useEffect(() => {
    if (!user) {
      setSetupCheckpoint(null);
      return;
    }
    const syncCheckpoint = () => {
      setSetupCheckpoint(readSetupCheckpoint());
    };
    syncCheckpoint();
    window.addEventListener("storage", syncCheckpoint);
    window.addEventListener("focus", syncCheckpoint);
    window.addEventListener("goshare:setup-checkpoint-changed", syncCheckpoint);
    return () => {
      window.removeEventListener("storage", syncCheckpoint);
      window.removeEventListener("focus", syncCheckpoint);
      window.removeEventListener("goshare:setup-checkpoint-changed", syncCheckpoint);
    };
  }, [user]);

  // Auto-advance paused Step 2 -> Step 3 if user already paired a phone from another session/device
  React.useEffect(() => {
    if (!user) return;
    if (setupCheckpoint === "phone" && otherDevices.length > 0) {
      try {
        localStorage.setItem("goshare.onboard.v1.phone", "1");
      } catch {
        // ignore storage errors
      }
      writeSetupCheckpoint("ready");
      setSetupCheckpoint("ready");
    }
  }, [user, setupCheckpoint, otherDevices.length]);

  const openResumeWizard = React.useCallback(
    (cp?: SetupCheckpoint | null) => {
      const current = cp ?? readSetupCheckpoint();
      if (current === "phone" && otherDevices.length === 0) {
        setWizardInitialStep(2);
        setWizardResumeMode(true);
        setWizardActive(true);
      } else if (current === "phone" || current === "ready") {
        if (current === "phone" && otherDevices.length > 0) {
          writeSetupCheckpoint("ready");
          setSetupCheckpoint("ready");
        }
        setWizardInitialStep(3);
        setWizardResumeMode(true);
        setWizardActive(true);
      }
    },
    [otherDevices.length]
  );

  const handleDismissSetupResume = React.useCallback(() => {
    writeSetupCheckpoint("done");
    setSetupCheckpoint("done");
  }, []);

  // Allow any child page/component (e.g. Empty Vault, NearbyDevicesStrip, or QuickGuideDialog) to open dialogs or resume setup
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onOpenPhone = () => setConnectPhoneOpen(true);
    const onOpenAdmin = () => setAdminOpen(true);
    const onOpenHelp = () => setHelpOpen(true);
    const onResumeSetup = () => openResumeWizard();
    window.addEventListener("goshare:open-connect-phone", onOpenPhone);
    window.addEventListener("goshare:open-admin-drawer", onOpenAdmin);
    window.addEventListener("goshare:open-help", onOpenHelp);
    window.addEventListener("goshare:resume-setup", onResumeSetup);
    return () => {
      window.removeEventListener("goshare:open-connect-phone", onOpenPhone);
      window.removeEventListener("goshare:open-admin-drawer", onOpenAdmin);
      window.removeEventListener("goshare:open-help", onOpenHelp);
      window.removeEventListener("goshare:resume-setup", onResumeSetup);
    };
  }, [openResumeWizard]);

  React.useEffect(() => {
    if (!user) {
      setStorage(null);
      return;
    }
    let active = true;
    api
      .getStorageSummary()
      .then((s) => {
        if (active) setStorage(s);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [user, fileCreatedTick, fileDeletedTick, dropReceivedTick]);

  // Keep mobile status bar theme-color synced with Brand Book Bone/Obsidian palette
  React.useEffect(() => {
    if (typeof document === "undefined" || !resolvedTheme) return;
    const color = resolvedTheme === "dark" ? "#09090b" : "#f3f1ec";
    let tag = document.querySelector('meta[name="theme-color"]:not([media])');
    if (!tag) {
      tag = document.createElement("meta");
      tag.setAttribute("name", "theme-color");
      document.head.appendChild(tag);
    }
    tag.setAttribute("content", color);
  }, [resolvedTheme]);

  // Global shortcuts: Cmd/Ctrl+K palette, Cmd/Ctrl+Shift+P Privacy Mode, Cmd/Ctrl+Shift+L Lock Vault
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === "k" && !e.shiftKey) {
        if (vaultLocked) return;
        e.preventDefault();
        setCmdOpen((o) => !o);
      } else if (e.shiftKey && key === "p") {
        e.preventDefault();
        togglePrivacyMode();
        toast.info(!privacyMode ? "Privacy Mode on — sensitive data masked" : "Privacy Mode off");
      } else if (e.shiftKey && key === "l" && user && !vaultLocked) {
        e.preventDefault();
        setCmdOpen(false);
        lockVault();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [vaultLocked, togglePrivacyMode, privacyMode, user, lockVault]);

  const toggleTheme = React.useCallback(() => {
    setTheme(resolvedTheme === "dark" ? "light" : "dark");
  }, [resolvedTheme, setTheme]);

  if (authLoading) {
    return (
      <div className="flex min-h-[100dvh] items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-3">
          <BrandLogo size={36} />
          <p className="text-xs text-muted-foreground">Loading Go-Share...</p>
        </div>
      </div>
    );
  }

  // First-run Setup Wizard (keeps Step 2 Connect Phone open right after Step 1 creates admin user, or resumes at saved step)
  if (!allowGuest && (wizardActive || (!user && setupStatus?.needs_setup))) {
    return (
      <SetupWizard
        initialStep={wizardInitialStep}
        resumeMode={wizardResumeMode}
        onPause={() => {
          setWizardActive(false);
          setWizardResumeMode(false);
          setWizardInitialStep(1);
          setSetupCheckpoint(readSetupCheckpoint());
        }}
        onFinished={(opts) => {
          setWizardActive(false);
          setWizardResumeMode(false);
          setWizardInitialStep(1);
          setSetupCheckpoint(readSetupCheckpoint());
          if (opts?.startTour && pathname !== "/" && pathname !== "/app") {
            router.push("/");
          }
        }}
      />
    );
  }

  if (!user && !allowGuest) {
    return <AuthGate />;
  }

  const activeUploadCount = uploads.filter(
    (u) => u.status === "uploading" || u.status === "queued" || u.status === "paused"
  ).length;

  if (user && vaultLocked) {
    return (
      <VaultLockScreen
        userEmail={user.email}
        nodeName={selfNode?.name}
        activeUploadCount={activeUploadCount}
        onUnlock={unlockVaultWithPassword}
        onLogout={logout}
      />
    );
  }

  const isDark = resolvedTheme === "dark";
  const storageRatio =
    storage && storage.user_quota_bytes > 0
      ? Math.min(1, Math.max(0, storage.user_used_bytes / storage.user_quota_bytes))
      : 0;

  return (
    <div className="flex min-h-[100dvh] bg-background">
      {/* Desktop Minimal Brand-Aligned Sidebar (3 Core Actions + Admin) */}
      <aside className="sticky top-0 hidden h-[100dvh] w-56 shrink-0 flex-col border-r border-border/60 bg-background px-3 py-4 lg:flex">
        <Link href="/" className="group mb-6 inline-flex w-fit px-2">
          <BrandWordmark size={24} />
        </Link>

        <nav className="flex-1 space-y-1">
          <div ref={desktopNavRef} className="relative flex flex-col gap-1">
            <span
              aria-hidden="true"
              className={cn(
                "gs-nav-indicator pointer-events-none absolute left-0 top-0 z-10 h-5 w-[2.5px] rounded-full bg-signal",
                desktopIndicator.visible ? "opacity-100" : "opacity-0"
              )}
              style={{ transform: `translateY(${desktopIndicator.y}px)` }}
            />
            {NAV_ITEMS.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeNavIndex;
              return (
                <Link
                  key={item.href}
                  ref={(el) => {
                    desktopItemRefs.current[idx] = el;
                  }}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  data-tour={
                    item.href === "/drop"
                      ? "nav-drop"
                      : item.href === "/clipboard"
                      ? "nav-clipboard"
                      : undefined
                  }
                  className={cn(
                    "group flex h-9 select-none items-center justify-between rounded-lg pl-3 pr-2.5 text-[13px] font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] [-webkit-touch-callout:none]",
                    active
                      ? "bg-secondary text-foreground"
                      : "text-muted-foreground hover:bg-secondary/50 hover:text-foreground"
                  )}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={cn(
                        "gs-nudge-scale h-4 w-4",
                        active ? "text-foreground" : "text-muted-foreground group-hover:text-foreground"
                      )}
                    />
                    {item.label}
                  </span>
                </Link>
              );
            })}
          </div>

          {user && (
            <SidebarPhoneSection onConnectPhone={() => setConnectPhoneOpen(true)} />
          )}
        </nav>

        {/* Quiet Borderless Footer */}
        <div className="mt-4 space-y-3 border-t border-border/60 px-2 pt-4 text-xs">
          {selfNode && (
            <div className="space-y-0.5">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-medium text-foreground" title={selfNode.name}>
                  {selfNode.name}
                </span>
                <span
                  className={cn(
                    "shrink-0 font-mono text-[10px] font-medium",
                    sseStatus === "connected" ? "text-signal-ink" : "text-amber-600 dark:text-amber-400"
                  )}
                  title={sseStatus === "connected" ? "Connected live" : "Reconnecting..."}
                >
                  {sseStatus === "connected" ? "Live" : "Offline"}
                </span>
              </div>
              <p className="truncate font-mono text-[11px] text-muted-foreground" title={selfNode.hostname}>
                {selfNode.hostname}
              </p>
            </div>
          )}

          {storage && (
            <div className="space-y-1.5 border-t border-border/50 pt-2.5 text-[11px] text-muted-foreground">
              <div className="flex items-center justify-between gap-2 tabular-nums">
                <span className="inline-flex shrink-0 items-center gap-1.5">
                  <HardDrive className="h-3 w-3" /> Local
                </span>
                <span className="truncate whitespace-nowrap font-mono text-foreground">
                  {formatBytes(storage.user_used_bytes)}
                  {storage.user_quota_bytes > 0 ? ` / ${formatBytes(storage.user_quota_bytes)}` : ""}
                </span>
              </div>
              {storage.user_quota_bytes > 0 && (
                <div className="h-1 w-full overflow-hidden rounded-full bg-secondary">
                  <div
                    className="h-full w-full origin-left rounded-full bg-foreground transition-transform duration-200 ease-out-quint"
                    style={{ transform: `scaleX(${storageRatio})` }}
                  />
                </div>
              )}
            </div>
          )}

          {user && (
            <div className="space-y-0.5">
              <button
                type="button"
                onClick={() => setHelpOpen(true)}
                className="group flex w-full items-center justify-between rounded-md px-1.5 py-1.5 text-left text-[11px] font-medium text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary/60 hover:text-foreground active:scale-[0.98]"
              >
                <span className="flex items-center gap-1.5">
                  <HelpCircle className="gs-nudge-scale h-3.5 w-3.5 text-muted-foreground group-hover:text-foreground" />
                  Quick Tour &amp; Help
                </span>
              </button>
              <button
                type="button"
                onClick={() => setAdminOpen(true)}
                className="group flex w-full items-center justify-between rounded-md px-1.5 py-1.5 text-left text-[11px] font-medium text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary/60 hover:text-foreground active:scale-[0.98]"
              >
                <span className="flex items-center gap-1.5">
                  <ShieldCheck className="gs-nudge-scale h-3.5 w-3.5 text-muted-foreground group-hover:text-foreground" />
                  {isAdmin ? "Settings & Security" : "Settings & Device Setup"}
                </span>
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="glass-chrome sticky top-0 z-30 flex min-h-14 items-center justify-between gap-2 border-b border-border/60 pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[env(safe-area-inset-top,0px)] lg:px-8">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <Link href="/" className="group shrink-0 lg:hidden">
              <BrandWordmark size={22} />
            </Link>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden h-8 w-52 items-center justify-between rounded-md border border-border/80 bg-secondary/40 px-2.5 text-xs text-muted-foreground transition-[background-color,border-color,color,transform] duration-150 ease-out-quint hover:border-foreground/25 hover:bg-secondary/80 hover:text-foreground active:scale-[0.98] sm:flex md:w-64"
            >
              <span className="flex min-w-0 items-center gap-2 truncate">
                <Search className="h-3.5 w-3.5 shrink-0" /> <span className="truncate">Search files, rooms, devices...</span>
              </span>
              <kbd className="shrink-0 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex min-w-0 shrink items-center gap-1 sm:shrink-0 sm:gap-2">
            <Button
              variant="ghost"
              size="icon"
              className="h-10 w-10 shrink-0 sm:hidden"
              onClick={() => setCmdOpen(true)}
              aria-label="Quick search"
            >
              <Search className="h-4 w-4" />
            </Button>

            {/* Show Privacy badge in header ONLY when Privacy Mode is active */}
            {privacyMode && (
              <Button
                variant="secondary"
                size="sm"
                className="h-9 shrink-0 gap-1.5 border border-amber-500/40 bg-amber-500/10 px-2 text-xs text-amber-600 hover:bg-amber-500/20 dark:text-amber-400 sm:h-8"
                onClick={() => {
                  togglePrivacyMode();
                  toast.info("Privacy Mode off");
                }}
                title="Disable Privacy Mode (⇧⌘P)"
              >
                <EyeOff className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Private</span>
              </Button>
            )}

            {user ? (
              <>
                <div data-tour="connect-phone-mobile" className="lg:hidden">
                  <ConnectedDevicesPopover onConnectPhone={() => setConnectPhoneOpen(true)} />
                </div>

                <Button
                  variant="outline"
                  size="sm"
                  data-tour="connect-phone-mobile"
                  className="hidden h-8 shrink-0 gap-1.5 text-xs sm:inline-flex lg:hidden"
                  onClick={() => setConnectPhoneOpen(true)}
                >
                  <Smartphone className="h-3.5 w-3.5 text-muted-foreground" />
                  <span>Connect Phone</span>
                </Button>

                <Button
                  variant="ghost"
                  size="icon"
                  className="hidden h-8 w-8 shrink-0 text-muted-foreground hover:text-foreground lg:inline-flex"
                  onClick={() => setAdminOpen(true)}
                  title={isAdmin ? "Settings & Security" : "Settings & Device Setup"}
                  aria-label={isAdmin ? "Open Settings & Security" : "Open Settings & Device Setup"}
                >
                  <ShieldCheck className="h-4 w-4" />
                </Button>

                {/* Decluttered Account & Security Menu */}
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="ghost"
                      size="icon"
                      data-tour="account-menu"
                      className="h-10 w-10 shrink-0 rounded-full border border-border/70 bg-secondary/50 text-foreground sm:h-8 sm:w-8"
                      title="Account & Security"
                      aria-label="Account & Security menu"
                    >
                      <UserIcon className="h-3.5 w-3.5" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-56">
                    <DropdownMenuLabel className="font-normal">
                      <p className="truncate text-xs font-semibold text-foreground" title={user.name || "Vault User"}>
                        {user.name || "Vault User"}
                      </p>
                      <p
                        className={cn("truncate font-mono text-[11px] text-muted-foreground", privacyMode && "blur-[4px]")}
                        title={privacyMode ? undefined : user.email}
                      >
                        {user.email}
                      </p>
                    </DropdownMenuLabel>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem onClick={() => setConnectPhoneOpen(true)}>
                      <Smartphone className="h-3.5 w-3.5 text-muted-foreground" /> Connect Phone
                    </DropdownMenuItem>
                    {!isStandalone && (canInstallPrompt || isIOS) && (
                      <DropdownMenuItem onClick={() => void promptInstall()}>
                        <Download className="h-3.5 w-3.5 text-muted-foreground" /> Install Go-Share App
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem onClick={() => setHelpOpen(true)}>
                      <HelpCircle className="h-3.5 w-3.5 text-muted-foreground" /> Quick Tour &amp; Help
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={() => {
                        togglePrivacyMode();
                        toast.info(!privacyMode ? "Privacy Mode on — sensitive data masked" : "Privacy Mode off");
                      }}
                    >
                      {privacyMode ? <Eye className="h-3.5 w-3.5 text-amber-500" /> : <EyeOff className="h-3.5 w-3.5 text-muted-foreground" />}
                      <span>{privacyMode ? "Show Private Details" : "Hide Private Details"}</span>
                      <span className="ml-auto font-mono text-[10px] text-muted-foreground">⇧⌘P</span>
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={lockVault}>
                      <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                      <span>Lock App</span>
                      <span className="ml-auto font-mono text-[10px] text-muted-foreground">⇧⌘L</span>
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={toggleTheme}>
                      {isDark ? <Sun className="h-3.5 w-3.5 text-muted-foreground" /> : <Moon className="h-3.5 w-3.5 text-muted-foreground" />}
                      <span>{isDark ? "Light Mode" : "Dark Mode"}</span>
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem className="text-destructive focus:text-destructive" onClick={logout}>
                      <LogOut className="h-3.5 w-3.5" /> Sign Out
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </>
            ) : (
              <>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-10 w-10 shrink-0 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
                  onClick={toggleTheme}
                  title="Toggle theme"
                  aria-label="Toggle theme"
                >
                  {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                </Button>
                <Button size="sm" variant="outline" className="h-9 sm:h-8" asChild>
                  <Link href="/">Sign In</Link>
                </Button>
              </>
            )}
          </div>
        </header>

        {/* Calm offline / away-from-Wi-Fi recovery banner (all viewports) */}
        {showConnectionStrip && (
          <div
            role="status"
            aria-live="polite"
            className="gs-bar-enter flex flex-wrap items-center justify-between gap-2 border-b border-border bg-secondary/80 py-2 pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] text-xs text-foreground lg:px-8"
          >
            <span className="flex min-w-0 flex-1 items-center gap-2">
              <WifiOff className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="min-w-0 leading-snug">
                Can&apos;t reach your computer right now — make sure you&apos;re on the same Wi-Fi and Go-Share is running.
              </span>
            </span>
            <button
              type="button"
              disabled={retryingConnection}
              onClick={() => void retryConnection()}
              className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-md border border-border bg-background px-3 text-xs font-medium text-foreground transition-[background-color,transform] duration-150 ease-out-quint hover:bg-secondary active:scale-[0.97] disabled:opacity-60 sm:min-h-[30px]"
            >
              <RefreshCw
                className={cn(
                  "h-3 w-3 text-muted-foreground",
                  retryingConnection && "animate-spin motion-reduce:animate-none"
                )}
              />
              {retryingConnection ? "Checking…" : "Retry now"}
            </button>
          </div>
        )}

        <main className="mx-auto w-full max-w-5xl flex-1 py-6 pb-[calc(5.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] lg:px-8 lg:py-8 lg:pb-8">
          {user && !wizardActive && (setupCheckpoint === "phone" || setupCheckpoint === "ready") && (
            <section
              aria-label="Resume first-time setup"
              className="gs-bar-enter mb-5 flex flex-col gap-3 rounded-xl border border-border bg-card px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex min-w-0 items-center gap-3">
                <span
                  aria-hidden="true"
                  className="inline-flex h-7 shrink-0 items-center rounded-md border border-signal/30 bg-signal/10 px-2 font-mono text-[11px] font-medium text-signal-ink tabular-nums"
                >
                  {setupCheckpoint === "phone" ? "02 / 03" : "03 / 03"}
                </span>
                <p className="min-w-0 text-xs text-foreground sm:text-[13px]">
                  <span className="font-medium">First-time setup paused</span>
                  <span className="mx-1.5 text-muted-foreground" aria-hidden="true">
                    ·
                  </span>
                  <span className="text-muted-foreground">
                    {setupCheckpoint === "phone"
                      ? "Step 2 of 3: Pair your phone"
                      : "Step 3 of 3: Take the 45-second tour"}
                  </span>
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  className="min-h-[44px] flex-1 sm:min-h-[34px] sm:flex-none"
                  onClick={() => openResumeWizard(setupCheckpoint)}
                >
                  Resume setup
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="min-h-[44px] text-muted-foreground hover:text-foreground sm:min-h-[34px]"
                  onClick={handleDismissSetupResume}
                >
                  Dismiss
                </Button>
              </div>
            </section>
          )}
          <div key={normPathname} className="gs-page-enter">
            {children}
          </div>
        </main>
      </div>

      {/* Mobile Native-Style Frosted Bottom Tab Bar (Drop / Vault / Clipboard + Admin Shield) */}
      <nav
        aria-label="Primary navigation"
        className="glass-chrome fixed inset-x-0 bottom-0 z-30 border-t border-border/60 pb-[env(safe-area-inset-bottom,0px)] pl-[max(0.5rem,env(safe-area-inset-left,0px))] pr-[max(0.5rem,env(safe-area-inset-right,0px))] pt-1 lg:hidden"
      >
        <div
          ref={mobileNavRef}
          className={cn("relative mx-auto grid max-w-md gap-1", user ? "grid-cols-4" : "grid-cols-3")}
        >
          <span
            aria-hidden="true"
            className={cn(
              "gs-nav-indicator pointer-events-none absolute -top-1 left-0 flex justify-center",
              mobileIndicator.measured ? "w-7" : user ? "w-1/4" : "w-1/3",
              mobileIndicator.visible ? "opacity-100" : "opacity-0"
            )}
            style={{
              transform: mobileIndicator.measured
                ? `translateX(${mobileIndicator.x}px)`
                : `translateX(${Math.max(0, mobileActiveIndex) * 100}%)`,
            }}
          >
            <span className="h-[2px] w-7 rounded-full bg-signal" />
          </span>
          {NAV_ITEMS.map((item, idx) => {
            const Icon = item.icon;
            const active = idx === activeNavIndex;
            return (
              <Link
                key={item.href}
                ref={(el) => {
                  mobileItemRefs.current[idx] = el;
                }}
                href={item.href}
                aria-current={active ? "page" : undefined}
                data-tour={
                  item.href === "/drop"
                    ? "nav-drop"
                    : item.href === "/clipboard"
                    ? "nav-clipboard"
                    : undefined
                }
                className={cn(
                  "group relative flex min-h-[48px] select-none flex-col items-center justify-center gap-0.5 rounded-lg px-1 py-1.5 text-[11px] font-medium transition-[transform,color] duration-150 ease-out-quint active:scale-[0.94] [-webkit-touch-callout:none]",
                  active ? "text-foreground" : "text-muted-foreground"
                )}
              >
                <Icon className={cn("gs-nudge-scale h-5 w-5", active && "stroke-[2.25]")} />
                <span className="truncate">{item.shortLabel}</span>
              </Link>
            );
          })}
          {user && (
            <button
              type="button"
              ref={(el) => {
                mobileItemRefs.current[3] = el;
              }}
              onClick={() => setAdminOpen(true)}
              className={cn(
                "group relative flex min-h-[48px] flex-col items-center justify-center gap-0.5 rounded-lg px-1 py-1.5 text-[11px] font-medium transition-[transform,color] duration-150 ease-out-quint active:scale-[0.94]",
                adminOpen ? "text-foreground" : "text-muted-foreground"
              )}
            >
              <ShieldCheck className={cn("gs-nudge-scale h-5 w-5", adminOpen && "stroke-[2.25]")} />
              <span className="truncate">{isAdmin ? "Settings" : "Setup"}</span>
            </button>
          )}
        </div>
      </nav>

      <UploadDock />

      {user && (
        <>
          <AdminDrawer open={adminOpen} onOpenChange={setAdminOpen} />
          <ConnectPhoneDialog open={connectPhoneOpen} onOpenChange={setConnectPhoneOpen} />
          <QuickGuideDialog
            open={helpOpen}
            onOpenChange={setHelpOpen}
            onConnectPhone={() => setConnectPhoneOpen(true)}
          />
          <ProductTour enabled={!vaultLocked} />
        </>
      )}

      <PWAInstallDialog open={installGuideOpen} onOpenChange={setInstallGuideOpen} />

      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        onToggleTheme={toggleTheme}
        onOpenAdmin={() => setAdminOpen(true)}
        onOpenConnectPhone={() => setConnectPhoneOpen(true)}
        onOpenHelp={() => setHelpOpen(true)}
      />
    </div>
  );
}

/**
 * Persistent shell gate mounted in RootLayout so navigating across primary & secondary
 * workspace pages (/, /drop, /clipboard, /nodes, /room, /security) keeps sidebar/header/dock
 * DOM persistent and lets the Signal nav indicator slide smoothly without remounting.
 * Standalone guest routes (/s, /quick, /share-target, /room/<code>, unauthenticated /drop)
 * bypass the persistent shell cleanly.
 */
export function WorkspaceShellGate({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, authLoading } = useAuth();
  const [roomHasQueryCode, setRoomHasQueryCode] = React.useState(false);

  const norm = normalizePathname(pathname);
  const isRoomPath = norm === "/room";

  useIsomorphicLayoutEffect(() => {
    if (!isRoomPath || typeof window === "undefined") {
      setRoomHasQueryCode(false);
      return;
    }
    const code = new URLSearchParams(window.location.search).get("code");
    setRoomHasQueryCode(Boolean(code && code.trim()));
  }, [isRoomPath, pathname]);

  if (!PERSISTENT_SHELL_ROUTES.has(norm)) {
    return <>{children}</>;
  }
  if (isRoomPath && roomHasQueryCode) {
    return <>{children}</>;
  }
  if (norm === "/drop" && !user && !authLoading) {
    return <>{children}</>;
  }

  return <AppShell allowGuest={norm === "/drop"}>{children}</AppShell>;
}
