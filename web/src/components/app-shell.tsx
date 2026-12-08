"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  Clipboard,
  Eye,
  EyeOff,
  FileText,
  FolderOpen,
  HardDrive,
  Inbox,
  Lock,
  LogOut,
  Moon,
  Network,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { toast } from "sonner";
import { BrandLogo, BrandWordmark } from "@/components/brand-logo";
import { useAuth, useMesh, useSecurityUX, useSSE, useUploads } from "@/components/providers";
import { VaultLockScreen } from "@/components/security-dialogs";
import { UploadDock } from "@/components/upload-dock";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileRecord, StorageSummary } from "@/lib/api";
import { isSafeHTTPURL } from "@/lib/preview";
import { cn, formatBytes } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Files", shortLabel: "Files", icon: FolderOpen, mobile: true },
  { href: "/nodes", label: "LAN Mesh", shortLabel: "Mesh", icon: Network, mobile: true },
  { href: "/room", label: "Broadcast Room", shortLabel: "Room", icon: Radio, mobile: true },
  { href: "/clipboard", label: "Clipboard", shortLabel: "Clip", icon: Clipboard, mobile: true },
  { href: "/drop", label: "Quick-Drop", shortLabel: "Drop", icon: Inbox, mobile: true },
  { href: "/security", label: "Security", shortLabel: "Security", icon: ShieldCheck, mobile: false },
] as const;

const MOBILE_NAV_ITEMS = NAV_ITEMS.filter((i) => i.mobile);

function preferredNodeURL(urls?: string[]): string {
  if (!urls || urls.length === 0) return "";
  const safe = urls.filter((u) => isSafeHTTPURL(u));
  if (safe.length === 0) return "";
  const direct = safe.find((u) => !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
  return direct || safe[0];
}

function AuthGate() {
  const { loginWithTokens } = useAuth();
  const { selfNode } = useMesh();
  const [email, setEmail] = React.useState("");
  const [name, setName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [unreachable, setUnreachable] = React.useState(false);
  const [localhostURL, setLocalhostURL] = React.useState("");
  const [currentHost, setCurrentHost] = React.useState("");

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

  const handleSubmit = async (mode: "login" | "register") => {
    if (!email.trim() || !password) {
      toast.error("Email and password are required");
      return;
    }
    setBusy(true);
    try {
      const res =
        mode === "login"
          ? await api.login(email.trim(), password)
          : await api.register(email.trim(), name.trim(), password);
      setUnreachable(false);
      loginWithTokens(res.user, res.tokens);
      toast.success(`Signed in as ${res.user.email}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-[360px] space-y-7">
        <div className="flex flex-col items-center text-center">
          <BrandLogo size={40} />
          <h1 className="mt-5 text-2xl font-semibold tracking-[-0.03em]">Sign in to Go-Share</h1>
          <p className="mt-1.5 max-w-full truncate text-sm text-muted-foreground">
            {selfNode ? `${selfNode.name} · ${selfNode.hostname}` : "Zero-cloud encrypted LAN file mesh"}
          </p>
        </div>

        {unreachable && !selfNode && (
          <div className="gs-bar-enter space-y-2.5 rounded-xl border border-border bg-muted/40 p-3.5 text-xs">
            <p className="font-medium text-foreground">
              Server unreachable at <span className="break-all font-mono">{currentHost || "this address"}</span>
            </p>
            <p className="text-muted-foreground">
              {localhostURL
                ? "This cached page loaded offline, and the .local mDNS hostname is not resolving right now. Open Go-Share via localhost or your LAN IP, or restart 'go-share serve'."
                : "This cached page loaded offline. Verify 'go-share serve' is running and reachable."}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              {localhostURL && (
                <a
                  href={localhostURL}
                  className="inline-flex h-7 items-center rounded-md bg-foreground px-2.5 text-xs font-medium text-background transition-[opacity,transform] duration-150 ease-out-quint hover:opacity-90 active:scale-[0.97]"
                >
                  Open localhost
                </a>
              )}
              <Button type="button" variant="outline" size="sm" className="h-7 px-2.5 text-xs" onClick={() => void probeReachability()}>
                <RefreshCw className="mr-1.5 h-3 w-3" />
                Retry
              </Button>
            </div>
          </div>
        )}

        <Tabs defaultValue="login" className="w-full">
          <TabsList className="grid w-full grid-cols-2">
            <TabsTrigger value="login">Sign In</TabsTrigger>
            <TabsTrigger value="register">Create Account</TabsTrigger>
          </TabsList>

          <TabsContent value="login" className="mt-4 space-y-3">
            <Input
              type="email"
              placeholder="you@lan.local"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <Input
              type="password"
              placeholder="Password"
              autoComplete="current-password"
              enterKeyHint="go"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSubmit("login")}
            />
            <Button className="w-full" disabled={busy} onClick={() => handleSubmit("login")}>
              {busy ? "Signing in..." : "Continue"}
            </Button>
          </TabsContent>

          <TabsContent value="register" className="mt-4 space-y-3">
            <Input
              type="email"
              placeholder="you@lan.local"
              autoComplete="email"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <Input
              type="text"
              placeholder="Display name"
              autoComplete="name"
              enterKeyHint="next"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <Input
              type="password"
              placeholder="Password (min 8 characters)"
              autoComplete="new-password"
              enterKeyHint="go"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSubmit("register")}
            />
            <Button className="w-full" disabled={busy} onClick={() => handleSubmit("register")}>
              {busy ? "Creating account..." : "Create Account"}
            </Button>
          </TabsContent>
        </Tabs>

        <div className="space-y-2 border-t border-border/60 pt-5 text-center text-xs text-muted-foreground">
          <div>
            Have a 6-digit drop PIN?{" "}
            <Link href="/drop" className="font-medium text-foreground underline underline-offset-4">
              Open Guest Quick-Drop
            </Link>
          </div>
          {selfNode?.tls && (
            <div>
              New device?{" "}
              <a href="/trust" className="font-medium text-foreground underline underline-offset-4">
                Trust this server (Install CA)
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
  group: "Navigate" | "Files" | "LAN Nodes" | "Actions";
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
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onToggleTheme: () => void;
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

    for (const nav of NAV_ITEMS) {
      if (!q || nav.label.toLowerCase().includes(q) || nav.shortLabel.toLowerCase().includes(q)) {
        const Icon = nav.icon;
        items.push({
          id: `nav:${nav.href}`,
          group: "Navigate",
          label: nav.label,
          icon: <Icon className="h-4 w-4 text-muted-foreground" />,
          run: () => router.push(nav.href),
        });
      }
    }

    if (!privacyMode) {
      for (const f of recentFiles) {
        const full = f.folder_path ? `${f.folder_path}/${f.name}` : f.name;
        if (!q || full.toLowerCase().includes(q)) {
          items.push({
            id: `file:${f.id}`,
            group: "Files",
            label: f.name,
            meta: `${f.folder_path ? `${f.folder_path} · ` : ""}${formatBytes(f.size)}`,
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
          group: "LAN Nodes",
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

    const actions: PaletteEntry[] = [
      {
        id: "act:privacy",
        group: "Actions",
        label: privacyMode ? "Disable Privacy / Screen-Share Mode" : "Enable Privacy / Screen-Share Mode",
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
        label: "Refresh LAN Mesh Peers",
        icon: <RefreshCw className="h-4 w-4 text-muted-foreground" />,
        run: () => {
          void refreshPeers();
          toast.success("Refreshed LAN mesh peers");
        },
      },
    ];
    if (user) {
      actions.push({
        id: "act:lock",
        group: "Actions",
        label: "Lock Vault",
        meta: "⇧⌘L",
        icon: <Lock className="h-4 w-4 text-foreground" />,
        run: () => {
          lockVault();
        },
      });
      actions.push({
        id: "act:logout",
        group: "Actions",
        label: "Sign Out",
        icon: <LogOut className="h-4 w-4 text-destructive" />,
        run: logout,
      });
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

  // Keep active keyboard-selected item scrolled into view inside the palette list.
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
            placeholder="Jump to workspace, file, LAN node, or action..."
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
            className="w-full bg-transparent text-sm outline-none placeholder:text-muted-foreground"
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
                    onMouseEnter={() => setCmdIndex(idx)}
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
                            "h-1.5 w-1.5 rounded-full",
                            entry.online ? "bg-emerald-500" : "bg-muted-foreground/40"
                          )}
                        />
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
  const { user, authLoading, logout } = useAuth();
  const { selfNode, peers } = useMesh();
  const { sseStatus, eventTick } = useSSE();
  const { privacyMode, togglePrivacyMode, vaultLocked, lockVault, unlockVaultWithPassword } = useSecurityUX();
  const { uploads } = useUploads();
  const pathname = usePathname();
  const { resolvedTheme, setTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [storage, setStorage] = React.useState<StorageSummary | null>(null);

  const fileCreatedTick = eventTick["file.created"] || 0;
  const fileDeletedTick = eventTick["file.deleted"] || 0;
  const dropReceivedTick = eventTick["drop.received"] || 0;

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

  // Keep mobile status bar theme-color synced when user toggles theme manually
  React.useEffect(() => {
    if (typeof document === "undefined" || !resolvedTheme) return;
    const color = resolvedTheme === "dark" ? "#09090b" : "#fcfcfc";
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

  const onlinePeers = React.useMemo(() => peers.filter((p) => p.online).length, [peers]);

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

  if (!user && !allowGuest) {
    return <AuthGate />;
  }

  const activeUploadCount = uploads.filter(
    (u) => u.status === "uploading" || u.status === "queued" || u.status === "paused"
  ).length;

  // When the vault is locked, unmount page children completely so decrypted clipboard/files
  // are never present in the DOM while background uploads continue safely inside AppStateProvider.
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
      {/* Desktop Minimal Monochrome Sidebar */}
      <aside className="sticky top-0 hidden h-[100dvh] w-56 shrink-0 flex-col border-r border-border/60 bg-background px-3 py-4 lg:flex">
        <Link href="/" className="mb-6 px-2">
          <BrandWordmark size={24} />
        </Link>

        <nav className="flex-1 space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href || (item.href === "/" && pathname === "/app");
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center justify-between rounded-md px-2.5 py-2 text-[13px] font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                  active
                    ? "bg-secondary text-foreground"
                    : "text-muted-foreground hover:bg-secondary/50 hover:text-foreground"
                )}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={cn("h-4 w-4", active ? "text-foreground" : "text-muted-foreground")} />
                  {item.label}
                </span>
                {item.href === "/nodes" && onlinePeers > 0 && (
                  <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground tabular-nums">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                    {onlinePeers}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        {/* Quiet Borderless Footer */}
        <div className="mt-4 space-y-3 border-t border-border/60 px-2 pt-4 text-xs">
          {selfNode && (
            <div className="space-y-0.5">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-medium text-foreground">{selfNode.name}</span>
                <span
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500" : "bg-amber-500"
                  )}
                  title={sseStatus === "connected" ? "Live mesh connected" : "Reconnecting..."}
                />
              </div>
              <p className="truncate font-mono text-[11px] text-muted-foreground">{selfNode.hostname}</p>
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
              {storage.reclaimable_bytes > 0 && (
                <p className="truncate font-mono text-[10px] text-muted-foreground tabular-nums">
                  {formatBytes(storage.reclaimable_bytes)} safely replicated
                </p>
              )}
            </div>
          )}

          {user && (
            <div className="flex items-center justify-between gap-1 pt-0.5">
              <span className={cn("truncate text-[11px] text-muted-foreground", privacyMode && "blur-[4px] select-none")}>
                {user.email}
              </span>
              <div className="flex shrink-0 items-center gap-0.5">
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-muted-foreground hover:text-foreground"
                  onClick={lockVault}
                  title="Lock Vault (⇧⌘L)"
                  aria-label="Lock Vault"
                >
                  <Lock className="h-3.5 w-3.5" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-muted-foreground hover:text-foreground"
                  onClick={logout}
                  title="Sign Out"
                  aria-label="Sign Out"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="glass-chrome sticky top-0 z-30 flex min-h-[3.25rem] items-center justify-between gap-3 border-b border-border/60 pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[env(safe-area-inset-top,0px)] lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <Link href="/" className="shrink-0 lg:hidden">
              <BrandWordmark size={22} />
            </Link>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden h-8 w-56 items-center justify-between rounded-md border border-border/80 bg-secondary/40 px-2.5 text-xs text-muted-foreground transition-[background-color,border-color,transform] duration-150 ease-out-quint hover:bg-secondary/80 active:scale-[0.98] sm:flex md:w-64"
            >
              <span className="flex min-w-0 items-center gap-2 truncate">
                <Search className="h-3.5 w-3.5 shrink-0" /> <span className="truncate">Search files, nodes, actions...</span>
              </span>
              <kbd className="shrink-0 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 sm:hidden"
              onClick={() => setCmdOpen(true)}
              aria-label="Quick search"
            >
              <Search className="h-4 w-4" />
            </Button>

            {user ? (
              <span className="inline-flex items-center gap-1.5 px-1.5 text-xs text-muted-foreground sm:px-2">
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500" : "animate-pulse bg-amber-500 motion-reduce:animate-none"
                  )}
                />
                <span className="hidden sm:inline">{sseStatus === "connected" ? "Live" : "Connecting"}</span>
              </span>
            ) : (
              <Button size="sm" variant="outline" asChild>
                <Link href="/">Sign In</Link>
              </Button>
            )}

            <Button
              variant={privacyMode ? "secondary" : "ghost"}
              size="sm"
              className={cn(
                "h-8 gap-1.5 px-2 text-xs",
                privacyMode
                  ? "border border-amber-500/40 bg-amber-500/10 text-amber-600 hover:bg-amber-500/20 dark:text-amber-400"
                  : "text-muted-foreground hover:text-foreground"
              )}
              onClick={() => {
                togglePrivacyMode();
                toast.info(!privacyMode ? "Privacy Mode on — sensitive data masked" : "Privacy Mode off");
              }}
              title="Privacy / Screen-Share Mode (⇧⌘P)"
              aria-label={privacyMode ? "Disable Privacy Mode" : "Enable Privacy Mode"}
              aria-pressed={privacyMode}
            >
              {privacyMode ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              <span className="hidden md:inline">{privacyMode ? "Private" : "Mask"}</span>
            </Button>

            {user && (
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8 text-muted-foreground hover:text-foreground"
                onClick={lockVault}
                title="Lock Vault (⇧⌘L)"
                aria-label="Lock Vault"
              >
                <Lock className="h-4 w-4" />
              </Button>
            )}

            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-muted-foreground hover:text-foreground lg:hidden"
              title="Security & Root CA"
              aria-label="Security & Root CA"
              asChild
            >
              <Link href="/security">
                <ShieldCheck className={cn("h-4 w-4", pathname === "/security" && "text-foreground")} />
              </Link>
            </Button>

            <Button
              variant="ghost"
              size="icon"
              className="relative h-8 w-8 text-muted-foreground hover:text-foreground"
              onClick={toggleTheme}
              title="Toggle theme"
              aria-label="Toggle theme"
            >
              <Sun
                className={cn(
                  "h-4 w-4 transition-[transform,opacity] duration-150 ease-out-quint",
                  isDark ? "-rotate-45 scale-75 opacity-0" : "rotate-0 scale-100 opacity-100"
                )}
              />
              <Moon
                className={cn(
                  "absolute h-4 w-4 transition-[transform,opacity] duration-150 ease-out-quint",
                  isDark ? "rotate-0 scale-100 opacity-100" : "rotate-45 scale-75 opacity-0"
                )}
              />
            </Button>

            {user && (
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8 text-muted-foreground hover:text-foreground lg:hidden"
                onClick={logout}
                title="Sign Out"
                aria-label="Sign Out"
              >
                <LogOut className="h-4 w-4" />
              </Button>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-5xl flex-1 py-6 pb-[calc(5.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] lg:px-8 lg:py-8 lg:pb-8">
          {children}
        </main>
      </div>

      {/* Mobile Native-Style Frosted Bottom Tab Bar */}
      <nav
        aria-label="Primary navigation"
        className="glass-chrome fixed inset-x-0 bottom-0 z-30 border-t border-border/60 pb-[env(safe-area-inset-bottom,0px)] pl-[max(0.5rem,env(safe-area-inset-left,0px))] pr-[max(0.5rem,env(safe-area-inset-right,0px))] pt-1 lg:hidden"
      >
        <div className="mx-auto grid max-w-md grid-cols-5 gap-1">
          {MOBILE_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              pathname === item.href ||
              (item.href === "/" && pathname === "/app") ||
              (item.href === "/room" && pathname.startsWith("/room"));
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "relative flex min-h-[48px] flex-col items-center justify-center gap-0.5 rounded-lg px-1 py-1.5 text-[11px] font-medium transition-[transform,color] duration-150 ease-out-quint active:scale-[0.94]",
                  active ? "text-foreground" : "text-muted-foreground"
                )}
              >
                <span className="relative">
                  <Icon className={cn("h-5 w-5", active && "stroke-[2.25]")} />
                  {item.href === "/nodes" && onlinePeers > 0 && (
                    <span className="absolute -right-1.5 -top-0.5 h-2 w-2 rounded-full bg-emerald-500 ring-2 ring-background" />
                  )}
                </span>
                <span className="truncate">{item.shortLabel}</span>
              </Link>
            );
          })}
        </div>
      </nav>

      <UploadDock />

      <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} onToggleTheme={toggleTheme} />
    </div>
  );
}
