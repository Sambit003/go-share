"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  Clipboard,
  FileText,
  FolderOpen,
  Inbox,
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
import { useApp } from "@/components/providers";
import { UploadDock } from "@/components/upload-dock";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, FileRecord } from "@/lib/api";
import { cn, formatBytes } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Files & Folders", shortLabel: "Files", icon: FolderOpen },
  { href: "/nodes", label: "LAN Mesh", shortLabel: "Mesh", icon: Network },
  { href: "/clipboard", label: "RAM Clipboard", shortLabel: "Clip", icon: Clipboard },
  { href: "/drop", label: "Quick-Drop PIN", shortLabel: "Drop", icon: Inbox },
  { href: "/security", label: "Security & Audit", shortLabel: "Security", icon: ShieldCheck },
] as const;

function preferredNodeURL(urls?: string[]): string {
  if (!urls || urls.length === 0) return "";
  const direct = urls.find((u) => !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
  return direct || urls[0];
}

function AuthGate() {
  const { selfNode, loginWithTokens } = useApp();
  const [email, setEmail] = React.useState("");
  const [name, setName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [busy, setBusy] = React.useState(false);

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
      loginWithTokens(res.user, res.tokens);
      toast.success(`Signed in as ${res.user.email}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-gradient-to-b from-background via-background to-sky-950/15 px-4 pb-[calc(1rem+env(safe-area-inset-bottom,0px))] pt-[calc(1rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <BrandLogo size={64} live />
          <h1 className="mt-4 text-2xl font-bold tracking-tight">Go-Share</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Zero-cloud, Post-Quantum CNSA 2.0 encrypted LAN file mesh
          </p>
          {selfNode && (
            <Badge variant="outline" className="mt-3 font-mono text-xs">
              <Radio className="h-3 w-3 text-emerald-500" />
              {selfNode.name} · {selfNode.hostname}
            </Badge>
          )}
        </div>

        <Card className="border-border/70 shadow-xl">
          <CardHeader className="pb-3">
            <CardTitle className="text-lg">Welcome back</CardTitle>
            <CardDescription>
              Sign in with your LAN account—paired nodes automatically synchronize your identity.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Tabs defaultValue="login">
              <TabsList className="grid w-full grid-cols-2">
                <TabsTrigger value="login">Sign In</TabsTrigger>
                <TabsTrigger value="register">Create Account</TabsTrigger>
              </TabsList>

              <TabsContent value="login" className="space-y-3 pt-2">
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
                  {busy ? "Signing in..." : "Sign In"}
                </Button>
              </TabsContent>

              <TabsContent value="register" className="space-y-3 pt-2">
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
                  {busy ? "Creating account..." : "Create LAN Account"}
                </Button>
              </TabsContent>
            </Tabs>

            <Separator className="my-4" />
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>Sending to someone&apos;s PIN inbox?</span>
              <Link href="/drop" className="font-medium text-sky-500 hover:underline">
                Guest Quick-Drop →
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

interface PaletteEntry {
  id: string;
  group: "Navigate" | "Files" | "LAN Nodes" | "Actions";
  label: string;
  meta?: string;
  badge?: { text: string; variant: "success" | "secondary" | "outline" };
  icon: React.ReactNode;
  run: () => void;
}

export function AppShell({
  children,
  allowGuest = false,
}: {
  children: React.ReactNode;
  allowGuest?: boolean;
}) {
  const { user, authLoading, selfNode, peers, sseStatus, logout, refreshPeers } = useApp();
  const pathname = usePathname();
  const router = useRouter();
  const { resolvedTheme, setTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [cmdQuery, setCmdQuery] = React.useState("");
  const [cmdIndex, setCmdIndex] = React.useState(0);
  const [recentFiles, setRecentFiles] = React.useState<FileRecord[]>([]);

  // Keep mobile status bar theme-color synced when user manually toggles light/dark mode.
  React.useEffect(() => {
    if (typeof document === "undefined" || !resolvedTheme) return;
    const color = resolvedTheme === "dark" ? "#080c14" : "#ffffff";
    let tag = document.querySelector('meta[name="theme-color"]:not([media])');
    if (!tag) {
      tag = document.createElement("meta");
      tag.setAttribute("name", "theme-color");
      document.head.appendChild(tag);
    }
    tag.setAttribute("content", color);
  }, [resolvedTheme]);

  // Global Cmd/Ctrl+K command palette shortcut (0ms open/close — keyboard action)
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Load recent vault files lazily whenever Command Palette opens
  React.useEffect(() => {
    if (!cmdOpen) {
      setCmdQuery("");
      setCmdIndex(0);
      return;
    }
    if (!user) return;
    api
      .listFiles({ limit: 12 })
      .then((res) => setRecentFiles(res.items || []))
      .catch(() => {});
  }, [cmdOpen, user]);

  const toggleTheme = React.useCallback(() => {
    setTheme(resolvedTheme === "dark" ? "light" : "dark");
  }, [resolvedTheme, setTheme]);

  const paletteEntries = React.useMemo<PaletteEntry[]>(() => {
    const q = cmdQuery.trim().toLowerCase();
    const items: PaletteEntry[] = [];

    for (const nav of NAV_ITEMS) {
      if (!q || nav.label.toLowerCase().includes(q) || nav.shortLabel.toLowerCase().includes(q)) {
        const Icon = nav.icon;
        items.push({
          id: `nav:${nav.href}`,
          group: "Navigate",
          label: nav.label,
          icon: <Icon className="h-4 w-4 text-sky-500" />,
          run: () => router.push(nav.href),
        });
      }
    }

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

    for (const p of peers) {
      const display = p.name || p.hostname;
      if (!q || display.toLowerCase().includes(q) || p.hostname.toLowerCase().includes(q)) {
        const target = preferredNodeURL(p.urls);
        items.push({
          id: `peer:${p.node_id}`,
          group: "LAN Nodes",
          label: display,
          meta: target || p.hostname,
          badge: { text: p.online ? "Online" : "Offline", variant: p.online ? "success" : "secondary" },
          icon: <Network className="h-4 w-4 text-emerald-500" />,
          run: () => {
            if (target) window.open(target, "_blank", "noopener");
          },
        });
      }
    }

    const actions: PaletteEntry[] = [
      {
        id: "act:theme",
        group: "Actions",
        label: resolvedTheme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode",
        icon: resolvedTheme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-sky-500" />,
        run: toggleTheme,
      },
      {
        id: "act:refresh-mesh",
        group: "Actions",
        label: "Refresh LAN Mesh Peers",
        icon: <RefreshCw className="h-4 w-4 text-sky-500" />,
        run: () => {
          void refreshPeers();
          toast.success("Refreshed LAN mesh peers");
        },
      },
    ];
    if (user) {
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
  }, [cmdQuery, recentFiles, peers, resolvedTheme, toggleTheme, refreshPeers, user, logout, router]);

  React.useEffect(() => {
    setCmdIndex(0);
  }, [cmdQuery]);

  const executeEntry = (entry?: PaletteEntry) => {
    if (!entry) return;
    setCmdOpen(false);
    setCmdQuery("");
    entry.run();
  };

  if (authLoading) {
    return (
      <div className="flex min-h-[100dvh] items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <BrandLogo size={48} live />
          <p className="text-sm text-muted-foreground">Loading Go-Share...</p>
        </div>
      </div>
    );
  }

  if (!user && !allowGuest) {
    return <AuthGate />;
  }

  const onlinePeers = peers.filter((p) => p.online).length;
  const isDark = resolvedTheme === "dark";

  return (
    <div className="flex min-h-[100dvh] bg-background">
      {/* Desktop Sidebar */}
      <aside className="sticky top-0 hidden h-[100dvh] w-64 shrink-0 flex-col border-r bg-card/50 p-4 lg:flex">
        <Link href="/" className="mb-6 px-1">
          <BrandWordmark size={34} live={sseStatus === "connected"} />
        </Link>
        <nav className="flex-1 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href || (item.href === "/" && pathname === "/app");
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98]",
                  active
                    ? "bg-primary/15 text-primary"
                    : "text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                )}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4" />
                  {item.label}
                </span>
                {item.href === "/nodes" && onlinePeers > 0 && (
                  <Badge variant="success" className="h-5 px-1.5 font-mono text-[10px] tabular-nums">
                    {onlinePeers}
                  </Badge>
                )}
              </Link>
            );
          })}
        </nav>

        <Separator className="my-4" />
        <div className="space-y-2.5 px-1 text-xs">
          {selfNode && (
            <div className="rounded-lg border bg-muted/30 p-2.5">
              <div className="flex items-center justify-between">
                <span className="truncate font-semibold text-foreground">{selfNode.name}</span>
                <span
                  className={cn(
                    "h-2 w-2 shrink-0 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500" : "bg-amber-500"
                  )}
                  title={`SSE stream: ${sseStatus}`}
                />
              </div>
              <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                {selfNode.hostname}
              </p>
              <p className="mt-0.5 text-[10px] text-muted-foreground">
                {selfNode.os}/{selfNode.arch} · {selfNode.version || "FIPS 203/204"}
              </p>
            </div>
          )}
          {user && (
            <div className="flex items-center justify-between pt-1">
              <div className="min-w-0">
                <p className="truncate font-medium text-foreground">{user.name || user.email}</p>
                <p className="truncate text-[11px] text-muted-foreground">{user.email}</p>
              </div>
              <Button variant="ghost" size="icon" className="h-8 w-8 shrink-0" onClick={logout} title="Sign Out">
                <LogOut className="h-4 w-4" />
              </Button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="glass-chrome sticky top-0 z-30 flex min-h-14 items-center justify-between gap-3 border-b border-border/70 px-4 pt-[env(safe-area-inset-top,0px)] lg:px-6">
          <div className="flex items-center gap-2.5">
            <Link href="/" className="lg:hidden">
              <BrandWordmark size={28} live={sseStatus === "connected"} />
            </Link>

            <Button
              variant="outline"
              size="sm"
              className="hidden h-8 w-64 justify-between text-xs text-muted-foreground sm:flex"
              onClick={() => setCmdOpen(true)}
            >
              <span className="flex items-center gap-2">
                <Search className="h-3.5 w-3.5" /> Quick jump...
              </span>
              <kbd className="rounded border bg-muted px-1.5 py-0.5 font-mono text-[10px]">⌘K</kbd>
            </Button>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2">
            <Button
              variant="ghost"
              size="icon"
              className="sm:hidden"
              onClick={() => setCmdOpen(true)}
              aria-label="Quick search"
            >
              <Search className="h-4 w-4" />
            </Button>

            {user ? (
              <Badge variant={sseStatus === "connected" ? "success" : "warning"} className="inline-flex">
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500 animate-pulse" : "bg-amber-500"
                  )}
                />
                <span className="hidden sm:inline">{sseStatus === "connected" ? "Live Mesh" : "Connecting"}</span>
                <span className="sm:hidden">{sseStatus === "connected" ? "Live" : "Sync"}</span>
              </Badge>
            ) : (
              <Link href="/">
                <Button size="sm" variant="outline">
                  Sign In
                </Button>
              </Link>
            )}

            <Button
              variant="ghost"
              size="icon"
              onClick={toggleTheme}
              title="Toggle theme"
              aria-label="Toggle theme"
              className="relative"
            >
              <Sun
                className={cn(
                  "h-4 w-4 transition-[transform,opacity,filter] duration-150 ease-out-quint",
                  isDark ? "scale-[0.85] opacity-0 blur-[2px]" : "scale-100 opacity-100 blur-0"
                )}
              />
              <Moon
                className={cn(
                  "absolute h-4 w-4 transition-[transform,opacity,filter] duration-150 ease-out-quint",
                  isDark ? "scale-100 opacity-100 blur-0" : "scale-[0.85] opacity-0 blur-[2px]"
                )}
              />
            </Button>

            {user && (
              <Button
                variant="ghost"
                size="icon"
                className="lg:hidden"
                onClick={logout}
                title="Sign Out"
                aria-label="Sign Out"
              >
                <LogOut className="h-4 w-4" />
              </Button>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-4 pb-[calc(5.25rem+env(safe-area-inset-bottom,0px))] lg:p-6 lg:pb-6">
          {children}
        </main>
      </div>

      {/* Mobile Native-Style Frosted Bottom Tab Bar */}
      <nav
        aria-label="Primary navigation"
        className="glass-chrome fixed inset-x-0 bottom-0 z-30 border-t border-border/70 px-2 pb-[env(safe-area-inset-bottom,0px)] pt-1 lg:hidden"
      >
        <div className="mx-auto grid max-w-md grid-cols-5 gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href || (item.href === "/" && pathname === "/app");
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "relative flex min-h-[48px] flex-col items-center justify-center gap-0.5 rounded-lg px-1 py-1.5 text-[11px] font-medium transition-[transform,color,background-color] duration-150 ease-out-quint active:scale-[0.94]",
                  active ? "text-primary" : "text-muted-foreground"
                )}
              >
                <span className="relative">
                  <Icon className={cn("h-5 w-5", active && "stroke-[2.25]")} />
                  {item.href === "/nodes" && onlinePeers > 0 && (
                    <span className="absolute -right-2 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-emerald-500 px-1 font-mono text-[9px] font-bold text-white tabular-nums">
                      {onlinePeers}
                    </span>
                  )}
                </span>
                <span className="truncate">{item.shortLabel}</span>
              </Link>
            );
          })}
        </div>
      </nav>

      <UploadDock />

      {/* Instant 0ms Command Palette (keyboard-initiated action — zero open/close animation) */}
      <Dialog open={cmdOpen} onOpenChange={setCmdOpen}>
        <DialogContent instant className="max-w-lg gap-3 p-3.5">
          <DialogHeader className="sr-only">
            <DialogTitle>Quick Navigation &amp; Command Palette</DialogTitle>
          </DialogHeader>
          <div className="flex items-center gap-2 border-b pb-2.5 pr-6">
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

          <div className="max-h-72 space-y-1 overflow-y-auto overscroll-contain">
            {paletteEntries.length === 0 ? (
              <p className="py-8 text-center text-xs text-muted-foreground">No matching workspaces, files, or nodes.</p>
            ) : (
              paletteEntries.map((entry, idx) => {
                const prevGroup = idx > 0 ? paletteEntries[idx - 1].group : null;
                const selected = idx === cmdIndex;
                return (
                  <React.Fragment key={entry.id}>
                    {entry.group !== prevGroup && (
                      <p className="px-2.5 pb-0.5 pt-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground first:pt-0">
                        {entry.group}
                      </p>
                    )}
                    <button
                      type="button"
                      onMouseEnter={() => setCmdIndex(idx)}
                      onClick={() => executeEntry(entry)}
                      className={cn(
                        "flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-sm transition-colors duration-75",
                        selected ? "bg-accent text-accent-foreground" : "text-foreground"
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
                        {entry.badge && <Badge variant={entry.badge.variant}>{entry.badge.text}</Badge>}
                      </span>
                    </button>
                  </React.Fragment>
                );
              })
            )}
          </div>

          <div className="hidden items-center justify-between border-t pt-2 text-[11px] text-muted-foreground sm:flex">
            <span>↑↓ Navigate · ↵ Select · Esc Close</span>
            <span className="font-mono">{paletteEntries.length} results</span>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
