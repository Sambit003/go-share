"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  Clipboard,
  FolderOpen,
  Inbox,
  LogOut,
  Menu,
  Moon,
  Network,
  Radio,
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
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Files & Folders", icon: FolderOpen },
  { href: "/nodes", label: "LAN Mesh", icon: Network },
  { href: "/clipboard", label: "RAM Clipboard", icon: Clipboard },
  { href: "/drop", label: "Quick-Drop PIN", icon: Inbox },
  { href: "/security", label: "Security & Audit", icon: ShieldCheck },
] as const;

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
    <div className="flex min-h-screen flex-col items-center justify-center bg-gradient-to-b from-background via-background to-sky-950/15 p-4">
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
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
                <Input
                  type="password"
                  placeholder="Password"
                  autoComplete="current-password"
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
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
                <Input
                  type="text"
                  placeholder="Display name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                <Input
                  type="password"
                  placeholder="Password (min 8 characters)"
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

export function AppShell({
  children,
  allowGuest = false,
}: {
  children: React.ReactNode;
  allowGuest?: boolean;
}) {
  const { user, authLoading, selfNode, peers, sseStatus, logout } = useApp();
  const pathname = usePathname();
  const router = useRouter();
  const { theme, setTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [cmdQuery, setCmdQuery] = React.useState("");
  const [mobileOpen, setMobileOpen] = React.useState(false);

  // Global Cmd/Ctrl+K command palette shortcut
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

  if (authLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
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

  const NavList = ({ onNavigate }: { onNavigate?: () => void }) => (
    <nav className="flex-1 space-y-1">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const active = pathname === item.href || (item.href === "/" && pathname === "/app");
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onNavigate}
            className={cn(
              "flex items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors",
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
              <Badge variant="success" className="h-5 px-1.5 text-[10px]">
                {onlinePeers}
              </Badge>
            )}
          </Link>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-background">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r bg-card/50 p-4 lg:flex">
        <Link href="/" className="mb-6 px-1">
          <BrandWordmark size={34} live={sseStatus === "connected"} />
        </Link>
        <NavList />
        <Separator className="my-4" />
        <div className="space-y-2.5 px-1 text-xs">
          {selfNode && (
            <div className="rounded-lg border bg-muted/30 p-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-foreground">{selfNode.name}</span>
                <span
                  className={cn(
                    "h-2 w-2 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500" : "bg-amber-500"
                  )}
                  title={`SSE stream: ${sseStatus}`}
                />
              </div>
              <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                {selfNode.hostname}
              </p>
              <p className="mt-0.5 text-[10px] text-muted-foreground">
                {selfNode.os}/{selfNode.arch} · FIPS 203/204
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

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b bg-background/85 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-2.5">
            <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
              <SheetTrigger asChild>
                <Button variant="ghost" size="icon" className="lg:hidden">
                  <Menu className="h-5 w-5" />
                </Button>
              </SheetTrigger>
              <SheetContent side="left" className="gap-4">
                <BrandWordmark size={32} live={sseStatus === "connected"} />
                <NavList onNavigate={() => setMobileOpen(false)} />
                {user && (
                  <Button variant="outline" size="sm" onClick={logout}>
                    <LogOut className="h-4 w-4" /> Sign Out
                  </Button>
                )}
              </SheetContent>
            </Sheet>
            <div className="lg:hidden">
              <BrandWordmark size={28} live={sseStatus === "connected"} />
            </div>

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

          <div className="flex items-center gap-2">
            {user ? (
              <Badge variant={sseStatus === "connected" ? "success" : "warning"} className="hidden sm:inline-flex">
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    sseStatus === "connected" ? "bg-emerald-500 animate-pulse" : "bg-amber-500"
                  )}
                />
                {sseStatus === "connected" ? "Live Mesh" : "Connecting"}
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
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              title="Toggle theme"
            >
              <Sun className="h-4 w-4 rotate-0 scale-100 transition-all dark:-rotate-90 dark:scale-0" />
              <Moon className="absolute h-4 w-4 rotate-90 scale-0 transition-all dark:rotate-0 dark:scale-100" />
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-4 lg:p-6">{children}</main>
      </div>

      <UploadDock />

      {/* Command Palette */}
      <Dialog open={cmdOpen} onOpenChange={setCmdOpen}>
        <DialogContent className="max-w-md p-4">
          <DialogHeader>
            <DialogTitle className="text-sm font-medium text-muted-foreground">Quick Navigation</DialogTitle>
          </DialogHeader>
          <Input
            autoFocus
            placeholder="Jump to a workspace or paired LAN node..."
            value={cmdQuery}
            onChange={(e) => setCmdQuery(e.target.value)}
          />
          <div className="max-h-64 space-y-1 overflow-y-auto pt-1">
            {NAV_ITEMS.filter((i) => i.label.toLowerCase().includes(cmdQuery.toLowerCase())).map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.href}
                  type="button"
                  className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm hover:bg-accent"
                  onClick={() => {
                    setCmdOpen(false);
                    setCmdQuery("");
                    router.push(item.href);
                  }}
                >
                  <Icon className="h-4 w-4 text-sky-500" />
                  <span>{item.label}</span>
                </button>
              );
            })}
            {peers
              .filter((p) => (p.name || p.hostname).toLowerCase().includes(cmdQuery.toLowerCase()))
              .map((p) => (
                <button
                  key={p.node_id}
                  type="button"
                  className="flex w-full items-center justify-between rounded-md px-3 py-2 text-sm hover:bg-accent"
                  onClick={() => {
                    setCmdOpen(false);
                    if (p.urls?.[0]) window.open(p.urls[0], "_blank", "noopener");
                  }}
                >
                  <span className="flex items-center gap-2">
                    <Network className="h-4 w-4 text-emerald-500" />
                    {p.name || p.hostname}
                  </span>
                  <Badge variant={p.online ? "success" : "secondary"}>{p.online ? "Online" : "Offline"}</Badge>
                </button>
              ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
