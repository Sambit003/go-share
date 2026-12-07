"use client";

import * as React from "react";
import { CheckCircle2, KeyRound, Trash2, UploadCloud } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, DropSession } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/utils";

function QuickDropWorkspace() {
  const { user, eventTick } = useApp();

  const [guestPin, setGuestPin] = React.useState("");
  const [guestFile, setGuestFile] = React.useState<File | null>(null);
  const [guestResult, setGuestResult] = React.useState("");
  const [guestBusy, setGuestBusy] = React.useState(false);

  const [ttl, setTtl] = React.useState("600");
  const [maxFiles, setMaxFiles] = React.useState("10");
  const [createdSession, setCreatedSession] = React.useState<DropSession | null>(null);
  const [sessions, setSessions] = React.useState<DropSession[]>([]);
  const [hostBusy, setHostBusy] = React.useState(false);

  const loadSessions = React.useCallback(async () => {
    if (!user) return;
    try {
      const res = await api.listDropSessions();
      setSessions(res.items || []);
    } catch {
      // ignore
    }
  }, [user]);

  React.useEffect(() => {
    loadSessions();
  }, [loadSessions, eventTick["drop.received"]]);

  const handleGuestUpload = async () => {
    if (guestPin.trim().length !== 6 || !guestFile) {
      toast.error("Enter a 6-digit PIN and choose a file");
      return;
    }
    setGuestBusy(true);
    setGuestResult("");
    try {
      const file = await api.guestDropUpload(guestPin.trim(), guestFile);
      const msg = `Delivered "${file.name}" (${formatBytes(file.size)})`;
      setGuestResult(msg);
      setGuestFile(null);
      toast.success(msg);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Quick-Drop upload failed");
    } finally {
      setGuestBusy(false);
    }
  };

  const handleCreateSession = async () => {
    setHostBusy(true);
    try {
      const sess = await api.createDropSession(parseInt(ttl, 10) || 600, parseInt(maxFiles, 10) || 10);
      setCreatedSession(sess);
      toast.success("6-digit Quick-Drop inbox opened");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create Quick-Drop session");
    } finally {
      setHostBusy(false);
    }
  };

  const handleCloseSession = async (id: string) => {
    try {
      await api.closeDropSession(id);
      toast.success("Quick-Drop inbox closed");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to close session");
    }
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-border/60 pb-5">
        <h1 className="text-2xl font-semibold tracking-[-0.03em]">Quick-Drop</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Send or receive files over LAN with a temporary 6-digit PIN — no account required for guests
        </p>
      </div>

      <div className="grid grid-cols-1 gap-10 lg:grid-cols-2 lg:divide-x lg:divide-border/60">
        {/* Send With PIN */}
        <section className="space-y-5">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Send to a PIN Inbox</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Enter the recipient&apos;s 6-digit PIN to drop a file directly into their encrypted vault.
            </p>
          </div>

          <Input
            maxLength={6}
            inputMode="numeric"
            autoComplete="one-time-code"
            enterKeyHint="done"
            placeholder="000000"
            className="h-14 text-center font-mono text-2xl tracking-[0.4em] tabular-nums"
            value={guestPin}
            onChange={(e) => setGuestPin(e.target.value.replace(/\D/g, ""))}
          />

          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-border bg-card px-6 py-8 text-center transition-colors hover:border-foreground/40">
            <UploadCloud className="h-6 w-6 text-muted-foreground" />
            <span className="mt-2.5 text-sm font-medium text-foreground">
              {guestFile ? `${guestFile.name} (${formatBytes(guestFile.size)})` : "Choose a file to send"}
            </span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => setGuestFile(e.target.files?.[0] || null)}
            />
          </label>

          <Button className="w-full" disabled={guestBusy || guestPin.length !== 6 || !guestFile} onClick={handleGuestUpload}>
            {guestBusy ? "Encrypting & Sending..." : "Send File"}
          </Button>

          {guestResult && (
            <div className="flex items-center gap-2 text-xs text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{guestResult}</span>
            </div>
          )}
        </section>

        {/* Receive With PIN */}
        <section className="space-y-5 lg:pl-10">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Open a Receiving PIN</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Generate a time-boxed PIN so guests on this Wi-Fi can send you files without logging in.
            </p>
          </div>

          {!user ? (
            <p className="text-sm text-muted-foreground">Sign in to open a Quick-Drop receiving PIN on this node.</p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">TTL (sec)</label>
                  <Input type="number" min={60} max={3600} value={ttl} onChange={(e) => setTtl(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Max files</label>
                  <Input type="number" min={1} max={100} value={maxFiles} onChange={(e) => setMaxFiles(e.target.value)} />
                </div>
              </div>

              <Button variant="outline" className="w-full" disabled={hostBusy} onClick={handleCreateSession}>
                <KeyRound className="h-4 w-4" /> Generate 6-Digit PIN
              </Button>

              {createdSession?.pin && (
                <div className="rounded-xl border border-border bg-card p-5 text-center">
                  <p className="font-mono text-3xl font-semibold tracking-[0.3em] text-foreground tabular-nums">
                    {createdSession.pin.slice(0, 3)} {createdSession.pin.slice(3)}
                  </p>
                  <p className="mt-2 text-xs text-muted-foreground tabular-nums">
                    Up to {createdSession.max_files} files · Expires {formatDateTime(createdSession.expires_at)}
                  </p>
                </div>
              )}

              {sessions.length > 0 && (
                <div className="space-y-2 border-t border-border/60 pt-4">
                  <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Active Inboxes ({sessions.length})
                  </p>
                  <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                    {sessions.map((s) => (
                      <div key={s.id} className="flex items-center justify-between px-3.5 py-2.5 text-xs">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2 font-mono tabular-nums">
                            <span className="font-medium text-foreground">{s.id.slice(0, 8)}</span>
                            <span className="text-muted-foreground">
                              {s.uploaded}/{s.max_files} files
                            </span>
                          </div>
                          <p className="text-[11px] text-muted-foreground tabular-nums">
                            Expires {formatDateTime(s.expires_at)}
                          </p>
                        </div>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-muted-foreground hover:text-destructive"
                          onClick={() => handleCloseSession(s.id)}
                          title="Close inbox"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}

export default function DropPage() {
  return (
    <AppShell allowGuest>
      <QuickDropWorkspace />
    </AppShell>
  );
}
