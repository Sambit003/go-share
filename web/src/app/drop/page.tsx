"use client";

import * as React from "react";
import { CheckCircle2, Inbox, KeyRound, Send, Trash2, UploadCloud } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, DropSession } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/utils";

function QuickDropWorkspace() {
  const { user, eventTick } = useApp();

  // Guest Drop
  const [guestPin, setGuestPin] = React.useState("");
  const [guestFile, setGuestFile] = React.useState<File | null>(null);
  const [guestResult, setGuestResult] = React.useState("");
  const [guestBusy, setGuestBusy] = React.useState(false);

  // Host Drop Session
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
      const msg = `Delivered "${file.name}" (${formatBytes(file.size)}) into recipient's encrypted vault.`;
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
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Guest Drop Card (works unauthenticated!) */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Send className="h-5 w-5 text-sky-500" /> Guest Quick-Drop (No Account Needed)
          </CardTitle>
          <CardDescription>
            Have a 6-digit PIN from another laptop or phone on this Wi-Fi? Drop a file straight into their encrypted vault.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <Input
            maxLength={6}
            inputMode="numeric"
            autoComplete="one-time-code"
            enterKeyHint="done"
            placeholder="6-digit PIN (e.g. 482910)"
            className="h-12 text-center font-mono text-2xl tracking-[0.35em] tabular-nums"
            value={guestPin}
            onChange={(e) => setGuestPin(e.target.value.replace(/\D/g, ""))}
          />
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-border/80 bg-muted/20 p-6 text-center hover:border-sky-500/60">
            <UploadCloud className="h-7 w-7 text-sky-500" />
            <span className="mt-2 text-sm font-medium">
              {guestFile ? `${guestFile.name} (${formatBytes(guestFile.size)})` : "Click to choose a file to send"}
            </span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => setGuestFile(e.target.files?.[0] || null)}
            />
          </label>
          <Button className="w-full" disabled={guestBusy || guestPin.length !== 6 || !guestFile} onClick={handleGuestUpload}>
            {guestBusy ? "Encrypting & Sending..." : "Send File via PIN"}
          </Button>
          {guestResult && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{guestResult}</span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Host Inbox Card */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Inbox className="h-5 w-5 text-emerald-500" /> Receive Files via 6-Digit PIN
          </CardTitle>
          <CardDescription>
            Open a time-boxed drop inbox so guests on your LAN can send files without signing in.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {!user ? (
            <p className="rounded-lg border bg-muted/30 p-4 text-sm text-muted-foreground">
              Sign in to open a Quick-Drop receiving PIN inbox on this node.
            </p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2">
                <Input
                  type="number"
                  min={60}
                  max={3600}
                  value={ttl}
                  onChange={(e) => setTtl(e.target.value)}
                  placeholder="TTL seconds"
                />
                <Input
                  type="number"
                  min={1}
                  max={100}
                  value={maxFiles}
                  onChange={(e) => setMaxFiles(e.target.value)}
                  placeholder="Max files"
                />
              </div>
              <Button className="w-full" disabled={hostBusy} onClick={handleCreateSession}>
                <KeyRound className="h-4 w-4" /> Generate 6-Digit Drop PIN
              </Button>

              {createdSession?.pin && (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-center">
                  <p className="font-mono text-3xl font-bold tracking-[0.35em] text-emerald-500">
                    {createdSession.pin.slice(0, 3)} {createdSession.pin.slice(3)}
                  </p>
                  <p className="mt-2 text-xs text-muted-foreground">
                    Max {createdSession.max_files} files · Expires {formatDateTime(createdSession.expires_at)}
                  </p>
                </div>
              )}

              {sessions.length > 0 && (
                <div className="space-y-2 pt-2">
                  <p className="text-xs font-medium text-muted-foreground">Active Drop Sessions ({sessions.length})</p>
                  {sessions.map((s) => (
                    <div key={s.id} className="flex items-center justify-between rounded-lg border px-3 py-2 text-xs">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono">{s.id.slice(0, 8)}</span>
                          <Badge variant="outline">
                            {s.uploaded} / {s.max_files} files
                          </Badge>
                        </div>
                        <p className="text-muted-foreground">Expires {formatDateTime(s.expires_at)}</p>
                      </div>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-destructive"
                        onClick={() => handleCloseSession(s.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>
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
