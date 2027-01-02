"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, ClipboardCopy, ExternalLink, FileText, FileUp, Send, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useMesh, useUploadActions } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { isSafeHTTPURL } from "@/lib/preview";
import { formatBytes } from "@/lib/utils";

const SHARE_CACHE = "goshare-share-staging-v1";

interface StagedShareMeta {
  title?: string;
  text?: string;
  url?: string;
  truncated?: boolean;
  files?: Array<{ key: string; name: string; type: string; size: number }>;
}

function extractFirstSafeURL(candidates: Array<string | undefined>): string {
  for (const raw of candidates) {
    const text = String(raw || "").trim();
    if (!text) continue;
    if (isSafeHTTPURL(text)) return text;
    const match = String(raw || "").match(/https?:\/\/[^\s<>"']+/i);
    if (match && isSafeHTTPURL(match[0])) return match[0];
  }
  return "";
}

function ShareTargetWorkspace() {
  const router = useRouter();
  const { enqueueUploads } = useUploadActions();
  const { peers } = useMesh();

  const [loading, setLoading] = React.useState(true);
  const [title, setTitle] = React.useState("");
  const [text, setText] = React.useState("");
  const [sharedURL, setSharedURL] = React.useState("");
  const [files, setFiles] = React.useState<File[]>([]);
  const [truncated, setTruncated] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    async function loadStagedShare() {
      try {
        const params = new URLSearchParams(window.location.search);
        let nextTitle = params.get("title") || "";
        let nextText = params.get("text") || "";
        let nextURL = params.get("url") || "";
        const nextFiles: File[] = [];
        let wasTruncated = false;

        if ("caches" in window) {
          const hasCache = await caches.has(SHARE_CACHE);
          if (hasCache) {
            const cache = await caches.open(SHARE_CACHE);
            const metaResp = await cache.match("/__goshare_share__/meta.json");
            if (metaResp) {
              const meta = (await metaResp.json()) as StagedShareMeta;
              if (meta.title) nextTitle = meta.title;
              if (meta.text) nextText = meta.text;
              if (meta.url) nextURL = meta.url;
              wasTruncated = Boolean(meta.truncated);
              for (const f of meta.files || []) {
                const fileResp = await cache.match(f.key);
                if (!fileResp) continue;
                const blob = await fileResp.blob();
                nextFiles.push(new File([blob], f.name, { type: f.type || blob.type || "application/octet-stream" }));
              }
            }
            // Immediately wipe staged share cache so sensitive files never linger in Cache Storage.
            await caches.delete(SHARE_CACHE);
          }
        }

        if (!active) return;
        setTitle(nextTitle.trim());
        setText(nextText.trim());
        setSharedURL(extractFirstSafeURL([nextURL, nextText]));
        setFiles(nextFiles);
        setTruncated(wasTruncated);
      } catch {
        // ignore cache access errors in private browsing
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadStagedShare();
    return () => {
      active = false;
    };
  }, []);

  const pairedCount = React.useMemo(() => peers.filter((p) => p.paired).length, [peers]);
  const totalBytes = React.useMemo(() => files.reduce((acc, f) => acc + f.size, 0), [files]);
  const hasPayload = files.length > 0 || Boolean(sharedURL) || Boolean(text) || Boolean(title);

  const handleUploadToVault = (replicate = false) => {
    if (files.length === 0) return;
    enqueueUploads(
      files.map((file) => ({ file, folderPath: "" })),
      {
        encryptionMode: "managed",
        passphrase: "",
        description: title,
        syncPolicy: replicate ? "replicate" : "local",
      }
    );
    toast.success(
      `Queued ${files.length} shared file${files.length === 1 ? "" : "s"} for ${replicate ? "sync to all devices" : "upload"}`
    );
    setFiles([]);
    router.push("/");
  };

  const handleBeamLink = async () => {
    if (!sharedURL && !text && !title) return;
    setBusy(true);
    try {
      const res = await api.beamToNodes({
        url: sharedURL || undefined,
        title: title || undefined,
        note: text && text !== sharedURL ? text : undefined,
        all: true,
      });
      if (res.delivered.length > 0) {
        toast.success(`Sent to ${res.delivered.length} device${res.delivered.length === 1 ? "" : "s"}`);
      } else {
        toast.error(res.failed[0]?.error || "None of your other devices are reachable right now");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not send to your other devices");
    } finally {
      setBusy(false);
    }
  };

  const handleSendImageToClipboard = async () => {
    const img = files.find(
      (f) =>
        (f.type === "image/png" || f.type === "image/jpeg" || f.type === "image/webp") &&
        f.size > 0 &&
        f.size <= 8 * 1024 * 1024
    );
    if (!img) return;
    setBusy(true);
    try {
      await api.setClipboardImage(img, 600, true);
      toast.success("Screenshot added to Shared Clipboard (clears in 10 min)");
      router.push("/clipboard");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Clipboard image sync failed");
    } finally {
      setBusy(false);
    }
  };

  const singleClipboardImage =
    files.length === 1 &&
    (files[0].type === "image/png" || files[0].type === "image/jpeg" || files[0].type === "image/webp") &&
    files[0].size <= 8 * 1024 * 1024;

  const handleSaveTextToVault = () => {
    const parts = [title, sharedURL, text && text !== sharedURL ? text : ""].filter(Boolean);
    const content = parts.join("\n\n") || sharedURL || text || title;
    if (!content) return;
    const rawBase = (title || "shared-note")
      .toLowerCase()
      .replace(/[^a-z0-9-_]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48);
    const fileName = `${rawBase || "shared-note"}-${Date.now().toString(36)}.txt`;
    const file = new File([content], fileName, { type: "text/plain;charset=utf-8" });
    enqueueUploads([{ file, folderPath: "" }], {
      encryptionMode: "managed",
      passphrase: "",
      description: title || "Shared link / note",
      syncPolicy: "local",
    });
    toast.success(`Saving "${fileName}" to Vault`);
    router.push("/");
  };

  const handleSendToClipboard = async () => {
    const content = sharedURL || text || title;
    if (!content) return;
    setBusy(true);
    try {
      await api.setClipboard(content, 600, true);
      toast.success("Added to Shared Clipboard (clears in 10 min)");
      router.push("/clipboard");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Clipboard update failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">Incoming Share</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Ready to save to your files, copy to your Shared Clipboard, or send to your other devices.
          </p>
        </div>
        <Button variant="outline" size="sm" asChild>
          <Link href="/">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Vault
          </Link>
        </Button>
      </div>

      {loading ? (
        <div className="rounded-xl border border-border/80 bg-card p-8 text-center text-sm text-muted-foreground">
          Loading shared items...
        </div>
      ) : !hasPayload ? (
        <div className="space-y-3 rounded-xl border border-dashed border-border bg-card p-8 text-center">
          <FileUp className="mx-auto h-7 w-7 text-muted-foreground" />
          <p className="text-sm font-medium text-foreground">No pending shared items</p>
          <p className="mx-auto max-w-md text-xs text-muted-foreground">
            Add Go-Share to your home screen on Android or Chrome, then choose{" "}
            <strong>Share → Go-Share</strong> from Photos, Files, or your browser to send items directly here.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {files.length > 0 && (
            <section className="space-y-3 rounded-xl border border-border/80 bg-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h2 className="font-display text-sm font-semibold">Shared Files</h2>
                  <Badge variant="secondary" className="font-mono tabular-nums">
                    {files.length} · {formatBytes(totalBytes)}
                  </Badge>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="ghost" size="sm" className="min-h-[44px] sm:min-h-[34px]" onClick={() => setFiles([])}>
                    <Trash2 className="h-3.5 w-3.5" /> Clear
                  </Button>
                  {singleClipboardImage && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-[44px] sm:min-h-[34px]"
                      disabled={busy}
                      onClick={() => void handleSendImageToClipboard()}
                    >
                      <ClipboardCopy className="h-3.5 w-3.5" /> Send to Clipboard
                    </Button>
                  )}
                  <Button size="sm" className="min-h-[44px] sm:min-h-[34px]" onClick={() => handleUploadToVault(false)}>
                    <Upload className="h-3.5 w-3.5" /> Upload to Vault
                  </Button>
                  {pairedCount > 0 && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-[44px] sm:min-h-[34px]"
                      onClick={() => handleUploadToVault(true)}
                    >
                      <Send className="h-3.5 w-3.5" /> Upload to All Devices
                    </Button>
                  )}
                </div>
              </div>
              {truncated && (
                <p className="text-xs text-amber-600 dark:text-amber-400">
                  Share payload exceeded the 25-file / 250 MiB staging cap; remaining items were skipped.
                </p>
              )}
              <ul className="divide-y divide-border/60 rounded-lg border border-border/60">
                {files.map((f, idx) => (
                  <li key={`${f.name}-${idx}`} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                    <span className="min-w-0 truncate font-medium text-foreground">{f.name}</span>
                    <span className="shrink-0 font-mono text-muted-foreground tabular-nums">{formatBytes(f.size)}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {(sharedURL || text || title) && (
            <section className="space-y-4 rounded-xl border border-border/80 bg-card p-5">
              <div className="space-y-1">
                <h2 className="font-display text-sm font-semibold">{title || "Shared Link / Text"}</h2>
                {sharedURL && (
                  <a
                    href={sharedURL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex max-w-full items-center gap-1 break-all font-mono text-xs text-foreground underline underline-offset-4"
                  >
                    <span>{sharedURL}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                )}
                {text && text !== sharedURL && (
                  <p className="whitespace-pre-wrap break-words rounded-lg bg-muted/50 p-3 text-xs text-foreground">
                    {text}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  className="min-h-[44px] sm:min-h-[36px]"
                  disabled={busy}
                  onClick={() => void handleSendToClipboard()}
                >
                  <ClipboardCopy className="h-3.5 w-3.5" /> Send to Shared Clipboard
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="min-h-[44px] sm:min-h-[36px]"
                  disabled={busy}
                  onClick={handleSaveTextToVault}
                >
                  <FileText className="h-3.5 w-3.5" /> Save as text file in Vault
                </Button>
                {pairedCount > 0 && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="min-h-[44px] sm:min-h-[36px]"
                    disabled={busy}
                    onClick={() => void handleBeamLink()}
                  >
                    <Send className="h-3.5 w-3.5" /> Send to {pairedCount} Device{pairedCount === 1 ? "" : "s"}
                  </Button>
                )}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}

export default function ShareTargetPage() {
  return (
    <AppShell>
      <ShareTargetWorkspace />
    </AppShell>
  );
}
