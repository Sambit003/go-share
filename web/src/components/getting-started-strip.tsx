"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Check, ChevronRight, X } from "lucide-react";
import { toast } from "sonner";
import { useDevices } from "@/components/providers";
import { cn } from "@/lib/utils";

const DISMISSED_KEY = "goshare.onboard.v1.dismissed";
const PHONE_KEY = "goshare.onboard.v1.phone";
const FILE_KEY = "goshare.onboard.v1.file";
const CLIPBOARD_KEY = "goshare.onboard.v1.clipboard";
const CELEBRATED_KEY = "goshare.onboard.v1.celebrated";

function safeGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSet(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // ignore storage errors in private browsing
  }
}

function safeRemove(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // ignore storage errors in private browsing
  }
}

export function GettingStartedStrip({
  totalFiles,
  onUploadClick,
  className,
}: {
  totalFiles: number;
  onUploadClick: () => void;
  className?: string;
}) {
  const { otherDevices } = useDevices();
  const router = useRouter();

  const [hydrated, setHydrated] = React.useState(false);
  const [dismissed, setDismissed] = React.useState(false);
  const [autoHidden, setAutoHidden] = React.useState(false);
  const [forceVisible, setForceVisible] = React.useState(false);

  const [phonePersisted, setPhonePersisted] = React.useState(false);
  const [filePersisted, setFilePersisted] = React.useState(false);
  const [clipboardDone, setClipboardDone] = React.useState(false);

  const hideTimerRef = React.useRef<number | null>(null);

  const readStorageState = React.useCallback(() => {
    const isDismissed = safeGet(DISMISSED_KEY) === "1";
    const isCelebrated = safeGet(CELEBRATED_KEY) === "1";
    const hasPhone = safeGet(PHONE_KEY) === "1";
    const hasFile = safeGet(FILE_KEY) === "1";
    const hasClipboard = safeGet(CLIPBOARD_KEY) === "1";
    setDismissed(isDismissed);
    setPhonePersisted(hasPhone);
    setFilePersisted(hasFile);
    setClipboardDone(hasClipboard);
    if (isCelebrated && hasPhone && hasFile && hasClipboard) {
      setAutoHidden(true);
    }
    setHydrated(true);
  }, []);

  React.useEffect(() => {
    readStorageState();

    const syncClipboard = () => {
      if (safeGet(CLIPBOARD_KEY) === "1") {
        setClipboardDone(true);
      }
    };

    const onResetChecklist = () => {
      if (hideTimerRef.current !== null) {
        window.clearTimeout(hideTimerRef.current);
        hideTimerRef.current = null;
      }
      safeRemove(DISMISSED_KEY);
      safeRemove(CELEBRATED_KEY);
      setDismissed(false);
      setAutoHidden(false);
      setForceVisible(true);
      syncClipboard();
    };

    window.addEventListener("focus", syncClipboard);
    window.addEventListener("storage", syncClipboard);
    window.addEventListener("goshare:reset-checklist", onResetChecklist);
    return () => {
      window.removeEventListener("focus", syncClipboard);
      window.removeEventListener("storage", syncClipboard);
      window.removeEventListener("goshare:reset-checklist", onResetChecklist);
      if (hideTimerRef.current !== null) {
        window.clearTimeout(hideTimerRef.current);
      }
    };
  }, [readStorageState]);

  const phoneDone = otherDevices.length > 0 || phonePersisted;
  const fileDone = totalFiles >= 1 || filePersisted;
  const doneCount = (phoneDone ? 1 : 0) + (fileDone ? 1 : 0) + (clipboardDone ? 1 : 0);
  const allDone = doneCount === 3;

  React.useEffect(() => {
    if (!hydrated) return;
    if (otherDevices.length > 0 && !phonePersisted) {
      safeSet(PHONE_KEY, "1");
      setPhonePersisted(true);
    }
  }, [hydrated, otherDevices.length, phonePersisted]);

  React.useEffect(() => {
    if (!hydrated) return;
    if (totalFiles >= 1 && !filePersisted) {
      safeSet(FILE_KEY, "1");
      setFilePersisted(true);
    }
  }, [hydrated, totalFiles, filePersisted]);

  React.useEffect(() => {
    if (!hydrated || !allDone || dismissed || forceVisible) return;
    if (safeGet(CELEBRATED_KEY) === "1") {
      setAutoHidden(true);
      return;
    }
    safeSet(CELEBRATED_KEY, "1");
    toast.success("You're all set — phone, files & shared clipboard are ready.");
    hideTimerRef.current = window.setTimeout(() => {
      setAutoHidden(true);
    }, 1800);
    return () => {
      if (hideTimerRef.current !== null) {
        window.clearTimeout(hideTimerRef.current);
        hideTimerRef.current = null;
      }
    };
  }, [hydrated, allDone, dismissed, forceVisible]);

  if (!hydrated || dismissed || autoHidden) {
    return null;
  }

  const handleDismiss = () => {
    safeSet(DISMISSED_KEY, "1");
    setDismissed(true);
    setForceVisible(false);
  };

  const steps = [
    {
      id: "phone",
      label: "Connect your phone",
      done: phoneDone,
      onClick: () => {
        if (typeof window !== "undefined") {
          window.dispatchEvent(new Event("goshare:open-connect-phone"));
        }
      },
    },
    {
      id: "file",
      label: "Add or drop your first file",
      done: fileDone,
      onClick: onUploadClick,
    },
    {
      id: "clipboard",
      label: "Try shared clipboard",
      done: clipboardDone,
      onClick: () => router.push("/clipboard"),
    },
  ];

  return (
    <section
      aria-label="Get started checklist"
      className={cn(
        "gs-bar-enter rounded-xl border border-border/80 bg-card p-3.5 sm:px-4 sm:py-3",
        className
      )}
    >
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 className="font-display text-xs font-semibold tracking-tight text-foreground">
            Get started
          </h2>
          <span className="rounded-md border border-border bg-secondary/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground tabular-nums">
            {doneCount} / 3
          </span>
        </div>
        <button
          type="button"
          onClick={handleDismiss}
          aria-label="Dismiss getting started checklist"
          className="-mr-1.5 flex min-h-[44px] min-w-[44px] items-center justify-center rounded-md text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.95] sm:mr-0 sm:min-h-[28px] sm:min-w-[28px]"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Thin GPU-composited progress meter */}
      <div className="mb-3 h-[2px] w-full overflow-hidden rounded-full bg-secondary" aria-hidden="true">
        <div
          className="h-full w-full origin-left bg-signal transition-transform duration-200 ease-out-quint motion-reduce:transition-none"
          style={{ transform: `scaleX(${doneCount / 3})` }}
        />
      </div>

      <div className="grid grid-cols-1 divide-y divide-border/50 sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        {steps.map((step) => (
          <button
            key={step.id}
            type="button"
            onClick={step.onClick}
            className={cn(
              "group flex min-h-[44px] w-full items-center gap-2.5 rounded-md py-2 text-left text-xs transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.99] sm:min-h-[36px] sm:px-3 sm:py-1.5 first:sm:pl-1 last:sm:pr-1",
              step.done ? "text-muted-foreground" : "text-foreground hover:bg-secondary/35 hover:text-foreground"
            )}
          >
            <span
              aria-hidden="true"
              className={cn(
                "flex h-4 w-4 shrink-0 items-center justify-center rounded-md border transition-colors duration-150",
                step.done
                  ? "border-signal bg-signal text-signal-foreground"
                  : "border-border bg-background group-hover:border-foreground/40"
              )}
            >
              {step.done && <Check className="gs-check-pop h-3 w-3 stroke-[2.5]" />}
            </span>
            <span
              className={cn(
                "min-w-0 flex-1 truncate",
                step.done ? "line-through decoration-border" : "font-medium"
              )}
            >
              {step.label}
            </span>
            {!step.done && (
              <ChevronRight className="gs-nudge-right h-3.5 w-3.5 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden="true" />
            )}
          </button>
        ))}
      </div>
    </section>
  );
}
