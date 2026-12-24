"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Clipboard,
  Inbox,
  RotateCcw,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

export const ONBOARD_DISMISSED_KEY = "goshare.onboard.v1.dismissed";
export const ONBOARD_CELEBRATED_KEY = "goshare.onboard.v1.celebrated";

export function QuickGuideDialog({
  open,
  onOpenChange,
  onConnectPhone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onConnectPhone?: () => void;
}) {
  const router = useRouter();

  const handleStartTour = () => {
    onOpenChange(false);
    window.setTimeout(() => {
      window.dispatchEvent(new Event("goshare:start-tour"));
    }, 60);
  };

  const handleResetChecklist = () => {
    try {
      localStorage.removeItem(ONBOARD_DISMISSED_KEY);
      localStorage.removeItem(ONBOARD_CELEBRATED_KEY);
    } catch {
      // ignore storage errors
    }
    window.dispatchEvent(new Event("goshare:reset-checklist"));
    onOpenChange(false);
    router.push("/");
    toast.success("Getting-started checklist is back in your Vault");
  };

  const items = [
    {
      icon: Smartphone,
      title: "Send to your phone",
      body: "Scan a QR code once with your phone's camera. After that, send files in one tap from either screen.",
      actionLabel: "Connect Phone",
      onAction: () => {
        onOpenChange(false);
        if (onConnectPhone) onConnectPhone();
        else window.dispatchEvent(new Event("goshare:open-connect-phone"));
      },
    },
    {
      icon: Inbox,
      title: "Get files from a guest",
      body: "Open Drop for a 6-digit PIN or QR code. Guests upload straight to you with no account needed.",
      actionLabel: "Open Drop",
      onAction: () => {
        onOpenChange(false);
        router.push("/drop");
      },
    },
    {
      icon: Clipboard,
      title: "Copy & paste across devices",
      body: "Paste text or a screenshot into Shared Clipboard, then open it on your phone to copy in one tap.",
      actionLabel: "Open Clipboard",
      onAction: () => {
        onOpenChange(false);
        router.push("/clipboard");
      },
    },
    {
      icon: ShieldCheck,
      title: "Fix the browser HTTPS warning",
      body: "Your browser warns because this runs on your own Wi-Fi. Run the one-time setup to turn on private HTTPS.",
      actionLabel: "Device Setup",
      onAction: () => {
        onOpenChange(false);
        const href =
          typeof window !== "undefined" && window.location.protocol === "https:"
            ? `http://${window.location.hostname}:8080/trust`
            : "/trust";
        window.location.href = href;
      },
    },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader className="pr-6">
          <DialogTitle className="font-display text-lg font-semibold tracking-[-0.03em]">
            Quick Tour &amp; Help
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Private file sharing on your own Wi-Fi — nothing ever goes to the cloud.
          </DialogDescription>
        </DialogHeader>

        <div className="divide-y divide-border/60 rounded-xl border border-border/80 bg-background/50">
          {items.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="flex items-start gap-3 p-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="text-xs font-semibold text-foreground">{item.title}</p>
                  <p className="text-xs leading-relaxed text-muted-foreground">{item.body}</p>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={item.onAction}
                  className="min-h-[44px] shrink-0 px-2.5 text-xs sm:min-h-[30px]"
                >
                  {item.actionLabel}
                </Button>
              </div>
            );
          })}
        </div>

        <DialogFooter className="flex-col-reverse gap-2 sm:flex-row sm:items-center sm:justify-between">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={handleResetChecklist}
            className="min-h-[44px] gap-1.5 text-xs text-muted-foreground sm:min-h-[34px]"
          >
            <RotateCcw className="h-3.5 w-3.5" /> Show getting-started checklist
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={handleStartTour}
            className="min-h-[44px] gap-1.5 sm:min-h-[34px]"
          >
            Replay 45-second tour <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
