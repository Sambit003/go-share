"use client";

import * as React from "react";
import { Eye, EyeOff, Loader2, Lock, LogOut, ShieldCheck } from "lucide-react";
import { BrandLogo } from "@/components/brand-logo";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { APIError } from "@/lib/api";
import { friendlyErrorMessage } from "@/lib/friendly-error";
import { cn } from "@/lib/utils";

export const PasswordInput = React.forwardRef<
  HTMLInputElement,
  Omit<React.ComponentProps<"input">, "type">
>(({ className, disabled, ...props }, ref) => {
  const [showPass, setShowPass] = React.useState(false);
  return (
    <div className="relative">
      <Input
        ref={ref}
        type={showPass ? "text" : "password"}
        disabled={disabled}
        className={cn("pr-11", className)}
        {...props}
      />
      <button
        type="button"
        tabIndex={-1}
        disabled={disabled}
        onClick={() => setShowPass((v) => !v)}
        aria-label={showPass ? "Hide password" : "Show password"}
        className="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-[color,transform] duration-150 ease-out-quint hover:text-foreground active:scale-95 disabled:pointer-events-none disabled:opacity-50"
      >
        {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
      </button>
    </div>
  );
});
PasswordInput.displayName = "PasswordInput";

export interface SudoPromptState {
  open: boolean;
  title: string;
  description?: string;
}

export function SudoConfirmDialog({
  state,
  userEmail,
  onVerify,
  onCancel,
}: {
  state: SudoPromptState;
  userEmail?: string;
  onVerify: (password: string) => Promise<void>;
  onCancel: () => void;
}) {
  const [password, setPassword] = React.useState("");
  const [showPass, setShowPass] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!state.open) {
      setPassword("");
      setShowPass(false);
      setError("");
      setBusy(false);
    }
  }, [state.open]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) {
      setError("Enter your account password to continue.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onVerify(password);
      setPassword("");
    } catch (err) {
      if (err instanceof APIError && err.status === 429) {
        setError(err.message);
      } else if (err instanceof APIError && err.status === 401) {
        setError("Incorrect password. Please try again.");
      } else {
        setError(friendlyErrorMessage(err, "Couldn't verify your password. Please try again.", "auth"));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={state.open}
      onOpenChange={(open) => {
        if (!open && !busy) onCancel();
      }}
    >
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 font-display text-base tracking-[-0.025em]">
            <ShieldCheck className="h-4 w-4 text-muted-foreground" />
            <span>{state.title || "Confirm Password"}</span>
          </DialogTitle>
          <DialogDescription className="text-xs">
            {state.description ||
              "Enter your password to confirm this change. You won't be asked again for 3 minutes."}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
          {userEmail && (
            <p className="truncate font-mono text-[11px] text-muted-foreground" title={userEmail}>
              Account: {userEmail}
            </p>
          )}
          <div className="relative">
            <Input
              autoFocus
              type={showPass ? "text" : "password"}
              placeholder="Account password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (error) setError("");
              }}
              className="pr-11"
              disabled={busy}
            />
            <button
              type="button"
              tabIndex={-1}
              onClick={() => setShowPass((v) => !v)}
              aria-label={showPass ? "Hide password" : "Show password"}
              className="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-[color,transform] duration-150 ease-out-quint hover:text-foreground active:scale-95"
            >
              {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          {error && <p className="text-xs text-destructive">{error}</p>}

          <DialogFooter className="gap-2 sm:gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={onCancel} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={busy || !password}>
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />}
              {busy ? "Verifying..." : "Confirm"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function VaultLockScreen({
  userEmail,
  nodeName,
  activeUploadCount,
  onUnlock,
  onLogout,
}: {
  userEmail: string;
  nodeName?: string;
  activeUploadCount: number;
  onUnlock: (password: string) => Promise<void>;
  onLogout: () => void;
}) {
  const [password, setPassword] = React.useState("");
  const [showPass, setShowPass] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;
    setBusy(true);
    setError("");
    try {
      await onUnlock(password);
      setPassword("");
    } catch (err) {
      if (err instanceof APIError && err.status === 429) {
        setError(err.message);
      } else if (err instanceof APIError && err.status === 401) {
        setError("Incorrect password.");
      } else {
        setError(friendlyErrorMessage(err, "Couldn't unlock right now. Please try again.", "auth"));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Go-Share is Locked"
      className="fixed inset-0 z-50 flex min-h-[100dvh] flex-col items-center justify-center bg-background/95 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))] backdrop-blur-xl"
    >
      <div className="w-full max-w-[360px] space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="relative">
            <BrandLogo size={40} />
            <span className="absolute -bottom-1 -right-1 flex h-5 w-5 items-center justify-center rounded-full border border-border bg-card text-foreground">
              <Lock className="h-3 w-3" />
            </span>
          </div>
          <h1 className="mt-5 font-display text-2xl font-semibold tracking-[-0.035em]">Go-Share is Locked</h1>
          <p
            className="mt-1.5 max-w-full truncate text-xs text-muted-foreground"
            title={`${userEmail}${nodeName ? ` · ${nodeName}` : ""}`}
          >
            {userEmail}
            {nodeName ? ` · ${nodeName}` : ""}
          </p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
          <div className="relative">
            <Input
              autoFocus
              type={showPass ? "text" : "password"}
              placeholder="Enter password to unlock"
              autoComplete="current-password"
              enterKeyHint="go"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (error) setError("");
              }}
              className="pr-11"
              disabled={busy}
            />
            <button
              type="button"
              tabIndex={-1}
              onClick={() => setShowPass((v) => !v)}
              aria-label={showPass ? "Hide password" : "Show password"}
              className="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-[color,transform] duration-150 ease-out-quint hover:text-foreground active:scale-95"
            >
              {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          {error && <p className="text-xs text-destructive">{error}</p>}

          <Button type="submit" className="w-full" disabled={busy || !password}>
            {busy && <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />}
            {busy ? "Unlocking..." : "Unlock Vault"}
          </Button>
        </form>

        {activeUploadCount > 0 && (
          <p className="text-center text-xs text-muted-foreground tabular-nums">
            {activeUploadCount} upload{activeUploadCount === 1 ? "" : "s"} continuing safely in the background.
          </p>
        )}

        <div className="border-t border-border/60 pt-4 text-center">
          <Button type="button" variant="ghost" size="sm" className="text-xs text-muted-foreground" onClick={onLogout}>
            <LogOut className="h-3.5 w-3.5" /> Sign out &amp; switch account
          </Button>
        </div>
      </div>
    </div>
  );
}
