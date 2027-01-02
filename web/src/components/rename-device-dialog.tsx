"use client";

import * as React from "react";
import { Loader2, RotateCcw } from "lucide-react";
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
import { MAX_DEVICE_LABEL_LENGTH, sanitizeDeviceLabel } from "@/lib/device-identity";
import { cn } from "@/lib/utils";

export interface RenameDeviceDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title?: string;
  description?: string;
  currentName: string;
  placeholder?: string;
  canReset?: boolean;
  onSave: (name: string) => Promise<void>;
  onReset?: () => Promise<void>;
}

/**
 * Shared Radix dialog for renaming connected phones/browsers and paired LAN computers.
 * Matches Go-Share Brand Book v0.3.3 tokens (Obsidian / Bone / Zinc / Signal).
 */
export function RenameDeviceDialog({
  open,
  onOpenChange,
  title = "Rename device",
  description = "Give this device a friendly name so it's easy to spot when sending files.",
  currentName,
  placeholder = "e.g. Living Room Mac",
  canReset = false,
  onSave,
  onReset,
}: RenameDeviceDialogProps) {
  const [draftName, setDraftName] = React.useState(currentName);
  const [error, setError] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [resetting, setResetting] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const errorId = React.useId();

  const busy = saving || resetting;

  React.useEffect(() => {
    if (!open) return;
    setDraftName(currentName);
    setError(null);
    setSaving(false);
    setResetting(false);
  }, [open, currentName]);

  const handleOpenAutoFocus = React.useCallback((e: Event) => {
    e.preventDefault();
    const el = inputRef.current;
    if (!el) return;
    el.focus();
    el.select();
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;

    const cleaned = sanitizeDeviceLabel(draftName, MAX_DEVICE_LABEL_LENGTH);
    const charCount = Array.from(cleaned).length;
    if (charCount < 1) {
      setError("Enter a name for this device (1–64 characters).");
      inputRef.current?.focus();
      return;
    }
    if (charCount > MAX_DEVICE_LABEL_LENGTH) {
      setError(`Device name must be ${MAX_DEVICE_LABEL_LENGTH} characters or fewer.`);
      inputRef.current?.focus();
      return;
    }

    if (cleaned === sanitizeDeviceLabel(currentName, MAX_DEVICE_LABEL_LENGTH)) {
      onOpenChange(false);
      return;
    }

    setError(null);
    setSaving(true);
    try {
      await onSave(cleaned);
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not rename device. Please try again.");
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    if (busy || !onReset) return;
    setError(null);
    setResetting(true);
    try {
      await onReset();
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reset device name. Please try again.");
    } finally {
      setResetting(false);
    }
  };

  const trimmedLength = Array.from(draftName.trim()).length;

  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent
        onOpenAutoFocus={handleOpenAutoFocus}
        className="max-w-sm border-border bg-card text-card-foreground"
      >
        <DialogHeader className="pr-8">
          <DialogTitle className="font-display text-base font-semibold tracking-[-0.025em]">
            {title}
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed text-muted-foreground">
            {description}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor={`${errorId}-input`}
                className="text-xs font-medium text-foreground"
              >
                Device name
              </label>
              <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                {trimmedLength}/{MAX_DEVICE_LABEL_LENGTH}
              </span>
            </div>
            <Input
              ref={inputRef}
              id={`${errorId}-input`}
              type="text"
              maxLength={MAX_DEVICE_LABEL_LENGTH}
              enterKeyHint="done"
              autoComplete="off"
              disabled={busy}
              placeholder={placeholder}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? errorId : undefined}
              value={draftName}
              onChange={(e) => {
                setDraftName(e.target.value);
                if (error) setError(null);
              }}
              className="border-border bg-background text-foreground placeholder:text-muted-foreground"
            />
            {error && (
              <p
                id={errorId}
                role="alert"
                className="text-xs leading-snug text-destructive"
              >
                {error}
              </p>
            )}
          </div>

          <DialogFooter
            className={cn(
              "gap-2",
              canReset && onReset && "sm:items-center sm:justify-between"
            )}
          >
            {canReset && onReset && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => void handleReset()}
                className="justify-center gap-1.5 text-xs text-muted-foreground hover:bg-secondary hover:text-foreground sm:justify-start"
              >
                {resetting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
                ) : (
                  <RotateCcw className="h-3.5 w-3.5" />
                )}
                <span>Reset default</span>
              </Button>
            )}

            <div className="flex flex-col-reverse gap-2 sm:flex-row sm:items-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => onOpenChange(false)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                size="sm"
                disabled={busy || trimmedLength < 1}
              >
                {saving && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
                )}
                <span>{saving ? "Saving…" : "Save"}</span>
              </Button>
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
