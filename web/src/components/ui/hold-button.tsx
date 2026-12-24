"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface HoldButtonProps {
  onConfirm: () => void;
  durationMs?: number;
  disabled?: boolean;
  className?: string;
  children: React.ReactNode;
  holdingLabel?: React.ReactNode;
  ariaLabel?: string;
}

/**
 * Emil Kowalski hold-to-confirm destructive button:
 * Deliberate linear clip-path fill on press (1.2s) and snappy ease-out snap-back on early release (200ms).
 */
export function HoldButton({
  onConfirm,
  durationMs = 1200,
  disabled = false,
  className,
  children,
  holdingLabel,
  ariaLabel,
}: HoldButtonProps) {
  const [holding, setHolding] = React.useState(false);
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const confirmedRef = React.useRef(false);

  const cancelHold = React.useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setHolding(false);
  }, []);

  const startHold = React.useCallback(
    (e: React.PointerEvent<HTMLButtonElement>) => {
      if (disabled || (e.pointerType === "mouse" && e.button !== 0)) return;
      confirmedRef.current = false;
      e.currentTarget.setPointerCapture?.(e.pointerId);
      setHolding(true);
      timerRef.current = setTimeout(() => {
        confirmedRef.current = true;
        timerRef.current = null;
        setHolding(false);
        onConfirm();
      }, durationMs);
    },
    [disabled, durationMs, onConfirm]
  );

  React.useEffect(() => cancelHold, [cancelHold]);

  return (
    <button
      type="button"
      disabled={disabled}
      onPointerDown={startHold}
      onPointerUp={cancelHold}
      onPointerCancel={cancelHold}
      onContextMenu={(e) => e.preventDefault()}
      onKeyDown={(e) => {
        if ((e.key === "Enter" || e.key === " ") && !e.repeat && !disabled) {
          e.preventDefault();
          setHolding(true);
          timerRef.current = setTimeout(() => {
            timerRef.current = null;
            setHolding(false);
            onConfirm();
          }, durationMs);
        }
      }}
      onKeyUp={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          cancelHold();
        }
      }}
      className={cn(
        "relative inline-flex h-10 touch-none select-none items-center justify-center gap-1.5 overflow-hidden rounded-md border border-destructive/40 bg-destructive/10 px-3 text-xs font-medium text-destructive transition-[transform,border-color] duration-150 ease-out-quint active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 sm:h-8",
        className
      )}
      aria-label={ariaLabel}
    >
      <span className="relative z-10 inline-flex items-center gap-1.5">{children}</span>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-20 inline-flex items-center justify-center gap-1.5 bg-destructive text-destructive-foreground"
        style={{
          clipPath: holding ? "inset(0 0% 0 0)" : "inset(0 100% 0 0)",
          transition: holding
            ? `clip-path ${durationMs}ms linear`
            : "clip-path 200ms var(--ease-out)",
        }}
      >
        {holdingLabel || children}
      </span>
    </button>
  );
}
