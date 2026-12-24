"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * Splits a filename into a truncatable head and a fixed tail (preserving extension and
 * distinguishing version suffixes like `_v12_CONFIDENTIAL.pdf` vs `_v13_DRAFT.pdf`).
 * Uses Array.from so Unicode surrogate pairs (emoji) are never sliced in half.
 */
export function splitMiddleTruncate(
  text: string,
  tailLength = 14
): { head: string; tail: string } | null {
  const chars = Array.from(text);
  if (chars.length <= tailLength + 5) return null;

  const lastDot = text.lastIndexOf(".");
  let effectiveTail = tailLength;
  if (lastDot > 0 && lastDot < text.length - 1) {
    const extLen = Array.from(text.slice(lastDot)).length;
    if (extLen <= 10) {
      effectiveTail = Math.min(chars.length - 5, Math.max(tailLength, extLen + 6));
    }
  }

  const splitIdx = chars.length - effectiveTail;
  if (splitIdx < 4) return null;

  return {
    head: chars.slice(0, splitIdx).join(""),
    tail: chars.slice(splitIdx).join(""),
  };
}

interface MiddleTruncateProps {
  text: string;
  tailLength?: number;
  className?: string;
  title?: string;
}

export function MiddleTruncate({
  text,
  tailLength = 14,
  className,
  title,
}: MiddleTruncateProps) {
  const parts = React.useMemo(
    () => splitMiddleTruncate(text, tailLength),
    [text, tailLength]
  );

  if (!parts) {
    return (
      <span className={cn("block min-w-0 truncate", className)} title={title}>
        {text}
      </span>
    );
  }

  return (
    <span
      className={cn("inline-flex max-w-full min-w-0 items-baseline overflow-hidden", className)}
      title={title}
    >
      <span className="min-w-0 truncate">{parts.head}</span>
      <span className="shrink-0 whitespace-pre">{parts.tail}</span>
    </span>
  );
}
