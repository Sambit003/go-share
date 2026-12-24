"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface BrandLogoProps {
  className?: string;
  size?: number;
  live?: boolean;
}

/**
 * Go-Share official brand mark (32×32 field):
 * Obsidian tile (#09090B), 45° beam & arrow (#FAFAFA), and Signal origin dot (#10B981).
 * One device, pointing at another — nothing in between.
 */
export function BrandLogo({ className, size = 28 }: BrandLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      className={cn("shrink-0 select-none", className)}
      aria-label="Go-Share"
    >
      <rect width="32" height="32" rx="8" fill="#09090B" />
      <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="7.25" stroke="#27272A" strokeWidth="1.2" />
      <path
        d="M11.5 11.5H20.5V20.5"
        stroke="#FAFAFA"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M20.5 11.5L11.5 20.5"
        stroke="#FAFAFA"
        strokeWidth="2.5"
        strokeLinecap="round"
      />
      <circle cx="11.5" cy="20.5" r="2.2" fill="#10B981" />
    </svg>
  );
}

export function BrandWordmark({
  size = 24,
  compact = false,
  className,
}: {
  size?: number;
  live?: boolean;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("inline-flex items-center gap-2.5", className)}>
      <BrandLogo size={size} />
      {!compact && (
        <span className="font-display text-[15px] font-semibold tracking-[-0.03em] text-foreground">
          Go-Share
        </span>
      )}
    </div>
  );
}
