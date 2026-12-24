"use client";

import * as React from "react";
import { Camera, Folder, Inbox, Send } from "lucide-react";
import type { FolderDisplayKind } from "@/lib/folder-labels";
import { cn } from "@/lib/utils";

export function FolderKindIcon({
  kind,
  className,
}: {
  kind: FolderDisplayKind;
  className?: string;
}) {
  const cls = cn("h-3 w-3 shrink-0", className);
  if (kind === "sent") return <Send className={cls} aria-hidden="true" />;
  if (kind === "drop" || kind === "localsend") return <Inbox className={cls} aria-hidden="true" />;
  if (kind === "photos") return <Camera className={cls} aria-hidden="true" />;
  return <Folder className={cls} aria-hidden="true" />;
}
