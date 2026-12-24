export type FolderDisplayKind = "sent" | "drop" | "localsend" | "photos" | "folder";

export interface FolderDisplay {
  label: string;
  kind: FolderDisplayKind;
}

function parseFolderSegments(folderPath: string): string[] {
  return folderPath
    .trim()
    .replace(/^\/+|\/+$/g, "")
    .split("/")
    .map((seg) => seg.trim())
    .filter(Boolean);
}

/**
 * Human-friendly display label and semantic kind for a vault folder_path.
 * Keeps underlying API folder_path values untouched for backward compatibility.
 */
export function formatFolderDisplay(folderPath: string): FolderDisplay {
  const segments = parseFolderSegments(folderPath);
  if (segments.length === 0) {
    return { label: "", kind: "folder" };
  }

  const [first, ...rest] = segments;
  const firstLower = first.toLowerCase();
  const subPath = rest.join(" › ");

  if (firstLower === "beamed" || firstLower === "sent to devices") {
    return {
      label: subPath ? `Sent to ${subPath}` : "Sent to Devices",
      kind: "sent",
    };
  }

  if (firstLower === "quick drop") {
    return {
      label: subPath ? `Quick Drop · ${subPath}` : "Quick Drop",
      kind: "drop",
    };
  }

  if (firstLower === "localsend inbox") {
    return {
      label: subPath ? `LocalSend · ${subPath}` : "Received via LocalSend",
      kind: "localsend",
    };
  }

  if (firstLower === "localsend outbox") {
    return {
      label: subPath ? `Sent via LocalSend · ${subPath}` : "Sent via LocalSend",
      kind: "sent",
    };
  }

  if (firstLower === "camera roll") {
    return {
      label: subPath ? `Camera Roll · ${subPath}` : "Camera Roll",
      kind: "photos",
    };
  }

  if (firstLower === "clipboard") {
    return {
      label: subPath ? `Shared Clipboard › ${subPath}` : "Shared Clipboard",
      kind: "folder",
    };
  }

  return {
    label: segments.join(" › "),
    kind: "folder",
  };
}

/**
 * Human-friendly label for a single folder segment (used in folder tiles and breadcrumbs).
 */
export function formatFolderName(segment: string): string {
  const trimmed = segment.trim().replace(/^\/+|\/+$/g, "");
  const lower = trimmed.toLowerCase();
  if (lower === "beamed" || lower === "sent to devices") return "Sent to Devices";
  if (lower === "quick drop") return "Quick Drop";
  if (lower === "localsend inbox") return "Received via LocalSend";
  if (lower === "localsend outbox") return "Sent via LocalSend";
  if (lower === "camera roll") return "Camera Roll";
  if (lower === "clipboard") return "Shared Clipboard";
  return trimmed;
}
