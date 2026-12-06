"use client";

import { apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "./api";

export const CHUNK_SIZE = 256 * 1024; // 256 KiB resumable chunks

export interface QueuedUploadItem {
  clientId: string;
  file: File;
  folderPath: string;
  description: string;
  encryptionMode: EncryptionMode;
  passphrase: string;
  syncPolicy: SyncPolicy;
  sessionId?: string;
  offset: number;
  totalSize: number;
  speedBps: number;
  status: "queued" | "uploading" | "paused" | "completed" | "error" | "cancelled";
  error?: string;
  result?: FileRecord;
}

export async function runResumableUpload(
  item: QueuedUploadItem,
  isPaused: () => boolean,
  isCancelled: () => boolean,
  onProgress: (patch: Partial<QueuedUploadItem>) => void
): Promise<FileRecord | null> {
  // If sync_policy is "replicate", use multipart POST /api/v1/files directly (or resumable if local)
  if (item.syncPolicy === "replicate") {
    const fd = new FormData();
    fd.append("file", item.file, item.file.name);
    fd.append("encryption_mode", item.encryptionMode);
    fd.append("sync_policy", "replicate");
    if (item.folderPath) fd.append("folder_path", item.folderPath);
    if (item.description) fd.append("description", item.description);
    const headers: Record<string, string> = {};
    if (item.passphrase) headers["X-File-Passphrase"] = item.passphrase;

    const started = performance.now();
    onProgress({ status: "uploading" });
    const resp = await apiFetch("/api/v1/files", { method: "POST", headers, body: fd });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Upload failed (HTTP ${resp.status})`);
    }
    const elapsedSec = Math.max(0.05, (performance.now() - started) / 1000);
    onProgress({
      offset: item.totalSize,
      speedBps: item.totalSize / elapsedSec,
      status: "completed",
      result: data as FileRecord,
    });
    return data as FileRecord;
  }

  let sessionId = item.sessionId;
  let offset = item.offset;

  if (!sessionId) {
    const createResp = await apiFetch("/api/v1/uploads", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        file_name: item.file.name,
        folder_path: item.folderPath || undefined,
        content_type: item.file.type || "application/octet-stream",
        description: item.description,
        encryption_mode: item.encryptionMode,
        total_size: item.file.size,
      }),
    });
    const sess = await createResp.json().catch(() => ({}));
    if (!createResp.ok) {
      throw new Error(sess.error || `Could not start upload (HTTP ${createResp.status})`);
    }
    sessionId = sess.id as string;
    offset = 0;
    onProgress({ sessionId, offset: 0, status: "uploading" });
  } else {
    onProgress({ status: "uploading" });
  }

  const startedAt = performance.now();
  const baseOffset = offset;

  while (offset < item.file.size) {
    if (isCancelled()) {
      await apiFetch(`/api/v1/uploads/${sessionId}`, { method: "DELETE" }).catch(() => {});
      onProgress({ status: "cancelled" });
      return null;
    }
    if (isPaused()) {
      onProgress({ status: "paused", offset });
      return null;
    }

    const end = Math.min(offset + CHUNK_SIZE, item.file.size);
    const slice = item.file.slice(offset, end);
    const resp = await apiFetch(`/api/v1/uploads/${sessionId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/offset+octet-stream",
        "Upload-Offset": String(offset),
      },
      body: slice,
    });

    if (resp.status === 409) {
      const serverOff = parseInt(resp.headers.get("Upload-Offset") || "0", 10);
      offset = Number.isFinite(serverOff) ? serverOff : offset;
      onProgress({ offset });
      continue;
    }
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || `Chunk upload failed (HTTP ${resp.status})`);
    }
    offset = end;
    const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
    onProgress({ offset, speedBps: (offset - baseOffset) / elapsedSec });
  }

  const headers: Record<string, string> = {};
  if (item.passphrase) headers["X-File-Passphrase"] = item.passphrase;
  const doneResp = await apiFetch(`/api/v1/uploads/${sessionId}/complete`, {
    method: "POST",
    headers,
  });
  const file = await doneResp.json().catch(() => ({}));
  if (!doneResp.ok) {
    throw new Error(file.error || `Finalizing upload failed (HTTP ${doneResp.status})`);
  }
  onProgress({ status: "completed", offset: item.file.size, result: file as FileRecord });
  return file as FileRecord;
}

export interface DroppedFileEntry {
  file: File;
  relativeFolder: string;
}

// Extracts dropped files and recursively traverses dropped directories via webkitGetAsEntry.
export async function extractDroppedFiles(dataTransfer: DataTransfer): Promise<DroppedFileEntry[]> {
  const results: DroppedFileEntry[] = [];
  const items = Array.from(dataTransfer.items || []);

  const readEntry = async (entry: FileSystemEntry, prefix: string): Promise<void> => {
    if (entry.isFile) {
      const file = await new Promise<File>((resolve, reject) =>
        (entry as FileSystemFileEntry).file(resolve, reject)
      );
      results.push({ file, relativeFolder: prefix });
    } else if (entry.isDirectory) {
      const reader = (entry as FileSystemDirectoryEntry).createReader();
      const subPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const readAll = async (): Promise<FileSystemEntry[]> => {
        const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
          reader.readEntries(resolve, reject)
        );
        if (batch.length === 0) return [];
        const rest = await readAll();
        return [...batch, ...rest];
      };
      const children = await readAll();
      for (const child of children) {
        await readEntry(child, subPrefix);
      }
    }
  };

  let usedEntries = false;
  for (const item of items) {
    const entry = item.webkitGetAsEntry?.();
    if (entry) {
      usedEntries = true;
      await readEntry(entry, "");
    }
  }
  if (!usedEntries) {
    for (const file of Array.from(dataTransfer.files || [])) {
      results.push({ file, relativeFolder: "" });
    }
  }
  return results;
}
