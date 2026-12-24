"use client";

import { apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "./api";
import { translateAPIError } from "./friendly-error";

// Large enough that a fast LAN upload stays inside a node's request limit (20 a second by default)
export const CHUNK_SIZE = 4 * 1024 * 1024;
const MAX_RATE_LIMIT_WAITS = 30;
const PROGRESS_THROTTLE_MS = 100; // Cap React state updates to ~10 Hz on gigabit LAN
const MAX_OFFSET_RETRIES = 8;

// When the node's rate limiter turns a request away, waits as long as it asks and sends it again.
async function uploadFetch(path: string, init: RequestInit): Promise<Response> {
  for (let waits = 0; ; waits++) {
    const resp = await apiFetch(path, init);
    const seconds = Number(resp.headers.get("Retry-After"));
    if (resp.status !== 429 || !(seconds > 0 && seconds <= 5) || waits >= MAX_RATE_LIMIT_WAITS) {
      return resp;
    }
    void resp.body?.cancel().catch(() => {});
    await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    init.signal?.throwIfAborted();
  }
}

export interface QueuedUploadItem {
  clientId: string;
  file?: File; // Released once completed/cancelled/errored so large File refs don't pin RAM
  fileName: string;
  folderPath: string;
  description: string;
  encryptionMode: EncryptionMode;
  passphrase: string; // Scrubbed to "" once completed/cancelled/errored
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
  onProgress: (patch: Partial<QueuedUploadItem>) => void,
  signal?: AbortSignal
): Promise<FileRecord | null> {
  const fileObj = item.file;
  if (!fileObj) {
    throw new Error("Please pick this file again to retry uploading.");
  }

  // If sync_policy is "replicate", use multipart POST /api/v1/files directly
  if (item.syncPolicy === "replicate") {
    if (isCancelled() || signal?.aborted) {
      onProgress({ status: "cancelled", passphrase: "", file: undefined });
      return null;
    }
    const fd = new FormData();
    fd.append("file", fileObj, fileObj.name);
    fd.append("encryption_mode", item.encryptionMode);
    fd.append("sync_policy", "replicate");
    if (item.folderPath) fd.append("folder_path", item.folderPath);
    if (item.description) fd.append("description", item.description);
    const headers: Record<string, string> = {};
    if (item.passphrase) headers["X-File-Passphrase"] = item.passphrase;

    const started = performance.now();
    onProgress({ status: "uploading" });
    let resp: Response;
    try {
      resp = await uploadFetch("/api/v1/files", { method: "POST", headers, body: fd, signal });
    } catch (err) {
      if (isCancelled() || signal?.aborted || (err instanceof DOMException && err.name === "AbortError")) {
        onProgress({ status: "cancelled", passphrase: "", file: undefined });
        return null;
      }
      throw err;
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(translateAPIError(resp.status, data.code, data.error, "upload").message);
    }
    const elapsedSec = Math.max(0.05, (performance.now() - started) / 1000);
    onProgress({
      offset: item.totalSize,
      speedBps: item.totalSize / elapsedSec,
      status: "completed",
      result: data as FileRecord,
      passphrase: "",
      file: undefined,
    });
    return data as FileRecord;
  }

  let sessionId = item.sessionId;
  let offset = item.offset;

  if (!sessionId) {
    let createResp: Response;
    try {
      createResp = await uploadFetch("/api/v1/uploads", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file_name: fileObj.name,
          folder_path: item.folderPath || undefined,
          content_type: fileObj.type || "application/octet-stream",
          description: item.description,
          encryption_mode: item.encryptionMode,
          total_size: fileObj.size,
        }),
        signal,
      });
    } catch (err) {
      if (isCancelled() || signal?.aborted || (err instanceof DOMException && err.name === "AbortError")) {
        onProgress({ status: "cancelled", passphrase: "", file: undefined });
        return null;
      }
      throw err;
    }
    const sess = await createResp.json().catch(() => ({}));
    if (!createResp.ok) {
      throw new Error(
        translateAPIError(
          createResp.status,
          sess.code,
          sess.error || "Couldn't start the upload. Check your Wi-Fi and try again.",
          "upload"
        ).message
      );
    }
    sessionId = sess.id as string;
    offset = 0;
    onProgress({ sessionId, offset: 0, status: "uploading" });
  } else {
    onProgress({ status: "uploading" });
  }

  const encodedSessionId = encodeURIComponent(sessionId);
  const startedAt = performance.now();
  const baseOffset = offset;
  let lastProgressEmit = 0;
  let offsetRetries = 0;

  while (offset < fileObj.size) {
    if (isCancelled() || signal?.aborted) {
      await apiFetch(`/api/v1/uploads/${encodedSessionId}`, { method: "DELETE" }).catch(() => {});
      onProgress({ status: "cancelled", passphrase: "", file: undefined });
      return null;
    }
    if (isPaused()) {
      onProgress({ status: "paused", offset });
      return null;
    }

    const end = Math.min(offset + CHUNK_SIZE, fileObj.size);
    const slice = fileObj.slice(offset, end);
    let resp: Response;
    try {
      resp = await uploadFetch(`/api/v1/uploads/${encodedSessionId}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/offset+octet-stream",
          "Upload-Offset": String(offset),
        },
        body: slice,
        signal,
      });
    } catch (err) {
      if (isCancelled() || signal?.aborted || (err instanceof DOMException && err.name === "AbortError")) {
        await apiFetch(`/api/v1/uploads/${encodedSessionId}`, { method: "DELETE" }).catch(() => {});
        onProgress({ status: "cancelled", passphrase: "", file: undefined });
        return null;
      }
      if (isPaused()) {
        onProgress({ status: "paused", offset });
        return null;
      }
      throw err;
    }

    if (resp.status === 409) {
      offsetRetries++;
      if (offsetRetries > MAX_OFFSET_RETRIES) {
        throw new Error("Upload got out of sync. Tap Retry to finish sending.");
      }
      const serverOff = parseInt(resp.headers.get("Upload-Offset") || "0", 10);
      offset = Number.isFinite(serverOff) && serverOff >= 0 ? serverOff : offset;
      onProgress({ offset });
      continue;
    }
    offsetRetries = 0;

    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(
        translateAPIError(
          resp.status,
          err.code,
          err.error || "Part of the upload was interrupted. Tap Retry to continue.",
          "upload"
        ).message
      );
    }
    offset = end;
    const now = performance.now();
    if (now - lastProgressEmit >= PROGRESS_THROTTLE_MS || offset >= fileObj.size) {
      lastProgressEmit = now;
      const elapsedSec = Math.max(0.05, (now - startedAt) / 1000);
      onProgress({ offset, speedBps: (offset - baseOffset) / elapsedSec });
    }
  }

  const headers: Record<string, string> = {};
  if (item.passphrase) headers["X-File-Passphrase"] = item.passphrase;
  const doneResp = await uploadFetch(`/api/v1/uploads/${encodedSessionId}/complete`, {
    method: "POST",
    headers,
    signal,
  });
  const file = await doneResp.json().catch(() => ({}));
  if (!doneResp.ok) {
    throw new Error(
      translateAPIError(
        doneResp.status,
        file.code,
        file.error || "Almost done, but saving the file failed. Please retry.",
        "upload"
      ).message
    );
  }
  onProgress({
    status: "completed",
    offset: fileObj.size,
    result: file as FileRecord,
    passphrase: "",
    file: undefined,
  });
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
    try {
      if (entry.isFile) {
        const file = await new Promise<File>((resolve, reject) =>
          (entry as FileSystemFileEntry).file(resolve, reject)
        );
        results.push({ file, relativeFolder: prefix });
      } else if (entry.isDirectory) {
        const reader = (entry as FileSystemDirectoryEntry).createReader();
        const subPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        const children: FileSystemEntry[] = [];
        // Iterative loop avoids O(N^2) array copying and deep recursion on large directories.
        while (true) {
          const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
            reader.readEntries(resolve, reject)
          );
          if (batch.length === 0) break;
          for (const entryItem of batch) {
            children.push(entryItem);
          }
        }
        for (const child of children) {
          await readEntry(child, subPrefix);
        }
      }
    } catch {
      // Skip unreadable entry rather than aborting the entire batch drop.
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
