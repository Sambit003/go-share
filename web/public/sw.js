// Go-Share air-gapped Service Worker (zero external dependencies)
const CACHE_NAME = "goshare-shell-v7";
const SHARE_CACHE = "goshare-share-staging-v1";
const MAX_SHARE_FILES = 25;
const MAX_SHARE_TOTAL_BYTES = 250 * 1024 * 1024; // 250 MiB safety cap

const SHELL_ASSETS = [
  "/",
  "/nodes",
  "/clipboard",
  "/drop",
  "/room",
  "/security",
  "/share-target",
  "/logo.svg",
  "/icon.svg",
  "/apple-touch-icon.png",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/icon-maskable-512.png",
  "/manifest.webmanifest",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS).catch(() => {}))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== CACHE_NAME && k !== SHARE_CACHE)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") {
    self.skipWaiting();
  }
});

async function handleShareTargetPost(request) {
  try {
    const formData = await request.formData();
    const title = String(formData.get("title") || "").slice(0, 512);
    const text = String(formData.get("text") || "").slice(0, 8192);
    const sharedUrl = String(formData.get("url") || "").slice(0, 2048);
    const rawFiles = formData.getAll("files");

    // Clear any previous staged share payload before storing the new one.
    await caches.delete(SHARE_CACHE);
    const cache = await caches.open(SHARE_CACHE);

    const stagedFiles = [];
    let totalBytes = 0;
    let truncated = false;

    for (let i = 0; i < rawFiles.length; i++) {
      const entry = rawFiles[i];
      if (!(entry instanceof File) || entry.size === 0) continue;
      if (stagedFiles.length >= MAX_SHARE_FILES || totalBytes + entry.size > MAX_SHARE_TOTAL_BYTES) {
        truncated = true;
        break;
      }
      totalBytes += entry.size;
      const safeName = (entry.name || `shared-file-${i + 1}`).replace(/[\r\n/\\]/g, "_").slice(0, 255);
      const key = `/__goshare_share__/file/${i}`;
      await cache.put(
        key,
        new Response(entry, {
          headers: {
            "Content-Type": entry.type || "application/octet-stream",
            "X-Share-Filename": encodeURIComponent(safeName),
            "X-Share-Size": String(entry.size),
          },
        })
      );
      stagedFiles.push({
        key,
        name: safeName,
        type: entry.type || "application/octet-stream",
        size: entry.size,
      });
    }

    const meta = {
      title,
      text,
      url: sharedUrl,
      files: stagedFiles,
      truncated,
      created_at: Date.now(),
    };
    await cache.put(
      "/__goshare_share__/meta.json",
      new Response(JSON.stringify(meta), {
        headers: { "Content-Type": "application/json; charset=utf-8" },
      })
    );
  } catch {
    // Fall through to redirect cleanly even if formData parsing fails.
  }
  return Response.redirect("/share-target?pending=1", 303);
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);

  // Intercept same-origin PWA Share Target POSTs from Android/Chrome PWA Share Sheet
  // (iOS Safari does not implement the Web Share Target API).
  if (
    event.request.method === "POST" &&
    url.origin === self.location.origin &&
    url.pathname === "/share-target"
  ) {
    event.respondWith(handleShareTargetPost(event.request));
    return;
  }

  // Strictly network-only for APIs, WebDAV, quick-drop HTTP endpoints, CA setup profiles, and cross-origin requests.
  if (
    url.origin !== self.location.origin ||
    event.request.method !== "GET" ||
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/dav/") ||
    url.pathname === "/dav" ||
    url.pathname === "/quick" ||
    url.pathname.startsWith("/quick/") ||
    url.pathname === "/quick.txt" ||
    url.pathname === "/trust" ||
    url.pathname === "/ca.crt" ||
    url.pathname === "/ca.der" ||
    url.pathname === "/ca.mobileconfig"
  ) {
    return;
  }

  const accept = event.request.headers.get("accept") || "";
  const isNavigation =
    event.request.mode === "navigate" || accept.includes("text/html");

  if (isNavigation) {
    // Network-first for HTML/navigation so app upgrades never serve stale markup.
    // Only cache known shell route pathnames — never persist capability URLs (/s/*, /room/*) or query strings.
    event.respondWith(
      fetch(event.request)
        .then((resp) => {
          if (resp.ok && resp.type === "basic" && SHELL_ASSETS.includes(url.pathname)) {
            const clone = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(url.pathname, clone)).catch(() => {});
          }
          return resp;
        })
        .catch(async () => {
          const pathMatch = await caches.match(url.pathname);
          if (pathMatch) return pathMatch;
          const shell = await caches.match("/");
          return shell || Response.error();
        })
    );
    return;
  }

  // Network-first with cache fallback for shell assets & immutable Next.js bundles.
  event.respondWith(
    fetch(event.request)
      .then((resp) => {
        if (
          resp.ok &&
          resp.type === "basic" &&
          !url.search &&
          (url.pathname.startsWith("/_next/") ||
            url.pathname.startsWith("/icons/") ||
            SHELL_ASSETS.includes(url.pathname))
        ) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(url.pathname, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(url.pathname))
  );
});
