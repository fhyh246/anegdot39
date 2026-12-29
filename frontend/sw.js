const VERSION = "24";
const CACHE = "bbs-static-v" + VERSION;
const STATIC = [
  "/assets/style.css?v=" + VERSION,
  "/assets/score.js?v=" + VERSION,
  "/assets/remediation.js?v=" + VERSION,
  "/assets/diff.js?v=" + VERSION,
  "/assets/monitor.js?v=" + VERSION,
  "/assets/app.js?v=" + VERSION,
  "/assets/ai.js?v=" + VERSION,
  "/assets/pwa.js?v=" + VERSION,
  "/assets/manifest.webmanifest",
  "/assets/icons/icon-180.png",
  "/assets/icons/icon-192.png",
  "/assets/icons/icon-512.png",
  "/assets/icons/icon-maskable-512.png",
  "/offline.html"
];
const ALLOWED = new Set(STATIC);

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll(STATIC.map((url) => new Request(url, { cache: "reload", credentials: "omit" })));
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.startsWith("bbs-static-") && k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
    // API and authentication responses always go to the network and are never cached.
    event.respondWith(fetch(req, { cache: "no-store" }));
    return;
  }
  if (req.method !== "GET" || req.headers.has("Authorization")) return;

  if (req.mode === "navigate") {
    event.respondWith((async () => {
      try {
        return await fetch(req);
      } catch {
        const cache = await caches.open(CACHE);
        return (await cache.match("/offline.html")) || new Response("Нет подключения", {
          status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }
    })());
    return;
  }

  const key = url.pathname + url.search;
  if (!ALLOWED.has(key)) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const saved = await cache.match(key);
    if (saved) return saved;
    try {
      const response = await fetch(req);
      if (response.ok && response.type === "basic" && !response.headers.has("set-cookie")) {
        await cache.put(key, response.clone());
      }
      return response;
    } catch (err) {
      const cached = await cache.match(key);
      if (cached) return cached;
      throw err;
    }
  })());
});
