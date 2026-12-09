const CACHE_VERSION = "__BLASTGRAPH_CACHE_VERSION__";
const CACHE_NAME = `blastgraph-cloud-v${CACHE_VERSION}`;

const PRECACHE_ASSETS = /* __BLASTGRAPH_PRECACHE_START__ */ [
  "./",
  "./index.html",
  "./manifest.webmanifest",
] /* __BLASTGRAPH_PRECACHE_END__ */;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key.startsWith("blastgraph-cloud-") && key !== CACHE_NAME)
          .map((oldKey) => caches.delete(oldKey))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") {
    self.skipWaiting();
  }
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  if (req.mode === "navigate") {
    const scopeIndex = new URL("./index.html", self.registration.scope).href;
    event.respondWith(
      caches.match(req, { ignoreSearch: true }).then((cached) => {
        if (cached) return cached;
        return fetch(req)
          .then((resp) => {
            if (resp && resp.ok && resp.type === "basic") {
              const copy = resp.clone();
              caches.open(CACHE_NAME).then((c) => c.put(scopeIndex, copy));
            }
            return resp;
          })
          .catch(() => caches.match(scopeIndex));
      })
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) {
        return cached;
      }
      return fetch(req).then((networkResp) => {
        if (networkResp && networkResp.ok && networkResp.type === "basic") {
          const copy = networkResp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
        }
        return networkResp;
      });
    })
  );
});
