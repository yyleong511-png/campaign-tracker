// App shell only. The encrypted data file is never cached, so the team always sees the latest update.
const CACHE = "ct-shell-v30";
const SHELL = ["./", "index.html", "i18n.js", "manifest.webmanifest", "icons/bt-192.png", "icons/bt-512.png", "icons/bt-180.png", "icons/bt-32.png", "icons/bt-logo.jpg", "icons/bt-banner.jpg", "icons/bt-pattern.jpg"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.endsWith("data.enc.json")) return; // always straight from the network
  // Network first so shell updates arrive; cache only as the offline fallback.
  e.respondWith(
    fetch(e.request).then(r => {
      if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); }
      return r;
    }).catch(() => caches.match(e.request, {ignoreSearch: true}))
  );
});
