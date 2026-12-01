# Service worker cache isolation

From `apps/web`, install the repository's pinned dependencies, run
`pnpm exec playwright install chromium`, then `pnpm test:pwa`.

The suite serves the shipped `public/sw.js` and public files over a loopback
HTTP server and drives a real Chromium service worker and CacheStorage. API
responses are explicitly synthetic transport fixtures. This proves the cache
boundary, not API authentication, a real database, the complete console boot
path, native push delivery or the CORE pipeline.

The worker caches only public static files. API/realtime GETs return their
network status, or a no-store 503 while offline. Auth, RSC and arbitrary GETs
bypass service-worker caching. Navigation can fall back only to the public
offline page. Upgrading removes older `aisoc-` caches, including legacy runtime
and asset caches that could contain account data, while leaving unrelated
origin caches alone. Clearing those previous caches is intentional.

The regression suite checks account and tenant changes, a signed-out request,
old-cache cleanup, online HTTP errors, nonstatic requests, static offline
availability and credentialed/no-store cache bypass. The fixtures use fake
identities and must never be used as a production authentication mechanism.

For deployment acceptance, run a production console behind HTTPS, wait until
the new worker controls the page, then repeat account A -> sign out -> account B,
tenant switching, offline navigation, and an upgrade from the previous worker.
Validate push delivery separately on supported devices. Roll back the worker
with a new cache version; restoring generic API caching restores the exposure.
