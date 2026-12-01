# Browser header baseline

The console owns these default response headers in `next.config.js`:

| Header | Purpose |
| --- | --- |
| `X-Content-Type-Options: nosniff` | Use the served MIME type. |
| `Referrer-Policy: strict-origin-when-cross-origin` | Omit path/query details from cross-origin referrers. |
| `X-Frame-Options: SAMEORIGIN` | Permit same-origin framing only. |
| `Content-Security-Policy: frame-ancestors 'self'; object-src 'none'; base-uri 'self'` | Limit framing, plugin objects and base-URL changes. |

The existing immutable header for hashed webfonts remains in place. This is a
limited baseline, not a strict script CSP or comprehensive XSS prevention. It
does not add global COOP/COEP, restrict Monaco workers or realtime connections,
or require dynamic rendering and per-request nonces. HTTPS/HSTS remains the
responsibility of the deployment's TLS termination point; do not preload or
extend HSTS to all subdomains without verifying their HTTPS support.

Cross-origin embedding is intentionally blocked. A deployment that requires
specific trusted embedders must configure an explicit `frame-ancestors`
allowlist and remove the conflicting `X-Frame-Options` header. Test the final
edge response, including any proxy-added CSP, before deployment. Next.js builds
these header rules into its routing manifest, so a configuration change needs
a rebuild.

A stricter script/Trusted Types policy is follow-up work: inventory bootstrap
and framework inline scripts, authentication/SSO flows, worker imports and
third-party assets; collect report-only violations at an operator-controlled
endpoint with sensitive URL/query/script data scrubbed; then introduce tested
hashes or per-request nonces and only promote to enforcement after validation.
No report-only header or reporting endpoint is silently enabled by this patch.

## Regression checks

From `apps/web`, install the pinned workspace dependencies and Chromium using
`pnpm exec playwright install chromium`, then run `pnpm test:headers`.
The test starts the actual Next.js development server, inspects HTTP response
headers and uses Chromium to verify cross-origin framing is blocked while
same-origin framing and login inputs remain usable. It requires no API account
or database. The embedder is a loopback test fixture.

To run the same checks against a production server, first run `pnpm build`,
then `AISOC_HEADER_TEST_PRODUCTION=1 pnpm test:headers`. Production CDN/TLS/SSO
integration testing remains a separate deployment acceptance step.
