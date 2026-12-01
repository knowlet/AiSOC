# Web modernization review evidence

This record supports nine independent, focused changes. Each implementation commit has the same upstream parent, a human DCO sign-off and a remote Git tree verified against the locally tested source. It is a record of local validation, not a claim that upstream CI passed.

Base: `beenuar/AiSOC@47d2badc57730cee2915b09157f835dd102382ef`. Head repository: `knowlet/AiSOC`. Date: 2026-12-01.

## Verification matrix

All nine full Web unit runs passed. All nine production builds and generated-route TypeScript checks passed; every branch has zero ESLint errors and the same 97 existing warnings. Python-wide checks apply to F02: Ruff check/format passed with 3,215 files already formatted; the mypy baseline gate passed with 993 existing findings.

| Finding | Implementation commit | Web unit tests | Additional regression evidence |
|---|---|---:|---|
| F01 | `dfa6eaf42277d40851dbbae807d74027b348c9bc` | 1411 | 8/8 shipped-worker Chromium checks; restored original worker/offline page gives 7 failures and 1 control pass. |
| F02 | `f8324dfce25a96a9c9b26874eef08d643ee5b63c` | 1415 | 4 API checks; 73 with existing permission tests; 4 component checks; 1 production-browser journey. API negative: 1 failure/3 controls; component negative: 4 failures. |
| F03 | `e6978180b379334c81be06566648cde893b328b0` | 1414 | 3 component checks and 2 production-browser journeys. Restoring the original card reproduces all 3 component failures. |
| F04 | `93113d14496d5103de8fb13dd2577e8486ba6c90` | 1429 | 32 targeted component checks and 4 development-browser journeys. Unit negative: 16 failures/16 controls; browser negative: 4 failures. |
| F05 | `7e23f38f5ca4f42aaf807d7e241d3b0f36055676` | 1420 | 33 targeted component checks and 3 development-browser journeys. Unit negative: 6 failures/3 controls; browser negative: 3 failures. |
| F06 | `20ac6e342f5552bcfa3fa9be54e7eae807be8811` | 1411 | 12 development and 12 production-browser checks. Four focused reversions each reproduce 2 intended failures; original baseline was 7 failures/1 control. |
| F07 | `1bf40f0dbfbd14642dfd02d2384ddecb2ba5a5d6` | 1451 | 40 opaque palette pairs; 2 browser cases per development/production server, covering 6 samples. Palette negative: 12 failures/28 controls; browser negative: 2 failures. |
| F08 | `4d6462e4053afb61a61a5d0a02b05dacdb36d8ee` | 1411 | 3 real Next/TypeScript CLI checks. Original package/config produces 2 intended failures and 1 valid-contract control pass. |
| F09 | `18c9f2d9525b6980aa4e5fa0ea5d900a8d1e3405` | 1411 | 4 real Next HTTP/Chromium checks in development and 4 in production. Original headers config gives 3 intended failures/1 same-origin control pass. |

## Interpretation and limitations

All negative controls restore the actual changed source/configuration and check the resulting failure reason. Fixed source is restored afterward. The final controls exclude earlier launch, timeout and fixture-interception failures. Browser API fixtures are synthetic; their results do not establish real tenant authorization or database persistence.

No full CORE stack, Docker image, real database integration, screen-reader speech or native OS IME acceptance is claimed. Browser evidence uses Chromium 143 with normal security defaults. F02/F03/F06/F07 journeys run against production Next servers; F04/F05 journeys run against development Next servers, with production builds validated separately. F01 runs the shipped worker over a small HTTP fixture. F09 runs against both server modes.

### F01

Shipped service worker over a loopback HTTP fixture and real CacheStorage; synthetic identity headers. Not a real authentication/database/full console/push/HTTPS upgrade validation. Actual WebSocket handshakes do not enter this fetch listener.

### F02

Production ASGI router and permission dependency with fixture authentication, without lifespan/external services; browser responses synthetic. Full API suite is not green: 5,752 passed, 330 skipped, 1 xfailed, 24 failed. The exact 24 failures also fail on untouched base because of missing optional socksio for the environment proxy and unavailable external DNS. This PR does not implement rule persistence or activation.

### F03

Real Next navigation with synthetic HTTP responses. Report absence stays honest; a restored report's PDF HTTP 503 stays visible and retryable with no download event. No real production-generated PDF was validated.

### F04

Synthetic composition/keyCode 229 browser events; no native OS IME, Safari engine or screen reader. The shared SearchInput is not currently imported by the console. Production build is separate from the development-server browser evidence.

### F05

Exactly CreateCaseModal, EditConnectorModal and CommandPalette. Browser focus/modality is real; jsdom only shims open/close state. Chromium 143 backdrop wheel still moves scrollY from 0 to 500; scroll containment is progressive. The full suite of 1,420 tests, lint and build passed before removal of 3 runtime-ignored test-query options; the following 33 targeted tests, changed-file lint and generated-route tsc passed, with no production-source change.

### F06

Real Next with synthetic API data and blocked service workers. Tests cover responsive reachability and specific selection paths, not real tenant authorization, screen-reader speech or a complete listbox model. Existing TimeWindowSelector arrow highlighting does not move DOM focus or aria-activedescendant. Demo-banner offset is wired but not deployment-tested.

### F07

Forty opaque neutral pairs plus six computed-color chrome samples, including alpha composition. Not whole-page WCAG conformance. Legacy literal colors, custom branding, opacity/gradients, severity colors and forced-colors remain outside the contract; legacy Settings styling remains visible in the light screenshot.

### F08

Real installed CLIs and production configuration with temporary route fixtures. Current console has no identified route-type failure. Full console production build passed with type validation; a Docker image was not built.

### F09

Actual Next responses and actual Chromium framing enforcement; only the foreign-origin embedder is a fixture. No strict script CSP, Trusted Types, COOP/COEP or HSTS. Cross-origin embedding is intentionally blocked. SSO, CDN/TLS/proxy, Firefox/Safari and full CORE remain deployment acceptance work.

## Contrast measurements

These are computed-color contrast ratios, including alpha composition for the actual header samples. They are not screenshot pixel measurements.

| Measurement | Before | After |
|---|---:|---:|
| Dark subtle, minimum over 5 neutral surfaces |3.358927|4.750790|
| Light subtle, minimum over 5 neutral surfaces |2.280698|4.674075|
| Light muted, minimum over 5 neutral surfaces |4.232959|5.271933|
| Actual dark header subtitle |3.800847|5.375833|
| Actual light header subtitle |2.552779|5.231679|

## Reviewed screenshots

Captures were visually reviewed. They contain synthetic/default application UI and public project labels only, with no real credentials, tokens or personal data. Before/after captions distinguish development captures from final production captures. The F04 negative-control images are intentionally not used as after screenshots.

### F02-catalog-review.png

F02 after: explicitly synthetic catalog rule, unavailable installation and focused rule disclosure.

![F02 after: explicitly synthetic catalog rule, unavailable installation and focused rule disclosure.](screenshots/F02-catalog-review.png)

### F03-case-report-link.png

F03 after: explicitly synthetic case with keyboard-focused View Report link. Auxiliary503 responses are intentional fixtures.

![F03 after: explicitly synthetic case with keyboard-focused View Report link. Auxiliary503 responses are intentional fixtures.](screenshots/F03-case-report-link.png)

### F05-case-promotion-dialog.png

F05 after: native case-promotion dialog with initial focus; synthetic fixture data.

![F05 after: native case-promotion dialog with initial focus; synthetic fixture data.](screenshots/F05-case-promotion-dialog.png)

### F05-command-palette-dialog.png

F05 after: native command palette with focused search input.

![F05 after: native command palette with focused search input.](screenshots/F05-command-palette-dialog.png)

### F05-connector-editor-dialog.png

F05 after: native connector editor; synthetic fixture data.

![F05 after: native connector editor; synthetic fixture data.](screenshots/F05-connector-editor-dialog.png)

### F06-before-320.png

F06 before, development server: header starts 240px into a 320px viewport.

![F06 before, development server: header starts 240px into a 320px viewport.](screenshots/F06-before-320.png)

### F06-context-controls-768.png

F06 after, production server: time-window and tenant controls remain available at 768px.

![F06 after, production server: time-window and tenant controls remain available at 768px.](screenshots/F06-context-controls-768.png)

### F06-header-320.png

F06 after, production server: header fits the 320px viewport.

![F06 after, production server: header fits the 320px viewport.](screenshots/F06-header-320.png)

### F06-navigation-open.png

F06 after, production server: native mobile navigation with reachable controls.

![F06 after, production server: native mobile navigation with reachable controls.](screenshots/F06-navigation-open.png)

### F07-before-light.png

F07 before, development server: default light theme with faint neutral helper text.

![F07 before, development server: default light theme with faint neutral helper text.](screenshots/F07-before-light.png)

### F07-dark-chrome.png

F07 after, production server: stronger dark neutral chrome.

![F07 after, production server: stronger dark neutral chrome.](screenshots/F07-dark-chrome.png)

### F07-light-chrome.png

F07 after, production server: stronger light neutral chrome. Existing legacy Settings colors are outside this fix.

![F07 after, production server: stronger light neutral chrome. Existing legacy Settings colors are outside this fix.](screenshots/F07-light-chrome.png)

