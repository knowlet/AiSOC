# Route type gates

`pnpm type-check` generates the Next.js route validators before invoking
TypeScript, including on a checkout with no `.next` directory. `pnpm build`
also retains Next.js's own TypeScript validation. The Dockerfile invokes that
same build command; a separate preceding CI job is not required to enable it.

Run `pnpm test:type-gates` from `apps/web` after installing the pinned
workspace dependencies. The test executes the installed Next.js and TypeScript
CLIs using the production package script and configuration in temporary route
fixtures. It checks that an invalid synchronous route-params contract fails
both the clean type-check command and a production build, while the supported
asynchronous contract passes. No compiler or builder is mocked.

These fixture builds test gate behavior. They do not replace building the full
console or its Docker image. Do not reintroduce `ignoreBuildErrors` to bypass a
failure; fix the route contract and run the gates again.
