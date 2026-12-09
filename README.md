# HACK-X — Authorized Domain Assessment Platform (PHP / Laravel)

A PHP rebuild of the HACK-X starter: a React frontend + Laravel API that
only ever assesses a domain once the caller has proven they control it.

## What it actually does

1. **Ownership verification.** You submit a domain. The API hands back a
   DNS TXT record to publish (`_hackx-verification.<domain>`). Nothing
   else in the app will touch that domain until a lookup confirms the
   record is live — this is the same domain-control check CAs and cloud
   providers use.
2. **TLS & security-header hygiene check.** Once verified, you can run a
   passive, read-only check: certificate validity/expiry/hostname match,
   whether plain HTTP redirects to HTTPS, and whether standard security
   headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
   Referrer-Policy) are present and reasonably configured. This reads
   exactly what a browser reads on a normal page load — it does not log
   in, exploit, scan ports, or write anything to the target.

Every outbound connection the backend makes — DNS verification aside —
goes through `SsrfGuard`, which resolves the host first and refuses to
connect if every resolved address is private, loopback, link-local, or
a cloud metadata address (`169.254.169.254` included), and re-checks on
every redirect hop so a public-looking target can't bounce the request
to an internal address afterward.

## Project layout

```
hackx-php/
├── backend/   Laravel API (PHP 8.2+)
│   ├── app/Services/SsrfGuard.php               outbound-target safety gate
│   ├── app/Services/DomainVerificationService.php  DNS TXT ownership check
│   ├── app/Services/TlsHygieneService.php       the assessment module itself
│   ├── app/Http/Controllers/VerificationController.php
│   ├── app/Http/Controllers/AssessmentController.php
│   ├── database/migrations/                    verified_domains, assessments
│   └── routes/api.php
└── frontend/  React + Vite (unchanged UI, now wired to the Laravel API)
```

## Important: this sandbox could not install Laravel itself

This code was written and tested in a workspace whose network is locked
to package-manager registries (npm, pip, GitHub) — Packagist, which
Composer needs to fetch the Laravel framework, is not on that allowlist,
and neither is any arbitrary website (so a real TLS handshake against a
live domain couldn't be run here either). So the build happened in two
different, honest ways:

- **The actual logic — SsrfGuard, DomainVerificationService,
  TlsHygieneService's cert/header scoring — was unit-tested directly**,
  with 34 passing checks against fixture data (private-IP ranges, a fake
  DNS resolver, fabricated certificate/header data), including the SSRF
  guard rejecting every private/loopback/metadata address and picking
  the public one out of a mixed result.
- **The full request flow was contract-tested** with a throwaway PHP
  built-in-server script that reuses these same real service classes
  (not reimplementations) to confirm the JSON each endpoint returns is
  exactly what the frontend expects — verify → check → gated assessment,
  including a 422 when an unverified domain is assessed directly.
- **The frontend was actually built** (`npm run build`) against the
  real API contract above, so the JSX is confirmed valid, not just
  written and hoped for.
- **Every backend PHP file passed `php -l`** (syntax lint).

What was **not** tested here: running the real Laravel app itself
(needs `composer install`, which needs Packagist) and a real TLS
handshake / HTTP fetch against a live domain (needs open internet). Run
`composer install` once on your own machine or host — where Packagist
and normal outbound networking are both reachable — and it will install
cleanly; nothing above depends on anything specific to this sandbox.

## Deploying via GitHub + Render (recommended)

1. Push this whole folder to a GitHub repo.
2. On Render, choose **New > Blueprint** and point it at that repo.
   Render reads `render.yaml` at the repo root and provisions two
   services — `hackx-backend` (the Laravel API) and `hackx-frontend`
   (the built React app) — each from its own Dockerfile, each rebuilt
   automatically on every push.
3. After the first deploy, open each service's page and check its real
   URL matches what's hardcoded in `render.yaml` (`https://hackx-backend.onrender.com`,
   `https://hackx-frontend.onrender.com`). Render usually gives you
   exactly `<name>.onrender.com`, but appends a suffix if that name is
   taken. If it differs, update `FRONTEND_ORIGINS` and `VITE_API_BASE`
   in `render.yaml` and push again.
4. Railway works the same way with its own Dockerfile-based service
   import, if you'd rather use that instead of Render.

To try the same setup on your own machine first: `docker compose up --build`,
then open `http://localhost:5173`.

What was validated here, given this sandbox has no running Docker
daemon to actually build images: `docker compose config` resolves the
whole compose file (contexts, build args, volumes, ports) without
error, `render.yaml` parses correctly with both services present, and
the entrypoint script's `$PORT` substitution was run directly and
confirmed to rewrite `Listen 80` → `Listen 10000` and `*:80>` → `*:10000>`
without touching anything else (e.g. the unrelated `Listen 443` block).
The Dockerfiles themselves follow standard, well-documented image
patterns (official `php:8.3-apache`, `composer`, `node`, `nginx` images;
Render's documented env-var-to-build-arg forwarding for Docker services)
rather than anything sandbox-specific, so they should build cleanly on
Render/Railway/your own machine, all of which have normal internet access.

## Running it

### Backend

```bash
cd backend
composer install
cp .env.example .env
php artisan key:generate
touch database/database.sqlite
php artisan migrate
php artisan serve
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Set `VITE_API_BASE` if the API isn't at `http://127.0.0.1:8000`.

## Scope, on purpose

This platform does not, and will not, exploit a target, attempt a login,
scan ports, intercept traffic, or do anything capable of taking a system
down. Those are the kinds of capability that cause real harm when aimed
at a system someone doesn't control, authorization claims aside. What's
here is the same category of thing commercial attack-surface-management
tools ship (Shodan/Censys-style lookups, Qualys SSL Labs-style checks):
read-only, passive, and gated behind proof of domain control.

## Where to go next

- A second module in the same shape: exposed-service discovery from
  public data sources (Shodan/Censys APIs), still no active scanning.
- Wrap an established open-source scanner (testssl.sh, sslyze) as a
  module once you want deeper TLS analysis than hand-rolled checks give you.
- Persistent accounts and role-based access, per the original starter's
  milestone list in `docs/SECURITY-BOUNDARIES.md`.
