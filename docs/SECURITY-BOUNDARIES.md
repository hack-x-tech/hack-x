# HACK-X security assessment boundaries

HACK-X exposes defensive assessment modules without user registration or DNS ownership proof. Public access is not permission to test systems without authorization; each active assessment requires an explicit permission attestation.

## Available modules

- **X-RECON:** read-only TLS certificate and HTTP security-header hygiene.
- **X-WEB:** low-impact HEAD/OPTIONS checks for CORS, advertised HTTP methods, cookie attributes, security headers, and common public metadata files.
- **X-SQL:** one baseline GET plus at most five single-quote variants against existing HTTPS query parameters. It reports common database error signatures and response differences only.

## Network and request safeguards

- Outbound requests are resolved and pinned to public IP addresses through SsrfGuard.
- Private, loopback, link-local, reserved, and internal addresses are rejected.
- X-SQL requires HTTPS on port 443, verifies TLS certificates, does not follow redirects, caps response bodies, and tests no more than five parameters.
- X-WEB uses HEAD and OPTIONS only and does not follow redirects.
- Assessment endpoints are rate-limited.

## Explicitly out of scope

- Database/schema enumeration or extraction of rows or credentials.
- Boolean/time-based SQL exploitation, stacked queries, or state-changing payloads.
- Destructive exploitation, arbitrary command execution, credential attacks, stealth, persistence, or bypass features.
- Port sweeps or broad service enumeration.

## Interpreting X-SQL results

A database error signature is an indicator, not proof of exploitability. A response-size or status change alone is informational and may be caused by normal application behavior. Verify findings manually in an authorized staging environment. Prefer parameterized queries, safe ORM bindings, least-privilege database accounts, and generic client-facing error handling.

## Operational notes

The application does not require user registration or DNS ownership proof for these public checks. Keep permission attestation, per-IP throttles, audit logs, egress restrictions, and response-size/time limits enabled.
