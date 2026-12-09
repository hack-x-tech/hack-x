# HACK-X security boundaries

This starter is intentionally limited to a small, defensive domain overview.

## Included
- User-attested domain ownership/authorisation
- DNS resolution for public addresses
- TLS certificate metadata retrieval
- Rejection of domains resolving to non-global/private IP addresses
- Connection timeout for TLS metadata lookup

## Not included
- Exploitation or SQL injection execution
- Password attacks or credential harvesting
- Port scanning or service enumeration
- Stealth, evasion, persistence, or bypass features
- Phone interception, covert tracking, or device surveillance
- Automatic modification of a visitor's device IP

## Before production
The current consent checkbox is a prototype safeguard, not proof of ownership. Production use needs stronger domain-control verification, user authentication, per-account quotas, abuse monitoring, network egress controls, audit logs, and security review. Add only tools whose use is explicitly authorised and whose licences permit the intended integration.
