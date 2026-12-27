# Security and threat model

## Trust assumptions
- The ShadowChain operator controls the database and both server keys. Alone, it can omit or rewrite history.
- A witness helps only if someone else runs it, with its own key and storage. A witness run by the
  operator adds nothing against the operator. There is no decentralisation here.
- A bank connector proves what that key or secret holder reported, not that a recipient was credited.
- Roles and operator independence are declared by the tenant administrator.

## Implemented
Argon2 passwords; TOTP MFA; single-use admin-issued recovery codes; expiring sessions; hashed tokens;
CSRF tokens and SameSite cookies; tenant-scoped queries; role checks; registration closed by default;
per-process rate limits; size limits; HMAC with timestamp; key rotation and compromise marking;
audit log; autoescaped pages with a restrictive CSP.

## Incomplete
- MFA is optional and not enforced for administrators; no backup codes. Disabling is permanent.
- Recovery depends on an administrator; a sole owner who loses access needs database access.
- Rate limits are per process and per client address; no account lockout.
- API keys do not expire.
- No encryption at rest by the application (use disk or database encryption). TLS must be provided by a proxy.
- Secrets come from environment variables; no secrets manager or HSM.
- Changing SHADOWCHAIN_SECRET_KEY invalidates MFA enrolments, webhook secrets and HMAC/CSV connectors.
- No retention or deletion mechanism. No DPDP assessment; no compliance is claimed.
- Audit log is an ordinary table, not chained or witnessed.
- No external security review.

## If a key is compromised
Source key: rotate, then mark the old key compromised (its evidence becomes conflicting).
Signing key: set a new one, restart, `admin_cli revoke-signing-key`, checkpoint again, re-issue bundles,
and give the witness the new public key.
