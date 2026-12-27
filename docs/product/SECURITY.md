# Security and threat model

Focused self-review on 27 December 2026 (code reading, targeted tests, malformed-input run).
**It is not an independent security review or penetration test.**

## Trust assumptions
- The ShadowChain operator controls the database and both server keys. Alone, it can omit or rewrite history.
- A witness helps only if someone else runs it. See WITNESS.md.
- A bank connector proves what that key or secret holder reported, not that a recipient was credited.
- Roles and operator independence are declared by the tenant administrator.

## Fixed in this review
| Severity | Weakness | Fix |
|---|---|---|
| High | API keys could be owner/admin: no MFA, no expiry | refused |
| High | A disabled user's API keys kept working | revoked on disable |
| Medium | Enabling MFA left password-only sessions alive | ended |
| Medium | One TOTP code could be used twice by concurrent requests | conditional update |
| Medium | A quarantined conflicting event could be deleted unnoticed | logged and checked |
| Medium | A witness log from another organisation was not rejected | rejected |
| Low | Unstorable characters caused server errors | 422 |

## Open: functionality unsuitable for customer use
| Severity | Item | Consequence |
|---|---|---|
| High | **HMAC and CSV evidence is signed by ShadowChain** | Do not present it to anyone as proof from the source. The operator can fabricate it, and an HMAC bank-role connector can confirm an outcome |
| High | **Trust file downloaded from the server** | Not independent verification. The auditor must pin keys obtained from each party |
| High | **MFA optional** | No real data until administrators are required to enrol; in a pilot, require it by agreement and check the user list |
| High | **No tested TLS deployment** | Do not expose to a network until one is set up and tested |

No critical weakness was found by this review. That is not evidence that none exists.

## Open: other
- Login limits are per process and per client address (behind a proxy, one shared limit); no account lockout.
- API keys do not expire. Password reset does not revoke keys the user created.
- An administrator-issued reset turns off the target's MFA. A sole owner who loses access needs database access.
- With sign-up enabled, a globally unique email lets someone claim or detect an address. Keep it disabled.
- Login forms rely on SameSite for CSRF protection.
- Audit log is an ordinary table. No application encryption at rest, secrets manager or HSM.
- Changing SHADOWCHAIN_SECRET_KEY invalidates MFA enrolments, webhook secrets and HMAC/CSV connectors.
- No retention or deletion mechanism; no backup codes; disabling is permanent. No DPDP assessment.

## Implemented
Argon2 passwords; TOTP MFA; single-use admin-issued recovery codes; expiring sessions; hashed tokens;
CSRF tokens and SameSite cookies; tenant-scoped queries; role checks; registration closed by default;
rate and size limits; HMAC with timestamp; key rotation and compromise marking; audit log;
autoescaped pages with a restrictive CSP.

## If a key is compromised
Source key: rotate, then mark the old key compromised (its evidence becomes conflicting).
Signing key: set a new one, restart, `admin_cli revoke-signing-key`, checkpoint again, re-issue bundles,
and give the witness the new public key.
