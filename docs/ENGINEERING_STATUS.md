# Engineering status (27 December 2026)

First vertical slice of the master directive. It is **not** the complete MVP.

## Implemented and tested
- Organisations, argon2 passwords, expiring sessions, five roles, API keys and revocation, audit log
- Tenant-scoped queries; Alembic migration for PostgreSQL and SQLite
- Operations with idempotency; Ed25519 connector keys with revocation
- Signed event ingestion, per-operation hash chain, quarantine of changed events
- Deterministic outcomes: confirmed, pending, failed, reversed, unknown, conflicting; levels E1 and E2
- Proof bundle export and offline verifier CLI
- Synthetic demonstration

## Partial
- Screens: sign-in, organisation creation, operation list with status filter and search, detail timeline
- Exceptions are derived outcome reasons: no IDs, severity, workflow or history
- Rate limiting covers sign-in and registration only, per process
- Request IDs and structured logs; no monitoring hooks
- The directive's state list is reduced to six outcomes, limited by the five signed event types

## Not implemented
- Invitations, user removal, password reset, MFA
- Generic HMAC webhook, provider adapter, CSV import, blockchain adapter
- Beneficiary matching, refunds, disputes, authorisation and acceptance states
- Evidence levels E0 and E3, key rotation with validity periods
- Merkle checkpoints, independent witnesses, evidence graph queries
- Screens for exceptions, evidence viewer, connector management, proof upload, administration
- `POST /v1/proofs/verify`, event listing endpoints, search and date filters in the API
- Property-based tests, database-failure injection
- Backup, restore, retention, privacy and production deployment guides

## Known limits
- Anyone who can reach the server can create an organisation.
- An operator with database and signing-key access can remove the latest events and re-export. No external witness exists.
- A bundle shows what the assembler included, not that nothing was omitted.
- "confirmed" means a source registered as a bank reported settlement. It does not prove recipient credit.
- Role and operator independence are declared by the tenant's administrator, not verified.
- Outcomes are recomputed on every read; the screens cover the newest 200 operations.
- Docker Compose runs without TLS on localhost and is for local use only.

## Next milestone
Exception records with operator workflow, then one connector matching a real design partner's events.
Customer interviews (decision D-0006) have not been recorded.
