# Data handling and security: our current answers

| Question | Answer |
|---|---|
| What data is needed? | Payment reference, amount, currency, status, time. No names or account numbers. |
| Real data accepted? | No. |
| Hosting and location | Not yet set up. To be agreed before the pilot. |
| Encryption in transit | Requires a TLS proxy; no tested deployment yet. |
| Encryption at rest | Not by the application; depends on the host disk. |
| Access control | Roles, tenant scoping, Argon2 passwords, optional TOTP MFA, hashed tokens. |
| Who at ShadowChain can read or change data? | The operator has full database access. |
| Tamper evidence | Signatures and hash chain; independent only if you run the witness and pin keys. |
| Audit log | Yes; ordinary database table. |
| Backup and recovery | pg_dump/pg_restore rehearsed with synthetic data; no schedule or targets defined. |
| Retention and deletion | No built-in mechanism; pilot data is removed by destroying the database and backups. |
| Sub-processors | None chosen. |
| Incident response | No formal process; contact by email. |
| Security testing | Self-review and automated tests. No external audit or penetration test. |
| Certifications / DPDP assessment | None. |
| Known weaknesses | ../product/SECURITY.md |

## Questions for you
Which of these block a sandbox pilot? Who reviews vendors? May sandbox data leave your network?
