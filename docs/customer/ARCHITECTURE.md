# Technical architecture overview

```
provider webhook (HMAC) ─┐
bank signed event ───────┼─> ShadowChain app ──> PostgreSQL
statement CSV upload ────┘   (FastAPI)            (tenant-scoped rows, hash-chained events)
                                 │ outcome rules (versioned policy)
                                 ├─> operations, exceptions, audit log (screens and JSON API)
                                 ├─> signed Merkle checkpoint ──> witness (separate party)
                                 └─> signed proof bundle ──> offline verifier + your trust file
```

- One application process and one PostgreSQL database. No blockchain.
- Every event is kept; duplicates add nothing; a changed re-send is quarantined.
- Signatures are Ed25519. Source-signed events can be re-checked by a third party. HMAC and CSV
  events cannot: ShadowChain signs what it recorded.
- The witness sees hashes, not payment contents. See ../product/WITNESS.md.

More: ../product/EVIDENCE_SPECIFICATION.md, CONNECTORS.md, API.md, SECURITY.md.
