# Outcome Assurance (first slice, observe-only, synthetic data)

Resolves signed receipts for one payment into `confirmed`, `pending`, `failed`,
`reversed`, `unknown` or `conflicting`, exports a proof bundle and verifies it offline.

Limits:
- `confirmed` means a trusted bank source reported settlement, not that funds are proven to have moved.
- The assembler signature shows who chose the receipts. It cannot show that none were left out.
- Evidence levels E0 and E3 are not implemented.
- Ingestion API (`api.py`) is single tenant on SQLite; no provider connector or console yet.
- Customer validation (D-0006) has not been done; working code is not evidence of demand.
