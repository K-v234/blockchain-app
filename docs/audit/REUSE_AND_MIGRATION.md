# Reuse and migration

- Reused: receipt validation, Ed25519 verification, canonical JSON, outcome resolver.
- Legacy prototype left in place because `render.yaml` deploys it from the root.
  Move it under `legacy/` when that deployment is retired.
- `assurance/api.py` (single tenant) is superseded by `shadowchain/`; remove it in a later change.
