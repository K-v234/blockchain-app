# Security findings

Fixed in PR 7 (legacy app): overspending, negative amounts, mempool double spend, client-chosen txid,
unauthenticated private-key download, broken browser signing, script injection, supply cap, debug mode.

Open (legacy): `node_sync.py` accepts longer chains without validating work or transactions;
loaded chain files are not validated; `render.yaml` disk is not used by the app.

For the new service see "Known limits" in `../ENGINEERING_STATUS.md`.
`pip-audit` on requirements.txt reported no known vulnerabilities on 27 December 2026.
Dependencies are not pinned.
