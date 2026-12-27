# Engineering status (27 December 2026, second slice)

Not production ready. Synthetic data only.

| Area | State |
|---|---|
| Exception centre | implemented and tested |
| Merkle checkpoints, witness, offline truncation check | implemented and tested; no independent party runs a witness |
| HTTP witness client | implemented, **not tested** against a running witness |
| HMAC webhooks, CSV import, adapter interface, synthetic provider | implemented and tested; no real integration |
| Screens | implemented; rendering and main actions tested, not reviewed in a browser |
| MFA, recovery, closed registration, key rotation | implemented and tested; gaps in product/SECURITY.md |
| Retention, blockchain adapter, E3, scheduler, notifications | not implemented |
| Upgrade from the first slice, PostgreSQL backup/restore | checked by hand |

See product/KNOWN_LIMITATIONS.md. Next milestone: one design partner's sandbox data through a real adapter.
Customer interviews (decision D-0006) have not been recorded.
