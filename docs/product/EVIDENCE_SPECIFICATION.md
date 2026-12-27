# Evidence specification (bundle version 2)

**Receipt**: `{key_id, payload, signature}`; Ed25519 over a domain prefix plus canonical JSON
(sorted keys, no whitespace, UTF-8).
**Record**: SHA-256 over a domain prefix and `{reference, seq, received_at, receipt, prev_hash}`.
**Log leaf**: `{tag, record_hash}`, tag = SHA-256([org_id, reference]). Merkle tree as RFC 6962.
A quarantined conflicting event is also a leaf: its tag is derived from (org, reference) as a conflict
tag and its record hash is the SHA-256 of the receipt. With the witness log, hiding one is detected.
**Checkpoint**: signed `{org_id, size, root, created_at, public_key}`.
**Witness attestation**: signed `{org_id, size, root, witnessed_at, witness_key}`.

## Outcomes
conflicting > reversed > failed > confirmed (a bank-role source reports settlement) > pending > unknown.
Amount or currency differing from the operation, a changed event, or a compromised key force conflicting.

## Levels
E0 uploaded only. E1 authenticated. E2 two declared operators support the same claim. E3 not implemented.

## Trust file
`{assembler_keys: [], witness_keys: [], sources: [{provider_id, key_id, public_key, role, operator,
authentication, compromised}]}`. Obtain it apart from the bundle. Add `witness_keys` yourself,
from your witness. Leave revoked signing keys out.

## What verification shows
| Inputs | Shows | Does not show |
|---|---|---|
| bundle + trust | Not altered since export by a trusted signer; outcome follows from the records | That nothing was left out |
| + witness log | Every event the witness saw for this operation is present | Events never published to the witness |
