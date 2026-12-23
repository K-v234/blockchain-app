# ShadowChain Settlement Evidence PoC

**Status:** Experimental research instrument — not a product, production service or blockchain.

This isolated proof-of-concept tests a narrow technical question: can independently signed provider assertions be collected into a tamper-evident evidence history and compared without trusting the evidence database to preserve its contents?

It deliberately does **not** execute or route payments, custody funds or keys, connect to real providers, query a public blockchain, establish settlement finality, or implement distributed consensus.

## What is implemented

1. **Normalized events.** A strict, versioned event shape records provider identity, provider event ID, payment reference, event type, integer minor-unit amount, currency, source sequence, timestamp and optional transaction reference.
2. **Provider signatures.** Synthetic providers sign canonical JSON with Ed25519. Signatures are domain-separated and include the key ID.
3. **Explicit trust.** A receipt is accepted only when its provider/key pair is registered out-of-band in `TrustRegistry`. A public key supplied inside a receipt is never trusted automatically.
4. **Tamper-evident history.** JSONL records are hash-linked. Verification checks record hashes, sequence continuity, previous hashes, provider signatures and duplicate event IDs.
5. **Cautious reconciliation.** The prototype reports amount/currency mismatches and conflicting terminal claims. Two providers making matching terminal claims are labelled `multi_provider_agreement`, not proof of actual settlement or chain finality.
6. **Synthetic failure cases.** The demo can exercise agreement, amount mismatch and conflicting terminal claims.

## Requirements

- Python 3.10+
- The repository's existing `cryptography` dependency (`pip install cryptography` if it is not installed).

No new root-level dependency is required.

## Run from the repository root

~~~bash
python -m experiments.settlement_evidence.demo
python -m experiments.settlement_evidence.demo --scenario amount-mismatch
python -m experiments.settlement_evidence.demo --scenario conflict
python -m unittest discover -s experiments/settlement_evidence/tests -v
~~~

The demo creates ephemeral Ed25519 keys and a temporary evidence file. It does not write payment data or keys into the repository.

## Evidence record model

Each signed receipt contains:

- `key_id`
- `payload` — the normalized provider event
- `signature` — base64 Ed25519 signature over the domain-separated canonical envelope

Each append-only log record contains:

- contiguous `sequence`
- `previous_hash`
- the signed `receipt`
- local `recorded_at` timestamp
- `record_hash` over the complete record body, with a separate hash domain

The verifier starts from an all-zero hash and recomputes every record. Editing, deleting, reordering or inserting records is detectable when the verifier has the expected log history and trusted provider keys. This simple JSONL implementation is single-writer; it is not a distributed or independently witnessed ledger. A party able to rewrite the entire file and replace the verifier's trusted checkpoint can construct a different history.

## Status meanings

| Status | Meaning |
|---|---|
| `no_evidence` | No signed events for the payment reference |
| `correlated_but_unconfirmed` | Events correlate, but there is not matching terminal evidence from at least two providers |
| `multi_provider_agreement` | At least two providers made the same terminal assertion with matching amount and currency |
| `amount_mismatch` | Providers supplied different integer minor-unit amounts |
| `currency_mismatch` | Providers supplied different currency codes |
| `conflicting_terminal_claims` | Providers supplied different terminal outcomes (settled, failed or reversed) |

Statuses are evidence classifications, not legal, banking or blockchain settlement determinations. The prototype currently treats event types using one simplified common vocabulary. Real provider adapters would need explicit per-provider lifecycle semantics, source provenance, event correction/reversal handling and independently verified chain finality.

## Security and scope limitations

- Provider private keys in the demo are ephemeral synthetic keys. There is no production key provisioning, hardware-backed key storage, rotation or revocation workflow.
- The trust registry is in-memory and must be populated from a trusted source. It is not a certificate authority or identity system.
- A valid signature proves that the corresponding registered key signed the payload; it does not prove that the statement is factually true.
- Hash chaining detects modification relative to a trusted checkpoint; it does not prevent a privileged operator from rewriting the whole file and checkpoint.
- The file writer is single-process/single-writer and is not safe for concurrent appends.
- There is no real provider API integration, payment execution, custody, public-chain proof verification, consensus, token or mainnet.
- The synthetic scenarios are functional tests, not customer validation or production security evidence.

## Research questions this PoC can inform

- Does independently signed source evidence add value beyond storing API responses in a conventional database?
- Which independent trust anchor would an auditor, counterparty or operator actually accept?
- Is a hash-linked local log sufficient, or is external timestamping/witnessing required?
- Which real source pairs and lifecycle disagreements occur in a customer workflow?
- Would any demonstrated requirement require an existing blockchain, permissioned network or a new consensus domain at all?

**Current architecture stance:** this PoC uses ordinary software and cryptographic signatures. It is intentionally not a blockchain. A blockchain should be considered only if evidence demonstrates a need for shared state among mutually distrustful parties that cannot be met by simpler designs.
