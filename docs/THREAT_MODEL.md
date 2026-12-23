# ShadowChain Threat Model

**Status:** Initial checklist — incomplete  
**Version:** 0.1

This document is a starting point for protocol research, not a completed security assessment.

## Assets to protect

- Integrity and consistency of ledger state.
- Transaction authorisation and ownership of spendable assets.
- Consensus safety and finality.
- Network availability and censorship resistance.
- Validator keys and node signing operations.
- Protocol upgrade integrity.
- User privacy and metadata, where applicable.
- Correctness and availability of state and inclusion proofs.

## Adversaries

- Malicious transaction submitters.
- Byzantine validators within and beyond the protocol fault threshold.
- Sybil node operators.
- Network attackers able to delay, drop, reorder or partition messages.
- Censors and colluding validators.
- Compromised validator or wallet keys.
- Malicious or vulnerable RPC providers.
- Supply-chain attackers compromising dependencies or builds.
- Operators making configuration, upgrade or backup errors.
- Attackers exploiting economic incentives or governance capture.

## Failure and attack classes to evaluate

### Transaction and state
- Double spending.
- Replay across networks, versions or domains.
- Invalid signatures and malformed encodings.
- Negative, zero-invalid, overflowing or non-canonical amounts.
- Duplicate inputs and conflicting mempool transactions.
- Unauthorised issuance or reward creation.
- State-root inconsistency and corrupted persistence.

### Consensus
- Conflicting votes and equivocation.
- Byzantine voting power at and beyond assumed thresholds.
- Leader failure and targeted denial of service.
- Network partitions and delayed messages.
- Validator-set transition attacks.
- Long-range or history-rewrite attacks where relevant to the chosen consensus.
- Censorship and transaction-order manipulation.

### Networking and operations
- Sybil and eclipse attacks.
- Peer discovery poisoning.
- Resource exhaustion and message amplification.
- State-sync poisoning.
- Crash recovery and disk corruption.
- Clock manipulation where time assumptions exist.
- Unsafe software upgrades and incompatible node versions.

### Cryptography and key custody
- Key theft and insecure backups.
- Signature malleability or ambiguous encoding.
- Weak randomness.
- Algorithm downgrade.
- Unsafe key rotation and migration.
- Quantum-vulnerable legacy signatures over the network lifetime.

### Governance and economics
- Validator concentration.
- Collusion and bribery.
- Stake or resource centralisation.
- Governance capture.
- Unintended issuance and incentive failure.
- Emergency upgrade abuse.

## Required protocol statements

The specification must define:
- Safety and liveness properties.
- Adversary capabilities and fault thresholds.
- Network synchrony assumptions.
- Key custody and recovery assumptions.
- Trust assumptions for proofs and clients.
- Upgrade authority and quorum rules.
- Privacy boundaries.
- Known limitations and out-of-scope threats.

## Validation approach

Use unit tests, property-based tests, fuzzing, deterministic simulation, fault injection, multi-node adversarial tests, independent review and formal modelling where appropriate.

No threat category should be marked mitigated until there is a specific control and reproducible evidence.
