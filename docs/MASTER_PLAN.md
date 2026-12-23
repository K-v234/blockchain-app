# ShadowChain Master Plan

**Status:** Proposed programme — research stage  
**Version:** 0.1  
**Scope:** Independent blockchain project

## Mission

Determine whether there is a real, defensible need for a new Layer-1 blockchain, then design and validate a protocol whose correctness, decentralisation assumptions and cryptographic evolution can be independently evaluated.

The project must not assume that a new chain is necessary. That is the first hypothesis to test.

## North-star research thesis

Explore a proof-first Layer-1 built around:

1. Verifiable correctness of transactions and state transitions.
2. Resilient decentralised consensus and independently operated nodes.
3. Cryptographic agility, including a carefully evaluated post-quantum migration path.

These are candidate differentiators. They must be converted into measurable requirements and validated against existing networks and Layer-2 systems.

## Stage gates

### Gate 0 — Problem discovery and landscape research

**Questions**
- Which users or organisations have a concrete unmet need?
- What trust, verification, governance, performance or cryptographic requirement is not adequately served by existing networks?
- Why is a new Layer-1 preferable to an application, rollup, sidechain or integration with an existing chain?
- What evidence demonstrates demand?

**Deliverables**
- Competitor and architecture matrix.
- Problem statement and target user hypotheses.
- Existing-solutions assessment.
- Differentiation thesis with falsifiable claims.
- Go/no-go recommendation for a new Layer-1.

**Exit condition:** A specific problem and credible reason an independent Layer-1 is warranted.

### Gate 1 — Protocol specification

Define:
- Threat model and trust assumptions.
- Transaction and state model.
- Deterministic state-transition rules.
- Consensus safety and liveness requirements.
- Validator admission, voting power and exit.
- Networking and synchronisation.
- Cryptographic primitives and algorithm migration.
- Fees, issuance and incentive assumptions.
- Governance, upgrades and recovery.
- Performance and resource targets.

**Deliverable:** Protocol Specification v1.0, including explicit non-goals and unresolved decisions.

### Gate 2 — Single-node reference core

Implement:
- Canonical serialisation and domain-separated hashing.
- Transaction types and signature verification.
- Strict validation and value conservation.
- Deterministic state transitions.
- Block validation.
- Durable state storage and recovery.
- State commitments and proof interfaces.
- Property-based and adversarial tests.

**Exit condition:** Independent replay of the same valid input produces identical state and commitments; invalid inputs are rejected.

### Gate 3 — Multi-node consensus and networking

Compare established consensus candidates under the same workloads and fault models. Build independent nodes, peer discovery, message propagation, synchronisation, validator-set changes and finality.

**Exit condition:** Reproducible multi-node tests demonstrate the documented safety and liveness assumptions under the tested failure conditions.

### Gate 4 — Verification and cryptographic resilience

Evaluate block and state proofs, light-client verification, key rotation, signature-scheme versioning and post-quantum algorithms.

**Exit condition:** Independent verification and migration tests pass, with published performance and compatibility trade-offs.

### Gate 5 — Adversarial testnet

Run public or externally operated testnet nodes, independent security reviews, failure injection, validator diversity measurements and reproducible benchmarks.

**Exit condition:** No unresolved critical security issues; operational and decentralisation assumptions are supported by evidence.

### Gate 6 — Mainnet readiness

Require:
- Independent protocol and implementation audits.
- Economic and incentive analysis.
- Tested upgrade and incident procedures.
- Independent validator operations.
- Reproducible performance and recovery results.
- Legal and operational review appropriate to intended jurisdictions.
- A documented launch decision.

A mainnet launch is not automatic.

## Architecture decision rules

- Prefer established algorithms and standards.
- Do not design custom cryptography.
- Do not invent consensus without a measured gap in existing approaches.
- Keep consensus, execution, storage, networking and cryptography behind explicit interfaces.
- Do not add smart contracts until the base protocol and use case justify them.
- Do not commit to token supply or validator economics before modelling incentives and threat assumptions.
- Never present test results as guarantees beyond their tested conditions.

## Initial work sequence

1. Complete repository and submodule inventory.
2. Audit existing prototype and identify reusable components.
3. Complete landscape and unmet-needs research.
4. Write threat model and protocol requirements.
5. Compare consensus and state-model candidates.
6. Make documented architecture decisions.
7. Implement the smallest testable reference core.

## Definition of done

A stage is complete only when its deliverables exist, tests or evidence are reproducible, assumptions are explicit, and the exit condition is reviewed. Code volume is not a completion metric.
