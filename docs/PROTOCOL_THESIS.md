# ShadowChain Protocol Thesis

**Status:** Research hypothesis, not a final protocol specification  
**Version:** 0.1

## 1. Thesis

ShadowChain will investigate a public Layer-1 whose primary engineering differentiators are:

- Explicit and independently verifiable correctness.
- Resilient decentralised consensus.
- Cryptographic agility over the network's lifetime.

The thesis is not that these capabilities are absent from all existing systems. The research must determine whether a coherent design can improve their combination for a concrete use case.

## 2. What "proof-first" means

The protocol should make important claims checkable:

- A transaction is valid under a published rule set.
- A block follows the deterministic state-transition rules.
- A state commitment corresponds to the claimed state.
- A finality certificate satisfies the consensus rules.
- A light client can verify selected claims without trusting one RPC operator.
- Protocol and cryptographic upgrades follow explicit, verifiable procedures.

Proofs do not remove trust assumptions. The protocol must state what is being proven, which assumptions are required, and what remains outside the proof.

## 3. Candidate design principles

### Correctness
Use deterministic state transitions, canonical encoding, domain separation, strict numeric bounds, replay protection and explicit transaction validity rules.

### Consensus
Start from established consensus families. Define safety, liveness, synchrony assumptions, validator fault thresholds and finality semantics before selecting an implementation.

### Decentralisation
Measure validator ownership, voting-power concentration, infrastructure diversity, software diversity, geographic and jurisdictional concentration, entry barriers and censorship resistance.

### Cryptographic agility
Version cryptographic algorithms and define safe migration paths. Evaluate standardised post-quantum algorithms by security assumptions, signature size, verification cost, bandwidth and migration complexity. Do not claim quantum-proof security.

### Operability
Specify node recovery, database consistency, backups, upgrades, monitoring, incident response and reproducible builds.

## 4. Candidate state models

The existing prototype uses a UTXO-like model. UTXO is a candidate for the reference implementation because it makes spendable outputs and double-spend checks explicit.

It is not yet selected as the final protocol model.

Compare at least:
- UTXO.
- Account-based state.
- Object/resource-oriented state where relevant.

Evaluate each against target use cases, parallelism, privacy possibilities, state growth, proof construction, developer ergonomics and implementation complexity.

## 5. Candidate consensus families

Evaluate:
- Nakamoto-style proof of work.
- Classical BFT / Tendermint-style replicated state machine consensus.
- HotStuff-family BFT.
- DAG-based data dissemination and ordering designs.

Do not compare only headline TPS. Compare safety, liveness, finality, network assumptions, validator hardware, communication complexity, censorship resistance, validator concentration and recovery behaviour.

## 6. Explicit non-claims

At this stage ShadowChain does not claim:
- A novel consensus algorithm.
- Superior throughput or lower latency.
- Quantum resistance.
- Production-grade security.
- Decentralised operation.
- A fixed monetary supply.
- A validated market or customer demand.

## 7. Research questions that can falsify the thesis

1. Can an existing chain or rollup satisfy the target requirements at lower total cost and risk?
2. Does the proposed verification model materially reduce trust in infrastructure providers?
3. Can validator participation remain meaningfully independent at realistic operating costs?
4. Is cryptographic migration practical without unacceptable state, bandwidth or compatibility costs?
5. Does the combination create value for identifiable users?

If evidence shows that an existing network is the better solution, the project should change direction rather than force a new Layer-1.
