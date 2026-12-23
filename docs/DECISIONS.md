# ShadowChain Decision Log

This log records decisions and hypotheses. A research direction is not an implementation commitment.

## D-0001 — Project direction

**Status:** Accepted as research direction  
**Date:** 2026-12-23

### Decision
Investigate a proof-first Layer-1 focused on verifiable correctness, resilient decentralisation and cryptographic agility.

### Context
Generic claims of being faster, cheaper or more secure do not establish differentiation. Existing blockchain ecosystems have strong network effects and mature infrastructure.

### Consequences
- Research must identify a concrete unmet need.
- Correctness and verification become primary design concerns.
- Consensus candidates must be compared before selection.
- Cryptographic migration is a design requirement to investigate.
- Mainnet and token economics remain out of scope until later gates.

### Revisit when
Research demonstrates that existing networks or Layer-2 systems adequately meet the target use case, or that the proposed combination is infeasible.

## D-0002 — Preserve the existing prototype

**Status:** Accepted  
**Date:** 2026-12-23

### Decision
Do not overwrite or destructively refactor the current Flask prototype during the research foundation stage.

### Consequences
- New protocol documents and future core implementation should be isolated from prototype code.
- Reuse requires code review and tests.
- Prototype behaviour must not be represented as production protocol capability.

## D-0003 — No premature consensus invention

**Status:** Accepted  
**Date:** 2026-12-23

### Decision
Benchmark established consensus families before considering a custom consensus protocol.

### Consequences
- Define fault model, safety, liveness and finality requirements first.
- Use a reproducible benchmark harness.
- Any custom design must identify a concrete limitation in existing designs and undergo formal and adversarial review.

## D-0004 — No premature monetary policy

**Status:** Accepted  
**Date:** 2026-12-23

### Decision
Do not commit to a 21-million maximum supply, reward schedule or validator economics until the target use case and incentive model are specified.

### Consequences
- Existing prototype constants are not protocol commitments.
- Economic assumptions must be documented and tested separately.

## D-0005 — No independent Layer-1 greenlight yet

**Status:** Accepted for current research stage  
**Date:** 2026-12-23

### Decision
Do not approve implementation of a new independent Layer-1 until customer and technical discovery demonstrates that a new consensus domain is essential.

### Context
Verification, interoperability and operational resilience are real concerns, but existing L1/L2s, middleware and institutional platforms are substantial alternatives.

### Consequences
- Compare existing L1, L2, appchain, permissioned, middleware and conventional integration solutions for every validated workflow.
- No custom consensus, validator economics, token supply or mainnet implementation is approved.
- A new L1 remains a possible outcome, not the predetermined product.

## D-0006 — Prioritise workflow discovery over protocol coding

**Status:** Accepted for next stage  
**Date:** 2026-12-23

### Decision
Prioritise interviews with PSPs, fintech operations teams, treasury/payment operations and infrastructure integrators before building a new protocol core.

### Consequences
- Ask about recent real workflow failures, manual reconciliation, integration cost and buyer ownership.
- Do not pitch a new blockchain during discovery.
- If a read-only prototype is justified, build it against existing networks and test data first.
- Do not hold funds, custody keys or execute payments in the first proof of concept.

## D-0007 — Generic payment orchestration and reconciliation is not a differentiated thesis

**Status:** Accepted  
**Date:** 2026-12-23

### Decision
Do not build a generic rail-neutral payment operations, blockchain data or digital-asset reconciliation product.

### Context
Direct competitor research found substantial product overlap:
- Fireblocks, Bridge and Merge offer broad payment / stablecoin orchestration and related operational services.
- Cryptio, TRES and EY Blockchain Analyzer offer independent or multi-source reconciliation across on-chain and off-chain records.
- Bitwave offers digital-asset accounting, invoice matching and ERP-oriented workflows.
- Allium offers multi-chain data infrastructure and reorganisation handling.

### Consequences
- Public evidence of integration pain is not enough to prove an open market.
- The existing H1 generic operations/assurance hypothesis is no-go as currently framed.
- Do not build a similar dashboard or API without evidence of a specific unserved workflow.

## D-0008 — Keep only a narrow provider-neutral evidence question open

**Status:** Open hypothesis, not product approval  
**Date:** 2026-12-23

### Decision
Investigate whether organisations using multiple independently selected payment-orchestration providers need a neutral evidence layer across their systems.

### Required evidence
- Multiple independent organisations use several stacks in one workflow.
- Existing orchestration and reconciliation products do not close the gap.
- The gap creates measurable operational, risk or audit cost.
- Independent proof or source provenance changes a real decision.
- A budget owner and pilot path exist.

### Consequences
- H5 is interview-only; no implementation is approved.
- If existing providers or custom data integrations solve the need, reject H5.
- The possible product would initially be read-only and would not custody funds or execute payments.
- A new Layer-1 is not assumed or implied by this hypothesis.


## D-0009 — Permit a bounded synthetic evidence-engineering experiment

**Status:** Accepted as a research-only technical experiment  
**Date:** 2026-12-23

### Decision
Build an isolated, synthetic proof-of-concept for provider-signed settlement assertions and a tamper-evident evidence history.

### Context
The H5 provider-neutral settlement-evidence hypothesis remains unvalidated and interview-first. The experiment tests only whether signatures, explicit trust anchors, replay checks, hash-linked records and discrepancy classification can be implemented and tested with ordinary software.

### Boundaries
- Use synthetic providers, ephemeral keys and synthetic data only.
- Keep the code isolated from the legacy Flask prototype.
- Do not connect to real payment providers or public blockchains.
- Do not execute payments, custody assets or keys, or make settlement-finality claims.
- Do not add a token, consensus protocol, validator network or Layer-1.
- Do not treat working code or passing tests as customer demand or evidence that a blockchain is necessary.

### Consequences
- Compare this conventional-software design against a plain database and external witnessing before proposing any blockchain component.
- Any real-provider adapter or customer-data pilot requires a separate decision after discovery evidence and appropriate security review.
- The prototype may be discarded if simpler systems meet the need.
