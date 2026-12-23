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
Current research identifies real pain in digital-asset payment and tokenisation workflows, but the most prominent barriers include regulation, ecosystem participation, integration and liquidity. Existing platforms already provide cross-chain messaging, proof verification, institutional settlement and multi-rail payment services.

### Consequences
- Compare existing L1, L2, appchain, permissioned, middleware and conventional integration solutions for every validated workflow.
- No custom consensus, validator economics, token supply or mainnet implementation is approved.
- A new L1 remains a possible outcome, not the predetermined product.
- The next leading hypothesis for interviews is a rail-neutral transaction operations and assurance layer for a clearly defined multi-provider workflow.

### Revisit when
Discovery shows that independent shared consensus is a hard requirement that cannot be met by the best available existing infrastructure.

## D-0006 — Prioritise workflow discovery over protocol coding

**Status:** Accepted for next stage  
**Date:** 2026-12-23

### Decision
Prioritise interviews with PSPs, fintech operations teams, treasury/payment operations and infrastructure integrators before building a new protocol core.

### Consequences
- Ask about recent real workflow failures, manual reconciliation, integration cost and buyer ownership.
- Do not pitch a new blockchain during discovery.
- If a read-only operations and assurance prototype is justified, build it against existing test networks and providers first.
- Do not hold funds, custody keys or execute payments in the first proof of concept.
