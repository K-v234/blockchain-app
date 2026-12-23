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
