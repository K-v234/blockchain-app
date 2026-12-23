# ShadowChain

ShadowChain is an independent blockchain research and engineering project.

## Research thesis

Investigate whether a new Layer-1 can provide a meaningfully stronger combination of:

- **Verifiable correctness:** protocol rules and state transitions that independent parties can check.
- **Resilient decentralisation:** consensus and operations that do not depend on a single operator.
- **Cryptographic adaptability:** controlled migration between cryptographic algorithms, including evaluation of post-quantum standards.

These are research goals, not claims about implemented capabilities.

## Current status

**Stage:** Gate 0 — opportunity research and problem validation.

The current research conclusion is **HOLD / VALIDATE**: important problems exist around verification, interoperability and operational resilience, but we have not yet established that a new independent Layer-1 is necessary. See the [Gate 0 research report](docs/research/GATE_0_RESEARCH.md).

The existing Flask application is an experimental prototype. It is not a production blockchain, and the current repository does not yet implement a secure decentralised consensus network.

## Project documents

- [Master plan](docs/MASTER_PLAN.md)
- [Protocol thesis](docs/PROTOCOL_THESIS.md)
- [Decision log](docs/DECISIONS.md)
- [Consensus evaluation](docs/research/CONSENSUS_EVALUATION.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Gate 0 research findings](docs/research/GATE_0_RESEARCH.md)
- [Opportunity scorecard](docs/research/OPPORTUNITY_SCORECARD.md)
- [Problem validation plan](docs/research/PROBLEM_VALIDATION.md)

## Engineering principles

1. Correctness before performance.
2. Explicit threat assumptions and measurable security properties.
3. Reuse established cryptographic primitives and consensus designs unless research justifies otherwise.
4. Deterministic, reproducible tests for protocol behaviour.
5. No mainnet or monetary claims before independent validation.
6. Preserve the prototype while developing the protocol core separately.
7. A new Layer-1 must justify itself against existing L1s, L2s, middleware and non-blockchain alternatives.

## Non-goals for the current stage

- Launching or promoting a token.
- Claiming quantum-proof security.
- Claiming production readiness or decentralisation.
- Inventing a consensus algorithm before requirements and baselines are established.
- Adding smart contracts before the base protocol is justified and stable.
- Treating a new Layer-1 as inevitable before problem validation.
