# ShadowChain

ShadowChain is an independent blockchain research and engineering project.

**Product slice:** [ShadowChain Outcome Assurance](shadowchain/README.md) ([status](docs/ENGINEERING_STATUS.md)). Experimental, synthetic data only.

## Research thesis

Investigate whether a new Layer-1 can provide a meaningfully stronger combination of:

- **Verifiable correctness:** protocol rules and state transitions that independent parties can check.
- **Resilient decentralisation:** consensus and operations that do not depend on a single operator.
- **Cryptographic adaptability:** controlled migration between cryptographic algorithms, including evaluation of post-quantum standards.

These are research goals, not claims about implemented capabilities.

## Current status

**Stage:** Gate 0 — opportunity research, problem validation and isolated technical experiments.

**Decision:** HOLD / VALIDATE. Public research shows strong existing competition in multi-rail payments, orchestration, blockchain data and independent on-chain/off-chain reconciliation. The previous generic rail-neutral operations and assurance product hypothesis is not sufficiently differentiated.

A narrower question remains open: whether organisations using multiple independently selected payment-orchestration stacks need a neutral settlement-evidence layer across those platforms. This is not a validated gap.

**No product, new consensus protocol or independent Layer-1 is approved for implementation.**

A bounded, synthetic [settlement evidence proof-of-concept](experiments/settlement_evidence/README.md) now tests signed provider receipts, tamper-evident records and cross-provider discrepancies. This is a research instrument only; it does not implement H5 with real providers or approve a product or new chain.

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
- [Competitive landscape](docs/research/COMPETITIVE_LANDSCAPE.md)
- [Product hypotheses](docs/research/PRODUCT_HYPOTHESES.md)
- [Hypothesis reassessment](docs/research/HYPOTHESIS_REASSESSMENT.md)
- [Customer discovery plan](docs/research/DISCOVERY_PLAN.md)
- [Settlement evidence PoC](experiments/settlement_evidence/README.md)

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
- Building generic payment orchestration, blockchain analytics or digital-asset reconciliation.
- Treating a new Layer-1 as inevitable before problem validation.
- Building custody or payment execution services before the required legal, security and operational model is understood.
