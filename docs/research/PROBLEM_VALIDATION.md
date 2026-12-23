# ShadowChain — Problem Validation Plan

**Status:** Ready for discovery  
**Version:** 0.1

## Objective

Find a costly, recurring problem that:
1. A real user or organisation experiences.
2. Existing blockchain and non-blockchain systems do not adequately solve.
3. Requires verifiable shared state across parties.
4. Justifies the complexity and operational burden of a new network, if an L1 is to be built.

The goal is to test the problem, not pitch a predetermined blockchain.

## Candidate interview groups

### A. Multi-chain builders
Wallet teams, application developers, protocol teams, indexer and RPC operators, bridge and interoperability developers.

Investigate:
- Which chain data or events must they trust today?
- What happens when an RPC, indexer, sequencer or bridge is unavailable or wrong?
- How do they prove a transaction or state claim to a user or another system?
- What are the costs of operating independent nodes or verification clients?
- Which current standards or systems have they evaluated?

### B. Multi-party business workflows
Teams responsible for reconciliation, trade records, supply chains, settlement, audit and coordination across organisations.

Investigate:
- Which organisations write to or depend on shared records?
- Who currently controls the system of record?
- Where do reconciliation delays, disputes, duplicate records or unauthorised changes occur?
- What evidence is legally or operationally accepted?
- What privacy, identity, access-control and data-retention rules apply?
- Would a shared database, signed records or existing permissioned platform solve the problem more simply?

### C. Cryptography and infrastructure teams
Security architects, custody providers, protocol engineers and long-term digital-asset operators.

Investigate:
- Which cryptographic algorithms and key formats are used?
- How are key rotation, recovery and algorithm migration handled?
- What assets or records need long-term verifiability?
- What are the expected storage, bandwidth and verification constraints?
- Which current standards and migration plans are already in place?

## Non-leading interview questions

1. Tell me about the last time this workflow failed or required manual intervention.
2. What happened, and who was affected?
3. How often does this occur?
4. How is it handled today?
5. Which part of that process is most expensive or risky?
6. What systems or vendors have you tried?
7. Why were those solutions insufficient?
8. Who owns the problem and its budget?
9. What security, privacy, legal or operational requirements are non-negotiable?
10. What evidence would make a new solution safe enough to pilot?

Avoid asking, "Would you use our blockchain?" That question invites politeness rather than evidence.

## Evidence record template

For every interview or source, record:

- Date and participant role (do not store unnecessary personal data).
- Workflow and problem description.
- Concrete recent example.
- Frequency and business impact.
- Existing workaround.
- Current system limitations.
- Decision-maker and budget owner.
- Required trust and verification properties.
- Required privacy and governance model.
- Technical and regulatory constraints.
- Evidence that contradicts the ShadowChain hypothesis.
- Follow-up and pilot possibility.

## Go / no-go criteria

### Proceed to architecture design only if
- Multiple independent users report substantially the same important problem.
- The problem is supported by recent concrete examples, not only opinions.
- Existing solutions are demonstrably inadequate for the critical requirement.
- Shared, independently verifiable state is genuinely necessary.
- The proposed trust model is acceptable to the intended participants.
- There is a credible pilot path.

### Do not build a new Layer-1 if
- A smart contract, rollup, IBC/XCM integration, light client, signed database, transparency log or conventional distributed system solves the need.
- The main requirement is a user interface, indexer or hosted API.
- The problem is mostly legal, governance or operational and the proposed chain does not resolve it.
- No user has ownership, budget or a reason to migrate.

## Architecture comparison to use after discovery

For each validated problem, compare:

| Option | Evaluate |
|---|---|
| Conventional database / signed log | Simplicity, access controls, auditability, operator trust |
| Existing public L1 | Existing ecosystem, security, fees, verification, composability |
| Existing L2 / rollup | Settlement assumptions, sequencer and prover decentralisation, DA, upgrades |
| Existing interoperability protocol | Light-client model, trust assumptions, supported chains, recovery |
| Application-specific / permissioned network | Governance, privacy, validator control, interoperability |
| New independent L1 | Security bootstrapping, validator distribution, token/economic burden, adoption cost |

## Decision principle

Choose the simplest architecture that provides the required guarantees. A new Layer-1 is justified only when its independent consensus and protocol-level properties are essential to the validated use case.
