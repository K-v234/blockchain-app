# ShadowChain — Opportunity Scorecard

**Status:** Preliminary desk assessment  
**Date:** 23 December 2026

This scorecard is an evolving decision aid. Scores are qualitative hypotheses, not objective market statistics or probability-of-success estimates.

## Evaluation criteria

- **Problem evidence:** Is there credible evidence that the problem exists?
- **Substitute strength:** Can current systems already solve it? A high score means strong alternatives exist.
- **New Layer-1 necessity:** Does the problem truly require an independent consensus domain?
- **Differentiation potential:** Can ShadowChain plausibly provide a measurable advantage?
- **Adoption friction:** How hard will it be to recruit users, providers or validators?

## Candidate comparison

| Opportunity | Problem evidence | Substitute strength | New L1 necessity | Differentiation potential | Adoption friction |
|---|---:|---:|---:|---:|---:|
| Generic high-throughput public L1 | 2 | 5 | 1 | 1 | 5 |
| Rail-neutral payment operations and assurance | 4 | 4 | 1 | 3 | 3 |
| Cross-chain messaging / bridge protocol | 4 | 5 | 1 | 2 | 5 |
| Light-client / independent verification tooling | 3 | 4 | 1 | 3 | 3 |
| Post-quantum migration infrastructure | 3 | 4 | 1 | 3 | 4 |
| Institutional shared settlement network | 4 | 5 | 2 | 2 | 5 |
| Formal consensus assurance tooling | 3 | 3 | 1 | 3 | 3 |

The scores are not direct measurements. "New L1 necessity" is intentionally low when the product can be built on existing networks.

## Evidence behind the current leading hypothesis

EY-Parthenon's October 2026 study of 521 senior FI and corporate professionals reports integration and client experience as important to scaling blockchain payments. It reports that 74% of corporates prefer capabilities embedded in existing interfaces, only 9% of relevant FIs expect to build entirely in-house, and 54% cite lack of ERP/TMS integration as a barrier. The study also identifies regulatory uncertainty and limited ecosystem participation as more prominent constraints than technical throughput.

A January 2026 Coinbase/EY institutional investor survey reports 59% citing integration challenges, compared with 14% citing lack of interoperability between blockchains.

These are survey findings, not proof of demand for ShadowChain. Geography, respondent selection and question wording limit generalisation.

Sources:
- https://www.ey.com/en_uk/insights/financial-services/seven-signals-shaping-the-next-phase-of-blockchain-payments
- https://www.ey.com/en_us/financial-services/institutional-digital-assets-survey

## Existing substitutes

- Cross-chain messaging and verification: Chainlink CCIP 2.0, IBC, Hyperlane.
- Institutional settlement: Partior, J.P. Morgan Kinexys, BIS Project Agorá experimentation.
- Managed cross-border payments: Ripple Payments.
- Existing ERP/TMS, custody and payment provider integrations may solve the workflow without new shared consensus.

See [Competitive Landscape](COMPETITIVE_LANDSCAPE.md) for documented scope and source links. Provider product claims are treated as self-reported, not independent proof of security or performance.

## Current priority

**H1 — Rail-neutral transaction operations and assurance layer** is the highest-priority hypothesis for interviews, not an approved product.

Target segment to investigate: mid-sized PSPs, fintech infrastructure providers and treasury software integrators already operating multiple digital-asset settlement rails or providers.

Potential workflow:
- Normalise provider and ledger transaction lifecycle events.
- Reconcile instructions, provider statuses and ledger settlement.
- Verify selected on-chain claims.
- Detect exceptions and export auditable evidence.
- Integrate with existing operational and finance systems.

The first prototype, if justified, should be read-only and should not custody funds, sign transactions or execute payments.

## What would justify a new Layer-1?

Only evidence that:
- Multiple independent parties need a shared state machine.
- They cannot trust one operator to maintain it.
- Existing public L1s, L2s, appchains, permissioned systems and protocols cannot meet the required trust, governance, privacy and verification properties.
- A credible participant and validator group exists.
- The benefits outweigh security bootstrapping, economic and adoption costs.

## Current decision

**Gate 0 remains open.** Do not commit to a new L1 or custom consensus. Run the customer discovery plan and be prepared to reject H1 if interviews show that existing platforms already solve the workflow.
