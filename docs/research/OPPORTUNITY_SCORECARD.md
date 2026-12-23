# ShadowChain — Opportunity Scorecard

**Status:** Desk-assessment hypotheses; customer validation outstanding  
**Date:** 23 December 2026

This scorecard is a decision aid, not a measured market study.

## Evaluation criteria

- **Problem evidence:** public evidence that the problem exists.
- **Competition:** strength and breadth of existing substitutes; 5 means very strong competition.
- **New L1 necessity:** whether a new independent consensus domain is demonstrably required.
- **Differentiation potential:** whether a new entrant could plausibly show a defensible advantage.
- **Current decision:** what research permits at this stage.

## Revised comparison

| Candidate | Problem evidence | Competition | New L1 necessity | Differentiation potential | Current decision |
|---|---:|---:|---:|---:|---|
| Generic high-throughput public L1 | 2 | 5 | 1 | 1 | Reject as thesis |
| Generic rail-neutral payment orchestration | 4 | 5 | 1 | 1 | No-go as currently framed |
| Generic multi-chain reconciliation / assurance | 4 | 5 | 1 | 1 | No-go as currently framed |
| Cross-chain messaging / bridge protocol | 4 | 5 | 1 | 2 | Research only |
| Light-client / proof verification tooling | 3 | 4 | 1 | 2 | Investigate a specific gap |
| Post-quantum migration infrastructure | 3 | 4 | 1 | 3 | Long-term capability research |
| Institutional shared settlement network | 4 | 5 | 2 | 2 | No-go without participant group |
| Provider-neutral evidence across independent payment stacks | 2 | 4 | 1 | 3 | Interview-only hypothesis |
| New proof-first public Layer-1 | 2 | 5 | 1 | 2 | Not approved |

Scores reflect desk judgement, not market-size or success-probability measurement.

## Direct competition evidence

- Fireblocks describes one API connecting 40+ providers, 60+ currencies and 100+ countries, along with payment infrastructure and financial-data capabilities.
- Bridge offers a single API across fiat and stablecoin movement, including 10+ blockchains and on/off-ramp services.
- Merge bundles multi-currency accounts, stablecoin transfers, local payment rails and payment reconciliation.
- Cryptio markets multi-way on-chain/off-chain reconciliation and independent on-chain data sourced through verified node runners.
- EY Blockchain Analyzer Reconciler describes independent blockchain data collection from EY nodes, signature validation and reconciliation against client records.
- TRES describes continuous reconciliation across chains, custodians, exchanges and bank data.
- Bitwave offers digital-asset accounting, invoice matching and ERP integration.
- Allium offers multi-chain data APIs and reorganisation handling.

Sources and qualification notes: [Competitive Landscape](COMPETITIVE_LANDSCAPE.md).

## Current hypothesis

The only retained commercial question is whether an organisation using multiple independently selected orchestration/payment stacks needs a neutral evidence layer across them.

That question has low evidence so far and strong substitutes. It must be tested by customer interviews before implementation.

## New Layer-1 test

A new L1 is justified only if:
- Multiple independent parties need shared state.
- They cannot accept one existing operator or platform as authoritative.
- Existing public L1s, L2s, appchains, permissioned systems and middleware options do not satisfy the critical requirement.
- A credible validator/governance participant group exists.
- The benefits justify consensus security bootstrapping, economic design and network adoption.

## Current decision

**No product or new L1 is approved.** Continue customer discovery only for the narrow H5 question; reject broad orchestration/reconciliation as a starting product.
