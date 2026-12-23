# ShadowChain — Product Hypotheses

**Status:** No product selected; hypotheses under validation  
**Version:** 0.2

## Executive decision

The previous broad hypothesis of a rail-neutral transaction operations and assurance platform is **not sufficiently differentiated**. Public product material shows substantial existing coverage from Fireblocks, Bridge, Merge, Cryptio, EY Blockchain Analyzer, TRES, Bitwave and Allium.

Do not build a generic payment orchestration, blockchain analytics or digital-asset reconciliation product.

The only narrower hypothesis retained for customer discovery is H5: provider-neutral settlement evidence across multiple independently selected payment/orchestration stacks. This is unproven and may also be solved by existing providers or custom enterprise software.

A new Layer-1 is not approved.

For competitor detail, see [Competitive Landscape](COMPETITIVE_LANDSCAPE.md) and [Hypothesis Reassessment](HYPOTHESIS_REASSESSMENT.md).

## H1 — Generic rail-neutral payment operations and assurance

**Decision: NO-GO as currently framed.**

The hypothesis proposed normalising transaction events, tracking lifecycle status, reconciling payment instructions and provider/chain events, detecting exceptions and producing audit evidence.

This capability set overlaps with:
- Fireblocks payments and financial data.
- Bridge stablecoin orchestration.
- Merge payments, treasury and reconciliation.
- Cryptio, TRES, Bitwave and EY for accounting, independent reconciliation and audit evidence.
- Allium for multi-chain data infrastructure.

A market may still contain underserved segments, but the generic product concept is not a defensible differentiation thesis.

## H2 — Cross-chain message verification protocol

**Decision: Research only.**

Existing systems include CCIP, IBC and Hyperlane with different verification and trust models. Identify a concrete unsupported use case before considering a protocol implementation.

## H3 — Institutional shared settlement network

**Decision: No-go until a defined participant group and trust model are identified.**

Permissioned and hybrid settlement approaches already exist. Do not assume that a public permissionless L1 is appropriate.

## H4 — Post-quantum proof-first public Layer-1

**Decision: Long-term research only.**

Cryptographic agility and post-quantum migration are relevant design considerations. They do not independently demonstrate demand for a new public network.

## H5 — Provider-neutral settlement evidence across independently selected platforms

**Decision: Open research question; interview first.**

### Hypothesis
A specific PSP, fintech, marketplace or treasury operator may use several independently selected providers for payment orchestration, banking, custody, chain data or settlement. Its current tools may not provide one neutral, independently checkable evidence view across those providers.

### Possible product, only if validated
- Ingest provider events and source identifiers without altering their original meaning.
- Preserve provenance and timestamps.
- Verify selected public-chain claims independently.
- Model source-specific finality and reorganisation semantics explicitly.
- Reconcile payment instructions, provider status, blockchain settlement and external references.
- Produce explainable exceptions and reproducible evidence exports.

### Required differentiation
It must work across independently selected providers rather than merely consolidating data inside one orchestrator. It must add demonstrable verification or evidence value beyond existing multi-source reconciliation platforms.

### Direct competition to test
Cryptio, TRES, EY Blockchain Analyzer, Bitwave, Fireblocks/TRES, Allium, plus customer-built data warehouses and ERP/TMS integrations.

### Validation questions
1. Do customers actually run more than one orchestration provider in the same workflow?
2. Why do they use multiple providers—coverage, cost, counterparty requirement, resilience, regulation or history?
3. What system is currently the source of truth?
4. Which records cannot be reconciled automatically?
5. Is the issue missing data, inconsistent lifecycle semantics, lack of proof, vendor lock-in, or organisational process?
6. What does their current reconciliation vendor already solve?
7. Who owns the resulting risk and budget?
8. Would independent verification change a decision or audit outcome?
9. Can the proposed tool operate read-only?
10. What specific existing system would it replace or complement?

### Kill criteria
Reject H5 if:
- A common single provider handles the relevant workflow adequately.
- An existing reconciliation product already closes the gap.
- The remaining problem is ordinary custom integration or internal process ownership.
- There is no buyer or willingness to pilot.
- Independent proof adds no operational or audit value.

## Product versus protocol decision

Any validated product must be compared across:
1. Conventional software / data integration.
2. A product deployed on an existing Layer-1.
3. An L2, appchain or permissioned network.
4. A new independent Layer-1.

Choose the least complex architecture that meets the proven requirement.

## Current recommendation

Do not implement H1. Do not begin H5 coding before customer evidence. Do not build a new Layer-1 or consensus algorithm until an independent shared consensus requirement has been demonstrated.
