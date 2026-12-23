# ShadowChain — Customer Discovery Plan

**Stage:** Gate 0 problem validation  
**Status:** Ready for interviews  
**Version:** 0.1

## Objective

Test whether a specific multi-provider digital-asset payment or treasury workflow has enough operational pain to justify a product, and whether any part of that product genuinely requires new shared consensus.

The interview is about the participant's actual workflow, not about persuading them to use blockchain.

## First segment to investigate

Start with:
- Mid-sized cross-border payment service providers.
- Fintechs integrating stablecoins or tokenised deposits into payment products.
- Treasury/payment software providers connecting to multiple banks, custodians or blockchain networks.
- Digital-asset operations and reconciliation teams.

Do not begin with central banks or global banks as presumed customers. They may be useful expert interviewees, but procurement and governance requirements could overwhelm an early-stage product discovery effort.

## Interview target

An initial round of 12–15 interviews is a working discovery target, not a statistically representative sample:
- 5–6 PSP / fintech operations or product leaders.
- 3–4 treasury / finance operations leaders at corporates using or evaluating digital-asset payment rails.
- 2–3 platform integration, custody or infrastructure engineers.
- 2–3 independent domain experts (payments, reconciliation, risk or digital-asset architecture).

Record roles and organisations only where participants consent. Do not store confidential transaction data, personal financial details or credentials.

## Non-leading interview script

### Workflow
1. Walk me through the most recent cross-border or digital-asset payment you had to monitor from instruction to final settlement.
2. Which providers, banks, wallets, ledgers, networks or internal systems were involved?
3. Where did your team have to switch systems or manually copy information?
4. How do you determine whether the payment is pending, final, failed, reversed or in exception?
5. How do you reconcile the payment instruction with provider statements, on-chain events and the ERP/TMS record?

### Failure and cost
6. Tell me about the most recent mismatch, delay, duplicate event or disputed payment.
7. What caused it, how was it detected, and how long did resolution take?
8. How frequently do these exceptions occur?
9. Which roles spend time resolving them?
10. What is the operational or financial impact?

### Existing solutions
11. Which provider APIs, dashboards, custody systems, bridges, reconciliation tools or internal scripts do you currently use?
12. What works well?
13. Where do those systems fail or leave manual work?
14. Have you evaluated Ripple, Partior, Kinexys, CCIP, IBC-based systems or other provider-specific solutions? Which parts fit and which do not?

### Verification and trust
15. Which facts do you need to verify independently rather than accept from a provider API?
16. What evidence is sufficient for your risk, finance, audit or compliance teams?
17. Who do you trust to operate the system of record today, and why?
18. Would a signed, independently verifiable receipt materially change the workflow, or would it be unnecessary overhead?

### Buyer and adoption
19. Who owns this problem and budget?
20. What would have to be true to run a limited pilot?
21. What would prevent adoption: security review, regulatory policy, procurement, integrations, data residency, cost or lack of counterparties?
22. What have you already paid to solve this problem?

## Evidence quality

For each interview record:
- Date and participant role.
- Workflow diagram, if permission is granted.
- Specific recent incident or repeated manual task.
- Frequency and measurable impact.
- Existing tools and provider coverage.
- Missing capability.
- Buyer and budget owner.
- Required security, privacy and regulatory controls.
- What would trigger a pilot.
- Evidence against the product hypothesis.

Separate direct observations from participant opinions and our own interpretation.

## Go / no-go criteria

These thresholds are initial internal heuristics, not industry benchmarks.

### Continue H1 toward a prototype if
- At least 5 independent organisations describe substantially the same workflow failure or costly manual process.
- At least 3 can provide a credible estimate of frequency, staff time, exception cost or settlement impact.
- At least 2 agree to a scoped technical workshop or design-partner discussion.
- Existing providers do not already solve the full workflow for the target segment.
- We can demonstrate a useful read-only prototype without taking custody or executing payments.

### Reconsider H1 if
- Pain is isolated to one organisation.
- Existing providers offer suitable APIs and reports at acceptable cost.
- The real blocker is regulation, liquidity or banking access rather than software integration.
- Participants do not have budget or willingness to change systems.
- Customers need a licensed payment/custody entity rather than developer tooling.

### Consider a new Layer-1 only if
- Multiple participants need a shared, neutral state machine across organisations that do not trust one operator.
- Existing public L1s, L2s, permissioned networks and interoperability protocols cannot satisfy a specific requirement.
- There is a credible validator and governance participant group.
- The security and economic cost of a new consensus network is justified by the value of that requirement.

## Prototype boundary if H1 is validated

First prototype:
- Read-only connectors for two selected test networks/providers.
- Canonical internal transaction-event model preserving source-specific facts.
- Lifecycle state machine with explicit finality distinctions.
- Reconciliation rules and exception reports.
- Transaction-proof verification where available.
- Evidence export.

Do not:
- Hold funds or secrets.
- Submit transactions or sign for users.
- Bridge assets.
- Issue tokens.
- claim compliance, legal finality or production-grade security.

## Research source caveat

Industry surveys establish useful hypotheses but are not substitutes for direct interviews. EY-Parthenon's October 2026 study surveyed 521 senior corporate and FI professionals, with 53% of respondents primarily in the US and 27% in EMEA. Findings should not be treated as representative of every geography or segment.

Source: https://www.ey.com/en_uk/insights/financial-services/seven-signals-shaping-the-next-phase-of-blockchain-payments
