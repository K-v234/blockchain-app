# ShadowChain — Customer Discovery Plan

**Stage:** Gate 0 problem validation  
**Status:** Ready for interviews  
**Version:** 0.2

## Objective

Test whether organisations using multiple independently selected payment, banking, custody or blockchain infrastructure providers have a specific evidence or reconciliation problem that their existing platforms do not solve.

Do not pitch a generic blockchain, payment network or reconciliation product. Ask about the actual workflow and incumbent tools.

## Current competitive warning

Generic orchestration and reconciliation are already served by Fireblocks, Bridge, Merge, Cryptio, EY Blockchain Analyzer, TRES, Bitwave, Allium and other providers.

A respondent saying "reconciliation is difficult" is not enough to establish an opportunity. We need to discover a specific failure that persists after they use the relevant current systems.

## First segment to investigate

- PSPs or fintechs that use two or more independently selected payment/orchestration providers.
- Treasury or payment operations teams coordinating several banks, custodians, payment partners and chains.
- Digital-asset firms whose reconciliation stack combines multiple data sources and providers.
- Integration firms that build and maintain custom multi-provider payment workflows.

These are interview targets, not validated customer segments.

## Initial interview target

An initial round of 12–15 interviews is a working discovery target, not a statistically representative sample:
- 5–6 PSP / fintech operations or product leaders.
- 3–4 treasury / finance operations leaders.
- 2–3 infrastructure or integration engineers.
- 2–3 auditors, accountants or digital-asset controls specialists.

## Non-leading interview script

### A. Map the actual workflow
1. Walk me through the last payment or digital-asset settlement you had to trace from instruction to final outcome.
2. Which banks, payment providers, orchestration platforms, custodians, chains, data APIs and finance systems participated?
3. Which parts are operated by the same vendor, and which are independently selected?
4. Which system is the source of truth for each step?
5. What identifiers link the payment instruction, provider event, bank record and on-chain transaction?

### B. Find a concrete failure
6. Tell me about the most recent mismatch, duplicate, missing event, reversal, reorganisation or disputed settlement.
7. How was it detected? What evidence did the team have?
8. How long did investigation take, and which roles were involved?
9. How frequently does this happen?
10. What was the measurable business, operational, customer or audit impact?

### C. Test existing systems directly
11. Which products do you use for orchestration, accounting, reconciliation, monitoring and audit?
12. Have you evaluated Fireblocks, Bridge, Merge, Cryptio, TRES, Bitwave, Allium or EY Blockchain Analyzer?
13. What functionality do those products already solve well?
14. What remains unresolved after deployment and configuration?
15. Is the remaining gap due to product limitation, provider lock-in, unsupported source, missing data, poor workflow design or internal ownership?

### D. Test the need for independent evidence
16. Which facts do you currently trust from vendor APIs, and which do you independently verify?
17. Does your auditor or risk team require proof from a separately operated node or source?
18. Would a cryptographic proof or independently sourced settlement receipt change an operational or audit decision?
19. What should an evidence record contain to be useful?
20. Would your team accept a read-only service that does not custody assets or execute transactions?

### E. Buyer and adoption
21. Who owns this problem and its budget?
22. What product or service budget already pays to address it?
23. What would a scoped pilot require?
24. What security, vendor, legal, privacy or procurement controls block adoption?
25. What would make you choose an incumbent's solution instead?

## Evidence record

For each interview record:
- Participant role and organisation segment, with consent.
- Workflow map and providers used.
- Specific recent failure or recurring manual task.
- Frequency, resolution time and quantified impact.
- Existing products and configurations.
- Evidence that the existing products do or do not solve the problem.
- Independent-verification requirement, if any.
- Buyer and budget owner.
- Pilot conditions.
- Disconfirming evidence.

Do not collect credentials, secrets, confidential payment instructions or unnecessary personal information.

## Go / no-go for the narrow H5 hypothesis

Initial internal research thresholds, not statistical proof:

### Continue toward a read-only prototype only if
- At least five independent organisations describe substantially the same multi-provider evidence gap.
- At least three quantify repeated cost, time, risk or audit friction.
- At least two agree to a technical workshop using synthetic or appropriately redacted data.
- Existing products (including Cryptio, TRES, EY, Fireblocks and provider-native tools) do not already solve the gap.
- A budget owner can be identified.
- The first prototype can operate read-only and avoid custody or payment execution.

### Reject H5 if
- A single orchestration provider is adequate for the workflow.
- An existing reconciliation product already closes the gap.
- The remaining problem is ordinary custom integration or internal process ownership.
- No buyer, budget or pilot partner exists.
- Independent verification has no material operational or audit effect.

## When could a new Layer-1 be considered?

Only if multiple independent participants need a neutral shared state machine, do not accept any existing operator as authoritative, and cannot meet the requirement with existing chains, L2s, permissioned systems or middleware.

Do not use customer discovery to ask whether they like a new blockchain. Prove the need for independent consensus from the workflow.

## Interview discipline

- Ask about the last real event, not hypothetical preference.
- Ask what the organisation paid for and actually deployed.
- Separate an opinion from observed evidence.
- Look for disconfirming examples.
- Do not count multiple respondents from one organisation as independent organisations.
- Do not treat survey statistics as substitute for interviews.

## Research sources

- EY-Parthenon, 20 October 2026: https://www.ey.com/en_us/insights/financial-services/seven-signals-shaping-the-next-phase-of-blockchain-payments
- Fireblocks payments: https://www.fireblocks.com/products/payments
- Bridge orchestration: https://bridge.xyz/product/orchestration
- Merge: https://www.merge.money/
- Cryptio reconciliation: https://www.cryptio.co/solutions/reconciliation/
- EY Reconciler: https://www.ey.com/en_it/services/blockchain/platforms/reconciler
- TRES / Fireblocks Financial Data: https://www.fireblocks.com/products/financial-data
- Bitwave: https://www.bitwave.io/solutions/digital-asset-accounting-software
- Allium: https://docs.allium.so/api/developer/overview
