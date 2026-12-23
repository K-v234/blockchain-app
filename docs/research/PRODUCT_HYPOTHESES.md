# ShadowChain — Product Hypotheses

**Status:** Hypotheses for validation; no product selection approved  
**Version:** 0.1

## Executive position

The public research shows meaningful pain in digital-asset payments and tokenisation, but much of the reported pain concerns regulatory certainty, ecosystem reach, integration with existing systems and liquidity. These are not automatically solved by a new Layer-1.

The next step is to test a product hypothesis above existing settlement rails before committing to new consensus infrastructure.

## H1 — Rail-neutral transaction operations and assurance

**Priority for customer discovery: highest**

### Hypothesis
Fintechs, payment service providers (PSPs) or treasury technology firms that use multiple digital-asset payment providers or settlement rails may lack a consistent way to:
- Normalise transaction and payment lifecycle events across providers.
- Independently verify relevant on-chain settlement claims where cryptographic verification is available.
- Reconcile payment instructions, provider events, chain events and enterprise records.
- Detect missing, duplicated, delayed, reverted or inconsistent settlement states.
- Manage exceptions and generate an auditable evidence trail.
- Integrate these workflows into existing ERP/TMS or payment operations interfaces.

### Initial target segment to test
Mid-sized PSPs, fintech infrastructure providers and treasury software integrators that already operate more than one digital-asset settlement rail or provider.

This is a proposed interview segment, not a validated market.

### Possible first product form
A read-only API, SDK and operator console that:
1. Ingests transaction identifiers and events from selected providers and public networks.
2. Normalises lifecycle states without hiding source-specific finality semantics.
3. Verifies selected transaction or state claims using documented chain-specific methods.
4. Reconciles external payment instructions with provider and ledger events.
5. Raises explicit exceptions and exports signed evidence records.

### Explicit non-goals for an initial proof of concept
- Holding customer funds or private keys.
- Initiating or executing payments.
- Issuing stablecoins or tokenised deposits.
- Replacing a bank, custodian, payment provider, chain, bridge or ERP.
- Claiming regulatory compliance by software alone.
- Claiming that all chains provide equivalent finality or proof guarantees.

### What must be validated
- Does the workflow occur repeatedly?
- Is the pain costly enough to justify a separate product?
- Are customers using spreadsheets, custom scripts or multiple consoles today?
- Do existing providers already provide sufficient reconciliation and evidence?
- Can a small vendor integrate with systems safely and economically?
- Who pays: PSP operations, finance, risk, IT, a bank partner or a software integrator?

## H2 — Cross-chain message verification protocol

**Priority for discovery: medium**

### Hypothesis
A defined application category may require verification policies or evidence types not met by its current interoperability provider.

### Existing alternatives
CCIP supports Cross-Chain Verifiers and configurable policies. IBC provides counterparty light-client verification and alternative client models. Hyperlane supports configurable ISMs.

### Validation requirement
Find a specific supported-chain or trust-model gap with a real user and demonstrate why an existing protocol cannot be configured to meet it.

Do not build a generic bridge or message protocol.

## H3 — Institutional shared settlement network

**Priority for discovery: low until a participant group is identified**

### Hypothesis
A group of organisations may require a shared settlement state with agreed validator governance, privacy, identity, legal finality and atomic workflows.

### Existing alternatives
Partior operates a private permissioned ledger for financial institutions. Kinexys provides institutional deposit and programmable-payment infrastructure. Project Agorá explores a shared programmable platform with central-bank and commercial-bank money.

### Validation requirement
Identify a participant group with a real shared workflow and a reason existing banking, permissioned-ledger or public-chain infrastructure cannot meet it.

Do not assume a public permissionless network is appropriate.

## H4 — New post-quantum proof-first public Layer-1

**Priority for discovery: low as an initial product wedge; retain as a long-term research direction**

### Hypothesis
A public network may eventually benefit from explicit cryptographic agility and verifiable state transitions.

### Problem
Existing networks can upgrade cryptographic schemes. A new chain must still solve user acquisition, validator distribution, security bootstrapping, liquidity, tooling and governance.

### Validation requirement
Identify a specific workload or asset-lifecycle requirement that cannot be met by upgrading or building on an existing network.

Post-quantum readiness remains an engineering research requirement, not an adequate standalone customer proposition.

## Comparative assessment

Qualitative desk assessment only. The score is not a measured market size or probability of success.

| Hypothesis | Evidence of problem | Competition | New L1 required? | Discovery priority |
|---|---|---|---|---|
| H1: Rail-neutral operations and assurance | Medium–high | High | No, not initially | 1 |
| H2: Cross-chain verification protocol | Medium | High | Not necessarily | 2 |
| H3: Institutional shared settlement network | High problem-level evidence | Very high | Possibly, but likely permissioned/hybrid | 3 |
| H4: New PQ-ready public L1 | Technology rationale exists; buyer unclear | High substitutes | By definition yes, but necessity unproven | 4 |

## Working recommendation

Take H1 into customer discovery first. Keep H2 and H3 as alternatives if interviews reveal different underlying needs. Retain H4 as a research possibility, but do not build the L1 core yet.

If H1 is validated, the first implementation should be a small integration and verification prototype using existing networks and test data. It should be designed to prove or disprove workflow value, not to market an unproven blockchain.
