# Consensus Research Comparison

**Status:** Preliminary evaluation framework  
**Version:** 0.1

This is a comparison plan, not a selected consensus protocol. Final selection requires a defined use case, threat model and reproducible experiments.

## Candidate families

| Family | Strengths to investigate | Costs and risks to investigate |
|---|---|---|
| Nakamoto proof of work | Open participation model, simple chain-selection concept, mature operational experience | Energy and hardware costs, probabilistic confirmation, mining concentration, latency |
| Tendermint / CometBFT-style BFT | Clear voting rounds and deterministic finality under stated assumptions; mature reference implementation | Voting-power concentration, communication overhead, validator-set and liveness behaviour |
| HotStuff-family BFT | Structured pipelining and linear communication complexity in key designs | Leader bottlenecks, synchrony assumptions, implementation complexity and practical performance |
| DAG-based consensus (e.g. Narwhal/Bullshark family) | Separates data dissemination from ordering; can improve parallel data availability | More complex reasoning, ordering semantics, storage and networking overhead |

## Baseline candidates

1. CometBFT as a mature BFT baseline.
2. A HotStuff-family implementation or faithful research prototype.
3. A DAG-based design only if measured workloads indicate a meaningful benefit.
4. Proof of work as a reference point for open participation and security-cost comparison.

## Required comparison dimensions

- Safety definition and evidence.
- Liveness definition and network synchrony assumptions.
- Byzantine fault threshold.
- Finality semantics and time-to-finality distribution.
- Validator hardware and bandwidth requirements.
- Communication complexity and message sizes.
- Throughput under realistic transaction sizes.
- Performance under latency, packet loss and churn.
- Leader failure and validator outage recovery.
- Censorship resistance and transaction inclusion fairness.
- Validator ownership and voting-power concentration.
- State synchronisation and bootstrapping cost.
- Complexity of validator-set changes and protocol upgrades.
- Implementation maturity, audit history and operational tooling.

## Experiment design

Use the same hardware profiles, network topology, transaction workloads and fault-injection schedule for each candidate.

Record:
- Throughput and latency distributions, not just peak TPS.
- CPU, memory, disk and network use.
- Finality under normal and degraded conditions.
- Behaviour during partitions and node restarts.
- Safety violations, if any.
- Recovery time and operator intervention.
- Validator participation and concentration assumptions.

Publish scripts, configurations, raw results and limitations.

## Selection rule

Do not select a protocol based on headline performance or novelty. Select the simplest established design that satisfies the documented security and operational requirements. Consider a custom design only when experiments demonstrate a material unmet requirement and the new design can be specified, model-checked and independently reviewed.

## Reference reading

- CometBFT documentation: https://docs.cometbft.com/
- HotStuff paper: https://arxiv.org/abs/1803.05069
- Narwhal and Tusk paper: https://arxiv.org/abs/2105.11827
- Bullshark paper: https://arxiv.org/abs/2201.05677
