# Witness: what it does and does not guarantee

The witness is a small separate service that keeps its own copy of each organisation's log (tags and
record hashes, not payment contents) and countersigns a checkpoint only if it extends that copy.

## Guarantees, only if a different party runs it with its own key and storage
- History it has already countersigned cannot be edited, deleted, reordered or truncated without a
  later checkpoint being refused, or verification against its log failing.
- A witnessed conflicting (quarantined) event cannot be left out of a proof bundle unnoticed.
- A verifier using its own trust file (pinned source, signer and witness keys) needs nothing from
  the ShadowChain server to run these checks.

## Does not guarantee
- That any event is true, or that money moved.
- Anything about events never checkpointed. Checkpoints are manual; the gap can be long.
- Anything against a **stale** copy of the witness log. Fetch it from the witness at verification time.
- Anything omitted before the first checkpoint the witness ever saw.
- Protection if the witness loses its storage: it would then accept a rewritten log. Back it up and
  keep the last attestation elsewhere.
- Protection if the operator runs the witness, or colludes with whoever does.
- Detection of a split view across two different witnesses; there is no gossip or public anchor.
- `witnessed_at` is the witness's own clock.

It has no client authentication and uses one in-process lock: run one process, restrict network access.
**No independent party runs a witness today.**

## Tested (tests/test_witness_process.py, separate process over HTTP)
Downtime, restart and recovery; lost response; hung process; truncation, deletion, reordering and
altered checkpoints; rewritten history refused; hidden conflict; and the gaps above that still pass.
