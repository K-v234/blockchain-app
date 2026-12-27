"""Offline verifier.

    python -m shadowchain.verify bundle.json trust.json [witness-log.json]

Get trust.json (and the witness log, from the witness) separately from the bundle.
"""

import json
import sys

from .evidence import verify_bundle


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print("usage: python -m shadowchain.verify bundle.json trust.json [witness-log.json]", file=sys.stderr)
        return 2
    try:
        outcome = verify_bundle(*(_load(p) for p in argv))
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}))
        return 1
    print(json.dumps({"valid": True, "outcome": outcome}, indent=2))
    i = outcome["integrity"]
    print(f"{outcome['status'].upper()} ({outcome['evidence_level']}); {i['checkpointed_records']}/"
          f"{i['total_records']} records checkpointed; witness log compared: "
          f"{'yes, ' + str(i['witnessed_events']) + ' witnessed events present' if i['compared_with_witness_log'] else 'no'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
