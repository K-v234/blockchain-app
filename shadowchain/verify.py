"""Offline verifier: python -m shadowchain.verify bundle.json trust.json

Obtain trust.json through a channel separate from the bundle.
"""

import json
import sys

from assurance.outcome import Sources

from .evidence import verify_bundle


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m shadowchain.verify bundle.json trust.json", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as f:
            bundle = json.load(f)
        with open(argv[1], encoding="utf-8") as f:
            trust = json.load(f)
        outcome = verify_bundle(bundle, Sources(trust["sources"]),
                                bytes.fromhex(trust["assembler_public_key"]))
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}))
        return 1
    print(json.dumps({"valid": True, "outcome": outcome}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
