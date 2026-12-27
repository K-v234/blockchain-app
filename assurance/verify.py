"""Offline verifier: python -m assurance.verify bundle.json trust.json

trust.json: {"assembler_public_key": hex, "sources": [{provider_id, key_id,
public_key, role, operator}]}. Obtain it separately from the bundle.
"""

import json
import sys

from .outcome import Sources, verify_bundle


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m assurance.verify bundle.json trust.json", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as f:
            bundle = json.load(f)
        with open(argv[1], encoding="utf-8") as f:
            trust = json.load(f)
        outcome = verify_bundle(bundle, Sources(trust["sources"]),
                                bytes.fromhex(trust["assembler_public_key"]))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(outcome, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
