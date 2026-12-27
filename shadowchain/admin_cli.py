"""Operator tasks that need server access.

    python -m shadowchain.admin_cli create-org "Name" owner@example.com   (password on stdin)
    python -m shadowchain.admin_cli revoke-signing-key <public-key-hex>
"""

import getpass
import os
import sys
import time

from sqlalchemy import update

from . import db
from .service import Service


def main(argv):
    engine = db.make_engine(os.environ["DATABASE_URL"])
    if len(argv) == 3 and argv[0] == "create-org":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        service = Service(engine, Ed25519PrivateKey.generate(), bytes(32))  # keys unused for registration
        password = getpass.getpass() if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        print(service.register(argv[1], argv[2], password))
        return 0
    if len(argv) == 2 and argv[0] == "revoke-signing-key":
        k = db.signing_keys
        with engine.begin() as conn:
            done = conn.execute(update(k).where(k.c.public_key == argv[1]).values(revoked_at=int(time.time()))).rowcount
        print("revoked" if done else "no such key")
        return 0 if done else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
