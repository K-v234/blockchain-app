"""Back up PostgreSQL, restore into an empty database, and prove the restored copy still verifies.

    python -m scripts.restore_check
Creates a throwaway cluster in a temporary directory (PGBIN, default /usr/lib/postgresql/16/bin).
Synthetic data only. Must run as a user that can run initdb (not root).
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from experiments.settlement_evidence.core import EvidenceError, ProviderSimulator
from shadowchain import db
from shadowchain.checkpoints import public_hex
from shadowchain.evidence import verify_bundle
from shadowchain.service import Actor, Problem, Service
from shadowchain.witness import Witness

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("PGBIN", "/usr/lib/postgresql/16/bin"))
PORT = "5498"


def pg(tool, *args):
    subprocess.run([str(BIN / tool), *args], check=True, capture_output=True)


def url(socket, name):
    return f"postgresql+psycopg://postgres@/{name}?host={socket}&port={PORT}"


def snapshot(engine):
    """Every row of every table, in a stable order."""
    with engine.connect() as conn:
        return {t.name: sorted(json.dumps(dict(r._mapping), sort_keys=True, default=str)
                               for r in conn.execute(select(t)))
                for t in db.metadata.sorted_tables}


def populate(service):
    service.register("SYNTHETIC Restore", "owner@example.test", "synthetic-password-1")
    owner = service.authenticate(service.login("owner@example.test", "synthetic-password-1"))
    bank = ProviderSimulator.create("synthetic-bank")
    bank.key_id = service.add_connector(owner, bank.provider_id, "bank", "bank-co",
                                        bank.public_key_bytes.hex())["id"]
    ids = []
    for index in range(5):
        reference = f"SYN-{index}"
        ids.append(service.create_operation(owner, reference, reference, 1000, "INR")["id"])
        service.ingest(bank.key_id, bank.sign_event({
            "schema_version": 1, "provider_id": bank.provider_id, "provider_event_id": f"e{index}",
            "payment_reference": reference, "event_type": "payment.settled",
            "amount_minor": 1000 if index else 999, "currency": "INR",
            "occurred_at": "2026-12-27T00:00:00Z", "source_sequence": 1, "transaction_reference": None}))
        if index == 2:
            service.checkpoint(owner)
    service.checkpoint(owner)
    return owner, ids


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        data, socket, dump = f"{tmp}/data", tmp, f"{tmp}/backup.dump"
        pg("initdb", "-A", "trust", "-U", "postgres", "-D", data)
        pg("pg_ctl", "-D", data, "-o", f"-p {PORT} -k {socket} -c listen_addresses=''",
           "-l", f"{tmp}/log", "-w", "start")
        try:
            where = ("-h", socket, "-p", PORT, "-U", "postgres")
            for name in ("source", "restored"):
                pg("createdb", *where, name)
            os.environ["DATABASE_URL"] = url(socket, "source")
            config = Config(str(ROOT / "alembic.ini"))
            config.set_main_option("script_location", str(ROOT / "migrations"))
            command.upgrade(config, "head")

            key, secret = Ed25519PrivateKey.generate(), os.urandom(32)
            witness = Witness(Path(tmp) / "witness", Ed25519PrivateKey.generate(),
                              {Service(None, key, secret).public_key_hex})
            engine = db.make_engine(url(socket, "source"))
            service = Service(engine, key, secret, witness)
            service.register_signing_key()
            owner, ids = populate(service)
            trust = {**service.trust(owner), "witness_keys": [public_hex(witness.key)]}
            witness_log = witness.state(owner.org_id)
            exports = {i: service.export(owner, i) for i in ids}
            before = snapshot(engine)
            engine.dispose()

            pg("pg_dump", *where, "-Fc", "-f", dump, "source")
            pg("pg_restore", *where, "--exit-on-error", "-d", "restored", dump)

            engine = db.make_engine(url(socket, "restored"))
            restored = Service(engine, key, secret, witness)
            assert snapshot(engine) == before, "restored rows differ"
            actor = Actor(owner.org_id, owner.name, owner.role, owner.token_id)
            for operation_id in ids:
                old, new = exports[operation_id], restored.export(actor, operation_id)
                for bundle in (old, new):  # taken before the backup, and rebuilt from restored rows
                    verify_bundle(bundle, trust, witness_log)
                assert old["records"] == new["records"], "evidence history differs"
            # the restored database must keep working, not only read
            restored.create_operation(actor, "after", "SYN-after", 1, "INR")
            restored.checkpoint(actor)

            # a backup that silently lost a row must be caught
            with engine.begin() as conn:
                conn.execute(db.events.delete().where(db.events.c.operation_id == ids[-1]))
            try:
                verify_bundle(restored.export(actor, ids[-1]), trust, witness_log)
                raise AssertionError("a lost event went unnoticed")
            except (EvidenceError, Problem):  # the app refuses to export, or the verifier rejects
                pass
            engine.dispose()
        finally:
            pg("pg_ctl", "-D", data, "-m", "immediate", "stop")
    print(f"OK: {sum(map(len, before.values()))} rows identical, {len(ids)} operations verified before and "
          f"after restore, {len(witness_log["leaves"])} witnessed events, lost-event case detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
