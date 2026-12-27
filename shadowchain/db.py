"""Relational schema. Every tenant-owned table carries org_id."""

from sqlalchemy import (Column, ForeignKey, Integer, BigInteger, MetaData, String, Table, Text,
                        UniqueConstraint, create_engine, event)

metadata = MetaData()


def _id():
    return Column("id", String(32), primary_key=True)


def _org():
    return Column("org_id", String(32), ForeignKey("orgs.id"), nullable=False, index=True)


orgs = Table("orgs", metadata, _id(), Column("name", String(100), nullable=False))
users = Table("users", metadata, _id(), _org(),
              Column("email", String(254), nullable=False, unique=True),
              Column("password_hash", String(200), nullable=False),
              Column("role", String(16), nullable=False))
tokens = Table("tokens", metadata, _id(), _org(),
               Column("kind", String(8), nullable=False),  # session | apikey
               Column("token_hash", String(64), nullable=False, unique=True),
               Column("user_id", String(32), ForeignKey("users.id")),
               Column("role", String(16), nullable=False),
               Column("csrf", String(64)),
               Column("expires_at", BigInteger),
               Column("revoked_at", BigInteger))
connectors = Table("connectors", metadata, _id(), _org(),
                   Column("name", String(64), nullable=False),
                   Column("role", String(8), nullable=False),  # provider | bank
                   Column("operator", String(64), nullable=False),
                   Column("public_key", String(64), nullable=False),
                   Column("revoked_at", BigInteger),
                   UniqueConstraint("org_id", "name"))
operations = Table("operations", metadata, _id(), _org(),
                   Column("reference", String(128), nullable=False),
                   Column("idempotency_key", String(128), nullable=False),
                   Column("amount_minor", BigInteger, nullable=False),
                   Column("currency", String(3), nullable=False),
                   Column("created_at", BigInteger, nullable=False),
                   UniqueConstraint("org_id", "reference"),
                   UniqueConstraint("org_id", "idempotency_key"))
events = Table("events", metadata, _id(), _org(),
               Column("operation_id", String(32), ForeignKey("operations.id"), nullable=False, index=True),
               Column("seq", Integer, nullable=False),
               Column("connector_id", String(32), ForeignKey("connectors.id"), nullable=False),
               Column("source_event_id", String(128), nullable=False),
               Column("receipt", Text, nullable=False),
               Column("received_at", BigInteger, nullable=False),
               Column("prev_hash", String(64), nullable=False),
               Column("hash", String(64), nullable=False),
               UniqueConstraint("operation_id", "seq"),
               UniqueConstraint("connector_id", "source_event_id"))
quarantine = Table("quarantine", metadata, _id(), _org(),
                   Column("operation_id", String(32), ForeignKey("operations.id"), nullable=False, index=True),
                   Column("connector_id", String(32), ForeignKey("connectors.id"), nullable=False),
                   Column("reason", String(200), nullable=False),
                   Column("receipt", Text, nullable=False),
                   Column("received_at", BigInteger, nullable=False))
audit = Table("audit_log", metadata, _id(), _org(),
              Column("actor", String(254), nullable=False),
              Column("action", String(40), nullable=False),
              Column("target", String(128), nullable=False),
              Column("at", BigInteger, nullable=False))


def make_engine(url: str):
    engine = create_engine(url, hide_parameters=True)
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
    return engine
