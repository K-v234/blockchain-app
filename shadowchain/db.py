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


exceptions = Table("exceptions", metadata, _id(), _org(),
                   Column("operation_id", String(32), ForeignKey("operations.id"), nullable=False),
                   Column("classification", String(32), nullable=False),
                   Column("severity", String(8), nullable=False),
                   Column("state", String(16), nullable=False),
                   Column("explanation", Text, nullable=False),
                   Column("evidence", Text, nullable=False),  # JSON list of record hashes
                   Column("assignee", String(254)),
                   Column("created_at", BigInteger, nullable=False),
                   Column("updated_at", BigInteger, nullable=False),
                   UniqueConstraint("operation_id", "classification"))
exception_history = Table("exception_history", metadata,
                          Column("seq", Integer, primary_key=True, autoincrement=True), _org(),
                          Column("exception_id", String(32), ForeignKey("exceptions.id"), nullable=False, index=True),
                          Column("actor", String(254), nullable=False),
                          Column("action", String(16), nullable=False),
                          Column("detail", Text, nullable=False),
                          Column("at", BigInteger, nullable=False))
policies = Table("policies", metadata, _id(), _org(),
                 Column("version", Integer, nullable=False),
                 Column("settlement_sla_seconds", Integer, nullable=False),
                 Column("created_at", BigInteger, nullable=False),
                 UniqueConstraint("org_id", "version"))
log_entries = Table("log_entries", metadata, _id(), _org(),
                    Column("position", Integer, nullable=False),
                    Column("tag", String(64), nullable=False),
                    Column("record_hash", String(64), nullable=False),
                    UniqueConstraint("org_id", "position"))
checkpoints = Table("checkpoints", metadata, _id(), _org(),
                    Column("size", Integer, nullable=False),
                    Column("body", Text, nullable=False),
                    Column("witness_receipt", Text),
                    UniqueConstraint("org_id", "size"))
signing_keys = Table("signing_keys", metadata,
                     Column("public_key", String(64), primary_key=True),
                     Column("created_at", BigInteger, nullable=False),
                     Column("revoked_at", BigInteger))
connector_keys = Table("connector_keys", metadata, _id(), _org(),
                       Column("connector_id", String(32), ForeignKey("connectors.id"), nullable=False, index=True),
                       Column("public_key", String(64), nullable=False),
                       Column("created_at", BigInteger, nullable=False),
                       Column("retired_at", BigInteger),
                       Column("compromised_at", BigInteger))
connector_settings = Table("connector_settings", metadata,
                           Column("connector_id", String(32), ForeignKey("connectors.id"), primary_key=True), _org(),
                           Column("authentication", String(8), nullable=False),  # ed25519 | hmac | csv
                           Column("adapter", String(32), nullable=False),
                           Column("secret_version", Integer, nullable=False),
                           Column("last_success_at", BigInteger),
                           Column("last_error_at", BigInteger),
                           Column("last_error", String(200)),
                           Column("error_count", Integer, nullable=False))
user_security = Table("user_security", metadata,
                      Column("user_id", String(32), ForeignKey("users.id"), primary_key=True), _org(),
                      Column("totp_secret", Text),  # encrypted
                      Column("totp_enabled", Integer, nullable=False),
                      Column("totp_last_step", BigInteger),
                      Column("disabled_at", BigInteger),
                      Column("reset_hash", String(64)),
                      Column("reset_expires", BigInteger))
