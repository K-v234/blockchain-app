# Architecture

- Legacy: one Flask process (`app.py`), UTXO chain in JSON files; `node_sync.py` is a separate toy.
- Library: `experiments/settlement_evidence` (receipt schema and signatures), `assurance` (resolver).
- Product: `shadowchain/` (FastAPI, service layer, relational store) built on both libraries.
  `app.py` routes -> `service.py` (tenant scope, permissions) -> `db.py`; `evidence.py` is pure logic.
