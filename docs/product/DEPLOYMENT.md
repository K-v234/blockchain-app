# Deployment

Not reviewed for public or real-data use.

## Local
`cp .env.example .env`, set all three values (keys: `openssl rand -hex 32`), `docker compose up --build`.

## Server settings
`DATABASE_URL`, `SHADOWCHAIN_SIGNING_KEY`, `SHADOWCHAIN_SECRET_KEY`; optional `SHADOWCHAIN_WITNESS_URL`.
Leave `INSECURE_COOKIES` and `ALLOW_SIGNUP` unset outside local use. Terminate TLS in a proxy.
Run `alembic upgrade head`, then one `uvicorn --factory shadowchain.app:from_env` process.

## Witness (run by a different party)
`WITNESS_KEY`, `WITNESS_OPERATOR_KEYS` (ShadowChain signing public keys), `WITNESS_DIR`, then
`uvicorn --factory shadowchain.witness:from_env --port 8100`. It has no client authentication:
it only accepts operator-signed checkpoints, but restrict network access. Back up its directory.

## Backup and restore
`pg_dump -Fc "$PSQL_URL" -f backup.dump`; restore into an empty database with `pg_restore -d`.
Keep the two keys separately: without them the restore is incomplete. After restoring, create a
checkpoint; the witness refuses it if witnessed events were lost. Events after the last backup are lost.
`python -m scripts.restore_check` rehearses this on a throwaway cluster with synthetic data.
