# API reference

Bearer token unless marked. Schemas: `/docs` on a running server. Errors are `{"error": ...}`.

| Method | Path |
|---|---|
| GET | `/health` (no token) |
| GET | `/ready` (no token) |
| POST | `/v1/organisations` (no token) |
| POST | `/v1/login` (no token) |
| POST | `/v1/logout` |
| POST | `/v1/mfa/start` |
| POST | `/v1/mfa/confirm` |
| GET | `/v1/users` |
| POST | `/v1/users` |
| POST | `/v1/users/{user_id}/disable` |
| POST | `/v1/users/{user_id}/reset` |
| POST | `/v1/password-reset` (no token) |
| GET | `/v1/api-keys` |
| POST | `/v1/api-keys` |
| POST | `/v1/api-keys/{key_id}/revoke` |
| GET | `/v1/connectors` |
| POST | `/v1/connectors` |
| POST | `/v1/connectors/{connector_id}/rotate` |
| POST | `/v1/connectors/{connector_id}/keys/{key_id}/compromised` |
| POST | `/v1/connectors/{connector_id}/revoke` |
| POST | `/v1/connectors/{connector_id}/import` |
| POST | `/v1/webhooks/{connector_id}` (source signature) |
| POST | `/v1/hooks/{connector_id}` (HMAC) |
| POST | `/v1/operations` |
| GET | `/v1/operations` |
| GET | `/v1/operations/{operation_id}` |
| POST | `/v1/operations/{operation_id}/export` |
| GET | `/v1/exceptions` |
| GET | `/v1/exceptions/{exception_id}` |
| POST | `/v1/exceptions/{exception_id}` |
| GET | `/v1/checkpoints` |
| POST | `/v1/checkpoints` |
| GET | `/v1/log` |
| POST | `/v1/proofs/verify` |
| GET | `/v1/trust` |
| GET | `/v1/keys` |
| GET | `/v1/policy` |
| POST | `/v1/policy` |
| GET | `/v1/audit-log` |

`POST /v1/operations` needs `Idempotency-Key` and `{reference, amount_minor, currency}`.
`POST /v1/exceptions/{id}` takes `{state?, assignee?, note?}`; closing needs a note.
`POST /v1/proofs/verify` takes `{bundle, witness_log?}`.
