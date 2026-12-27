# Connector guide

| Authentication | What it shows | Level | Offline re-check of the source |
|---|---|---|---|
| ed25519 | The source signed this exact event | E1/E2 | yes |
| hmac | A holder of the shared secret sent it; ShadowChain then signs what it recorded | E1/E2 | **no** |
| csv | A signed-in user uploaded it | E0, cannot confirm | no |

No real bank or payment-provider integration exists. `synthetic-psp` is made up.

## HMAC webhook
POST `/v1/hooks/{id}` with `X-Timestamp` (Unix seconds, 5 minute tolerance) and
`X-Signature` = hex HMAC-SHA256(secret bytes, timestamp + "." + raw body).
Generic body: `{event_id, reference, status, amount_minor, currency, occurred_at}`.
`status`: initiated, authorised, submitted, accepted, settled, failed, reversed.
Re-sending the same event is safe. The same event_id with different contents is quarantined.

## CSV
UTF-8, header exactly `event_id,reference,status,amount_minor,currency,occurred_at`,
up to 500 rows and 1 MB. Each row reports accepted, duplicate or an error.

## Adding an adapter
Write `bytes -> normalized event` in `shadowchain/connectors.py`, register it in `ADAPTERS`,
map the provider's documented statuses explicitly (never guess an unknown one), and test with
captured sandbox fixtures. A provider with its own signing scheme also needs its own
verification function; do not reuse the generic HMAC.

Health (last success, last error, error count) is on the Connectors screen.
