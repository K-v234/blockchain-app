# Five-minute demonstration

Everything shown is synthetic; say so first. The script plays the provider, bank and witness.

## Before the meeting
```
cp .env.example .env          # set the three values; local only
docker compose up --build
python -m scripts.demo http://127.0.0.1:8000 demo-output
```
Sign in with the login the script prints. Keep a terminal in the repository.

## Script
| Time | Show | Say |
|---|---|---|
| 0:00 | nothing yet | "Think of a payment where the provider said paid and you weren't sure." Let them answer. |
| 0:45 | Operations list | One line per expected payment, one status each. |
| 1:30 | supplier-payout timeline | The provider said PAID_OUT and it stayed pending until the bank record arrived. |
| 2:30 | Exceptions, open the conflict | Provider said declined, bank said settled. Owner, state, note. |
| 3:30 | Download proof bundle; verify it, then the tampered copy | Commands below. Editing the file is detected. |
| 4:30 | back to them | "Where would this not fit your day?" Stop talking. |

```
python -m shadowchain.verify demo-output/bundle.json demo-output/trust.json demo-output/witness-log.json
python -m shadowchain.verify demo-output/tampered.json demo-output/trust.json
```

## Say if asked
No real integration yet. The witness in this demo is run by us, so it is not independent here.
The provider's webhook is HMAC: ShadowChain records it, the provider has not signed a proof.
