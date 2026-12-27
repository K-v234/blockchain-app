# Sandbox data requirements

Sandbox or synthetic only. Remove names, account numbers, card data, phone numbers and UPI IDs.

| Need | Detail |
|---|---|
| Expected payments | your reference, amount in minor units, currency |
| Provider events | raw sample payloads for each status, including failed, returned and duplicate |
| Provider status list | documented meaning of every status; we do not guess |
| Bank-side records | statement or callback sample with the field that links to your reference |
| Authentication | how the provider signs callbacks (method and docs; sandbox secrets only, sent separately) |
| Awkward cases | 10 to 20 examples: late, missing, conflicting, reversed, amount mismatch, with what your team decided |
| Timing | how long after payment you expect settlement |
| Volume | rough daily count |

Current limits: CSV upload up to 500 rows and 1 MB; one reference per payment; no refunds or disputes.
