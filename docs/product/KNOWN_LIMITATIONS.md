# Known limitations
- Synthetic data only; no real integration; no customer has validated the product.
- Six outcomes; no refunds, disputes or beneficiary matching.
- The exception centre and overview re-evaluate every operation on each load; not load tested.
- Time-based exceptions appear when someone opens the centre; there is no scheduler or notification.
- A new bundle has no witness attestation unless the server has a witness URL.
- Screens cover the newest 200 operations and 500 exceptions; no date or currency filters.
- One application process is assumed (rate limits).
- No property-based tests, load tests or database-failure injection.
- Legacy prototype and `assurance/api.py` are still in the repository.
