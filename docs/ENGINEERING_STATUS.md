# Engineering status (27 December 2026, verification milestone)

**Not production ready. Not certified. Synthetic data only. No customer validation yet.**

## Readiness for a controlled sandbox pilot: conditionally ready
The product workflows work with synthetic data. Before a partner sends anything:
1. set up and test a private TLS-protected host (**not done**);
2. keep sign-up disabled; create the organisation with `admin_cli create-org`;
3. administrators enrol MFA;
4. partner runs the witness and pins keys, or is told there is no independent verification;
5. HMAC/CSV evidence is never presented as proof from the source;
6. sandbox data only, no personal data; adapter for their format written and tested.

## Results
| Check | Result |
|---|---|
| Unit and API tests, SQLite (`discover -s tests`) | 50 passed |
| Settlement evidence core tests | 15 passed |
| Application tests on PostgreSQL 16 | 27 passed |
| Separate-process witness tests (in the 50) | 7 passed |
| Browser test (evidence/BROWSER_TEST_RESULTS.md) | 58/58 passed |
| Backup, restore, re-verify (`scripts.restore_check`) | 41 rows identical; 5 bundles verified before and after; deleted event detected |
| Demo and offline verification | genuine bundle accepted, tampered rejected |
| Malformed-input run against the JSON API | 5 server errors found, fixed; 0 on rerun |
| pip-audit | no known vulnerabilities |

CI status is shown on the pull request. Containers are exercised only in CI.

## Defects fixed this milestone
Security: see product/SECURITY.md. Screens: see evidence/BROWSER_TEST_RESULTS.md.

## Open
Four high items (product/SECURITY.md), product/KNOWN_LIMITATIONS.md, no independent witness operator,
no external security review, no real integration, no load testing.

## Next
Customer interviews using docs/customer/ (none recorded, decision D-0006). Build an adapter only for
a partner who agrees to a pilot. No new features before that.
