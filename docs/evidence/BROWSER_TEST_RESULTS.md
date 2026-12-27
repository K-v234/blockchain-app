# Browser test, 27 December 2026
58/58 checks passed: headless Chromium, app on PostgreSQL 16, witness as a separate process,
synthetic data. No server errors, script errors or tracebacks. Script: `scripts/browser_test.py`.

| Area | Checked |
|---|---|
| Sign-in | redirect, register, wrong password, sign in and out |
| Connectors | bad key, add (signed, HMAC, CSV), secret shown once, rotate, CSV import and size |
| Operations | create, reused reference, timeline, evidence detail, confirm by signed bank event |
| Exceptions | note required, assign, investigate, resolve, filter |
| Administration | checkpoint witnessed, policy version, API key create/revoke, users |
| Proofs | download, offline verify, tampered copy rejected, upload verify |
| Permissions | admin, operator, auditor, viewer; second organisation sees nothing |
| MFA and recovery | wrong code, enrol, sign in with code, recovery code, disabled user |
| Layout | phone width has no page-level sideways scroll |

Not clicked in the browser: mark key compromised, revoke connector, dismiss or reopen an exception
(covered, if at all, by API tests).

## Defects found during this milestone and fixed
Large CSV refused by the screen (413); no way to create an operation on screen; errors shown as raw
JSON on screens; "copy anything secret" banner on actions with no secret; Disable button offered for
owners and disabled users. (The first three were found while preparing the browser run.)

Screenshots are in `screenshots/`.
