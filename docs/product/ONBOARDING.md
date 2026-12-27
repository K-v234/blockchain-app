# Customer onboarding (synthetic or sandbox data only)

1. The operator creates your organisation: `python -m shadowchain.admin_cli create-org "Name" you@example.com`.
2. Sign in, open Account and turn on MFA.
3. Administration: add users. Roles: admin, operator (investigates), auditor (exports, audit log), viewer.
4. Set the verification policy: how long before an unsettled operation raises an exception.
5. Connectors: add one per source, with the company that operates it.
6. Create an API key with the operator role; register each payout with `POST /v1/operations` when you initiate it.
7. Work the Exception centre. Exceptions are never closed automatically.
8. Run your own witness (see DEPLOYMENT.md), or at least save checkpoints somewhere the operator cannot write.
9. For an auditor: export the bundle and send the trust file through a separate channel.
