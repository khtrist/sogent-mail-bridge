# Contributing

1. Use a separate development instance and only fictional mailboxes or an explicitly authorized test mailbox.
2. Build using `dotnet build src/SogentMailBridge.csproj -c Release`.
3. Run `python tests/smoke.py`; test new security boundaries with synthetic fixtures.
4. Document relevant protocol/provider constraints and how a change was validated.
5. Never commit provider credentials, .env, private appsettings, runtime App_Data, real email, logs, screenshots or production hostnames.
6. Do not weaken the immutable outbox, owner approval, TLS or OAuth scope boundaries to make a test pass.

Issues: distinguish confirmed behavior from suggestions. Pull requests should describe risk, tests and limitations. A real provider test must never send mail to an unapproved recipient.
