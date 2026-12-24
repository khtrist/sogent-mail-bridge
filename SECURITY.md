# Security policy and threat model

## Security model

The bridge is a single-operator preview. Every configured mailbox is visible to the authorized read client; the service is not a per-agent/per-mailbox multi-user authorization system. Deploy separate instances for distinct trust boundaries. Do not grant an untrusted client access to sensitive mail.

- Programmatic MCP endpoints require a current OAuth access token, exact resource binding and origin validation (when a browser Origin header is present).
- Authorization code flow requires S256 PKCE and exact client ID, callback URI and resource. The owner explicitly approves send scope. Refresh tokens rotate; reuse can revoke the family.
- IMAP and SMTP require certificate-validated TLS. Host configuration is operator-controlled, not taken from mail or MCP calls. Only allowlisted mailbox IDs are accepted; Zoho accounts must match the exact configured email.
- Email bodies are untrusted input. The server does not fetch remote images, follow links or execute embedded instructions. The response is bounded; untrusted HTML must not be rendered automatically.
- One immutable proposal is bound to an idempotency key. An occupied key cannot be reused for different content. The owner review form requires the private key for approval and displays exact proposal data. Approval expires after 15 minutes. Sending also requires mail:send and a persistent unique claim. Unknown results are never retried automatically.
- Credential and proposal data is AES-GCM encrypted with domain-separated keys derived from a random owner secret. Authentication metadata and approval markers are still private operational data. Protect App_Data from file serving, other users, backups without controls and unauthorized operators.
- The host is a trusted boundary. A process with access to the owner key or writable private state can act as the owner. No HSM, tenant isolation, centrally managed key rotation, HA or full audit-log system is included.
- Global rate limiting and bounded mail reads mitigate basic resource exhaustion; additional perimeter controls are required. Review the maximum proposal counts, retention and disk growth before production.

## Evidence for this preview

The local smoke suite exercises a synthetic server, no live provider: anonymous rejection, Origin rejection, OAuth scope denial and grant, runtime step-up metadata, exact allowlist, immutable idempotency, owner authorization gate, no provider send, refresh rotation and replay revocation. A Release build and NuGet dependency vulnerability listing were run during the initial publication preparation. These checks are not an independent penetration test or a guarantee of security.

Live provider behavior, reverse proxy deployments, regional Zoho endpoints, high concurrency, crash recovery, long-term operation and third-party MCP client interoperability require operator validation. In particular, SMTP Sent append must be enabled only if the provider does not auto-archive. Never expose an unreviewed service to the internet.

## Reporting issues

Use GitHub's private vulnerability reporting feature if available, or contact the repository maintainer privately through their GitHub profile. Include a minimal synthetic reproduction, affected version and impact. Do not post secrets, real mailbox contents, owner keys or identifiable customer details in public issues. Please allow time for confirmation and remediation before disclosure.
