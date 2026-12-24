# Deployment and configuration

## 1. Configure the allowlist

Copy `src/appsettings.example.json` to `src/appsettings.json` (ignored by Git). Set `MailBridge:PublicUrl` to your own HTTPS origin, with no path, query or fragment. For each IMAP/SMTP identity configure an alias, email, provider host and mandatory TLS mode. The example uses non-resolving test domains. Never add fields containing passwords to JSON.

- Port 993 uses implicit TLS; 143 with `ImapStartTls: true` requires STARTTLS.
- Port 587 with `SmtpStartTls: true` requires STARTTLS; port 465 typically uses implicit TLS.
- `SendEnabled` defaults to false. `ArchiveSentIfMissing` defaults to false. Enable append only when you know your SMTP provider does not save copies.
- A changed mailbox identity/endpoint invalidates stored credentials; connect it again.
- For Zoho, configure the exact email addresses under `ZohoMailboxes`, and the provider region (com, eu, in, com.au, jp, ca or sa). The chosen data center must match your account.

## 2. Set private credentials

Generate a random 32-byte owner key via a secure random generator. Store it in a deployment secret/environment variable `MAIL_MCP_TOKEN`; do not commit it. It is both the operator authentication secret and the input to domain-separated encryption keys. Never reuse an existing password. Back it up securely and restrict access to the host.

Start the service with HTTPS configured at Kestrel, or a trusted proxy that re-encrypts to Kestrel. Do not trust arbitrary forwarded headers. Production requests over cleartext HTTP are blocked. Development HTTP is limited to loopback and is not a production configuration. Do not put the development server behind a public proxy.

`App_Data/` holds private state, encrypted credentials and proposals, hashed token lookup keys, authorization records and owner approval markers. Make the directory inaccessible to other users, backup operators without authorization, file-serving middleware and the internet. Run with a minimal service account and only a single process. Use a protected persistent volume; back it up encrypted and restore with the same key. Treat logs and backup snapshots as private.

## 3. Enroll IMAP and SMTP accounts

Open `/owner/mailboxes` on your bridge. Enter the owner key and choose an alias that is already allowlisted. Supply the mailbox provider's existing password or app password, with consent. The server connects over mandatory TLS, verifies read-only Inbox access and saves the credential encrypted with AES-GCM. It never shows the password afterward.

SMTP needs provider support and authorization. Mark `SendEnabled` only for approved sender identities. Validate using `smtp_check` before real sending.

## 4. Enroll Zoho REST accounts

Create your own server-based OAuth client in the official Zoho API Console for your data center. Register the exact callback:
`https://YOUR-BRIDGE/owner/zoho-api/callback`.

Open your bridge at `/owner/zoho-api`. Authenticate with the owner key, enter the OAuth client ID and secret on the first connection, select an allowlisted mailbox and choose whether to request sending. Follow the official provider consent page. The bridge verifies the provider's primary mailbox identity and locates Inbox before activating it.

Requested provider scopes: ZohoMail.accounts.READ, ZohoMail.folders.READ, ZohoMail.messages.READ; with an explicit send selection, ZohoMail.messages.CREATE is also requested. Read and send tokens are stored separately: connect read first, then enable send if needed. No mail is sent during connection.

The region is configured independently of the bridge's own OAuth issuer. Validate official Zoho endpoint and scope documentation for your region before production. The public preview does not claim live coverage of every region.

## 5. Connect an MCP client

Register `https://YOUR-BRIDGE/mcp` as a remote Streamable HTTP MCP endpoint. Use the exact registered `MailBridge:ClientId` and `MailBridge:RedirectUri`. To change clients, configure the new client on a separate instance or revoke old authorizations; this preview supports one registered OAuth client per instance. Allowed web origins are also configurable. The server supports authorization-code with S256 PKCE and refresh tokens; it is not a general dynamic client-registration service.

- `mail:read mail:propose` provides read and draft/proposal access.
- `mail:send` is an additional explicitly consented scope. The requested scope must include it; selecting send does not silently elevate a read-only request.
- `mail:send` does not by itself authorize any individual send. Use the returned owner review URL for every immutable proposal.

## 6. Operate and recover

Verify provider acceptance separately from recipient delivery. If a request times out after a send begins, stop; inspect the provider Sent folder, verify the actual message ID or Zoho ID, and reconcile. A persistent claim prevents repeating the same proposal; there is no automatic resend or claim unlock. A new proposal is a separate human decision.

To revoke all bridge sessions, stop the instance and change its owner secret. Because the secret also derives the storage key, existing credential and proposal ciphertext becomes unreadable; migrate only through an authorized private procedure or enroll accounts again. Rotate provider credentials and remove private files using your own audited retention policy. Do not edit live data files while the server is running.

Use external monitoring and backups; this server has a global 120 requests/minute budget, no multi-tenant isolation, no cluster-safe lifecycle, and no automatic data retention. Treat the public preview as a developer starting point.
