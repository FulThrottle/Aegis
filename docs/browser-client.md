# Aegis Web — local browser client

Real enrollment/admin approval and protected TXT reading in both directions were
confirmed by the user on2026-10-18. See validation/two-way-txt-2026-10-18.md; this
does not establish the remaining negative policy/forensic/all-format observations.

User-authorized implementation, 2026-10-18, working copy D:\Aegis.

## Entry points

- http://localhost:18084 — new Aegis Web, container aegis-platform-web.
- http://localhost:18080 — accepted official Element, preserved separately.
- http://localhost:18083 — desktop experimental Element/native integration.
- http://localhost:18082 — administrator, user table and /Devices.

Start-Server.cmd starts the seven-service Compose platform. No Windows-hosted KMS or
Admin process is required. Windows Hello for the desktop remains local to Windows.

## User journey

The left panel explains document protection and displays the current account/status.
Messenger remains mounted while Settings is selected. Sign in using Element, then
open Settings, choose a browser/device label and select Create key/send request.
The browser requests a real system Passkey ceremony with user verification required.
The administrator independently checks the account and key fingerprint, then approves
the first/new access key in Users or Devices. Polling updates status without opening
biometric prompts. Select Connect to establish an Aegis session. Subsequent access
with that approved key needs a fresh signed challenge and Passkey verification, not
another admin approval. Reject/revoke blocks future connections; revoke invalidates
associated sessions. Explicit logout/account change clears the in-memory session.
A delayed response cannot restore a session after logout or identity change.

Browser device labels are editable descriptions, not verified OS hostnames/MACs.
WebAuthn may use PIN, biometrics, security key or another supported Passkey method;
it does not prove biometric-only use, device TPM storage or attestation.
The current RP ID is localhost and the exact allowed browser origin is
http://localhost:18084. Remote HTTPS hosting requires a deliberate origin/RP deployment
change; arbitrary origins/ports are not automatically trusted.

## Key and token boundaries

Three independent roles: WebAuthn credential (system verification), nonextractable
WebCrypto RSA2048 signing key (access), nonextractable RSA-OAEP3072 key (documents).
CryptoKeys persist in IndexedDB under this origin/account via structured clone.
No private-key export, server private-key storage, MAC-derived keys or silent key
replacement. Administrator sees a public access-key fingerprint and verification
level. This is browser custody, not proof of hardware protection. Browser profile loss
or clearing site data loses the local document key. No recovery/export feature is claimed.

Element's current Matrix token is read through its existing SDK instance, retained
in application memory and sent by the narrow same-origin nginx facade to KMS. KMS
verifies ownership through its fixed Synapse whoami endpoint. Aegis session credentials
stay in memory; they are not added to localStorage/IndexedDB/DB/logs. Element retains
its own existing login/crypto storage. KMS stores session credential hashes.
The proxy exposes only web access/status and document routes, never admin RPC or an
arbitrary backend path; request logging is disabled there and responses are no-store.

KMS schema v7 adds public WebAuthn credentials/counters and short-lived consumed
challenges. WebAuthn's challenge hashes the exact RSA challenge payload (account,
key, purpose, label, random value, expiry). Fido2 4.0.1 validates RP/origin, signature
and required user verification. Keys bound to WebAuthn are rejected by the older
RSA-only completion endpoint (WebProofRequired). The native endpoint/adapter remains
available for native keys. New web credentials are bound before RSA completion to
avoid a temporary RSA-only acceptance window. A failed ceremony never creates an
approved device or session. A first valid request still requires admin verification.

Document recipient enrollment currently permits one immutable public key per account.
An account already enrolled with a different desktop/browser document key fails
closed with an explanation. Multi-device recipient key rotation/recovery is not
implemented; it must not silently replace a key and strand earlier documents.

## Documents

Drag/drop and paperclip use the existing shared upload confirmation: protected send,
TTL1–1440 minutes, one permitted key release and verified individual recipient.
Only complete invite-only encrypted two-member rooms are eligible; group/public/space
rooms are blocked. TXT/PDF/DOCX/XLSX are supported; IPYNB support was explicitly deferred.
The browser uses standard AES256-GCM, fresh DEK/nonce and recipient RSA-OAEP SHA256
wrapping, compatible with the existing v3 desktop container. No plaintext/DEK goes to
KMS. First-use recipient fingerprints are pinned locally; changes stop sending.
The exact native UTC millisecond timestamp format is preserved in package headers.
Size/field/duplicate-key/algorithm checks run before release/decryption.

A protected send/open/revoke asks for a fresh WebAuthn proof. When an Aegis session
is still active this verifies without replacing the session, preserving same-operation
release retry semantics. An ambiguous open retains its operation ID for up to60sec
in memory; a successful open discards it. This retry map is not persistent recovery.
TTL/revocation/one-release are enforced by KMS, not by hiding controls.

File cards open a modal memory preview. Ordinary supported file cards verify access
before asking Element for decrypted attachment bytes. The common download helper
routes to preview; action-bar save is hidden and chat export is disabled in web mode.
Unsupported attachment types have no save fallback. PDF.js4.10.38 renders canvas pages
with a local worker, no native PDF toolbar; Word/Excel use bounded ZIP/XML text
extraction without macros, formulas, HTML or external Office. Office formatting is
not preserved. Maximum package32MiB, text2million characters, ZIP2048parts/64MiB total,
16MiB per part, spreadsheet100000cells, PDF500pages/120million pixels.
Close/logout/account switch removes preview DOM, clears canvases and controlled byte
buffers and destroys PDF resources. Strings, Element's attachment caches, browser/OS
memory and screen content are not guaranteed erased. The application does not create
plaintext temporary document files or download links. No browser-wide forensic cache
absence claim has been established.

Save suppression applies to this client UI. A modified browser, devtools, an authorized
recipient, screen capture, existing Element sessions and compromised origins are outside
that guarantee. This is not DRM and does not erase already released content. Ordinary
Element remains separately available for compatibility; its server permissions are not
converted into a network-wide prohibition on ordinary Matrix messages/media.

## Source and validation

Source overlay: deploy/element-experiment/overlay/apps/web/src/AegisWeb*.ts,
components/structures/AegisWebShell.tsx and the existing shared attachment integration.
Browser/Docker configs: Web.Dockerfile, browser-nginx.conf, aegis-runtime-web.js.
Desktop image sets aegisWeb=false; browser image sets true. Never infer this mode from
user-agent strings or from arbitrary server response data.

See validation/browser-client-2026-10-18.md. Real user Passkey/admin/two-account exchange
is a manual gate; a virtual test authenticator is not evidence of a real biometric event.

Reproducible source image build (pinned upstream archive + checked-in overlay/lockfile):
`deploy/element-experiment/Build-Web.ps1`, Dockerfile target browser. The runtime
Compose build consumes the already validated generated webapp. Do not put runtime
secrets or production profiles in either image build context.

## Canonical browser address

Use http://localhost:18084. Web nginx redirects127.0.0.1 to that exact address
before login/enrollment. WebAuthn RP, IndexedDB keys and Element login storage are
origin-bound:127.0.0.1 is not interchangeable with localhost. No private key or login
credential is copied across origins, and the KMS allowlist is not widened to bypass
this boundary. A key created under the IP origin but never registered needs a new
enrollment at localhost; revoked devices are not restored by this redirect.
