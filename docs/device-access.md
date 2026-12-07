# Device access in the local experiment

Implemented 2026-10-18 in D:\Aegis. No mandatory TPM. Actual hardware protection
is not attested: Settings/Admin display Windows Hello; TPM не перевірено.

## User journey

1. Restart the rebuilt Aegis application and open Месенджер — експеримент.
   Refresh Element if an existing instance still has the old web bundle. Sign in.
2. Open Налаштування. Account and hostname appear automatically. Choose
   Створити ключ і надіслати запит and complete the operating-system Hello prompt.
   Windows creates an access-signing key; a fresh server proof submits registration.
   The private key remains OS-managed and is never exported. Status becomes pending.
3. In http://localhost:18082/Devices the administrator independently verifies the
   requester and chooses Дозволити or Відхилити. No key-copying or chat message.
4. Leave Settings open: pending status polls every15 seconds. After approval,
   Hello signs a fresh challenge and the Aegis session opens automatically. Existing
   separate document-key enrollment retains its Hello gate and may prompt as well.
5. Later logins with this existing approved key use signed Hello challenge proof,
   without another admin request. New key/device requires a new approval. A rename
   only changes the hostname label. Missing keys are never silently regenerated.
6. Admin Відкликати доступ invalidates associated access/refresh/release sessions.
   Settings reflects revocation on its next poll. Previously released content cannot
   be erased. Завершити сеанс Aegis clears local credentials and suspends automatic
   reconnect until explicit retry or a different account is selected.

## Identity and custody boundary

The user explicitly approved sending the experimental Element Matrix token to native
Aegis memory, then only http://127.0.0.1:18081. KMS verifies ownership through only
http://localhost:18008/_matrix/client/v3/account/whoami. Client-supplied account text
alone does not authorize registration. These fixed local destinations are the scope
of consent. No new token logging, disk or database persistence in Aegis. Element's
own existing session storage is unchanged. Acknowledgement to page contains no
KMS credentials. Native origin/referrer/tab/resource/size checks remain fail closed.

Access keys use a separate AegisSandbox.DeviceAccess account namespace under Windows
KeyCredential management. They are separate from DPAPI-protected recipient RSA keys
and document AES DEKs. KeyCredential signs SHA256/PKCS1 challenges. SQLite v6 stores
only public keys, challenge bytes, decisions, key/session links and credential digests.

POST /v1/device-access/challenge: Matrix bearer -> fixed whoami -> provisioned active
account -> two-minute challenge bound to purpose/account/key/hostname/random nonce.
POST /v1/device-access/complete: one-use signature proof -> Pending registration or
approved short-lived session. POST /v1/device-access/status: Matrix bearer + keyId ->
account-bound status. Admin /Devices shares existing authentication/antiforgery.
Legacy activation cannot bypass enrollment once the account has any device key.
Accounts without device enrollment retain legacy server behavior; do not claim global
mandatory device approval across all historical clients/accounts.

No verified TPM or server proof of an OS Hello gesture is claimed. The server verifies
key possession/approval, not hardware attestation. A new key signature does not prove
the rightful human; initial admin verification is essential. Managed/browser/OS memory
erasure is best effort. This is a local experiment, not production deployment.

## Remaining manual evidence

Automated fake-key/gate and real WebView2 checks do not prove the real key API works
on this user's Windows configuration. Validate real create/sign/cancel, pending,
approval, same-key repeat login, new-device approval, rejection/revocation and a
protected exchange with two real accounts. See validation/device-access-2026-10-18.md.
