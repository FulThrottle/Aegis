# Aegis experimental Element

Work only in D:\Aegis. Separate patched Element Web 1.12.20 on localhost:18083,
using dedicated sandbox homeserver localhost:18008. Original Element localhost:18080
is not replaced. WPF experimental tab defaults to 18083, configurable through
AEGIS_SANDBOX_EXPERIMENT_ELEMENT_BASE_URI (distinct HTTPS/loopback origin required).

Start built image: ./Start-Experiment.ps1. Rebuild: ./Start-Experiment.ps1 -Build.
Stop only experiment: ./Stop-Experiment.ps1. Node/nginx digests and upstream SHA-256
are pinned. Full Dockerfile compiles TypeScript and runs focused tests; Runtime.Dockerfile
packages the same validated local output. Generated upstream source, npm files and
webapp are ignored. Upstream license headers are preserved. Complete corresponding
source is supplied locally to this user in element-web-1.12.20, with checked-in overlay,
upstream archive/checksum and build scripts here. No source archive is web-published.
Any future distribution/network deployment needs its corresponding source delivery.

## User flow

Sign in to experimental Element; Settings automatically receives its account. Create
the device key/request there and wait for Admin approval. See ../../docs/device-access.md.
The recipient must also have enrolled. Open a private encrypted personal chat and
drop TXT/PDF/DOCX/XLSX. The upload dialog contains protection, TTL 1вЂ“1440 minutes,
and one key-release session. Hello precedes existing AES/RSA/KMS preparation; only
returned .aegis bytes enter Element's Matrix upload. No plaintext fallback. TTL starts
at server registration. Element confirms its event ID to KMS automatically. Ambiguous
confirmation is retried from the event menu without re-upload/re-encryption. That
menu also offers status and Hello-confirmed revocation. Non-secret operation IDs
in encrypted event metadata preserve confirmation/revocation retries after reload.
Protected receive uses a modal on the same experimental tab. Opaque protected
blobs use the existing trusted Element-frame reader and the existing Hello/KMS
package-open workflow, with no intermediate downloaded file. Group/public/space/
incomplete chats are blocked by this client, and eligibility is rechecked before
file upload/message send. Other Matrix clients are not governed by this UI policy.

## Boundary and limitations

A narrow same-origin /_aegis/v1/document resource protocol is intercepted only by
the experimental WebView. No socket server, DOM injection, native host objects,
WebMessageReceived or local-file API. Bounded memory input and ciphertext/status
output; no KMS token, raw DEK or private key returned to page. Native checks exact
origin/referrer, selected unlocked tab, account match, resource type, action and sizes.
KMS remains authoritative. Our trusted Element supplies its peer/membership context;
a compromised page/client is outside this trust assumption. Standalone browser gets
404 and cannot perform Aegis send. Document request bodies are never proxied to a server. The explicitly authorized
/_aegis/v1/identity route passes the Matrix token to native memory and only the fixed
local KMS127.0.0.1:18081 / Synapse localhost:18008 whoami verifier; no new Aegis token
persistence/logging. Identity/account changes clear the previous Aegis session.

KMS session/recipient keys retain sandbox scope. Experimental .aegis receive is
read directly into bounded memory, including trusted opaque Element blobs; native
saving is cancelled before reading. Existing outbound staging remains ciphertext only. Session persists; browser cache/history
cleanup on app exit is best effort. No guaranteed erasure of browser/OS memory,
pagefile, screen captures or already released content. Protected PDF remains text
extraction; Office layout is not added. Real Hello/two-account exchange still requires
human validation independently of automated probes using fake authentication.


## Protected-send access correction

Element's global no-referrer policy is retained. Only the native Aegis resource
request explicitly uses same-origin referrer, as required by native caller checks.
An inactive/mismatched Aegis account still needs its admin-issued activation code in
Settings; this is separate from native-origin validation. File picker and drag/drop
share the same policy dialog for supported formats. .ipynb remains ordinary Element
attachment handling, explicitly deferred by the user. See the 2026-10-17 access-fix
validation note and regression tests.
