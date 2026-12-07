# Aegis: current implementation and document requirements

## Desktop preview isolation — 2026-10-27

Aegis.PreviewHost is a separate WPF viewer executable deployed beside the main
application in PreviewHost/. The main client retains authorization, KMS and
decryption, transfers bounded preview content over an inherited anonymous pipe,
and clears owned buffers. The worker renders in a private WebView2 profile and
uses a kill-on-close Windows Job for its children. Closing the preview ends its
process tree. This supersedes earlier descriptions of rendering in the main
process. Manual protected TXT scans found no content markers in the main process
after closing; ordinary Element attachment content remained in its messenger
renderer. Physical RAM/pagefile erasure and all-format cleanup are not claimed.
See validation/preview-memory-cleanup-2026-10-27.md for measurements and limits.


## Desktop navigation update — 2026-10-18

Accepted desktop cleanup removed the separate Documents and legacy ordinary Messenger
controls and handlers. Exactly Messenger and Settings remain. Ignore initial WPF tab
selection during InitializeComponent; unlock Messenger explicitly on Loaded.
Attachment viewing remains in the memory-backed modal AttachmentPreviewWindow.
Shared legacy services/ViewModel remain for separately scoped cleanup. Client/server
Release builds and 233/69 tests passed; user manually checked WPF and reported "seems OK".
See validation/desktop-cleanup-2026-10-18.md; this does not add all-format evidence.

## Client entry points and UI boundary — 2026-10-18

User explicitly retired ordinary Element18080. Active client endpoints are desktop18083
and Aegis Web18084. Legacy container is stopped with restart=no and removed from active
Compose; do not re-enable it during startup/rollback without a new explicit request.
Desktop18083 requires a random local content capability delivered automatically by WPF
BasicAuthenticationRequested, only to the exact localhost18083 authority. Matrix
credentials cannot access its static UI. Public /version is readiness-only. See
[client boundaries](client-boundaries.md). Desktop needs stop/rebuild/restart in VS;
new Release output is available. The obsolete ordinary tab is removed, and the native
experiment is now labelled Messenger. Existing keys and browser profiles are preserved.
Web shell styles target only .aegis-control and its own panels, never Element controls.
This does not claim a global ban on alternative Matrix clients at the Synapse API.


## Standalone browser client — 2026-10-18

User authorized web adaptation with Messenger/Settings tabs, key enrollment/admin
approval, protected upload parameters and internal preview. Aegis Web uses18084;
accepted ordinary Element18080 is preserved separately, native experiment18083 unchanged
in mode. Browser WebAuthn verification + nonextractable WebCrypto signing/recipient keys
is explicitly in scope and supersedes historical browser exclusions. See
[the browser design](browser-client.md) and validation/browser-client-2026-10-18.md.
No production credentials or real biometric ceremonies were used in automated tests.


Updated 2026-10-14. Work only in D:\Aegis. The user authorized full implementation against the diary/report/explanatory-note instruction and selected a new local Matrix stand. The unchanged source is docs/references/technical-solution-source.md; original C comparison and copy baseline remain historical evidence.

## Current server deployment — 2026-10-18

The user-authorized unified Docker platform is active in deploy/platform. PostgreSQL16
has separate Aegis and Synapse databases/roles. KMS owns policy/state and exposes an
authenticated admin API; the Admin container has no database or Synapse credential.
Synapse, custom Element and ordinary-Element compatibility are in the same Compose
project. User start/stop files are at repository root. All public addresses are unchanged
and loopback-only. The exact internal Synapse service address is explicitly allowed
for this topology. Private runtime secret files/volumes replace server Windows DPAPI;
desktop Hello/device keys are unchanged. Offline data and coordinated backup/restore
verification are recorded in validation/docker-platform-2026-10-18.md. Historical
Windows/SQLite instructions below describe the retained rollback/migration baseline.

## Device access follow-up — 2026-10-18

The user authorized a dedicated OS-managed Hello access-signing key and optional TPM,
revising the historical DLL-only/no-device-key plan below. The accepted DLL gates and
ordinary Messenger remain. Settings creates the key/request, Admin approves first/new
key, repeat login signs a fresh challenge automatically. The explicitly consented
experimental Element identity token stays in Aegis memory and goes only through the
local KMS127.0.0.1:18081 to fixed Synapse localhost:18008 whoami. SQLite v6 associates
approved keys and sessions and enforces revocation. Hostname is a label; no TPM/Hello
attestation claim. See device-access.md and its validation report for current flow,
local-only scope and still-pending real OS/manual evidence. Historical activation
instructions below apply only to the preserved unenrolled legacy path.

## Architecture and trust

Client: .NET 8 WPF, App/Presentation/Application/Domain/Infrastructure/Tests. Server: Api/Application/Domain/Infrastructure/Tests, SQLite. Dependencies remain inward; no HTTP or cryptography in Presentation/Application. Existing prebuilt Windows Hello DLL remains the only local gate. Startup authenticates before MainWindow; send/open/enrollment/Messenger use the same gate and retained termination on denial. KMS does not attest Hello.

Messenger locking collapses the native WebView2 control and shows an opaque placeholder before Hello; blur/opacity are not a security boundary. Only successful authorization for the current tab/lock generation reveals it. Element through WebView2 remains the Matrix client. No native Matrix SDK, DOM bridge, host objects or web messages are introduced. Matrix transports Aegis ciphertext; KMS enforces release policy; recipient decrypts locally.

Administrator provisions a full Matrix user ID as the KMS identity and issues a single-use activation code. The client activates an in-memory session, generates RSA-3072, registers SPKI and its SHA-256 fingerprint. PKCS#8 private material is protected with current-user DPAPI in AegisSandbox/Security/RecipientKeys. Enrollment requires an active account and local Hello; server rejects silent replacement and cross-account duplicate keys. Corrupt/missing local private keys fail closed; no silent regeneration on unwrap.

Recipient directory is authenticated through KMS TLS; first use verifies the SPKI fingerprint and pins it in current-user DPAPI storage. Subsequent changed keys fail closed. This trusts the administrator and authenticated directory at first enrollment/use; it is not independent key transparency and does not defeat a malicious directory on first use. Matrix identity association is provisioned; Aegis cannot prove the active account inside Element without a bridge, which is intentionally absent. Users must select matching test accounts.

## Crypto and migration

Fresh random 32-byte DEK, 12-byte nonce, 16-byte tag; AES-256-GCM. RSA-OAEP-SHA256 wraps a 64-byte payload: DEK plus SHA-256(documentId/grant/policy/context). Profile RSA-OAEP-256-RECIPIENT. Recipient verifies release profile, expiry, local key fingerprint and document binding before decrypting. Live KMS stores/releases only RSA ciphertext; it has no private wrapping-key provider and never unwraps a DEK.

V3 framing/AAD remains exact: 32-byte prefix, 16-KiB maximum JSON header, exact header bytes authenticated. Maximum total package is 33,554,432 bytes; conservative ciphertext bound is 33,537,988 bytes including worst-case outer overhead. Inner name/MIME/content are encrypted. Whole-package SHA-256 plus policy/context bind registration and release. Verify GCM before exposing plaintext.

Historical v1/v2 and old escrow helper code remain tested references, not live v3 fallback. Old escrow profile is rejected by the new release path; no automatic conversion or raw-key fallback. Back up original data and treat migration/re-encryption as an explicit separate operation.

## Policy and state

UI chooses TTL 1–1440 minutes and one-open. Server computes expiry from its clock and requested duration (60–86400 seconds); client absolute expiry in the retained wire field is ignored. Activation/refresh retain the existing bounded account-session design.

Registration creates pending delivery. Sender manually attaches the staged .aegis in Element and explicitly confirms or reports failure. Confirmation is a user assertion, not a verified Matrix delivery receipt. UI retains descriptor and path, exposes confirm/fail/revoke/status, and can recover context from an existing protected file after restart. Status is visible only to sender/recipient; mutations authenticate the sender.

One-open atomically consumes a grant and creates one persisted release session. Same operation/session can recover during min(2 minutes, document expiry); the UI retains its operation for 60 seconds after an ambiguous result. Replay preserves denied mutation outcomes. Delivery cannot reset a Redeemed/Revoked/Expired grant. Retry rechecks session replacement/revocation, account and document expiry, then the release service rechecks after reading encrypted material. Consumption precedes rendering; failed rendering never resets a grant.

Authorize, retry, revoke and status HTTP routes are implemented. The client repeats original authorize for recovery, preserving bindings and operation ID. No key is released without an authenticated matching account and valid policy/context.

## UI, preview and transport

Choose file, full Matrix recipient, TTL and one-open; Hello; encrypt/register; stage ciphertext; attach manually; confirm. Recipient clicks/downloads the ciphertext in Element; after validation, WPF switches to Documents and opens that exact package after Hello/KMS, unwraps locally, authenticates GCM, shows text and supports preview close. The retained open button uses the latest completed valid inbound document. Ordinary TXT/PDF/DOCX/XLSX attachments also open from Element: native saving is cancelled synchronously; Messenger is temporarily collapsed before Hello; a bounded one-shot Runtime.evaluate fetch reads only the selected trusted URI into memory. Element creates blob:null in a sandboxed /usercontent/ iframe; Page/Target frame metadata must prove the exact origin/path and parent before evaluating in that isolated frame, with no universal access. A separate modal WebView2 renders escaped extracted text from an intercepted memory response with no-store, scripts disabled and external requests/navigation/downloads blocked. Closing disposes the preview, clears its byte buffer and returns to the existing chat without changing tabs. No DOM inspection, host objects, web messages, persistent bridge or plaintext file staging. Ordinary attachments do not acquire KMS encryption, recipient binding, TTL or one-open policy. Memory/base64/JavaScript strings and browser-internal cache remain limitations; no guaranteed erasure claim.

TXT: bounded strict UTF-8; ordinary PDF: native Windows.Data.Pdf visual page rendering, <=500 pages, width 1400 px, height <=10000 px, total <=120 million pixels/128 MiB PNG bytes and <=16 MiB per page; protected inline PDF retains text extraction; DOCX: main-body text; XLSX: stored values/shared strings, <=100000 cells. Preview <=2000000 characters. Office ZIP parts are preflighted: <=10000 entries, <=16 MiB per part, <=64 MiB total expanded bytes, actual decompression size checked before OpenXml DOM. Ordinary PDF pages preserve visual layout, including scanned pages, with zoom and fit-width controls; page images do not provide interactive PDF forms, links, text selection or vector detail at unlimited zoom. Existing protected inline text preview still gives an empty-text PDF notice. DOCX/XLSX original-format layout awaits a validly licensed stream converter; no OCR/formula execution/Office launch.

Normal preview does not create plaintext files. Underlying buffers use zeroing disposal; preview text is cleared on close, tab change, logout and window close. Generation checks prevent an in-flight open restoring text after close/logout. Clipboard commands/context menu are blocked in the protected preview. Managed strings, WPF internals, screenshots, pagefile and dumps prevent guaranteed erasure claims.

Navigation/download allowlist compares exact scheme, host and effective port; userinfo/non-HTTP schemes/unconfigured ports are blocked. Blob navigation remains blocked. A download of .aegis from an Element blob is accepted only when its embedded origin matches the currently trusted WebView page; bytes still undergo size/framing checks. Real encrypted-room URI behavior remains a manual gate.

Exchange cache is ciphertext only, opaque names, 24-hour opportunistic retention, total-package bound. Active download reservations are excluded from latest-file scanning. WebView cache/download-history cleanup on exit is best effort. Ciphertext retention is distinct from policy TTL.

## Isolation and evidence

Original C project is preserved. Client storage is AegisSandbox; KMS and Matrix settings use AEGIS_SANDBOX_* only. Working-copy Messenger and KMS defaults also use the local stand when no launcher environment is present, including IDE launches. KMS defaults to http://127.0.0.1:18081 only when the sandbox setting is absent; an explicit invalid/unapproved override fails closed, and original AEGIS_KMS_* settings are never used. Start-Client passes explicit child-process settings. New loopback stand: Synapse localhost:18008, Element localhost:18080, KMS 127.0.0.1:18081. Dedicated names, network, runtime data and two test accounts; Docker images pinned by digest. HTTP is explicit local-test scope, not production TLS. See deploy/local-test/README.md.

Automated recipient RSA/DPAPI, pin replacement, SQLite policy/replay/concurrency, architecture and UI recovery tests pass. Real local HTTP exchange succeeds for all four formats with a fake Hello gate. Performance CSV: five warmups plus thirty measured exchanges per format; controlled ciphertext cache marker scan of 140 files finds no marker. This is component evidence, not the ordinary-attachment/encrypted-archive/OS-artifact comparative experiment.

Remaining completion gates: real Windows Hello and two-account WPF/Element encrypted-room flow, blob/download/clipboard/close checks; comparative artifact experiments with equivalent inputs and baseline modes. Record observations honestly in docs/validation; do not call these gates passed from automated tests. TTL/one-open limit future server release, not retained private-key/ciphertext material, knowledge or screen capture. Full endpoint compromise, malicious first-use directory and production hardening remain explicit threat boundaries.

## Separate web administration

The user explicitly authorized an independent web administrator login, user creation, activity and bans. Aegis.Admin.Web is a separate server-side Razor Pages application, localhost:18082, outside WPF and outside the end-user KMS wire API. Desktop Windows Hello remains unchanged. The single bootstrap web admin uses its own password/cookie role, not an ordinary KMS bearer token. A separate backend-only Matrix service credential integrates Synapse Admin API.

Admin operations create/link normal local Matrix/KMS identities, issue Aegis codes, block/unblock, revoke sessions, reset Matrix passwords and show bounded metadata/audit. Block closes KMS first and records pending remote state; unblock enables KMS only after remote success. Revoked KMS sessions/codes/releases never resurrect on unblock. No recipient-key replacement or raw-key release is exposed. Existing Matrix admins are protected from these user-management operations.

Schema v5 stores server-observed KMS last-seen, administrative audit and cross-system sync state. Activity is not proof of online presence, Hello, document reading or message content. Local dashboard has no encrypted-room content view. See docs/admin-web.md for semantics, limits, credentials, startup and verification; docs/validation/admin-web-2026-10-14.md records 54 server/190 desktop tests and 46 HTTP checks. This local single-admin HTTP stand is not LAN/production TLS or a multi-admin identity-management deployment.


## Experimental in-chat protected send — 2026-10-17

The user accepted ordinary Messenger/Windows Hello and requested the four additional
policy capabilities inside Element rather than a separate Documents journey.
An isolated customized Element 1.12.20 now runs on localhost:18083, while ordinary
18080 is unchanged. Source is supplied locally, not served as a web source archive.
The drag/drop upload dialog offers protected send, TTL duration and one release;
recipient comes from the sole peer in a private, encrypted two-member room. Group,
public, space and incomplete rooms are blocked by default in this experimental
client, including rooms with other known historical members. This client policy
does not restrict independent Matrix clients or create server-verifiable membership.

The trusted custom Element calls only /_aegis/v1/document. Experimental WebView2
intercepts this same-origin resource request; no web-message/host-object bridge,
DOM injection, socket listener, generic local-file API or Matrix SDK in WPF. Native
checks selected/unlocked tab, exact origin/referrer, sender/KMS account, request
kind, bounded metadata/body and action; then delegates to existing stream workflows.
Plaintext source bytes remain transient memory. Existing Hello, fresh AES/RSA wrapping
and KMS registration precede return of ciphertext. Only .aegis enters Element upload.
Group/recipient is rechecked before media upload and event send. The KMS itself
continues to authorize recipient/TTL/one-release using its authenticated session;
page-supplied context is trusted client evidence, not independent attestation.

Successful Element send supplies its event ID for KMS delivery confirmation. This
is a trusted-client receipt assertion, not an independently verified Matrix receipt.
Confirmation failure keeps the already sent event and offers same-operation retry
in its menu; no re-encryption/plaintext fallback. Encrypted event metadata contains
non-secret descriptor and stable confirmation/revoke operation IDs, allowing status
and Hello-confirmed revocation after reload. Original Documents controls remain.

Experimental receive cancels native saving, reads trusted .aegis (including opaque
blob:null in Element usercontent) through bounded memory transport, validates and
opens via existing Hello/KMS/local unwrap, and shows modal text without switching
tabs. Only the original tab retains its old download/cache/Documents behavior.
No new plaintext staging or Office renderer. Normal cache/OS-memory limits persist.
Build details, scripts, local corresponding source and instructions are in
deploy/element-experiment/README.md; evidence is in docs/validation/element-send-2026-10-17.md.
