# Client entry points and presentation isolation

User-requested change,2026-10-18; working copy D:\Aegis.

## Web

Only localhost18084 is the browser client. The compact224px sidebar,64px top bar,
responsive layout and collapsible security details belong to Aegis. Styles apply to
explicit aegis-control buttons and panel classes. Generic `.aegis-shell button` rules
were removed: they had overridden Element icon backgrounds/masks, padding, avatars
and message/room controls. Messenger remains mounted when Settings is selected.
No Element theme/component internals are reset. JS regression verifies SDK control
background/padding remain unchanged and desktop mode is not wrapped.

## Native endpoint

localhost18083 remains the native WebView2 content endpoint. nginx requires standard
Basic authorization using a random256-bit installation capability. This is NOT a
Matrix account password, admin-issued activation code, private key or KMS session.
Ensure-DesktopAccess.ps1 creates desktop-client.json once and derives the standard
nginx htpasswd verifier into desktop.htpasswd; only the verifier is mounted as a
Docker secret. JSON/verifier stay in ignored ACL-restricted platform runtime files.
The htpasswd `{SHA}` format hashes a random256-bit value, never a human password.
No secret is embedded in an image, JS, source, URL or log.

WPF loads a bounded credential file through Infrastructure (explicit
AEGIS_DESKTOP_CONTENT_CREDENTIALS_FILE or discover the working root above its bin
folder). BasicAuthenticationRequested supplies it automatically ONLY for the exact
configured http://localhost:18083 authority. Challenges elsewhere are cancelled.
Missing local configuration fails without navigating to a password prompt. This
local transport check does not replace OS Hello, device approval or KMS document
policy. Public /version is harmless readiness metadata; internal health uses IPv4.

The old ordinary WPF tab is hidden; the native tab is named Messenger. The configured
main/web origin is18084, distinct from18083; existing origin separation tests remain.
Native overrides to retired loopback18080 are explicitly rejected. A running old
Debug app must be stopped/rebuilt/restarted in VS to answer this new challenge.
Updated Release output is available without killing the active app/VS.

## Retired endpoint and service ports

Ordinary18080 is removed from active Compose. Its old container is stopped and
restart=no, retained with its image as historical rollback material. Start.ps1 enforces
retirement idempotently; no databases, accounts, chats or private keys are removed.
There are six active services. Admin18082, KMS18081 and Synapse18008 remain loopback
service endpoints required by the current architecture; PostgreSQL has no host port.

Restricting the desktop content endpoint and removing a duplicate web UI do not impose
a global Synapse client allowlist. A user with Matrix credentials can still use the
Matrix API through another compatible client. Existing Aegis protected document keys
still require approved access. A same-Windows-user attacker who can read the local
capability or debug WPF is outside this local-content boundary. Network deployment
would require TLS and separately scoped server-side client/access policy.

## Verification

Release build0warnings/errors;233 desktop tests.35 Element tests +1snapshot; TypeScript
and production bundle build. Real WebView2 native protocol/opaque blob probe passes
with synthetic gates, including access to the Basic-protected usercontent frame.
HTTP checks: retired18080 connection refused;18083 without capability401; Matrix-like
credentials401; valid local capability200; browser18084200. No user permissions changed.
The initial attempt to point both desktop origins at18083 failed separation tests;
kept the invariant and selected web18084 as the distinct main origin instead.
An automatic review rejected reverting a configuration value to retired18080; that
operation was not executed. No origin test was removed or weakened.
