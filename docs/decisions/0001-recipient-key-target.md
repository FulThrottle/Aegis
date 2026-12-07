# Recipient key target from dissertation documents

Date: 2026-10-14. Status: selected target under the user's direction to align project instructions with the document description. Implementation migration is not performed by this decision.

## Context

Work takes place in D:\Aegis. The source instruction in docs/references/technical-solution-source.md describes AES-GCM encryption and RSA-OAEP wrapping for the designated recipient. The audited v3 currently wraps to KMS and unwraps on the server. Its passing tests establish the baseline, not compliance with recipient-key custody.

## Target

Generate a fresh AES-256-GCM DEK for every document and authenticate its content/context. Obtain the intended recipient RSA public key through verified registration/directory association; wrap with RSA-OAEP-SHA256. Store the recipient private key only on the recipient client; do not send it to Matrix or KMS.

KMS stores/authorizes release of recipient-encrypted key material and binds it to the recipient, document, expiry and one authorized release session. It does not unwrap the document DEK in the target workflow. Local Windows Hello precedes protected access; after authorized release the recipient client unwraps DEK and verifies/decrypts the document into memory-first text preview.

Matrix carries the protected container and delivery metadata, never raw DEK or plaintext. Retain explicit server-controlled TTL and atomic one-release policy. One-release limits future server authorization, not subsequent human viewing, retained encrypted material or already acquired knowledge.

## Details to design before code migration

- Authenticated recipient enrollment/directory, Matrix/KMS/key association and key substitution/change verification.
- Local private-key protection, lifetime, rotation, recovery and loss handling. Windows Hello alone proves neither TPM key storage nor recipient identity.
- Exact encrypted-key payload, API ownership and replay/idempotency semantics; delivery confirmation and failure recovery.
- Bindings between container, policy, recipient/key identity and registration; package version compatibility and safe transition from existing escrow.
- Source total-container limit of 32 MiB versus current ciphertext-only 32 MiB bound.
- Target validation covering wrong key/recipient, tamper, TTL, one-release concurrency, ambiguous responses, local gate order, memory/preview lifecycle and real Element exchange.

Do not copy the v2 certificate workflow into v3 without checking these requirements. Do not redesign Windows Hello or add attestation as an incidental dependency. The exact mechanism is open for design; the intended recipient-key custody model is no longer an unresolved choice.

## Evidence and claims

The user subsequently authorized implementation. Live v3 now uses recipient wrapping/local unwrap and encrypted-material-only KMS, validated through tests and real HTTP. Historical escrow is not a fallback. For the target, analyze authenticated-key substitution and combined compromise rather than claiming absolute security from the high-level diagram. A malicious authorized endpoint can retain key/plaintext or capture the screen; KMS TTL cannot retract that information.
