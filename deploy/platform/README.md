# Aegis Docker platform

Active local platform since 2026-10-18. Work copy D:\Aegis; original C copy preserved.
Requires running Docker Desktop (Linux containers) and PowerShell7 for convenience
scripts. Server runtimes execute in containers; no host .NET server launch is needed.

## Everyday use

Double-click D:\Aegis\Start-Server.cmd. Stop with Stop-Server.cmd. Both preserve data.
From PowerShell in any directory:

```powershell
& D:\Aegis\deploy\platform\Start.ps1
& D:\Aegis\deploy\platform\Status.ps1
& D:\Aegis\deploy\platform\Stop.ps1
```

Or from this folder: `docker compose up -d --wait`. Rebuild server images with
`./Start.ps1 -Build`. Runtime Element packaging uses the validated webapp from
../element-experiment; rebuilding its source uses that folder's Start-Experiment.ps1
-Build, which now updates the platform's Element service. Source archive/overlay,
checksums and license obligations remain there. Do not treat generated webapp as source.

| Service | Container | Host address |
|---|---|---|
| Custom Element | aegis-platform-element | http://localhost:18083 |
| Admin | aegis-platform-admin | http://localhost:18082 |
| KMS | aegis-platform-kms | http://127.0.0.1:18081 |
| Synapse | aegis-platform-synapse | http://localhost:18008 |
| Aegis Web (Messenger + Settings) | aegis-platform-web | http://localhost:18084 |
| PostgreSQL 16 | aegis-platform-postgres | No host port |

Existing admin username/password are retained. Cookies from the former Windows
process require sign-in again. Desktop Aegis/Windows Hello/private device keys stay
on Windows and use the same public local addresses. The ordinary Element18080 has been retired; Start.ps1 keeps its old container stopped
with restart=no. The native tab is now the only visible desktop messenger.

## Ownership and state

```mermaid
flowchart LR
  Desktop[WPF + Windows Hello] --> Element[Custom Element]
  Element --> Synapse
  Desktop --> KMS
  Browser[Admin browser] --> Admin
  Admin -->|Authenticated internal API| KMS
  KMS -->|whoami + admin API| Synapse
  KMS --> AegisDB[(PostgreSQL: aegis)]
  Synapse --> MatrixDB[(PostgreSQL: synapse)]
```

Admin has no database mount, database password or Synapse service credential. KMS
owns the Aegis data and policy; the authenticated internal admin API has an explicit
method allowlist and does not expose user session authentication. Aegis/Synapse have
separate PostgreSQL databases and roles; PUBLIC cannot connect to either. PostgreSQL
has no published port or external network in normal mode. The database network is
internal; Admin only joins the service network. Public ports bind127.0.0.1 only.

Data volumes: aegis-platform_postgres_data, aegis-platform_kms_state,
aegis-platform_admin_state, and external aegis-platform_synapse_data. The external
Synapse volume was deliberately preserved from migration and must exist on restore.
KMS state includes the external monotonic revision; always restore it together with
its matching database snapshot. Admin state contains persistent DataProtection keys.
Synapse state contains signing identity, media and private configuration.

runtime/secrets contains Docker Compose secret files, outside Git/image builds,
protected with a current-user Windows ACL. Admin authentication hash was retained;
Matrix service credential was transferred once from Windows DPAPI to a secret file.
No secret value is emitted in normal scripts/config diagnostics. Local Compose
secrets are mounted files, not an encrypted external secrets service. Keep runtime
and backups private. Container images contain code only; inspect/config never needs
secret values. Linux admin key-ring is volume-protected, not Windows-DPAPI-encrypted.

Within the explicitly authorized deployment, KMS accesses exactly http://synapse:8008/
instead of host localhost. Its internal-network flag permits that exact address;
it does not allow arbitrary HTTP destinations. Desktop still sends only to its
consented127.0.0.1:18081 KMS endpoint. External access/TLS/production rollout is not
part of this local deployment.

## Migration already completed

Original local-test runtime remains unchanged at its old location. Consistent
migration snapshots: runtime/migration-20261018. KMS20 tables (including revision)
were checked by primary-key ordered SHA256 content, not only row counts. Synapse
used official synapse_port_db with the same pinned server image and signing identity.
users11, rooms2, events54, devices18, access_tokens9 matched the offline source.

Old sandbox Synapse and both old Element containers are stopped, not deleted.
Old Windows KMS/Admin are stopped. Their Start-* scripts route to this platform once
runtime/installed.json exists. Their explicit -Legacy option is for deliberate rollback,
not automatic fallback. Build/test host DLLs without stopping running Docker services.

One-time reproducibility for an independent empty target: initialize secret files with
Initialize-Secrets.ps1 using the old Windows user's DPAPI context; start only postgres
with compose.yaml + compose.test.yaml; take offline SQLite snapshots with
`dotnet run --project ../../tools/PlatformMigration -- snapshot source backup`.
Create the external Synapse volume, copy source runtime with prepare_synapse.py,
then run official synapse_port_db against that copied SQLite. Import KMS with the
PlatformMigration import command (refuses any nonempty target), compare imported
revision with the original external revision, install that revision in kms_state.
Run verification before enabling traffic. Remove the testing override before normal
startup. This procedure is for offline migration, never a routine startup action.

The pinned Synapse migrator has upstream issue19467: its to-device sequence can be
one behind saved stream positions. With Synapse stopped, migration advanced
its sequence to at least existing sequence/stream/inbox/outbox maxima and marked
it called; no stream position rows were deleted. Normal restarts now pass consistency
checks. See validation report for the exact evidence/source.

## Backups and recovery

```powershell
./Backup.ps1
```

This briefly stops Admin/KMS/Synapse writers, captures both PostgreSQL custom-format
dumps, all three state volumes and secret files under an ACL-protected timestamped
runtime/backups directory (UTC folder name), writes SHA256 checksums and restarts
services even on failure. A coordinated backup has been created and both database
dumps were restored into separate temporary databases and counted successfully.

Recovery is an explicit operation on an EMPTY destination: restore secret files with
private permissions, create the external Synapse volume, start only PostgreSQL so the
same roles/databases are initialized, restore aegis.dump and synapse.dump with
pg_restore --exit-on-error, unpack matching kms_state/admin_state/synapse_data archives
into the corresponding empty volumes as root (preserving UID1654/991), then Start.ps1.
Do not mix database and revision backups or unpack over active data. Keep all old
snapshots until manual application checks pass. `docker compose down -v` removes
managed data volumes and is not a stop command. Do not reset/delete existing volumes
to fix a startup error. A fresh installation without legacy data requires separately
provisioning a Matrix admin credential and admin authentication configuration.

## Verification and diagnostics

Status.ps1; `docker compose logs --tail 50 <service>`; KMS /kms/v1/health/ready;
Synapse /health; Admin /Login. Avoid printing secret JSON files or using tokens in
URLs/CLI arguments. API requests carry credentials only in headers/body as designed.
For isolated PG tests use compose.test.yaml (explicit temporary15432 loopback port,
aegis_tests DB only), set AEGIS_TEST_POSTGRES_CONNECTION_FILE to the private test
connection file and filter TestCategory!=SqliteOnly. Restore normal Compose afterward.
Two SQLite-only tests check physical SQLite-file migration/backup; those stay enabled
in the normal SQLite regression run. They are not presented as PostgreSQL evidence.

See ../../docs/validation/docker-platform-2026-10-18.md. Real human Windows Hello/
protected two-account exchange remains its separate manual gate; health/tests do not
prove it passed.

Browser enrollment and protection: [browser-client.md](../../docs/browser-client.md).
The old18080 container/image is retained stopped for historical recovery only; no listener is published.

Current client access boundaries: [client-boundaries.md](../../docs/client-boundaries.md).
Start.ps1 generates the ACL-protected local desktop capability before Compose startup.
After this update restart/rebuild the WPF app; the old binary cannot answer the new
local-content challenge. No new user password or Matrix key is required.
