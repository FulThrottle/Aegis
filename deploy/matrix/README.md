# Aegis Element Web deployment

This compose file hosts Element Web and an HTTPS gateway for the existing Synapse instance.

Start it from the repository root:

```powershell
dotnet run --project .\deploy\matrix\TlsCertificateGenerator\TlsCertificateGenerator.csproj
docker compose -f .\deploy\matrix\docker-compose.element.yml up -d
```

Validate:

```powershell
Invoke-WebRequest -UseBasicParsing https://cryptor.zt:8443/
Invoke-WebRequest -UseBasicParsing https://cryptor.zt:8443/config.json
Invoke-WebRequest -UseBasicParsing https://cryptor.zt:8444/
Invoke-WebRequest -UseBasicParsing https://cryptor.zt:8448/_matrix/client/versions
```

The generator installs `Aegis Development Root CA` only in the current Windows
user's certificate stores. The generated private server key under `tls/` is
ignored by git. This CA is development-only; production requires managed PKI,
certificate rotation, and removal of the direct HTTP port exposure.

## Administrator and approved registration

Create the initial server administrator interactively:

```powershell
.\deploy\matrix\New-MatrixAdmin.ps1
```

Open `https://cryptor.zt:8444`, use homeserver
`https://cryptor.zt:8448`, and sign in with that administrator. The panel can
create the first test user directly.

To approve one registration from Element inside Aegis, generate a single-use,
24-hour token:

```powershell
.\deploy\matrix\New-MatrixRegistrationToken.ps1
```

The script enables token-required registration, keeps the administrator password
out of files, logs out its temporary admin session, and prints the registration
token once. Synapse has no pending-account approval state; possession of this
limited token is the approval.
