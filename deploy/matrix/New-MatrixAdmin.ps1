$ErrorActionPreference = "Stop"

Write-Host "Create the first Synapse server administrator." -ForegroundColor Cyan
Write-Host "The password is entered directly into Synapse and is not stored by this script."
docker exec -it cryptor-matrix register_new_matrix_user `
    -c /data/homeserver.yaml `
    http://localhost:8008
