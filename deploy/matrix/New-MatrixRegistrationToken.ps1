param(
    [int]$UsesAllowed = 1,
    [int]$ValidHours = 24,
    [string]$HomeserverConfig = "C:\cryptor-matrix\synapse-data\homeserver.yaml"
)

$ErrorActionPreference = "Stop"

if ($UsesAllowed -lt 1) { throw "UsesAllowed must be positive." }
if ($ValidHours -lt 1) { throw "ValidHours must be positive." }

$config = [System.IO.File]::ReadAllText($HomeserverConfig)
foreach ($setting in @(
    @{ Name = "enable_registration"; Value = "true" },
    @{ Name = "registration_requires_token"; Value = "true" }
)) {
    $pattern = "(?m)^$([regex]::Escape($setting.Name))\s*:.*$"
    $line = "$($setting.Name): $($setting.Value)"
    if ([regex]::IsMatch($config, $pattern)) {
        $config = [regex]::Replace($config, $pattern, $line)
    } else {
        $config += "`r`n$line"
    }
}
[System.IO.File]::WriteAllText($HomeserverConfig, $config)

docker restart cryptor-matrix | Out-Null
Start-Sleep -Seconds 5

$username = Read-Host "Server-admin username (without @cryptor.zt suffix)"
$password = Read-Host "Server-admin password" -AsSecureString
$credential = [pscredential]::new($username, $password)
$plainPassword = $credential.GetNetworkCredential().Password

try {
    $loginBody = @{
        type = "m.login.password"
        identifier = @{ type = "m.id.user"; user = $username }
        password = $plainPassword
        initial_device_display_name = "Aegis registration administration"
    } | ConvertTo-Json -Depth 5

    $login = Invoke-RestMethod `
        -Method Post `
        -Uri "https://cryptor.zt:8448/_matrix/client/v3/login" `
        -ContentType "application/json" `
        -Body $loginBody

    $expiry = [DateTimeOffset]::UtcNow.AddHours($ValidHours).ToUnixTimeMilliseconds()
    $tokenBody = @{
        uses_allowed = $UsesAllowed
        expiry_time = $expiry
        length = 24
    } | ConvertTo-Json

    $headers = @{ Authorization = "Bearer $($login.access_token)" }
    $token = Invoke-RestMethod `
        -Method Post `
        -Uri "https://cryptor.zt:8448/_synapse/admin/v1/registration_tokens/new" `
        -Headers $headers `
        -ContentType "application/json" `
        -Body $tokenBody

    Write-Host "`nRegistration token (show once):" -ForegroundColor Green
    Write-Host $token.token -ForegroundColor Yellow
    Write-Host "Uses allowed: $($token.uses_allowed); valid for $ValidHours hour(s)."

    Invoke-RestMethod `
        -Method Post `
        -Uri "https://cryptor.zt:8448/_matrix/client/v3/logout" `
        -Headers $headers `
        -ContentType "application/json" `
        -Body "{}" | Out-Null
}
finally {
    $plainPassword = $null
    $credential = $null
    $password = $null
}
