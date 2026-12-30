# Côté staff : prépare la commande à donner au joueur et la copie dans le presse-papiers.
# Les réglages (webhooks compris) restent sur ton PC, dans staff.config.json.
param([switch]$Reglages)

$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'staff.config.json'
$cfg = [ordered]@{ source = ''; webhook = ''; webhookMods = ''; webhookLogs = ''; staff = '' }
if (Test-Path -LiteralPath $file) {
    $saved = [IO.File]::ReadAllText($file) | ConvertFrom-Json
    foreach ($k in @($cfg.Keys)) { if ($saved.$k) { $cfg[$k] = $saved.$k } }
}

function Ask([string]$Key, [string]$Question, [string]$Pattern, [bool]$Optional) {
    while ($true) {
        $now = if ($cfg[$Key]) { ' [Entrée = garder la valeur actuelle]' } else { '' }
        $v = (Read-Host "$Question$now").Trim()
        if (-not $v -and ($cfg[$Key] -or $Optional)) { return }
        if ($Optional -and $v -eq '-') { $cfg[$Key] = ''; return }
        if ($v -match $Pattern) { $cfg[$Key] = $v.TrimEnd('/'); return }
        Write-Host '  Valeur invalide, recommence.' -ForegroundColor Red
    }
}

if ($Reglages -or -not $cfg.source -or -not $cfg.webhook -or -not $cfg.staff) {
    Write-Host "`nRéglages (à faire une seule fois)`n" -ForegroundColor Cyan
    Ask 'source' 'Adresse du dépôt (https://raw.githubusercontent.com/PSEUDO/DEPOT/main)' '^https://\S+$' $false
    Ask 'webhook' 'Webhook du récap' '^https://\S+$' $false
    Ask 'webhookMods' 'Webhook de la liste des mods (vide = même salon, - = effacer)' '^https://\S+$' $true
    Ask 'webhookLogs' 'Webhook des logs (vide = même salon, - = effacer)' '^https://\S+$' $true
    Ask 'staff' 'Ton pseudo staff' '^.{2,30}$' $false
    [IO.File]::WriteAllText($file, ($cfg | ConvertTo-Json))
    Write-Host "`nRéglages enregistrés. Pour les changer : staff.cmd -Reglages`n" -ForegroundColor Green
}

$player = (Read-Host 'Pseudo du joueur à vérifier').Trim() -replace '[^\w .-]', ''
$code = -join ((1..6) | ForEach-Object { 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[(Get-Random -Maximum 32)] })
$q = { param($s) "'" + ("$s" -replace "['\u2018\u2019\u201A\u201B]", "''") + "'" }

$cmd = "& ([scriptblock]::Create((irm $(& $q "$($cfg.source)/scan.ps1")))) -Source $(& $q $cfg.source) -Webhook $(& $q $cfg.webhook)"
if ($cfg.webhookMods) { $cmd += " -WebhookMods $(& $q $cfg.webhookMods)" }
if ($cfg.webhookLogs) { $cmd += " -WebhookLogs $(& $q $cfg.webhookLogs)" }
$cmd += " -Code $(& $q $code) -Staff $(& $q $cfg.staff) -Joueur $(& $q $player)"

# Passe par powershell.exe pour marcher aussi si le joueur colle dans l'invite de commandes (cmd).
$cmd = 'powershell -NoProfile -Command "' + ($cmd -replace '["$`%]', '') + '"'

Set-Clipboard -Value $cmd
Write-Host "`nCode de la vérification : $code" -ForegroundColor Yellow
Write-Host "Commande copiée. Le joueur la colle dans PowerShell ou dans l'invite de commandes :`n"
Write-Host "$cmd`n" -ForegroundColor Gray
