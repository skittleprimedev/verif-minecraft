# Vérification Minecraft - lecture seule, avec accord explicite du joueur.
# Ce script ne modifie, ne supprime et n'installe rien. Il n'a pas besoin des droits administrateur.
# Il se lance avec la commande générée par staff.cmd.
param(
    [Parameter(Mandatory = $true)][string]$Source,       # dossier (URL ou local) contenant config.json et signatures.json
    [Parameter(Mandatory = $true)][string]$Webhook,      # récap + rapport complet
    [string]$WebhookMods,                                # liste des mods (par défaut : même salon)
    [string]$WebhookLogs,                                # analyse des logs (par défaut : même salon)
    [string]$Code = '-',
    [string]$Staff = '-',
    [string]$Joueur = '-',
    [string]$GameDir                                     # dossier Minecraft supplémentaire, si emplacement inhabituel
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression, System.Net.Http, System.Drawing

$Latin1 = [Text.Encoding]::GetEncoding(28591)
$Findings = New-Object Collections.ArrayList
$ReadErrors = New-Object Collections.ArrayList
$LevelNames = @{ 0 = 'RIEN DÉTECTÉ'; 1 = 'À VÉRIFIER'; 2 = 'SUSPECT'; 3 = 'TRICHE DÉTECTÉE' }
$LevelTags = @{ 0 = 'OK'; 1 = 'A VERIFIER'; 2 = 'SUSPECT'; 3 = 'TRICHE' }

# ---------------------------------------------------------------- Outils

# Retire du texte tout ce qui est personnel ou secret avant de l'écrire dans le rapport.
function Protect-Text([string]$Text, [int]$Max = 220) {
    if (-not $Text) { return '' }
    $t = $Text -replace '[\x00-\x1f]+', ' '
    if ($env:USERPROFILE) { $t = $t -ireplace [regex]::Escape($env:USERPROFILE), '~' }
    $t = $t -ireplace '([\\/]Users[\\/])[^\\/\s"]+', '$1***'
    $t = $t -replace 'eyJ[\w-]+\.[\w-]+(\.[\w-]+)?', '[jeton masqué]'
    $t = $t -ireplace '((access_?token|password|secret)["'']?\s*[:=\s]\s*["'']?)[^\s"'',]+', '$1[masqué]'
    $t = $t -ireplace '\b((session|token)[:=])[^\s"'',]+', '$1[masqué]'
    $t = $t -replace '[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}', '[email masqué]'
    $t = $t.Replace('`', "'").Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

# Pour les extraits de logs et les détails : masque aussi les adresses IP (pas pour les noms de mods, qui ont des versions comme 19.21.0.247).
function Protect-Line([string]$Text, [int]$Max = 220) {
    return Protect-Text ($Text -replace '(?<![\w.-])\d{1,3}(\.\d{1,3}){3}(?![\w.])', '[IP masquée]') $Max
}

function Add-Finding([int]$Level, [string]$Type, [string]$Title, [string]$Detail) {
    $title2 = Protect-Text $Title 150
    foreach ($f in $Findings) { if ($f.Type -eq $Type -and $f.Title -eq $title2) { if ($Level -gt $f.Level) { $f.Level = $Level }; return } }
    [void]$Findings.Add([pscustomobject]@{ Level = $Level; Type = $Type; Title = $title2; Detail = (Protect-Line $Detail 400) })
}

function Add-ReadError([string]$Path, $Err) {
    [void]$ReadErrors.Add((Protect-Line "$Path : $($Err.Exception.Message)" 300))
}

function Get-SourceJson([string]$Name) {
    if ($Source -match '^https://') {
        $client = New-Object Net.WebClient
        $client.Encoding = [Text.Encoding]::UTF8
        try { return ($client.DownloadString($Source.TrimEnd('/') + '/' + $Name) | ConvertFrom-Json) } finally { $client.Dispose() }
    }
    return ([IO.File]::ReadAllText((Join-Path $Source $Name), [Text.Encoding]::UTF8) | ConvertFrom-Json)
}

# Ouvre un fichier même si le jeu est en train de l'utiliser.
function Open-Shared([string]$Path) {
    return New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
}

function Get-Sha1($Stream) {
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $Stream.Position = 0; return ([BitConverter]::ToString($sha.ComputeHash($Stream)) -replace '-', '').ToLower() } finally { $sha.Dispose(); $Stream.Position = 0 }
}

function Read-EntryBytes($Entry) {
    $s = $Entry.Open()
    $m = New-Object IO.MemoryStream
    try { $s.CopyTo($m); return , $m.ToArray() } finally { $s.Dispose(); $m.Dispose() }
}

function Read-EntryText($Entry) { return [Text.Encoding]::UTF8.GetString((Read-EntryBytes $Entry)).TrimStart([char]0xFEFF) }

function Find-CheatByName([string]$Name) {
    foreach ($c in $Sig.cheats) { if ($c.names -and $Name -match $c.names) { return $c } }
    return $null
}

function Find-CheatById([string]$Id) {
    foreach ($c in $Sig.cheats) { if (@($c.ids) -contains $Id) { return $c } }
    return $null
}

# Site d'origine d'un téléchargement (noté par Windows). On ne garde que le nom du site.
function Get-DownloadHost([string]$Path) {
    try {
        $zone = Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop
        foreach ($key in 'HostUrl', 'ReferrerUrl') {
            $line = $zone | Where-Object { $_ -like "$key=http*" } | Select-Object -First 1
            if ($line) { return ([Uri]($line.Substring($key.Length + 1))).Host }
        }
    } catch { }
    return ''
}

# ---------------------------------------------------------------- Lecture d'un mod

function Read-ModArchive($Stream, [int]$Depth, [bool]$Deep) {
    $r = [pscustomobject]@{
        Id = ''; Name = ''; Version = ''; Loader = ''; Classes = 0; ShortClasses = 0; Partial = $false
        Cheats = New-Object Collections.Generic.HashSet[string]
        Words = New-Object Collections.Generic.HashSet[string]
        Nested = New-Object Collections.Generic.HashSet[string]
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $zip = New-Object IO.Compression.ZipArchive($Stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        foreach ($e in $zip.Entries) {
            $n = $e.FullName
            try {
                if ($n -eq 'fabric.mod.json' -or $n -eq 'quilt.mod.json') {
                    $text = Read-EntryText $e
                    $isQuilt = $n -eq 'quilt.mod.json'
                    if ($r.Id -and $isQuilt) { continue }
                    $r.Loader = if ($isQuilt) { 'Quilt' } else { 'Fabric' }
                    try {
                        $j = $text | ConvertFrom-Json
                        if ($isQuilt) { $r.Id = "$($j.quilt_loader.id)"; $r.Name = "$($j.quilt_loader.metadata.name)"; $r.Version = "$($j.quilt_loader.version)" }
                        else { $r.Id = "$($j.id)"; $r.Name = "$($j.name)"; $r.Version = "$($j.version)"; foreach ($p in $j.provides) { if ($p) { [void]$r.Nested.Add("$p") } } }
                    } catch {
                        if ($text -match '"id"\s*:\s*"([^"]+)"') { $r.Id = $Matches[1] }
                        if ($text -match '"version"\s*:\s*"([^"]+)"') { $r.Version = $Matches[1] }
                    }
                }
                elseif (($n -eq 'META-INF/mods.toml' -or $n -eq 'META-INF/neoforge.mods.toml') -and -not $r.Id) {
                    $text = Read-EntryText $e
                    $r.Loader = if ($n -like '*neoforge*') { 'NeoForge' } else { 'Forge' }
                    $at = $text.IndexOf('[[mods]]'); if ($at -ge 0) { $text = $text.Substring($at) }
                    if ($text -match '(?m)^\s*modId\s*=\s*["'']([^"'']+)') { $r.Id = $Matches[1] }
                    if ($text -match '(?m)^\s*displayName\s*=\s*["'']([^"'']+)') { $r.Name = $Matches[1] }
                    if ($text -match '(?m)^\s*version\s*=\s*["'']([^"'']+)') { $r.Version = $Matches[1] }
                }
                elseif ($n -eq 'mcmod.info' -and -not $r.Id) {
                    $text = Read-EntryText $e
                    $r.Loader = 'Forge (ancien)'
                    if ($text -match '"modid"\s*:\s*"([^"]+)"') { $r.Id = $Matches[1] }
                    if ($text -match '"name"\s*:\s*"([^"]+)"') { $r.Name = $Matches[1] }
                    if ($text -match '"version"\s*:\s*"([^"]+)"') { $r.Version = $Matches[1] }
                }
                elseif ($n -like '*.jar') {
                    if ($Depth -ge 3 -or $e.Length -gt 60MB) { $r.Partial = $true; continue }
                    $m = New-Object IO.MemoryStream(, (Read-EntryBytes $e))
                    try { $sub = Read-ModArchive $m ($Depth + 1) $Deep } finally { $m.Dispose() }
                    if ($sub.Id) { [void]$r.Nested.Add($sub.Id) }
                    foreach ($x in $sub.Nested) { [void]$r.Nested.Add($x) }
                    foreach ($x in $sub.Cheats) { [void]$r.Cheats.Add($x) }
                    foreach ($x in $sub.Words) { [void]$r.Words.Add($x) }
                    if ($sub.Partial) { $r.Partial = $true }
                }
                elseif ($n -like '*.class') {
                    $r.Classes++
                    if ($e.Name.Length -le 9 -and $n -notlike 'notch/*') { $r.ShortClasses++ }
                    foreach ($p in $PackageMap.Keys) { if ($n.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { [void]$r.Cheats.Add($PackageMap[$p]) } }
                }
                if ($Deep -and ($n -like '*.class' -or $n -like '*.json')) {
                    if ($e.Length -gt 3MB -or $timer.Elapsed.TotalSeconds -gt 25) { $r.Partial = $true; continue }
                    $body = $Latin1.GetString((Read-EntryBytes $e))
                    if ($WordsRegex.IsMatch($body)) {
                        foreach ($w in $Sig.strings) { if ($body -match $w.regex) { [void]$r.Words.Add($w.label) } }
                    }
                }
            } catch { $r.Partial = $true }
        }
    } finally { $zip.Dispose() }
    if ($r.Name -match '^\$\{') { $r.Name = '' }
    if ($r.Version -match '^\$\{') { $r.Version = '' }
    $c = Find-CheatById $r.Id; if ($c) { [void]$r.Cheats.Add($c.name) }
    if ($r.Name) { $c = Find-CheatByName $r.Name; if ($c) { [void]$r.Cheats.Add($c.name) } }
    return $r
}

# ---------------------------------------------------------------- Recherche des installations

function Get-JavaGames {
    $list = @()
    try { $procs = Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" } catch { Add-ReadError 'Processus Java' $_; return }
    foreach ($p in $procs) {
        $cl = "$($p.CommandLine)"
        if ($cl -notmatch 'minecraft|gameDir|fabricmc|cpw\.mods|prismlauncher|multimc|lunar|badlion|feather') { continue }
        # La ligne de commande contient le jeton de connexion : on n'en extrait que ces champs précis.
        $g = [pscustomobject]@{ Id = $p.ProcessId; Started = $p.CreationDate; GameDir = ''; Version = ''; User = ''; Agents = @(); AddMods = '' }
        if ($cl -match '--gameDir\s+("([^"]+)"|(\S+))') { $g.GameDir = "$($Matches[2])$($Matches[3])" }
        if ($cl -match '--version\s+("([^"]+)"|(\S+))') { $g.Version = "$($Matches[2])$($Matches[3])" }
        if ($cl -match '--username\s+"?(\w{2,16})') { $g.User = $Matches[1] }
        $g.Agents = @([regex]::Matches($cl, '-javaagent:("[^"]+"|[^\s"]+)') | ForEach-Object { Split-Path ($_.Groups[1].Value.Trim('"') -replace '=[^\\/]*$', '') -Leaf })
        if ($cl -match '-Dfabric\.addMods=("[^"]+"|[^\s"]+)') { $g.AddMods = $Matches[1].Trim('"') }
        $list += $g
    }
    return $list
}

function Get-Instances($Games) {
    $found = [ordered]@{}
    $add = {
        param($Path, $Label)
        if (-not $Path) { return }
        try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { return }
        if (-not (Test-Path -LiteralPath $full -PathType Container)) { return }
        $key = $full.ToLower()
        if ($found.Contains($key)) { return }
        # Les noms servent d'identifiant plus loin : ils doivent être uniques.
        $unique = $Label; $k = 2
        while (@($found.Values | ForEach-Object Label) -contains $unique) { $unique = "$Label #$k"; $k++ }
        $found[$key] = [pscustomobject]@{ Path = $full; Label = $unique }
    }
    foreach ($g in $Games) {
        if (-not $g.GameDir) { continue }
        $leaf = Split-Path $g.GameDir -Leaf
        if ($leaf -in '.minecraft', 'minecraft') { $leaf = "$(Split-Path (Split-Path $g.GameDir -Parent) -Leaf)\$leaf" }
        & $add $g.GameDir "Jeu en cours : $leaf"
    }
    & $add $GameDir 'Dossier indiqué'
    $mc = Join-Path $env:APPDATA '.minecraft'
    & $add $mc 'Launcher officiel'
    $profiles = Join-Path $mc 'launcher_profiles.json'
    if (Test-Path -LiteralPath $profiles) {
        try {
            $pj = [IO.File]::ReadAllText($profiles) | ConvertFrom-Json
            foreach ($p in $pj.profiles.PSObject.Properties.Value) {
                if ($p.gameDir) { & $add $p.gameDir "Profil $($p.name)" }
                if ("$($p.javaArgs)" -match '-javaagent|fabric\.addMods') { Add-Finding 2 'Lancement' "Profil avec arguments Java inhabituels : $($p.name)" $p.javaArgs }
            }
        } catch { Add-ReadError $profiles $_ }
    }
    $roots = @(
        @("$env:APPDATA\PrismLauncher\instances", 'Prism'), @("$env:APPDATA\PolyMC\instances", 'PolyMC'), @("$env:APPDATA\MultiMC\instances", 'MultiMC'),
        @("$env:APPDATA\ATLauncher\instances", 'ATLauncher'), @("$env:USERPROFILE\curseforge\minecraft\Instances", 'CurseForge'),
        @("$env:APPDATA\ModrinthApp\profiles", 'Modrinth'), @("$env:APPDATA\com.modrinth.theseus\profiles", 'Modrinth'),
        @("$env:APPDATA\gdlauncher_next\instances", 'GDLauncher'), @("$env:APPDATA\gdlauncher_carbon\data\instances", 'GDLauncher')
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root[0])) { continue }
        foreach ($d in Get-ChildItem -LiteralPath $root[0] -Directory -Force -ErrorAction SilentlyContinue) {
            $dir = $d.FullName
            foreach ($sub in '.minecraft', 'minecraft', 'instance') { if (Test-Path -LiteralPath (Join-Path $dir $sub)) { $dir = Join-Path $dir $sub; break } }
            if ((Test-Path -LiteralPath (Join-Path $dir 'mods')) -or (Test-Path -LiteralPath (Join-Path $dir 'logs'))) { & $add $dir "$($root[1]) : $($d.Name)" }
        }
    }
    & $add "$env:APPDATA\.tlauncher\legacy\Minecraft\game" 'TLauncher'
    foreach ($base in @("$env:USERPROFILE\.lunarclient", 'Lunar'), @("$env:APPDATA\.feather", 'Feather')) {
        if (Test-Path -LiteralPath $base[0]) {
            Get-ChildItem -LiteralPath $base[0] -Directory -Recurse -Depth 5 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'mods' } |
                ForEach-Object { & $add $_.Parent.FullName $base[1] }
        }
    }
    return @($found.Values)
}

# ---------------------------------------------------------------- Analyse des mods

function Get-ModList($Instance, $Extra) {
    $files = @()
    $modsDir = Join-Path $Instance.Path 'mods'
    if (Test-Path -LiteralPath $modsDir) { $files += @(Get-ChildItem -LiteralPath $modsDir -File -Recurse -Force -ErrorAction SilentlyContinue) }
    foreach ($x in $Extra) { if (Test-Path -LiteralPath $x -PathType Leaf) { $files += Get-Item -LiteralPath $x -Force } }
    $out = @()
    foreach ($f in $files) {
        try {
            $fs = Open-Shared $f.FullName
            try {
                # Un mod renommé en .txt ou .dll reste une archive : on regarde le contenu, pas l'extension.
                $isZip = ($fs.ReadByte() -eq 0x50) -and ($fs.ReadByte() -eq 0x4B)
                if (-not $isZip) { if ($f.Extension -eq '.jar') { Add-Finding 1 'Mod' "Fichier .jar illisible : $($f.Name)" 'Le fichier n''est pas une archive valide.' }; continue }
                $sha = Get-Sha1 $fs
            } finally { $fs.Dispose() }
            $out += [pscustomobject]@{
                File = $f.Name; Path = $f.FullName; Instance = $Instance.Label; Size = $f.Length; Modified = $f.LastWriteTime; Created = $f.CreationTime
                Sha1 = $sha; Disabled = ($f.Name -match '\.disabled$'); Odd = ($f.Extension -notin '.jar', '.disabled', '.litemod', '.zip')
                Hidden = [bool]($f.Attributes -band [IO.FileAttributes]::Hidden); From = (Get-DownloadHost $f.FullName)
                Modrinth = ''; Info = $null; Level = 0; Status = ''; Why = @()
            }
        } catch { Add-ReadError $f.FullName $_ }
    }
    return $out
}

# Demande à Modrinth quels fichiers sont des versions officielles (seules les empreintes SHA-1 sont envoyées).
function Set-ModrinthStatus($Mods) {
    $hashes = @($Mods | ForEach-Object Sha1 | Select-Object -Unique)
    if (-not $hashes.Count) { return $true }
    $headers = @{ 'User-Agent' = 'minecraft-mod-check/1.0' }
    try {
        $projects = @{}
        for ($i = 0; $i -lt $hashes.Count; $i += 200) {
            $part = @($hashes[$i..([Math]::Min($i + 199, $hashes.Count - 1))])
            $body = @{ hashes = $part; algorithm = 'sha1' } | ConvertTo-Json
            $res = Invoke-RestMethod 'https://api.modrinth.com/v2/version_files' -Method Post -Body $body -ContentType 'application/json' -Headers $headers -TimeoutSec 30
            foreach ($h in $part) { $v = $res.$h; if ($v) { $projects[$h] = $v.project_id } }
        }
        $titles = @{}
        $ids = @($projects.Values | Select-Object -Unique)
        for ($i = 0; $i -lt $ids.Count; $i += 80) {
            $part = @($ids[$i..([Math]::Min($i + 79, $ids.Count - 1))])
            $q = [Uri]::EscapeDataString('["' + ($part -join '","') + '"]')
            $res = Invoke-RestMethod "https://api.modrinth.com/v2/projects?ids=$q" -Headers $headers -TimeoutSec 30
            foreach ($p in $res) { $titles[$p.id] = $p.title }
        }
        foreach ($m in $Mods) { if ($projects.ContainsKey($m.Sha1)) { $t = $titles[$projects[$m.Sha1]]; $m.Modrinth = if ($t) { $t } else { 'oui' } } }
        return $true
    } catch { Add-ReadError 'Modrinth (vérification des empreintes)' $_; return $false }
}

function Set-ModVerdict($Mod, [bool]$ModrinthOk) {
    $fs = Open-Shared $Mod.Path
    try { $Mod.Info = Read-ModArchive $fs 0 (-not $Mod.Modrinth) } finally { $fs.Dispose() }
    $i = $Mod.Info
    $cheats = @($i.Cheats)
    if (-not $Mod.Modrinth) { $c = Find-CheatByName $Mod.File; if ($c -and $cheats -notcontains $c.name) { $cheats += $c.name } }
    $words = @($i.Words)
    if ($cheats.Count) {
        $Mod.Level = 3; $Mod.Why += "Cheat connu : $($cheats -join ', ')"
    }
    if ($words.Count) {
        $lvl = if ($words.Count -ge $Sig.stringThresholds.cheat) { 3 } elseif ($words.Count -ge $Sig.stringThresholds.suspect) { 2 } else { 1 }
        $Mod.Level = [Math]::Max($Mod.Level, $lvl); $Mod.Why += "Fonctions de triche dans le code : $($words -join ', ')"
    }
    foreach ($r in $Sig.restricted) { if (@($r.ids) -contains $i.Id -or ($r.names -and "$($i.Name) $($Mod.Modrinth) $($Mod.File)" -match $r.names)) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += "Selon ton règlement : $($r.label)" } }
    if (-not $Mod.Modrinth) {
        if ($i.Classes -ge 15 -and ($i.ShortClasses / $i.Classes) -ge 0.6) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += 'Code obfusqué (noms de classes masqués)' }
        if ($ModrinthOk -and @($Sig.popularIds) -contains $i.Id) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += "Se présente comme '$($i.Id)' mais ce fichier n'est pas une version officielle Modrinth" }
    }
    if ($Mod.Odd) { $Mod.Level = [Math]::Max($Mod.Level, 2); $Mod.Why += 'Mod caché sous une autre extension' }
    if ($Mod.Hidden) { $Mod.Level = [Math]::Max($Mod.Level, 2); $Mod.Why += 'Fichier masqué dans Windows' }
    if ($Mod.Disabled -and $Mod.Level -eq 3) { $Mod.Level = 2; $Mod.Why += 'Désactivé actuellement' }
    if ($i.Partial -and -not $Mod.Modrinth) { $Mod.Why += 'Analyse partielle (fichier trop gros ou illisible en partie)' }
    $Mod.Status = if ($Mod.Level) { $LevelTags[$Mod.Level] } elseif ($Mod.Modrinth) { 'OFFICIEL' } else { 'INCONNU' }
    if ($Mod.Level) { Add-Finding $Mod.Level 'Mod' "$($Mod.File) [$($Mod.Instance)]" ($Mod.Why -join ' | ') }
}

# ---------------------------------------------------------------- Logs

function Read-LogText($File) {
    $max = 30MB
    $fs = Open-Shared $File.FullName
    $src = $fs
    try {
        if ($File.Extension -eq '.gz') { $src = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress) }
        $reader = New-Object IO.StreamReader($src, [Text.Encoding]::UTF8)
        $buf = New-Object char[] $max
        $len = $reader.ReadBlock($buf, 0, $max)
        if ($len -eq $max) { [void]$ReadErrors.Add((Protect-Text "$($File.Name) : seuls les 30 premiers Mo ont été lus")) }
        return New-Object string($buf, 0, $len)
    } finally { $src.Dispose(); $fs.Dispose() }
}

function Read-InstanceLogs($Instance, $InstalledIds, $InstalledFiles) {
    $since = (Get-Date).AddDays(-[int]$Cfg.logDays)
    $files = @()
    $logDir = Join-Path $Instance.Path 'logs'
    if (Test-Path -LiteralPath $logDir) {
        $files += @(Get-ChildItem -LiteralPath $logDir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'latest.log', 'debug.log' -or ($_.Name -match '\.log(\.gz)?$' -and $_.LastWriteTime -ge $since) })
    }
    $crash = Join-Path $Instance.Path 'crash-reports'
    if (Test-Path -LiteralPath $crash) { $files += @(Get-ChildItem -LiteralPath $crash -File -Filter *.txt -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since }) }
    $s = [pscustomobject]@{ Instance = $Instance.Label; Files = 0; Users = New-Object Collections.Generic.HashSet[string]; LastSession = $null; Removed = [ordered]@{}; Traces = New-Object Collections.ArrayList; Loaded = 0 }

    foreach ($f in ($files | Sort-Object LastWriteTime -Descending)) {
        try { $text = Read-LogText $f } catch { Add-ReadError $f.FullName $_; continue }
        $s.Files++
        $current = $f.Name -in 'latest.log', 'debug.log'
        if ($f.Name -eq 'latest.log') { $s.LastSession = $f.LastWriteTime }
        $recent = $current -and $f.LastWriteTime -ge (Get-Date).AddDays(-7)
        $when = $f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')

        foreach ($m in [regex]::Matches($text, 'Setting user: (\w{2,16})')) { [void]$s.Users.Add($m.Groups[1].Value) }

        # Messages affichés par un cheat dans le chat. Le reste du chat n'est ni analysé ni transmis.
        if ($ChatRegex) {
            foreach ($m in $ChatRegex.Matches($text)) {
                [void]$s.Traces.Add("$when - $($f.Name) : message de [$($m.Groups[1].Value)] dans le chat")
                Add-Finding 2 'Log' "Message d'un cheat dans le chat : [$($m.Groups[1].Value)]" "$($Instance.Label), $($f.Name), $when"
            }
        }
        $text = [regex]::Replace($text, '(?m)^.*\[CHAT\].*$', '')

        # Mods chargés pendant cette session
        $ids = @{}
        foreach ($m in [regex]::Matches($text, '(?m)^\t- ([a-z][a-z0-9_-]+) (\S+)\r?$')) { $ids[$m.Groups[1].Value] = $m.Groups[2].Value }
        if (-not $ids.Count) {
            foreach ($m in [regex]::Matches($text, 'Loading \d+ mods?: ([^\r\n]+)')) {
                foreach ($part in $m.Groups[1].Value -split ',\s*') { if ($part -match '^([a-z][a-z0-9_-]+)@(\S+)') { $ids[$Matches[1]] = $Matches[2] } }
            }
        }
        if ($f.Name -eq 'latest.log') { $s.Loaded = $ids.Count }
        foreach ($id in $ids.Keys) {
            $c = Find-CheatById $id
            if ($c) {
                [void]$s.Traces.Add("$when - $($f.Name) : $($c.name) chargé ($id $($ids[$id]))")
                Add-Finding $(if ($recent) { 3 } else { 2 }) 'Log' "$($c.name) a été chargé dans le jeu" "$($Instance.Label), $($f.Name), $when"
            }
            if ($id -notin 'minecraft', 'java', 'fabricloader', 'quilt_loader', 'mixinextras' -and $id -notlike 'fabric-*' -and -not $InstalledIds.Contains($id)) {
                if (-not $s.Removed.Contains($id)) { $s.Removed[$id] = $when }
                if ($current) { Add-Finding 1 'Log' "Mod retiré depuis la dernière session : $id" "$($Instance.Label), chargé le $when, absent du dossier mods maintenant" }
            }
        }
        foreach ($m in [regex]::Matches($text, 'Found (?:valid )?mod file "?([^"\r\n]+?\.jar)"?[^\r\n]*')) {
            $jar = Split-Path $m.Groups[1].Value -Leaf
            $c = Find-CheatByName $jar
            if ($c) {
                [void]$s.Traces.Add("$when - $($f.Name) : $jar chargé")
                Add-Finding $(if ($recent) { 3 } else { 2 }) 'Log' "$($c.name) a été chargé dans le jeu" "$($Instance.Label), $($f.Name), $when"
            }
            if ($m.Value -match 'mods ?folder' -and -not $InstalledFiles.Contains($jar)) {
                if (-not $s.Removed.Contains($jar)) { $s.Removed[$jar] = $when }
                if ($current) { Add-Finding 1 'Log' "Mod retiré depuis la dernière session : $jar" "$($Instance.Label), chargé le $when, absent du dossier mods maintenant" }
            }
        }
        # Code d'un cheat mentionné par le jeu (erreurs, mixins...)
        foreach ($p in $PackageMap.Keys) {
            $at = -1
            foreach ($form in $p, $p.Replace('/', '.')) { if ($at -lt 0) { $at = $text.IndexOf($form, [StringComparison]::OrdinalIgnoreCase) } }
            if ($at -ge 0) {
                $from = $text.LastIndexOf("`n", $at) + 1; $to = $text.IndexOf("`n", $at); if ($to -lt 0) { $to = $text.Length }
                $line = Protect-Line $text.Substring($from, $to - $from) 160
                [void]$s.Traces.Add("$when - $($f.Name) : $line")
                Add-Finding 2 'Log' "Code de $($PackageMap[$p]) mentionné dans les logs" "$($Instance.Label), $($f.Name), $when : $line"
            }
        }
    }
    return $s
}

# ---------------------------------------------------------------- Autres traces

function Test-TransparentPng([byte[]]$Bytes) {
    $ms = New-Object IO.MemoryStream(, $Bytes)
    try {
        $bmp = New-Object Drawing.Bitmap($ms)
        try {
            $sum = 0; $n = 0
            $step = [Math]::Max(1, [int]($bmp.Width / 8))
            for ($x = 0; $x -lt $bmp.Width; $x += $step) { for ($y = 0; $y -lt [Math]::Min($bmp.Height, $bmp.Width); $y += $step) { $sum += $bmp.GetPixel($x, $y).A; $n++ } }
            return ($sum / $n) -lt 100
        } finally { $bmp.Dispose() }
    } finally { $ms.Dispose() }
}

function Test-ResourcePacks($Instance) {
    $dir = Join-Path $Instance.Path 'resourcepacks'
    $names = @()
    if (-not (Test-Path -LiteralPath $dir)) { return $names }
    $active = ''
    $opt = Join-Path $Instance.Path 'options.txt'
    if (Test-Path -LiteralPath $opt) { $active = "$(Get-Content -LiteralPath $opt -Encoding UTF8 | Where-Object { $_ -like 'resourcePacks:*' })" }
    $rx = 'assets/minecraft/textures/blocks?/(stone|deepslate|netherrack|dirt|andesite|diorite|granite)\.png$'
    foreach ($p in Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue) {
        if (-not $p.PSIsContainer -and $p.Extension -ne '.zip') { continue }
        $on = $active.Contains($p.Name)
        $names += "$($p.Name)$(if ($on) { ' (actif)' })"
        $clear = 0
        try {
            if ($p.PSIsContainer) {
                foreach ($sub in 'block', 'blocks') {
                    $tex = Join-Path $p.FullName "assets\minecraft\textures\$sub"
                    if (Test-Path -LiteralPath $tex) { foreach ($t in Get-ChildItem -LiteralPath $tex -Filter *.png -File) { if ("assets/minecraft/textures/$sub/$($t.Name)" -match $rx -and (Test-TransparentPng ([IO.File]::ReadAllBytes($t.FullName)))) { $clear++ } } }
                }
            } else {
                $fs = Open-Shared $p.FullName
                try {
                    $zip = New-Object IO.Compression.ZipArchive($fs)
                    foreach ($e in $zip.Entries) { if ($e.FullName -match $rx -and (Test-TransparentPng (Read-EntryBytes $e))) { $clear++ } }
                    $zip.Dispose()
                } finally { $fs.Dispose() }
            }
        } catch { Add-ReadError $p.FullName $_ }
        $state = if ($on) { 'Pack activé.' } else { 'Pack présent mais pas activé.' }
        if ($clear -ge 2) { Add-Finding 3 'Pack' "Pack X-Ray : $($p.Name) [$($Instance.Label)]" "$clear blocs pleins rendus transparents. $state" }
        elseif ($p.Name -match $Sig.resourcePackNames) { Add-Finding 2 'Pack' "Nom de pack suspect : $($p.Name) [$($Instance.Label)]" $state }
    }
    return $names
}

function Test-GameFolders($Instance) {
    foreach ($c in $Sig.cheats) {
        foreach ($name in $c.folders) {
            foreach ($base in $Instance.Path, (Join-Path $Instance.Path 'config')) {
                $d = Join-Path $base $name
                if (Test-Path -LiteralPath $d) { Add-Finding 2 'Dossier' "Dossier de $($c.name) présent [$($Instance.Label)]" "$d, modifié le $((Get-Item -LiteralPath $d -Force).LastWriteTime.ToString('dd/MM/yyyy HH:mm'))" }
            }
        }
    }
    $versions = Join-Path $Instance.Path 'versions'
    $list = @()
    if (-not (Test-Path -LiteralPath $versions)) { return $list }
    foreach ($v in Get-ChildItem -LiteralPath $versions -Directory -Force -ErrorAction SilentlyContinue) {
        $list += $v.Name
        $c = Find-CheatByName $v.Name
        if (-not $c) { $c = $Sig.cheats | Where-Object { @($_.folders) -contains $v.Name } | Select-Object -First 1 }
        if ($c) { Add-Finding 3 'Version' "Client $($c.name) installé : $($v.Name)" $v.FullName; continue }
        $json = Join-Path $v.FullName "$($v.Name).json"; $jar = Join-Path $v.FullName "$($v.Name).jar"
        if (-not (Test-Path -LiteralPath $json)) { continue }
        try {
            $j = [IO.File]::ReadAllText($json) | ConvertFrom-Json
            foreach ($lib in $j.libraries) { $c = Find-CheatByName "$($lib.name)"; if ($c) { Add-Finding 3 'Version' "$($c.name) chargé par la version $($v.Name)" "$($lib.name)" } }
            $want = $j.downloads.client.sha1
            if ($want -and -not $j.inheritsFrom -and (Test-Path -LiteralPath $jar)) {
                $fs = Open-Shared $jar; try { $got = Get-Sha1 $fs } finally { $fs.Dispose() }
                if ($got -ne $want) { Add-Finding 2 'Version' "Jeu modifié : versions\$($v.Name)" 'Le fichier .jar du jeu ne correspond pas à la version officielle.' }
            }
        } catch { Add-ReadError $json $_ }
    }
    return $list
}

function Test-RunningGames($Games, $Mods, $Instances) {
    foreach ($g in $Games) {
        $c = Find-CheatByName $g.Version
        if ($c) { Add-Finding 3 'Jeu en cours' "$($c.name) est lancé" $g.Version }
        foreach ($a in $g.Agents) {
            $c = Find-CheatByName $a
            Add-Finding $(if ($c) { 3 } else { 1 }) 'Jeu en cours' "Agent Java chargé : $a" 'Du code est ajouté au jeu au lancement. Certains launchers le font normalement.'
        }
        if ($g.AddMods) { Add-Finding 2 'Jeu en cours' 'Mods chargés depuis un autre dossier' $g.AddMods }
        try {
            foreach ($m in (Get-Process -Id $g.Id).Modules) {
                $c = Find-CheatByName $m.ModuleName
                if ($c) { Add-Finding 3 'Jeu en cours' "$($c.name) injecté dans le jeu" $m.FileName }
                elseif (-not ($g.GameDir -and $m.FileName.StartsWith($g.GameDir, [StringComparison]::OrdinalIgnoreCase)) -and $m.FileName -match '\\(Downloads|Desktop|Bureau|T.l.chargements)\\') { Add-Finding 2 'Jeu en cours' "DLL chargée depuis un dossier personnel : $($m.ModuleName)" $m.FileName }
            }
        } catch { Add-ReadError 'DLL du jeu en cours' $_ }
        if ($g.GameDir) {
            $modsDir = Join-Path $g.GameDir 'mods'
            if ((Test-Path -LiteralPath $modsDir) -and (Get-Item -LiteralPath $modsDir -Force).LastWriteTime -gt $g.Started.AddMinutes(2)) {
                Add-Finding 2 'Jeu en cours' 'Dossier mods modifié pendant que le jeu tourne' "Jeu lancé à $($g.Started.ToString('HH:mm')), dossier modifié à $((Get-Item -LiteralPath $modsDir -Force).LastWriteTime.ToString('HH:mm'))"
            }
            if (-not (Test-Path -LiteralPath (Join-Path $g.GameDir 'logs\latest.log'))) { Add-Finding 1 'Log' 'latest.log absent alors que le jeu tourne' $g.GameDir }
        }
    }
}

# Hors dossiers Minecraft : seuls les noms correspondant à un cheat connu sont notés, rien d'autre.
function Test-Elsewhere {
    foreach ($p in Get-Process) { $c = Find-CheatByName "$($p.ProcessName).exe"; if ($c) { Add-Finding 3 'Programme' "$($c.name) en cours d'exécution" "$($p.ProcessName).exe" } }
    $ext = '.jar', '.exe', '.zip', '.rar', '.7z', '.dll'
    foreach ($d in "$env:USERPROFILE\Downloads", [Environment]::GetFolderPath('Desktop')) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $d -File -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue) {
            if ($f.Extension -notin $ext) { continue }
            $c = Find-CheatByName $f.Name
            if ($c) { Add-Finding 2 'Fichier' "$($c.name) : $($f.Name)" "Dans $(Split-Path $d -Leaf), daté du $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm'))" }
        }
    }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($drive in [IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady }) {
        $bin = Join-Path $drive.Name "`$Recycle.Bin\$sid"
        if (-not (Test-Path -LiteralPath $bin)) { continue }
        foreach ($i in Get-ChildItem -LiteralPath $bin -Filter '$I*' -File -Force -ErrorAction SilentlyContinue) {
            try {
                $b = [IO.File]::ReadAllBytes($i.FullName)
                if ($b.Length -lt 30) { continue }
                $start = if ([BitConverter]::ToInt64($b, 0) -eq 2) { 28 } else { 24 }
                $orig = ([Text.Encoding]::Unicode.GetString($b, $start, $b.Length - $start) -split "`0")[0]
                $when = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16))
                $leaf = Split-Path $orig -Leaf
                if ([IO.Path]::GetExtension($leaf) -notin $ext) { continue }
                $c = Find-CheatByName $leaf
                if ($c) { Add-Finding 2 'Corbeille' "$($c.name) supprimé : $leaf" "Supprimé le $($when.ToString('dd/MM/yyyy HH:mm'))" }
                elseif ($leaf -like '*.jar' -and $orig -match '\\mods\\' -and $when -gt (Get-Date).AddDays(-1)) { Add-Finding 1 'Corbeille' "Mod supprimé récemment : $leaf" "Supprimé le $($when.ToString('dd/MM/yyyy HH:mm'))" }
            } catch { Add-ReadError 'Corbeille' $_ }
        }
    }
}

# ---------------------------------------------------------------- Envoi

function Send-Webhook([string]$Url, $Embed, [string]$FilePath) {
    $payload = @{ embeds = @($Embed); allowed_mentions = @{ parse = @() } } | ConvertTo-Json -Depth 8 -Compress
    for ($try = 1; $try -le 4; $try++) {
        $client = New-Object Net.Http.HttpClient
        $form = New-Object Net.Http.MultipartFormDataContent
        try {
            $form.Add((New-Object Net.Http.StringContent($payload, [Text.Encoding]::UTF8, 'application/json')), 'payload_json')
            if ($FilePath) {
                $file = New-Object Net.Http.ByteArrayContent(, [IO.File]::ReadAllBytes($FilePath))
                $form.Add($file, 'files[0]', (Split-Path $FilePath -Leaf))
            }
            $res = $client.PostAsync($Url, $form).GetAwaiter().GetResult()
            if ($res.IsSuccessStatusCode) { return }
            $status = [int]$res.StatusCode
            if ($status -ne 429 -and $status -lt 500) { throw "le webhook a répondu $status (supprimé ou invalide ?)" }
            $wait = 3; if ($res.Headers.RetryAfter -and $res.Headers.RetryAfter.Delta) { $wait = [Math]::Min(30, [Math]::Ceiling($res.Headers.RetryAfter.Delta.TotalSeconds) + 1) }
            if ($try -lt 4) { Start-Sleep -Seconds $wait }
        } finally { $form.Dispose(); $client.Dispose() }
    }
    throw "le webhook ne répond pas correctement (code $status)"
}

function New-Embed([string]$Title, $Lines, [int]$Color, [string]$Footer) {
    $sb = New-Object Text.StringBuilder; $shown = 0
    $all = @($Lines)
    foreach ($l in $all) { if ($sb.Length + $l.Length -gt 3700) { break }; [void]$sb.Append($l + "`n"); $shown++ }
    if ($shown -lt $all.Count) { [void]$sb.Append("... et $($all.Count - $shown) ligne(s) de plus dans le rapport joint au récap.") }
    return @{ title = $Title; description = $sb.ToString(); color = $Color; footer = @{ text = $Footer } }
}

# ---------------------------------------------------------------- Programme principal

function Start-Check {
    foreach ($u in $Webhook, $WebhookMods, $WebhookLogs) {
        if ($u -and $u -notmatch '^https://' -and $u -notmatch '^http://(localhost|127\.0\.0\.1)[:/]') { Write-Host 'Adresse de webhook invalide : elle doit commencer par https://' -ForegroundColor Red; return }
    }
    $script:Cfg = Get-SourceJson 'config.json'
    $script:Sig = Get-SourceJson 'signatures.json'
    $script:WordsRegex = New-Object regex((@($Sig.strings | ForEach-Object regex) -join '|'), 'IgnoreCase, Compiled')
    $script:PackageMap = @{}
    foreach ($c in $Sig.cheats) { foreach ($p in $c.packages) { $PackageMap[$p] = $c.name } }
    $tags = @($Sig.cheats | ForEach-Object { $_.chat } | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) })
    $script:ChatRegex = New-Object regex(('\[CHAT\]\s*(?:\u00A7.)*\[(?:\u00A7.)*(' + ($tags -join '|') + ')(?:\u00A7.)*\]'), 'IgnoreCase')

    $dest = @($Webhook, $WebhookMods, $WebhookLogs | Where-Object { $_ } | ForEach-Object { ([Uri]$_).Host } | Select-Object -Unique) -join ', '
    Write-Host ''
    Write-Host "  VÉRIFICATION MINECRAFT - $($Cfg.serverName)" -ForegroundColor Cyan
    Write-Host "  Demandée par : $Staff   |   Code : $Code"
    Write-Host ''
    Write-Host '  Ce que le programme lit :' -ForegroundColor Yellow
    Write-Host '   - tes dossiers Minecraft : mods, versions, packs de textures, configs de cheats'
    Write-Host "   - tes logs Minecraft des $($Cfg.logDays) derniers jours (ton chat n'est pas transmis)"
    Write-Host '   - le jeu en cours : options de lancement et DLL chargées'
    if ($Cfg.extendedScan) { Write-Host '   - les noms de fichiers dans Téléchargements, Bureau et Corbeille, et les programmes ouverts :'; Write-Host '     seuls les noms de cheats connus et les mods supprimés depuis moins de 24 h sont notés' }
    Write-Host ''
    Write-Host '  Ce qui est envoyé :' -ForegroundColor Yellow
    Write-Host "   - au staff (via $dest) : liste des mods, traces trouvées, pseudos Minecraft utilisés"
    Write-Host '   - à Modrinth : les empreintes des mods, pour reconnaître les versions officielles'
    Write-Host ''
    Write-Host '  Jamais lus : mots de passe, comptes, navigateur, messages, photos, documents.'
    Write-Host '  Rien n''est modifié ni installé sur ton PC. Tu peux refuser : rien ne sera envoyé.'
    Write-Host ''
    if ((Read-Host '  Tape OUI pour accepter, autre chose pour refuser').Trim() -ne 'OUI') { Write-Host '  Refusé. Rien n''a été lu ni envoyé.' -ForegroundColor Yellow; return }

    $timer = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "`n  [1/5] Recherche des installations..."
    $games = @(Get-JavaGames)
    $instances = @(Get-Instances $games)

    Write-Host "  [2/5] Lecture des mods ($($instances.Count) installation(s))..."
    $mods = @()
    foreach ($i in $instances) {
        $extra = @($games | Where-Object { $_.AddMods -and $_.GameDir -and $_.GameDir.TrimEnd('\') -eq $i.Path } | ForEach-Object { $_.AddMods -split ';' } | Where-Object { $_ })
        $mods += @(Get-ModList $i $extra)
    }
    $modrinthOk = Set-ModrinthStatus $mods
    $n = 0
    foreach ($m in $mods) {
        $n++; Write-Host "`r        $n / $($mods.Count)   " -NoNewline
        try { Set-ModVerdict $m $modrinthOk } catch {
            Add-ReadError $m.Path $_; $m.Level = 1; $m.Status = 'ILLISIBLE'; $m.Why += 'Impossible de lire ce fichier'
            Add-Finding 1 'Mod' "Mod illisible : $($m.File) [$($m.Instance)]" $_.Exception.Message
        }
    }
    if ($mods.Count) { Write-Host '' }

    Write-Host '  [3/5] Lecture des logs...'
    $logs = @()
    foreach ($i in $instances) {
        $ids = New-Object Collections.Generic.HashSet[string]; $names = New-Object Collections.Generic.HashSet[string]
        foreach ($m in $mods | Where-Object { $_.Instance -eq $i.Label -and -not $_.Disabled }) {
            [void]$names.Add($m.File)
            if ($m.Info) { if ($m.Info.Id) { [void]$ids.Add($m.Info.Id) }; foreach ($x in $m.Info.Nested) { [void]$ids.Add($x) } }
        }
        $logs += Read-InstanceLogs $i $ids $names
    }

    Write-Host '  [4/5] Versions, packs et jeu en cours...'
    $packs = @(); $versions = @()
    foreach ($i in $instances) { $packs += @(Test-ResourcePacks $i); $versions += @(Test-GameFolders $i) }
    Test-RunningGames $games $mods $instances
    if ($Cfg.extendedScan) { Test-Elsewhere }

    # ---- Rapport
    $level = 0; foreach ($f in $Findings) { if ($f.Level -gt $level) { $level = $f.Level } }
    $verdict = $LevelNames[$level]
    if (-not $instances.Count) { $level = 1; $verdict = 'AUCUN MINECRAFT TROUVÉ' }
    $users = @(@($games | ForEach-Object User) + @($logs | ForEach-Object { $_.Users }) | Where-Object { $_ } | Select-Object -Unique)
    $sorted = @($Findings | Sort-Object @{ e = 'Level'; Descending = $true }, Type, Title)
    $unknown = @($mods | Where-Object { $_.Status -eq 'INCONNU' })
    $official = @($mods | Where-Object { $_.Status -eq 'OFFICIEL' })
    $date = Get-Date -Format 'dd/MM/yyyy HH:mm'

    $r = New-Object Collections.Generic.List[string]
    $r.Add("VÉRIFICATION MINECRAFT - $($Cfg.serverName)"); $r.Add("Verdict : $verdict")
    $r.Add("Code : $Code | Joueur annoncé : $Joueur | Staff : $Staff | $date")
    $r.Add("Pseudos vus : $(if ($users) { $users -join ', ' } else { 'aucun' })")
    $r.Add("Jeu en cours : $(if ($games) { @($games | ForEach-Object { "$($_.Version) lancé à $($_.Started.ToString('HH:mm'))" }) -join ', ' } else { 'non' })")
    $r.Add('Un résultat automatique est un indice, pas une preuve : vérifie avant de sanctionner.')
    $r.Add(''); $r.Add("=== ÉLÉMENTS RELEVÉS ($($sorted.Count)) ===")
    foreach ($f in $sorted) { $r.Add("[$($LevelTags[$f.Level])] $($f.Type) - $($f.Title)"); if ($f.Detail) { $r.Add("    $($f.Detail)") } }
    $r.Add(''); $r.Add("=== INSTALLATIONS ($($instances.Count)) ===")
    foreach ($i in $instances) { $r.Add("$($i.Label) : $(Protect-Text $i.Path)") }
    $r.Add(''); $r.Add("=== MODS ($($mods.Count)) ===")
    if (-not $modrinthOk) { $r.Add('Modrinth était injoignable : aucun mod n''a pu être reconnu comme officiel.') }
    foreach ($g in $mods | Group-Object Instance) {
        $r.Add("--- $(Protect-Text $g.Name) ---")
        foreach ($m in $g.Group | Sort-Object @{ e = 'Level'; Descending = $true }, File) {
            $label = if ($m.Info -and $m.Info.Name) { "$($m.Info.Name) $($m.Info.Version)" } else { '(sans nom)' }
            $r.Add("[$($m.Status)] $(Protect-Text $m.File) - $(Protect-Text $label)")
            $r.Add("    id: $(Protect-Text $m.Info.Id 60) | $($m.Info.Loader) | $([Math]::Round($m.Size / 1KB)) Ko | modifié $($m.Modified.ToString('dd/MM/yyyy HH:mm')) | Modrinth: $(if ($m.Modrinth) { Protect-Text $m.Modrinth 80 } else { 'non reconnu' })$(if ($m.From) { " | téléchargé depuis $($m.From)" }) | sha1: $($m.Sha1)")
            foreach ($w in $m.Why) { $r.Add("    > $(Protect-Text $w)") }
        }
    }
    $r.Add(''); $r.Add('=== LOGS ===')
    foreach ($l in $logs) {
        $r.Add("--- $(Protect-Text $l.Instance) --- $($l.Files) fichier(s) lu(s), dernière session : $(if ($l.LastSession) { $l.LastSession.ToString('dd/MM/yyyy HH:mm') } else { 'aucune trace' }), $($l.Loaded) mod(s) chargé(s)")
        foreach ($t in $l.Traces) { $r.Add("    ! $t") }
        foreach ($k in $l.Removed.Keys) { $r.Add("    - mod plus présent : $k (dernier chargement vu le $($l.Removed[$k]))") }
    }
    $r.Add(''); $r.Add("=== VERSIONS ($($versions.Count)) ==="); foreach ($v in $versions) { $r.Add((Protect-Text $v)) }
    $r.Add(''); $r.Add("=== PACKS DE TEXTURES ($($packs.Count)) ==="); foreach ($p in $packs) { $r.Add((Protect-Text $p)) }
    if ($ReadErrors.Count) { $r.Add(''); $r.Add("=== NON VÉRIFIÉ ($($ReadErrors.Count)) ==="); foreach ($e in $ReadErrors) { $r.Add($e) } }
    $safe = "$Code" -replace '[^\w-]', ''; if (-not $safe) { $safe = Get-Date -Format 'yyyyMMdd-HHmmss' }
    $path = Join-Path ([IO.Path]::GetTempPath()) "verif-minecraft-$safe.txt"
    [IO.File]::WriteAllLines($path, $r, (New-Object Text.UTF8Encoding($true)))

    Write-Host '  [5/5] Envoi au staff...'
    $color = [Convert]::ToInt32($Cfg.colors."$level", 16)
    $foot = "Code $Code - Staff : $Staff - $date"
    $top = @($sorted | Select-Object -First 12 | ForEach-Object { "**[$($LevelTags[$_.Level])]** $($_.Type) : ``$($_.Title)``" + $(if ($_.Detail) { "`n> ``$(Protect-Text $_.Detail 180)``" }) })
    if ($sorted.Count -gt 12) { $top += "... et $($sorted.Count - 12) autre(s) dans le rapport joint." }
    if (-not $top.Count) { $top = @('Aucun élément suspect trouvé.') }
    $recap = New-Embed "$verdict - $(Protect-Text $Joueur 60)" $top $color $foot
    $recap.fields = @(
        @{ name = 'Pseudos vus'; value = $(if ($users) { '`' + (Protect-Text ($users -join ', ') 900) + '`' } else { 'aucun' }); inline = $true }
        @{ name = 'Jeu en cours'; value = $(if ($games) { "oui, depuis $($games[0].Started.ToString('HH:mm'))" } else { 'non' }); inline = $true }
        @{ name = 'Mods'; value = "$($mods.Count) au total, $($official.Count) officiels, $($unknown.Count) inconnus, $($mods.Count - $official.Count - $unknown.Count) relevés"; inline = $true }
    )
    if ($ReadErrors.Count) { $recap.fields += @{ name = 'Attention'; value = "$($ReadErrors.Count) élément(s) non vérifié(s), voir la fin du rapport"; inline = $false } }
    $modLines = @($mods | Sort-Object @{ e = 'Level'; Descending = $true }, Status, File | ForEach-Object { "**[$($_.Status)]** ``$(Protect-Text $_.File 90)``$(if ($_.Why) { " - $(Protect-Text ($_.Why -join ' | ') 160)" })" })
    if (-not $modLines.Count) { $modLines = @('Aucun mod installé.') }
    $logLines = @()
    foreach ($l in $logs) {
        $logLines += "**$(Protect-Text $l.Instance 80)** : $($l.Files) fichier(s), dernière session $(if ($l.LastSession) { $l.LastSession.ToString('dd/MM/yyyy HH:mm') } else { 'inconnue' })"
        foreach ($t in $l.Traces | Select-Object -First 15) { $logLines += "> ``$t``" }
        if ($l.Removed.Count) { $logLines += "> Mods plus présents : ``$(Protect-Text (@($l.Removed.Keys) -join ', ') 600)``" }
    }
    if (-not $logLines.Count) { $logLines = @('Aucun log trouvé.') }

    try {
        Send-Webhook $Webhook $recap $path
        Send-Webhook $(if ($WebhookMods) { $WebhookMods } else { $Webhook }) (New-Embed "Mods - $(Protect-Text $Joueur 60)" $modLines $color $foot)
        Send-Webhook $(if ($WebhookLogs) { $WebhookLogs } else { $Webhook }) (New-Embed "Logs - $(Protect-Text $Joueur 60)" $logLines $color $foot)
        Write-Host "`n  Terminé en $([int]$timer.Elapsed.TotalSeconds) s. Le staff a reçu le rapport." -ForegroundColor Green
    } catch {
        Write-Host "`n  Envoi impossible : $($_.Exception.Message)" -ForegroundColor Red
        Write-Host '  Préviens le staff et transmets-lui le fichier ci-dessous.'
    }
    Write-Host "  Copie de ce qui a été envoyé : $path`n"
}

try { Start-Check } catch { Write-Host "`n  Erreur : $($_.Exception.Message)" -ForegroundColor Red; Write-Host "  $($_.InvocationInfo.PositionMessage)" -ForegroundColor DarkGray }
