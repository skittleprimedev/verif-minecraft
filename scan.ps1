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
[Net.ServicePointManager]::Expect100Continue = $false
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression, System.Net.Http, System.Drawing

$Latin1 = [Text.Encoding]::GetEncoding(28591)
$Findings = New-Object Collections.ArrayList
$ReadErrors = New-Object Collections.ArrayList
$VersionJars = New-Object Collections.ArrayList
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

function Read-EntryBytes($Entry) {
    $s = $Entry.Open()
    $m = New-Object IO.MemoryStream
    try { $s.CopyTo($m); return , $m.ToArray() } finally { $s.Dispose(); $m.Dispose() }
}

function Find-CheatByName([string]$Name) {
    if (-not $AnyCheat.IsMatch($Name)) { return $null }
    foreach ($c in $Sig.cheats) { if ($c.names -and $Name -match $c.names) { return $c } }
    return $null
}

function Find-CheatById([string]$Id) { if ($Id) { return $CheatIds[$Id] } }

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

# ---------------------------------------------------------------- Moteur rapide
# Compilé au lancement : lit les fichiers sur plusieurs coeurs à la fois. Il ne fait que lire.

$EngineCode = @'
using System; using System.IO; using System.IO.Compression; using System.Text; using System.Text.RegularExpressions;
using System.Collections.Generic; using System.Diagnostics; using System.Security.Cryptography; using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace McVerif {
  public class Jar {
    public string Path = "", Sha1 = "", Error = "", Id = "", Name = "", Version = "", Loader = "";
    public bool IsZip, Partial, Deep = true; public int Classes, ShortClasses;
    public HashSet<string> Cheats = new HashSet<string>(), Words = new HashSet<string>(), Nested = new HashSet<string>(), Names = new HashSet<string>();
  }
  public class Log {
    public string Path = "", Error = ""; public bool Truncated;
    public HashSet<string> Users = new HashSet<string>(), ChatTags = new HashSet<string>(), Files = new HashSet<string>(), FolderFiles = new HashSet<string>();
    public Dictionary<string, string> Loaded = new Dictionary<string, string>(), Nested = new Dictionary<string, string>(), Packages = new Dictionary<string, string>();
  }
  public static class Engine {
    static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
    static ParallelOptions Par() { var o = new ParallelOptions(); o.MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount - 1); return o; }
    static FileStream Open(string p) { return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16); }

    // ---- Mods
    public static int Done, Total;
    public static Task<Jar[]> HashAsync(string[] paths) { Done = 0; Total = paths.Length; return Task.Run(() => Hash(paths)); }
    public static Task ScanAsync(Jar[] jars, string[] labels, string[] patterns, string[] packages, string[] names, int maxMs) { Done = 0; Total = jars.Length; return Task.Run(() => Scan(jars, labels, patterns, packages, names, maxMs)); }

    // Une archive sans extension de mod n'est retenue que si elle contient du code Java ou une fiche de mod.
    static bool LooksLikeMod(Stream f, string path) {
      string n = path.ToLowerInvariant();
      if (n.EndsWith(".jar") || n.EndsWith(".jar.disabled") || n.EndsWith(".litemod")) return true;
      f.Position = 0;
      try { using (var z = new ZipArchive(f, ZipArchiveMode.Read, true)) foreach (var e in z.Entries) if (e.FullName.EndsWith(".class") || e.FullName == "fabric.mod.json" || e.FullName == "mcmod.info" || e.FullName == "META-INF/mods.toml") return true; } catch { }
      return false;
    }

    public static Jar[] Hash(string[] paths) {
      var res = new Jar[paths.Length];
      Parallel.For(0, paths.Length, Par(), i => {
        var j = new Jar(); j.Path = paths[i]; res[i] = j;
        try {
          using (var f = Open(paths[i])) {
            j.IsZip = f.ReadByte() == 0x50 && f.ReadByte() == 0x4B && LooksLikeMod(f, paths[i]);
            f.Position = 0;
            if (j.IsZip && f.Length > 500L << 20) j.Error = "fichier de plus de 500 Mo, non analysé";
            else if (j.IsZip) using (var sha = SHA1.Create()) j.Sha1 = BitConverter.ToString(sha.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
          }
        } catch (Exception e) { j.Error = e.Message; }
        System.Threading.Interlocked.Increment(ref Done);
      });
      return res;
    }

    class Words {
      public string[] Labels; public Regex[] Rx; public Regex Any; public HashSet<string> Seen = new HashSet<string>(); public Jar Jar;
      public void Add(string s) { Seen.Add(s); if (Seen.Count > 40000) Flush(); }
      public void Flush() {
        if (Seen.Count == 0) return;
        Test(string.Join("\n", Seen)); Seen.Clear();
      }
      public void Test(string text) {
        if (!Any.IsMatch(text)) return;
        for (int i = 0; i < Rx.Length; i++) if (!Jar.Words.Contains(Labels[i]) && Rx[i].IsMatch(text)) Jar.Words.Add(Labels[i]);
      }
    }

    public static void Scan(Jar[] jars, string[] labels, string[] patterns, string[] packages, string[] packageNames, int maxMs) {
      var all = Stopwatch.StartNew();
      var opt = RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
      var rx = new Regex[patterns.Length];
      for (int i = 0; i < rx.Length; i++) rx[i] = new Regex(patterns[i], opt);
      var any = new Regex(string.Join("|", patterns), opt);
      Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(jars, true), Par(), j => {
        if (all.ElapsedMilliseconds > maxMs) { j.Error = "temps d'analyse dépassé, mod non lu"; System.Threading.Interlocked.Increment(ref Done); return; }
        var w = new Words(); w.Labels = labels; w.Rx = rx; w.Any = any; w.Jar = j;
        try { using (var f = Open(j.Path)) ScanZip(f, 0, j, w, packages, packageNames, Stopwatch.StartNew()); w.Flush(); }
        catch (Exception e) { j.Error = e.Message; }
        System.Threading.Interlocked.Increment(ref Done);
      });
    }

    static byte[] Bytes(ZipArchiveEntry e) { using (var s = e.Open()) using (var m = new MemoryStream((int)Math.Min(e.Length, 1 << 26))) { s.CopyTo(m); return m.ToArray(); } }
    static string Clean(object o) { var s = o as string ?? ""; return s.StartsWith("${") ? "" : s; }
    static string Find(string t, string rx) { var m = Regex.Match(t, rx, RegexOptions.Multiline); return m.Success ? Clean(m.Groups[1].Value) : ""; }

    static void ScanZip(Stream s, int depth, Jar j, Words w, string[] pk, string[] pn, Stopwatch t) {
      string id = "", name = "", ver = "", loader = "";
      using (var zip = new ZipArchive(s, ZipArchiveMode.Read, true)) foreach (var e in zip.Entries) {
        string n = e.FullName;
        try {
          bool cls = n.EndsWith(".class", StringComparison.OrdinalIgnoreCase), json = n.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
          if (n == "fabric.mod.json" || (n == "quilt.mod.json" && id == "")) {
            string x = Encoding.UTF8.GetString(Bytes(e)).TrimStart('\uFEFF'); bool q = n[0] == 'q';
            loader = q ? "Quilt" : "Fabric";
            try {
              var d = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(x); object v;
              if (q) { d = (Dictionary<string, object>)d["quilt_loader"]; if (d.TryGetValue("metadata", out v) && v is Dictionary<string, object>) { object nm; if (((Dictionary<string, object>)v).TryGetValue("name", out nm)) name = Clean(nm); } }
              else if (d.TryGetValue("name", out v)) name = Clean(v);
              if (d.TryGetValue("id", out v)) id = Clean(v);
              if (d.TryGetValue("version", out v)) ver = Clean(v);
              if (d.TryGetValue("provides", out v) && v is object[]) foreach (var p in (object[])v) if (p is string) j.Nested.Add((string)p);
            } catch { id = Find(x, "\"id\"\\s*:\\s*\"([^\"]+)\""); ver = Find(x, "\"version\"\\s*:\\s*\"([^\"]+)\""); name = Find(x, "\"name\"\\s*:\\s*\"([^\"]+)\""); }
          } else if ((n == "META-INF/mods.toml" || n == "META-INF/neoforge.mods.toml") && id == "") {
            string x = Encoding.UTF8.GetString(Bytes(e)); int at = x.IndexOf("[[mods]]", StringComparison.Ordinal); if (at > 0) x = x.Substring(at);
            loader = n.Contains("neoforge") ? "NeoForge" : "Forge";
            id = Find(x, "^\\s*modId\\s*=\\s*[\"']([^\"']+)"); name = Find(x, "^\\s*displayName\\s*=\\s*[\"']([^\"']+)"); ver = Find(x, "^\\s*version\\s*=\\s*[\"']([^\"']+)");
          } else if (n == "mcmod.info" && id == "") {
            string x = Encoding.UTF8.GetString(Bytes(e)); loader = "Forge (ancien)";
            id = Find(x, "\"modid\"\\s*:\\s*\"([^\"]+)\""); name = Find(x, "\"name\"\\s*:\\s*\"([^\"]+)\""); ver = Find(x, "\"version\"\\s*:\\s*\"([^\"]+)\"");
          } else if (n.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) {
            if (depth >= 4 || e.Length > 80L << 20) { j.Partial = true; continue; }
            using (var m = new MemoryStream(Bytes(e))) ScanZip(m, depth + 1, j, w, pk, pn, t);
          }
          if (cls) {
            j.Classes++;
            if (e.Name.Length <= 9 && !n.StartsWith("notch/", StringComparison.Ordinal)) j.ShortClasses++;
            for (int i = 0; i < pk.Length; i++) if (n.StartsWith(pk[i], StringComparison.OrdinalIgnoreCase)) j.Cheats.Add(pn[i]);
          }
          if (j.Deep && (cls || json)) {
            if (e.Length > 4 << 20 || t.Elapsed.TotalSeconds > 20) { j.Partial = true; continue; }
            var b = Bytes(e);
            if (json) w.Test(Encoding.UTF8.GetString(b)); else if (!Pool(b, w)) w.Test(Latin1.GetString(b));
          }
        } catch { j.Partial = true; }
      }
      if (depth == 0) { j.Id = id; j.Name = name; j.Version = ver; j.Loader = loader; } else if (id != "") j.Nested.Add(id);
      if (name != "") j.Names.Add(name);
    }

    // Lit uniquement les textes d'une classe Java (noms, messages), sans décoder le reste.
    static bool Pool(byte[] b, Words w) {
      if (b.Length < 10 || b[0] != 0xCA || b[1] != 0xFE || b[2] != 0xBA || b[3] != 0xBE) return false;
      int n = (b[8] << 8) | b[9], p = 10;
      for (int i = 1; i < n; i++) {
        if (p + 2 >= b.Length) return false;
        switch (b[p]) {
          case 1: int l = (b[p + 1] << 8) | b[p + 2]; if (p + 3 + l > b.Length) return false; if (l >= 3) w.Add(Latin1.GetString(b, p + 3, l)); p += 3 + l; break;
          case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18: p += 5; break;
          case 5: case 6: p += 9; i++; break;
          case 7: case 8: case 16: case 19: case 20: p += 3; break;
          case 15: p += 4; break;
          default: return false;
        }
      }
      return true;
    }

    // ---- Logs
    static readonly Regex Top = new Regex(@"^\t- ([a-z][a-z0-9_-]+) (\S+)", RegexOptions.Compiled), Sub = new Regex(@"^\t[ |]*(?:\\|\|)-- ([a-z][a-z0-9_-]+) (\S+)", RegexOptions.Compiled);
    static readonly Regex OldList = new Regex(@"Loading \d+ mods?: (.+)$", RegexOptions.Compiled), OldItem = new Regex(@"([a-z][a-z0-9_-]+)@([^\s,]+)", RegexOptions.Compiled);
    static readonly Regex User = new Regex(@"Setting user: (\w{2,16})", RegexOptions.Compiled), ModFile = new Regex("ound (?:valid )?mod file \"?([^\"]+?\\.jar)", RegexOptions.Compiled);

    public static Log[] ReadLogs(string[] paths, string chatPattern, string[] packages) {
      var chat = new Regex(chatPattern, RegexOptions.Compiled | RegexOptions.IgnoreCase);
      var parts = new List<string>(); foreach (var p in packages) parts.Add(Regex.Escape(p).Replace("/", "[./]"));
      var pack = new Regex(string.Join("|", parts), RegexOptions.Compiled);
      var res = new Log[paths.Length];
      Parallel.For(0, paths.Length, Par(), i => {
        var g = new Log(); g.Path = paths[i]; res[i] = g; long total = 0;
        try {
          using (var f = Open(paths[i])) using (Stream src = paths[i].EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? (Stream)new GZipStream(f, CompressionMode.Decompress) : f)
          using (var r = new StreamReader(src, Encoding.UTF8)) {
            string x; Match m;
            while ((x = r.ReadLine()) != null) {
              total += x.Length; if (total > 80L << 20) { g.Truncated = true; break; }
              // Le chat est ignoré, sauf les messages affichés par un cheat connu.
              if (x.IndexOf("[CHAT]", StringComparison.Ordinal) >= 0) { m = chat.Match(x); if (m.Success) g.ChatTags.Add(m.Groups[1].Value); continue; }
              if (x.Length > 3 && x[0] == '\t') {
                if ((m = Top.Match(x)).Success) { g.Loaded[m.Groups[1].Value] = m.Groups[2].Value; continue; }
                if ((m = Sub.Match(x)).Success) { g.Nested[m.Groups[1].Value] = m.Groups[2].Value; continue; }
              }
              if (x.IndexOf("Setting user: ", StringComparison.Ordinal) >= 0 && (m = User.Match(x)).Success) g.Users.Add(m.Groups[1].Value);
              if (x.IndexOf("Loading ", StringComparison.Ordinal) >= 0 && (m = OldList.Match(x)).Success) foreach (Match k in OldItem.Matches(m.Groups[1].Value)) g.Loaded[k.Groups[1].Value] = k.Groups[2].Value;
              if (x.IndexOf("mod file ", StringComparison.Ordinal) >= 0 && (m = ModFile.Match(x)).Success) {
                string file = m.Groups[1].Value; file = file.Substring(file.LastIndexOfAny(new[] { '\\', '/' }) + 1); g.Files.Add(file);
                if (Regex.IsMatch(x, "mods ?folder", RegexOptions.IgnoreCase)) g.FolderFiles.Add(file);
              }
              if ((m = pack.Match(x)).Success) { string key = m.Value.Replace('.', '/'); if (!g.Packages.ContainsKey(key)) g.Packages[key] = x; }
            }
          }
        } catch (Exception e) { g.Error = e.Message; }
      });
      return res;
    }

    // ---- Recherche des dossiers Minecraft (noms de dossiers uniquement)
    static readonly Regex Known = new Regex(@"minecraft|mojang|modrinth|rinth|theseus|prism|multimc|polymc|curse|atlauncher|gdlauncher|lunar|badlion|feather|labymod|tlauncher|sklauncher|technic|ftb|salwyrr|norisk|hmcl|paladium|cosmic|essential|fabric|forge|quilt|launcher|client$|modpack", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    static readonly HashSet<string> Skip = new HashSet<string>(new[] { "assets", "libraries", "saves", "natives", "screenshots", "shaderpacks", "resourcepacks", "cache", "caches", "code cache", "gpucache", "cacheddata", "jre", "jdk", "runtime", "java", "node_modules", ".git", "backups", "crash-reports", "logs", "config", "kubejs", "defaultconfigs", "schematics", "datapacks", "temp", "tmp",
      "windows", "program files", "program files (x86)", "programdata", "users", "$recycle.bin", "system volume information", "recovery", "steamapps", "steamlibrary" }, StringComparer.OrdinalIgnoreCase);

    public static bool IsModDir(string p) {
      string n = Path.GetFileName(p).ToLowerInvariant();
      return n == "mods" || n == "user-mods" || n == "coremods" || n == "fabricmods" || (n.StartsWith("addons") && p.IndexOf("labymod", StringComparison.OrdinalIgnoreCase) >= 0);
    }
    static string[] Dirs(string p) { try { return Directory.GetDirectories(p); } catch { return new string[0]; } }

    static bool Test(string p, string[] sub, bool strict) {
      bool mods = false, other = false, versions = false;
      foreach (var d in sub) {
        string n = Path.GetFileName(d).ToLowerInvariant();
        if (IsModDir(d)) mods = true;
        else if (n == "versions") { versions = true; other = true; }
        else if (n == "config" || n == "saves" || n == "logs" || n == "resourcepacks" || n == "libraries") other = true;
      }
      if (strict) return mods && other;
      return mods || File.Exists(Path.Combine(p, "logs\\latest.log")) || Directory.Exists(Path.Combine(p, "logs\\game")) || (versions && (File.Exists(Path.Combine(p, "options.txt")) || File.Exists(Path.Combine(p, "launcher_profiles.json"))));
    }

    static bool HasJar(string p, int depth) {
      try { foreach (var f in Directory.EnumerateFiles(p, "*.jar*")) return true; foreach (var f in Directory.EnumerateFiles(p, "*.litemod")) return true; } catch { return false; }
      if (depth > 0) { int n = 0; foreach (var d in Dirs(p)) { if (++n > 50) break; if (HasJar(d, depth - 1)) return true; } }
      return false;
    }
    // Écarte les autres jeux qui ont eux aussi un dossier "mods" (Farming Simulator, Skyrim...).
    static bool IsMinecraft(string p, string[] sub) {
      if (File.Exists(Path.Combine(p, "logs\\latest.log")) || File.Exists(Path.Combine(p, "launcher_profiles.json")) || Directory.Exists(Path.Combine(p, "logs\\game"))) return true;
      if (File.Exists(Path.Combine(p, "options.txt")) && Directory.Exists(Path.Combine(p, "resourcepacks"))) return true;
      foreach (var d in sub) if (IsModDir(d) && HasJar(d, 2)) return true;
      return Directory.Exists(Path.Combine(p, "versions")) && Directory.Exists(Path.Combine(p, "libraries"));
    }

    static void Walk(string p, int depth, List<string> found, HashSet<string> seen, Stopwatch t, int max) {
      if (!seen.Add(p) || t.ElapsedMilliseconds > max) return;
      var sub = Dirs(p);
      if (Test(p, sub, false) && IsMinecraft(p, sub)) found.Add(p);
      if (depth > 0) foreach (var d in sub) if (!Skip.Contains(Path.GetFileName(d)) && !IsModDir(d)) Walk(d, depth - 1, found, seen, t, max);
    }

    static void Loose(string p, int depth, List<string> found, HashSet<string> seen, Stopwatch t, int max) {
      if (t.ElapsedMilliseconds > max) return;
      foreach (var d in Dirs(p)) {
        string n = Path.GetFileName(d); if (Skip.Contains(n)) continue;
        if (Known.IsMatch(n)) { Walk(d, 7, found, seen, t, max); continue; }
        if (Test(d, Dirs(d), true)) { Walk(d, 5, found, seen, t, max); continue; }
        if (depth > 1) Loose(d, depth - 1, found, seen, t, max);
      }
    }

    public static bool TimedOut;
    // direct : dossiers à parcourir en entier ; large : dossiers où chercher un launcher par son nom ou son contenu
    public static string[] FindGames(string[] direct, string[] large, int[] largeDepth, int maxMs) {
      var t = Stopwatch.StartNew(); var all = new List<string>[direct.Length + large.Length];
      Parallel.For(0, all.Length, Par(), i => {
        var f = new List<string>(); all[i] = f; var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (i < direct.Length) Walk(direct[i], 7, f, seen, t, maxMs); else Loose(large[i - direct.Length], largeDepth[i - direct.Length], f, seen, t, maxMs);
      });
      TimedOut = t.ElapsedMilliseconds > maxMs;
      var res = new List<string>(); var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      foreach (var f in all) foreach (var p in f) if (done.Add(p)) res.Add(p);
      return res.ToArray();
    }
  }
}
'@

# ---------------------------------------------------------------- Recherche des installations

function Get-JavaGames {
    $list = @()
    try { $procs = Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" } catch { Add-ReadError 'Processus Java' $_; return }
    foreach ($p in $procs) {
        $cl = "$($p.CommandLine)"
        if ($cl -notmatch 'minecraft|gameDir|fabricmc|cpw\.mods|prismlauncher|multimc|lunar|badlion|feather|labymod|modrinth') { continue }
        # La ligne de commande contient le jeton de connexion : on n'en extrait que ces champs précis.
        $g = [pscustomobject]@{ Id = $p.ProcessId; Started = $p.CreationDate; GameDir = ''; Version = ''; User = ''; Agents = @(); AddMods = '' }
        if ($cl -match '--gameDir\s+("([^"]+)"|(\S+))') { $g.GameDir = "$($Matches[2])$($Matches[3])" }
        elseif ($cl -match '-Djava\.library\.path=([^";]+?)[\\/]natives') {
            # Prism et MultiMC ne donnent pas le dossier du jeu : on le retrouve à côté du dossier "natives".
            foreach ($sub in '.minecraft', 'minecraft') { $d = "$($Matches[1])\$sub"; if (-not $g.GameDir -and (Test-Path -LiteralPath $d)) { $g.GameDir = $d } }
        }
        if ($g.GameDir) { $g.GameDir = $g.GameDir.Replace('/', '\').TrimEnd('\') }
        if ($cl -match '--version\s+("([^"]+)"|(\S+))') { $g.Version = "$($Matches[2])$($Matches[3])" }
        if ($cl -match '--username\s+"?(\w{2,16})') { $g.User = $Matches[1] }
        $g.Agents = @([regex]::Matches($cl, '-javaagent:("[^"]+"|[^\s"]+)') | ForEach-Object { Split-Path ($_.Groups[1].Value.Trim('"') -replace '=[^\\/]*$', '') -Leaf })
        if ($cl -match '-Dfabric\.addMods=("[^"]+"|[^\s"]+)') { $g.AddMods = $Matches[1].Trim('"') }
        $list += $g
    }
    return $list
}

function Get-GameLabel([string]$Path) {
    $launchers = [ordered]@{
        'ModrinthApp|theseus' = 'Modrinth'; 'curseforge' = 'CurseForge'; 'PrismLauncher' = 'Prism'; 'PolyMC' = 'PolyMC'; 'MultiMC' = 'MultiMC'; 'ATLauncher' = 'ATLauncher'
        'gdlauncher' = 'GDLauncher'; 'ftb' = 'FTB'; 'technic' = 'Technic'; 'tlauncher' = 'TLauncher'; 'lunarclient' = 'Lunar'; 'feather' = 'Feather'; 'labymod' = 'LabyMod'
        'badlion' = 'Badlion'; 'salwyrr' = 'Salwyrr'; 'norisk' = 'NoRisk'; 'hmcl' = 'HMCL'; 'sklauncher' = 'SKLauncher'; 'paladium' = 'Paladium'; '\\\.minecraft\\versions\\' = 'Minecraft (version isolée)'
    }
    if ($Path -ieq (Join-Path $env:APPDATA '.minecraft')) { return 'Minecraft (dossier principal)' }
    $leaf = Split-Path $Path -Leaf
    if ($leaf -in '.minecraft', 'minecraft', 'instance', 'game') { $leaf = "$(Split-Path (Split-Path $Path -Parent) -Leaf)\$leaf" }
    foreach ($k in $launchers.Keys) { if ($Path -match $k) { return "$($launchers[$k]) : $leaf" } }
    return "Autre : $leaf"
}

function Get-Instances($Games) {
    $direct = New-Object Collections.Generic.List[string]
    foreach ($g in $Games) { if ($g.GameDir) { $direct.Add($g.GameDir) } }
    if ($GameDir) { $direct.Add($GameDir) }
    $mc = Join-Path $env:APPDATA '.minecraft'
    $direct.Add($mc)
    $store = Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\LocalCache'
    $direct.Add($store)
    foreach ($profiles in (Join-Path $mc 'launcher_profiles.json'), (Join-Path $mc 'launcher_profiles_microsoft_store.json')) {
        if (-not (Test-Path -LiteralPath $profiles)) { continue }
        try {
            $pj = [IO.File]::ReadAllText($profiles) | ConvertFrom-Json
            foreach ($p in $pj.profiles.PSObject.Properties.Value) {
                if ($p.gameDir) { $direct.Add($p.gameDir) }
                if ("$($p.javaArgs)" -match '-javaagent|fabric\.addMods') { Add-Finding 2 'Lancement' "Profil avec arguments Java inhabituels : $($p.name)" $p.javaArgs }
            }
        } catch { Add-ReadError $profiles $_ }
    }

    $large = [ordered]@{}
    foreach ($d in $env:APPDATA, $env:LOCALAPPDATA, $env:USERPROFILE) { if ($d) { $large[$d] = 1 } }
    foreach ($d in 'Documents', 'Desktop', 'Downloads', 'Games', 'OneDrive\Documents', 'OneDrive\Desktop', 'OneDrive\Bureau') { $large[(Join-Path $env:USERPROFILE $d)] = 3 }
    foreach ($d in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments')) { if ($d) { $large[$d] = 3 } }
    foreach ($d in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) { if ($d) { $large[$d] = 1 } }
    foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.IsReady -and $d.DriveType -in 'Fixed', 'Removable') { $large[$d.Name] = 3 } }
    $roots = @($large.Keys | Where-Object { Test-Path -LiteralPath $_ })
    $depths = [int[]]@($roots | ForEach-Object { $large[$_] })
    $found = @([McVerif.Engine]::FindGames([string[]]@($direct), [string[]]$roots, $depths, 12000))
    if ([McVerif.Engine]::TimedOut) { [void]$ReadErrors.Add('Recherche des dossiers Minecraft arrêtée après 12 s : des installations ont pu être manquées.') }

    # Dossier d'instances personnalisé de Prism / MultiMC / PolyMC (seule cette ligne du fichier est lue).
    $extra = @()
    foreach ($f in @($found | ForEach-Object { $_ -replace '\\instances\\.*$', '' }) + "$env:APPDATA\PrismLauncher", "$env:APPDATA\PolyMC", "$env:APPDATA\MultiMC" | Select-Object -Unique) {
        foreach ($cfg in 'prismlauncher.cfg', 'polymc.cfg', 'multimc.cfg') {
            $file = Join-Path $f $cfg
            if (-not (Test-Path -LiteralPath $file)) { continue }
            $line = Get-Content -LiteralPath $file | Where-Object { $_ -like 'InstanceDir=*' } | Select-Object -First 1
            if ($line) { $dir = $line.Substring(12).Trim('"').Replace('/', '\'); if ([IO.Path]::IsPathRooted($dir) -and (Test-Path -LiteralPath $dir)) { $extra += $dir } }
        }
    }
    if ($extra.Count) { $found += @([McVerif.Engine]::FindGames([string[]]$extra, [string[]]@(), [int[]]@(), 5000)) }

    $running = @($Games | ForEach-Object { "$($_.GameDir)".ToLower() })
    $seen = @{}; $labels = @{}; $out = @()
    foreach ($p in $found) {
        $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
        if ($seen[$full.ToLower()]) { continue }
        $seen[$full.ToLower()] = $true
        $label = Get-GameLabel $full
        if ($running -contains $full.ToLower()) { $label += ' (en cours)' }
        # Les noms servent d'identifiant plus loin : ils doivent être uniques.
        $base = $label; $k = 2; while ($labels[$label]) { $label = "$base #$k"; $k++ }
        $labels[$label] = $true
        $out += [pscustomobject]@{ Path = $full; Label = $label }
    }
    return $out
}

# ---------------------------------------------------------------- Analyse des mods

function Wait-Engine($Task, [string]$Label) {
    while (-not $Task.Wait(250)) { Write-Host ("`r        $Label : $([McVerif.Engine]::Done) / $([McVerif.Engine]::Total)   ") -NoNewline }
    Write-Host ("`r        $Label : $([McVerif.Engine]::Done) / $([McVerif.Engine]::Total)   ")
}

function Get-AllMods($Instances, $Games) {
    $files = New-Object Collections.ArrayList; $owner = New-Object Collections.ArrayList
    foreach ($i in $Instances) {
        foreach ($d in [IO.Directory]::GetDirectories($i.Path)) {
            if (-not [McVerif.Engine]::IsModDir($d)) { continue }
            foreach ($f in Get-ChildItem -LiteralPath $d -File -Recurse -Force -ErrorAction SilentlyContinue) { [void]$files.Add($f); [void]$owner.Add($i.Label) }
        }
        foreach ($g in $Games) {
            if (-not $g.AddMods -or $g.GameDir -ine $i.Path) { continue }
            foreach ($x in $g.AddMods -split ';') {
                if ($x -and (Test-Path -LiteralPath $x)) { foreach ($f in Get-ChildItem -LiteralPath $x -File -Force) { [void]$files.Add($f); [void]$owner.Add($i.Label) } }
            }
        }
    }
    $out = New-Object Collections.ArrayList
    if (-not $files.Count) { return , $out }
    $task = [McVerif.Engine]::HashAsync([string[]]@($files | ForEach-Object FullName))
    Wait-Engine $task 'fichiers identifiés'
    $info = $task.Result
    for ($n = 0; $n -lt $files.Count; $n++) {
        $f = $files[$n]; $j = $info[$n]
        if ($j.Error) { [void]$ReadErrors.Add((Protect-Line "$($f.FullName) : $($j.Error)")); Add-Finding 1 'Mod' "Mod illisible : $($f.Name) [$($owner[$n])]" $j.Error; continue }
        # Un mod renommé en .txt ou .dll reste une archive : on regarde le contenu, pas l'extension.
        if (-not $j.IsZip) { if ($f.Extension -eq '.jar') { Add-Finding 1 'Mod' "Fichier .jar illisible : $($f.Name)" 'Le fichier n''est pas une archive valide.' }; continue }
        [void]$out.Add([pscustomobject]@{
            File = $f.Name; Path = $f.FullName; Instance = $owner[$n]; Size = $f.Length; Modified = $f.LastWriteTime
            Sha1 = $j.Sha1; Disabled = ($f.Name -match '\.disabled$'); Odd = ($f.Extension -notin '.jar', '.disabled', '.litemod', '.zip')
            Hidden = [bool]($f.Attributes -band [IO.FileAttributes]::Hidden); From = ''; Modrinth = ''; Info = $j; Level = 0; Status = ''; Why = @()
        })
    }
    return , $out
}

function Read-AllMods($Mods) {
    # Un même fichier présent dans plusieurs installations n'est analysé qu'une fois.
    $unique = @{}
    foreach ($m in $Mods) { if ($unique.ContainsKey($m.Sha1)) { $m.Info = $unique[$m.Sha1] } else { $unique[$m.Sha1] = $m.Info } }
    if (-not $unique.Count) { return }
    # Le code des mods officiels n'est relu que pour le jeu ouvert : ailleurs, l'empreinte Modrinth suffit.
    foreach ($m in $Mods) { $m.Info.Deep = $false }
    foreach ($m in $Mods) { if (-not $m.Modrinth -or $m.Instance -like '*(en cours)*') { $m.Info.Deep = $true } }
    $keys = [string[]]@($PackageMap.Keys)
    # Mods non officiels en premier, au cas où la limite de temps serait atteinte.
    $order = @($unique.Values | Sort-Object { -not $_.Deep })
    $task = [McVerif.Engine]::ScanAsync([McVerif.Jar[]]$order, [string[]]@($Sig.strings | ForEach-Object label), [string[]]@($Sig.strings | ForEach-Object regex), $keys, [string[]]@($keys | ForEach-Object { $PackageMap[$_] }), 60000)
    Wait-Engine $task 'mods analysés'
}

# Demande à Modrinth quels fichiers sont des versions officielles (seules les empreintes SHA-1 sont envoyées).
function Set-ModrinthStatus($Mods) {
    $hashes = @($Mods | ForEach-Object Sha1 | Select-Object -Unique)
    if (-not $hashes.Count) { return $true }
    $headers = @{ 'User-Agent' = 'minecraft-mod-check/1.0' }
    try {
        $projects = @{}
        for ($i = 0; $i -lt $hashes.Count; $i += 500) {
            $part = @($hashes[$i..([Math]::Min($i + 499, $hashes.Count - 1))])
            $body = @{ hashes = $part; algorithm = 'sha1' } | ConvertTo-Json
            $res = Invoke-RestMethod 'https://api.modrinth.com/v2/version_files' -Method Post -Body $body -ContentType 'application/json' -Headers $headers -TimeoutSec 15
            foreach ($h in $part) { $v = $res.$h; if ($v) { $projects[$h] = $v.project_id } }
        }
        $titles = @{}
        $ids = @($projects.Values | Select-Object -Unique)
        for ($i = 0; $i -lt $ids.Count; $i += 150) {
            $part = @($ids[$i..([Math]::Min($i + 149, $ids.Count - 1))])
            $q = [Uri]::EscapeDataString('["' + ($part -join '","') + '"]')
            $res = Invoke-RestMethod "https://api.modrinth.com/v2/projects?ids=$q" -Headers $headers -TimeoutSec 15
            foreach ($p in $res) { $titles[$p.id] = $p.title }
        }
        foreach ($m in $Mods) { if ($projects.ContainsKey($m.Sha1)) { $t = $titles[$projects[$m.Sha1]]; $m.Modrinth = if ($t) { $t } else { 'oui' } } }
        return $true
    } catch { Add-ReadError 'Modrinth (vérification des empreintes)' $_; return $false }
}

function Set-ModVerdict($Mod, [bool]$ModrinthOk) {
    $i = $Mod.Info
    $cheats = @($i.Cheats)
    foreach ($id in @($i.Id) + @($i.Nested)) { $c = Find-CheatById $id; if ($c) { $cheats += $c.name } }
    $texts = @($i.Names); if (-not $Mod.Modrinth) { $texts += $Mod.File }
    foreach ($t in $texts) { $c = Find-CheatByName $t; if ($c) { $cheats += $c.name } }
    $cheats = @($cheats | Select-Object -Unique)
    $words = @($i.Words)
    if ($cheats.Count) { $Mod.Level = 3; $Mod.Why += "Cheat connu : $($cheats -join ', ')" }
    if ($words.Count) {
        $lvl = if ($words.Count -ge $Sig.stringThresholds.cheat) { 3 } elseif ($words.Count -ge $Sig.stringThresholds.suspect) { 2 } else { 1 }
        # Un mod officiel peut citer ces mots pour de bonnes raisons (compatibilité, options) : à vérifier, sans plus.
        if ($Mod.Modrinth) { $lvl = if ($words.Count -ge $Sig.stringThresholds.suspect) { 1 } else { 0 } }
        if ($lvl) { $Mod.Level = [Math]::Max($Mod.Level, $lvl); $Mod.Why += "Fonctions de triche dans le code : $($words -join ', ')" }
    }
    foreach ($r in $Sig.restricted) { if (@($r.ids) -contains $i.Id -or ($r.names -and "$($i.Name) $($Mod.Modrinth) $($Mod.File)" -match $r.names)) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += "Selon ton règlement : $($r.label)" } }
    if (-not $Mod.Modrinth) {
        $Mod.From = Get-DownloadHost $Mod.Path
        if ($i.Classes -ge 15 -and ($i.ShortClasses / $i.Classes) -ge 0.6) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += 'Code obfusqué (noms de classes masqués)' }
        if ($ModrinthOk -and @($Sig.popularIds) -contains $i.Id) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += "Se présente comme '$($i.Id)' mais ce fichier n'est pas une version officielle Modrinth" }
        if ($i.Error) { $Mod.Level = [Math]::Max($Mod.Level, 1); $Mod.Why += "Mod non analysé : $($i.Error)" }
        elseif ($i.Partial) { $Mod.Why += 'Analyse partielle (fichier trop gros ou illisible en partie)' }
    }
    if ($Mod.Odd) { $Mod.Level = [Math]::Max($Mod.Level, 2); $Mod.Why += 'Mod caché sous une autre extension' }
    if ($Mod.Hidden) { $Mod.Level = [Math]::Max($Mod.Level, 2); $Mod.Why += 'Fichier masqué dans Windows' }
    if ($Mod.Disabled -and $Mod.Level -eq 3) { $Mod.Level = 2; $Mod.Why += 'Désactivé actuellement' }
    $Mod.Status = if ($Mod.Level) { $LevelTags[$Mod.Level] } elseif ($Mod.Modrinth) { 'OFFICIEL' } else { 'INCONNU' }
    if ($Mod.Level) { Add-Finding $Mod.Level 'Mod' "$($Mod.File) [$($Mod.Instance)]" ($Mod.Why -join ' | ') }
}

# ---------------------------------------------------------------- Logs

function Get-LogFiles($Instance) {
    $since = (Get-Date).AddDays(-[int]$Cfg.logDays)
    $logDir = Join-Path $Instance.Path 'logs'
    if (Test-Path -LiteralPath $logDir) {
        Get-ChildItem -LiteralPath $logDir -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'latest.log', 'debug.log' -or ($_.Name -match '\.log(\.gz)?$' -and $_.LastWriteTime -ge $since) }
    }
    $crash = Join-Path $Instance.Path 'crash-reports'
    if (Test-Path -LiteralPath $crash) { Get-ChildItem -LiteralPath $crash -File -Filter *.txt -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } }
}

function Get-LogSummary($Instance, $Files, $Parsed, $InstalledIds, $InstalledFiles) {
    $s = [pscustomobject]@{ Instance = $Instance.Label; Files = 0; Users = New-Object Collections.Generic.HashSet[string]; LastSession = $null; Removed = [ordered]@{}; Traces = New-Object Collections.ArrayList; Loaded = 0 }
    foreach ($f in ($Files | Sort-Object LastWriteTime -Descending)) {
        $g = $Parsed[$f.FullName]
        if ($g.Error) { [void]$ReadErrors.Add((Protect-Line "$($f.FullName) : $($g.Error)")); continue }
        if ($g.Truncated) { [void]$ReadErrors.Add((Protect-Text "$($f.Name) : seuls les 80 premiers Mo ont été lus")) }
        $s.Files++
        $current = $f.Name -in 'latest.log', 'debug.log'
        $level = if ($current -and $f.LastWriteTime -ge (Get-Date).AddDays(-7)) { 3 } else { 2 }
        $when = $f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')
        $where = "$($Instance.Label), $($f.Name), $when"
        if ($f.Name -eq 'latest.log') { $s.LastSession = $f.LastWriteTime; $s.Loaded = $g.Loaded.Count }
        foreach ($u in $g.Users) { [void]$s.Users.Add($u) }
        foreach ($t in $g.ChatTags) { [void]$s.Traces.Add("$when - $($f.Name) : message de [$t] dans le chat"); Add-Finding 2 'Log' "Message d'un cheat dans le chat : [$t]" $where }

        foreach ($set in $g.Loaded, $g.Nested) {
            foreach ($id in $set.Keys) {
                $c = Find-CheatById $id
                if ($c) { [void]$s.Traces.Add("$when - $($f.Name) : $($c.name) chargé ($id $($set[$id]))"); Add-Finding $level 'Log' "$($c.name) a été chargé dans le jeu" $where }
            }
        }
        foreach ($jar in $g.Files) {
            $c = Find-CheatByName $jar
            if ($c) { [void]$s.Traces.Add("$when - $($f.Name) : $(Protect-Text $jar) chargé"); Add-Finding $level 'Log' "$($c.name) a été chargé dans le jeu" $where }
        }
        $gone = @($g.Loaded.Keys | Where-Object { $_ -notin 'minecraft', 'java', 'fabricloader', 'quilt_loader', 'mixinextras' -and $_ -notlike 'fabric-*' -and -not $InstalledIds.Contains($_) }) + @($g.FolderFiles | Where-Object { -not $InstalledFiles.Contains($_) })
        foreach ($x in $gone) {
            if (-not $s.Removed.Contains($x)) { $s.Removed[$x] = $when }
            if ($current) { Add-Finding 1 'Log' "Mod retiré depuis la dernière session : $x" "$($Instance.Label), chargé le $when, absent du dossier mods maintenant" }
        }
        # Code d'un cheat mentionné par le jeu (erreurs, mixins...)
        foreach ($p in $g.Packages.Keys) {
            $line = Protect-Line $g.Packages[$p] 160
            [void]$s.Traces.Add("$when - $($f.Name) : $line")
            Add-Finding 2 'Log' "Code de $($PackageMap[$p]) mentionné dans les logs" "$where : $line"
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
    $blocks = 'stone', 'deepslate', 'netherrack', 'dirt', 'andesite', 'diorite', 'granite'
    foreach ($p in Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue) {
        if (-not $p.PSIsContainer -and $p.Extension -ne '.zip') { continue }
        $on = $active.Contains($p.Name)
        $names += "$($p.Name)$(if ($on) { ' (actif)' })"
        $clear = 0
        try {
            if ($p.PSIsContainer) {
                foreach ($sub in 'block', 'blocks') {
                    foreach ($b in $blocks) { $t = Join-Path $p.FullName "assets\minecraft\textures\$sub\$b.png"; if ((Test-Path -LiteralPath $t) -and (Test-TransparentPng ([IO.File]::ReadAllBytes($t)))) { $clear++ } }
                }
            } else {
                $fs = Open-Shared $p.FullName
                try {
                    $zip = New-Object IO.Compression.ZipArchive($fs)
                    foreach ($sub in 'block', 'blocks') { foreach ($b in $blocks) { $e = $zip.GetEntry("assets/minecraft/textures/$sub/$b.png"); if ($e -and (Test-TransparentPng (Read-EntryBytes $e))) { $clear++ } } }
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
                [void]$VersionJars.Add([pscustomobject]@{ Name = $v.Name; Jar = $jar; Want = $want })
            }
        } catch { Add-ReadError $json $_ }
    }
    return $list
}

function Test-VersionJars {
    if (-not $VersionJars.Count) { return }
    $got = [McVerif.Engine]::Hash([string[]]@($VersionJars | ForEach-Object Jar))
    for ($n = 0; $n -lt $got.Count; $n++) {
        if ($got[$n].Error) { [void]$ReadErrors.Add((Protect-Line "$($got[$n].Path) : $($got[$n].Error)")) }
        elseif ($got[$n].Sha1 -ne $VersionJars[$n].Want) { Add-Finding 2 'Version' "Jeu modifié : versions\$($VersionJars[$n].Name)" 'Le fichier .jar du jeu ne correspond pas à la version officielle.' }
    }
}

function Test-RunningGames($Games) {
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
    $script:AnyCheat = New-Object regex((@($Sig.cheats | ForEach-Object names | Where-Object { $_ }) -join '|'), 'IgnoreCase, Compiled')
    $script:CheatIds = @{}; foreach ($c in $Sig.cheats) { foreach ($x in $c.ids) { $CheatIds[$x] = $c } }
    $script:PackageMap = @{}
    foreach ($c in $Sig.cheats) { foreach ($p in $c.packages) { $PackageMap[$p] = $c.name } }
    $tags = @($Sig.cheats | ForEach-Object { $_.chat } | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) })
    $script:ChatPattern = '\[CHAT\]\s*(?:\u00A7.)*\[(?:\u00A7.)*(' + ($tags -join '|') + ')(?:\u00A7.)*\]'

    $dest = @($Webhook, $WebhookMods, $WebhookLogs | Where-Object { $_ } | ForEach-Object { ([Uri]$_).Host } | Select-Object -Unique) -join ', '
    Write-Host ''
    Write-Host "  VÉRIFICATION MINECRAFT - $($Cfg.serverName)" -ForegroundColor Cyan
    Write-Host "  Demandée par : $Staff   |   Code : $Code"
    Write-Host ''
    Write-Host '  Ce que le programme lit :' -ForegroundColor Yellow
    Write-Host '   - les noms de dossiers de tes disques, pour trouver toutes tes installations Minecraft'
    Write-Host '   - ces dossiers Minecraft : mods, versions, packs de textures, configs de cheats'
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
    # Prépare le moteur pendant que le joueur lit. Rien n'est analysé avant son accord.
    $prep = [PowerShell]::Create().AddScript({ param($code) if (-not ('McVerif.Engine' -as [type])) { Add-Type -TypeDefinition $code -ReferencedAssemblies System.Core, System.IO.Compression, System.Web.Extensions } }).AddArgument($EngineCode)
    $wait = $prep.BeginInvoke()
    if ((Read-Host '  Tape OUI pour accepter, autre chose pour refuser').Trim() -ne 'OUI') { Write-Host '  Refusé. Rien n''a été lu ni envoyé.' -ForegroundColor Yellow; return }

    $timer = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "`n  [1/5] Recherche des installations..."
    [void]$prep.EndInvoke($wait)
    if ($prep.Streams.Error.Count) { throw "le moteur d'analyse n'a pas pu démarrer : $($prep.Streams.Error[0])" }
    $prep.Dispose()
    $games = @(Get-JavaGames)
    $instances = @(Get-Instances $games)

    Write-Host "  [2/5] Lecture des mods ($($instances.Count) installation(s))..."
    $mods = Get-AllMods $instances $games
    $modrinthOk = Set-ModrinthStatus $mods
    Read-AllMods $mods
    foreach ($m in $mods) { Set-ModVerdict $m $modrinthOk }

    Write-Host "  [3/5] Lecture des logs ($($mods.Count) mod(s) lus)..."
    $logFiles = @{}; foreach ($i in $instances) { $logFiles[$i.Label] = @(Get-LogFiles $i) }
    $allLogs = [string[]]@($logFiles.Values | ForEach-Object { $_ } | ForEach-Object FullName | Select-Object -Unique)
    $parsed = @{}
    if ($allLogs.Count) { foreach ($g in [McVerif.Engine]::ReadLogs($allLogs, $ChatPattern, [string[]]@($PackageMap.Keys))) { $parsed[$g.Path] = $g } }
    $logs = @()
    foreach ($i in $instances) {
        if (-not $logFiles[$i.Label].Count) { continue }
        $ids = New-Object Collections.Generic.HashSet[string]; $names = New-Object Collections.Generic.HashSet[string]
        foreach ($m in $mods) {
            if ($m.Instance -ne $i.Label -or $m.Disabled) { continue }
            [void]$names.Add($m.File)
            if ($m.Info.Id) { [void]$ids.Add($m.Info.Id) }
            foreach ($x in $m.Info.Nested) { [void]$ids.Add($x) }
        }
        $logs += Get-LogSummary $i $logFiles[$i.Label] $parsed $ids $names
    }

    Write-Host '  [4/5] Versions, packs et jeu en cours...'
    $packs = @(); $versions = @()
    foreach ($i in $instances) { $packs += @(Test-ResourcePacks $i); $versions += @(Test-GameFolders $i) }
    Test-VersionJars
    Test-RunningGames $games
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
    $r.Add(''); $r.Add("Analyse faite en $([Math]::Round($timer.Elapsed.TotalSeconds, 1)) s.")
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
