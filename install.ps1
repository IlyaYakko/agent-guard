# install.ps1 — нативная установка agent-guard на Windows (PowerShell 5.1+),
# без WSL. Ядро/политика — в ProgramData (Administrators/SYSTEM, Users только чтение)
# или в LOCALAPPDATA (-Scope User). Адаптеры: Claude Code, Codex CLI, GitHub Copilot CLI,
# Cursor, Gemini CLI, OpenCode, DeepSeek Harness (нативный Cordis-плагин tools/pre-execute).
#
#   .\install.ps1 [-Harness auto|opencode|claude|codex|copilot|cursor|gemini|dsh|all|none]
#                 [-Project DIR] [-Policy FILE] [-ConfirmCmd 'CMD'] [-DshProfile NAME]
#                 [-HomeDir DIR] [-EtcDir DIR] [-BinDir DIR] [-TargetHome DIR]
#                 [-Scope Auto|System|User] [-BinaryPath FILE] [-Sha256 HEX] [-DryRun] [-NoRoot]
#
#   -DryRun — только план, ничего не меняет.
#   -BinaryPath — локальный agent-guard.exe; иначе берётся dist\agent-guard-windows-x64.exe,
#                 релиз GitHub (releases/download/<ReleaseTag>/agent-guard-windows-x64.exe,
#                 SHA256 сверяется с SHA256SUMS того же тега) или bun + src.
#   -ReleaseTag — закреплённый тег релиза/исходников (по умолчанию v0.2.3-rc.4;
#                 можно переопределить env AGENT_GUARD_RELEASE_TAG). Все сетевые файлы
#                 (exe, SHA256SUMS, политика, плагин) берутся из одного тега, не из main.
#   -Sha256 — ожидаемый SHA256 локального exe (для скачанного проверяется автоматически).
#   -DshProfile — профиль DSH; по умолчанию определяется сам: desktop → web → первый найденный.

[CmdletBinding()]
param(
  [ValidateSet("auto","opencode","claude","codex","copilot","cursor","gemini","dsh","all","none")]
  [string]$Harness = "auto",
  [string]$Project = (Get-Location).Path,
  [string]$Policy = "",
  [string]$ConfirmCmd = "",
  [string]$DshProfile = "",
  [string]$HomeDir = "",
  [string]$EtcDir = "",
  [string]$BinDir = "",
  [string]$TargetHome = $env:USERPROFILE,
  [ValidateSet("Auto","System","User")]
  [string]$Scope = "Auto",
  [string]$BinaryPath = "",
  [string]$Sha256 = "",
  [string]$ReleaseTag = "",
  [switch]$DryRun,
  [switch]$NoRoot
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TempFiles = New-Object System.Collections.ArrayList

function Write-Err([string]$msg) { [Console]::Error.WriteLine($msg) }
function Fail([string]$msg) { Write-Err "ОШИБКА: $msg"; exit 1 }
function Write-Utf8([string]$path, [string]$text) {
  $enc = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($path, $text, $enc)
}
function Resolve-FullPath([string]$p) {
  try { return [System.IO.Path]::GetFullPath($p) } catch { return $p }
}
function Test-Admin {
  try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch { return $false }
}
function Download-File([string]$url, [string]$dst) {
  try {
    $old = $ProgressPreference
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $url -OutFile $dst -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    $ProgressPreference = $old
    return (Test-Path $dst)
  } catch {
    return $false
  }
}
function Sha256File([string]$path) {
  return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower()
}
function Get-PathItem([string]$p) {
  $item = Get-Item -Force -LiteralPath $p -ErrorAction SilentlyContinue
  if ($item) { return $item }
  # Битый symlink/junction: Get-Item может вернуть пусто — смотрим запись в родителе.
  $parent = Split-Path -Parent $p
  $leaf = Split-Path -Leaf $p
  if ($parent -and (Test-Path -LiteralPath $parent)) {
    $child = Get-ChildItem -Force -LiteralPath $parent -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -ieq $leaf } | Select-Object -First 1
    if ($child) { return $child }
  }
  return $null
}
function Get-DshLinkState([string]$p) {
  $item = Get-PathItem $p
  if (-not $item) { return @{ Kind = "none"; Target = "" } }
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
    return @{ Kind = "real"; Target = "" }
  }
  $target = ""
  try {
    $t = $item.Target
    if ($t -is [System.Array]) { $t = $t[0] }
    if ($t) { $target = [string]$t }
  } catch { }
  if (-not $target) {
    try {
      $di = New-Object -TypeName System.IO.DirectoryInfo -ArgumentList $p
      $lt = $di.LinkTarget
      if ($lt) { $target = [string]$lt }
    } catch { }
  }
  return @{ Kind = "link"; Target = $target }
}
function Normalize-TargetPath([string]$p) {
  if (-not $p) { return "" }
  $s = $p -replace '^\\\\\?\\', ''
  try { $s = [System.IO.Path]::GetFullPath($s) } catch { }
  return $s.TrimEnd('\', '/')
}
function Test-SameTargetPath([string]$a, [string]$b) {
  $na = Normalize-TargetPath $a
  $nb = Normalize-TargetPath $b
  if (-not $na -or -not $nb) { return $false }
  return [string]::Equals($na, $nb, [System.StringComparison]::OrdinalIgnoreCase)
}
function Remove-DshReparsePoint([string]$p, $item) {
  # Directory.Delete(path, false) удаляет только сам junction/symlink, не содержимое цели.
  if (($item.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
    [System.IO.Directory]::Delete($p, $false)
  } else {
    [System.IO.File]::Delete($p)
  }
}

if (-not $ReleaseTag) {
  if ($env:AGENT_GUARD_RELEASE_TAG) { $ReleaseTag = $env:AGENT_GUARD_RELEASE_TAG }
  else { $ReleaseTag = "v0.2.3-rc.4" }
}
if ($ReleaseTag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$') {
  Fail "некорректный -ReleaseTag '$ReleaseTag' (ожидается тег вида v0.2.3-rc.4)"
}
$RawBase = "https://raw.githubusercontent.com/IlyaYakko/agent-guard/$ReleaseTag"
$ReleaseBase = "https://github.com/IlyaYakko/agent-guard/releases/download/$ReleaseTag"

$IsAdmin = Test-Admin
if ($Scope -eq "Auto") {
  if ($IsAdmin) { $Scope = "System" } else { $Scope = "User" }
}
if (-not $NoRoot -and -not $DryRun -and $Scope -eq "System" -and -not $IsAdmin) {
  Fail "Для системной установки нужны права администратора (запусти PowerShell от имени администратора) или -Scope User."
}

$Project = Resolve-FullPath $Project
if (-not $HomeDir) {
  if ($Scope -eq "System") { $HomeDir = Join-Path $env:ProgramData "agent-guard" }
  else { $HomeDir = Join-Path $env:LOCALAPPDATA "agent-guard" }
}
$HomeDir = Resolve-FullPath $HomeDir
if (-not $EtcDir) { $EtcDir = $HomeDir }
$EtcDir = Resolve-FullPath $EtcDir
if (-not $BinDir) { $BinDir = Join-Path $HomeDir "bin" }
$BinDir = Resolve-FullPath $BinDir
if (-not $TargetHome) { $TargetHome = $env:USERPROFILE }
$TargetHome = Resolve-FullPath $TargetHome

$BinLink = Join-Path $BinDir "agent-guard.cmd"
# Ядро называется не agent-guard.exe: иначе PATHEXT (.EXE раньше .CMD) выбирает сырой exe
# мимо .cmd-обёртки, и он ищет policy в ProgramData вместо путей установки.
$ExeDest = Join-Path $BinDir "agent-guard-core.exe"
$LegacyExe = Join-Path $BinDir "agent-guard.exe"
$PolicyDest = Join-Path $EtcDir "policy.json"
$ManifestDest = Join-Path $EtcDir "manifest.sha256"
$DshHooksFile = Join-Path $EtcDir "dsh-hooks.json"
$DshHome = if ($env:DSH_HOME) { Resolve-FullPath $env:DSH_HOME } else { Join-Path $TargetHome ".dsh" }
$DshProfilesDir = Join-Path $DshHome "profiles"
$ResolvedDshProfile = $DshProfile
if (-not $ResolvedDshProfile -or $ResolvedDshProfile -eq "auto") {
  if (Test-Path (Join-Path $DshProfilesDir "desktop")) { $ResolvedDshProfile = "desktop" }
  elseif (Test-Path (Join-Path $DshProfilesDir "web")) { $ResolvedDshProfile = "web" }
  else {
    $firstProfile = Get-ChildItem -Path $DshProfilesDir -Directory -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
    if ($firstProfile) { $ResolvedDshProfile = $firstProfile.Name } else { $ResolvedDshProfile = "web" }
  }
}
$DshProfileDir = Join-Path $DshProfilesDir $ResolvedDshProfile
$DshPatchFile = Join-Path $DshProfileDir "cordis.patch.yml"
$DshPluginDir = Join-Path $HomeDir "adapters\dsh"
$PathMarker = Join-Path $EtcDir "path-added.txt"

# --- 1. Политика ---
$PolicyExplicit = $false
if ($Policy) {
  $PolicyExplicit = $true
  $PolicyFile = Resolve-FullPath $Policy
} else {
  $PolicyFile = Join-Path $ScriptDir "policy.windows.example.json"
  if (-not (Test-Path $PolicyFile)) {
    $tmp = Join-Path $env:TEMP ("agent-guard-policy-" + [guid]::NewGuid().ToString("N") + ".json")
    if (Download-File ($RawBase + "/policy.windows.example.json") $tmp) {
      $PolicyFile = $tmp
      [void]$TempFiles.Add($tmp)
    } else {
      Fail "Не найдена политика $PolicyFile (и не удалось скачать policy.windows.example.json); укажи -Policy FILE."
    }
  }
}
if (-not (Test-Path $PolicyFile)) { Fail "нет файла политики: $PolicyFile" }

# --- 2. Откуда берём CLI (exe / bun+src) ---
$CliKind = ""
$CliPath = ""
$BunPath = ""
$ExeSource = ""
$DownloadedExe = $false
if ($BinaryPath) {
  if (-not (Test-Path $BinaryPath)) { Fail "нет файла -BinaryPath: $BinaryPath" }
  $ExeSource = Resolve-FullPath $BinaryPath
  $CliKind = "binary"; $CliPath = $ExeSource
} else {
  $candidates = @(
    (Join-Path $ScriptDir "dist\agent-guard-windows-x64.exe"),
    (Join-Path $ScriptDir "agent-guard-windows-x64.exe")
  )
  foreach ($c in $candidates) {
    if (-not $ExeSource -and (Test-Path $c)) { $ExeSource = Resolve-FullPath $c }
  }
  if (-not $ExeSource) {
    $tmpExe = Join-Path $env:TEMP ("agent-guard-windows-x64-" + [guid]::NewGuid().ToString("N") + ".exe")
    if (Download-File ($ReleaseBase + "/agent-guard-windows-x64.exe") $tmpExe) {
      $ExeSource = $tmpExe
      $DownloadedExe = $true
      [void]$TempFiles.Add($tmpExe)
    }
  }
  if ($ExeSource) {
    $CliKind = "binary"; $CliPath = $ExeSource
  } else {
    $bunCmd = Get-Command bun -ErrorAction SilentlyContinue
    $srcCli = Join-Path $ScriptDir "src\cli.ts"
    if ($bunCmd -and (Test-Path $srcCli)) {
      $CliKind = "bun"; $BunPath = $bunCmd.Source; $CliPath = Resolve-FullPath $srcCli
    } else {
      Fail "Нет agent-guard.exe (релиз/dist) и нет bun+src. Скачай релиз или установи bun (https://bun.sh) и запусти из репозитория."
    }
  }
}

# DSH-плагину в binary-режиме передаём ядро напрямую (без .cmd-обёртки):
# исключает лишний cmd.exe на каждый вызов (~15 мс на Windows).
$DshBinPath = if ($CliKind -eq "binary") { $ExeDest } else { $BinLink }

# Проверка SHA256 exe: скачанный из релиза — обязательно по SHA256SUMS; локальный — по -Sha256 или WARN.
if ($ExeSource) {
  $ExpectedHash = ""
  if ($Sha256) { $ExpectedHash = $Sha256.Trim().ToLower() }
  elseif ($DownloadedExe) {
    $tmpSums = Join-Path $env:TEMP ("agent-guard-sha256sums-" + [guid]::NewGuid().ToString("N") + ".txt")
    if (Download-File ($ReleaseBase + "/SHA256SUMS") $tmpSums) {
      [void]$TempFiles.Add($tmpSums)
      foreach ($line in (Get-Content -Encoding UTF8 $tmpSums)) {
        $parts = ($line.Trim() -split '\s+', 2)
        if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -ieq "agent-guard-windows-x64.exe") {
          $ExpectedHash = $parts[0].Trim().ToLower()
          break
        }
      }
    }
  }
  if ($ExpectedHash) {
    $ActualHash = Sha256File $ExeSource
    if ($ActualHash -ne $ExpectedHash) {
      Fail "SHA256 не совпал для $ExeSource (ожидался $ExpectedHash, получен $ActualHash)"
    }
    Write-Host "   SHA256 exe проверен: $ExpectedHash"
  } elseif ($DownloadedExe) {
    Fail "Не удалось получить SHA256SUMS для скачанного agent-guard-windows-x64.exe — установка остановлена."
  } else {
    Write-Host "   WARN: локальный exe без -Sha256 — хеш не проверен"
  }
}

function Invoke-Cli {
  param([string[]]$CliArgs)
  if ($script:CliKind -eq "binary") { & $script:CliPath @CliArgs }
  else { & $script:BunPath $script:CliPath @CliArgs }
}

# Валидация политики
try {
  Invoke-Cli @("validate", $PolicyFile) | Out-Null
} catch { }
if ($LASTEXITCODE -ne 0) { Fail "политика не прошла validate: $PolicyFile" }

# --- 3. Список harness ---
$AllNames = @("claude","codex","copilot","cursor","gemini")
function Get-HarnessFiles([string]$name) {
  switch ($name) {
    "claude"  { return (Join-Path $TargetHome ".claude\settings.json") }
    "codex"   { return (Join-Path $TargetHome ".codex\hooks.json") }
    "copilot" { return (Join-Path $TargetHome ".copilot\hooks\agent-guard.json") }
    "cursor"  {
      if (Test-Path (Join-Path $Project ".cursor")) { return (Join-Path $Project ".cursor\hooks.json") }
      return (Join-Path $TargetHome ".cursor\hooks.json")
    }
    "gemini"  { return (Join-Path $TargetHome ".gemini\settings.json") }
  }
  return @()
}
function Get-Targets {
  $list = New-Object System.Collections.ArrayList
  if ($Harness -eq "none") { return $list }
  if ($Harness -eq "all") {
    if (Test-Path (Join-Path $Project ".opencode")) { [void]$list.Add("opencode") } else { Write-Host "   opencode: нет $Project\.opencode — пропуск" }
    foreach ($n in $AllNames) { [void]$list.Add($n) }
    if (Test-Path $DshProfileDir) { [void]$list.Add("dsh") } else { Write-Host "   dsh: профиль $DshProfileDir не найден — пропуск" }
    return $list
  }
  if ($Harness -ne "auto") {
    [void]$list.Add($Harness)
    return $list
  }
  if (Test-Path (Join-Path $Project ".opencode")) { [void]$list.Add("opencode") }
  if ((Test-Path (Join-Path $TargetHome ".claude")) -or (Get-Command claude -ErrorAction SilentlyContinue)) { [void]$list.Add("claude") }
  if ((Test-Path (Join-Path $TargetHome ".codex")) -or (Get-Command codex -ErrorAction SilentlyContinue)) { [void]$list.Add("codex") }
  if ((Test-Path (Join-Path $TargetHome ".copilot")) -or (Get-Command copilot -ErrorAction SilentlyContinue)) { [void]$list.Add("copilot") }
  if ((Test-Path (Join-Path $Project ".cursor")) -or (Test-Path (Join-Path $TargetHome ".cursor")) -or (Get-Command cursor -ErrorAction SilentlyContinue)) { [void]$list.Add("cursor") }
  if ((Test-Path (Join-Path $TargetHome ".gemini")) -or (Get-Command gemini -ErrorAction SilentlyContinue) -or (Get-Command gemini-cli -ErrorAction SilentlyContinue)) { [void]$list.Add("gemini") }
  if (Test-Path $DshProfileDir) { [void]$list.Add("dsh") }
  return $list
}
$Targets = Get-Targets

function Install-DshPlugin([bool]$dry) {
  $linkParent = Join-Path $DshProfileDir "node_modules"
  $link = Join-Path $linkParent "agent-guard-dsh"
  if (Test-Path $DshPatchFile) {
    $rmArgs = @("merge-dsh-hooks", $DshPatchFile, "--remove")
    if ($dry) { $rmArgs += "--dry-run" }
    try { Invoke-Cli $rmArgs | Out-Null } catch { }
    if ($LASTEXITCODE -ne 0) { Fail "не удалось проверить удаление старого bridge DSH из $DshPatchFile" }
  }
  if (-not (Test-Path $DshProfileDir)) {
    Write-Host "   dsh: профиль $DshProfileDir не найден — плагин скопирован в $DshPluginDir, но не подключён (открой DSH Desktop/CLI или укажи -DshProfile)"
    return
  }
  $linkState = Get-DshLinkState $link
  if ($linkState.Kind -eq "real") {
    Fail "dsh: $link уже существует и не является junction/symlink — чужой каталог/файл не трогаю; удали или переименуй его вручную и повтори установку"
  }
  if ((Test-Path -LiteralPath $linkParent) -and (-not (Test-Path -LiteralPath $linkParent -PathType Container))) {
    Fail "dsh: $linkParent существует и не является каталогом — не трогаю"
  }
  if ($dry) {
    Write-Host "   dsh: нативный плагин $DshPluginDir (bin $DshBinPath) → профиль $ResolvedDshProfile ($DshProfileDir)"
    if ($linkState.Kind -eq "link") {
      if (Test-SameTargetPath $linkState.Target $DshPluginDir) {
        Write-Host "   dsh: ссылка $link уже указывает на $DshPluginDir"
      } else {
        Write-Host "   dsh: существующая ссылка $link ($($linkState.Target)) будет безопасно пересоздана на $DshPluginDir"
      }
    }
    try { Invoke-Cli @("dsh-profile-add", $DshProfileDir, "--link", $DshPluginDir, "--dry-run") | Out-Null } catch { }
    if ($LASTEXITCODE -ne 0) { Fail "dsh-profile-add --dry-run не прошёл для $DshProfileDir" }
    $dshCmd = Get-Command dsh -ErrorAction SilentlyContinue
    if ($dshCmd) { Write-Host "   dsh: будет выполнен dsh plugin --profile $ResolvedDshProfile add link:$DshPluginDir (предпочтительно)" }
    else { Write-Host "   dsh: dsh CLI не найден — fallback: package.json профиля + junction node_modules\agent-guard-dsh" }
    return
  }
  $dshCmd = Get-Command dsh -ErrorAction SilentlyContinue
  if ($dshCmd) {
    & $dshCmd.Source plugin --profile $ResolvedDshProfile add ("link:" + $DshPluginDir)
    if ($LASTEXITCODE -eq 0) {
      Write-Host "   dsh: нативный плагин установлен через dsh plugin --profile $ResolvedDshProfile"
      return
    }
    Write-Host "   dsh: WARN: dsh plugin не сработал — fallback на package.json + node_modules"
  }
  try { Invoke-Cli @("dsh-profile-add", $DshProfileDir, "--link", $DshPluginDir) | Out-Null } catch { }
  if ($LASTEXITCODE -ne 0) { Fail "не удалось добавить bundle в $DshProfileDir\package.json" }
  if (-not (Test-Path -LiteralPath $linkParent)) {
    New-Item -ItemType Directory -Force -Path $linkParent | Out-Null
  }
  $linkState = Get-DshLinkState $link
  if ($linkState.Kind -eq "real") {
    Fail "dsh: $link уже существует и не является junction/symlink — чужой каталог/файл не трогаю; удали или переименуй его вручную и повтори установку"
  }
  if ($linkState.Kind -eq "link") {
    if (Test-SameTargetPath $linkState.Target $DshPluginDir) {
      Write-Host "   dsh: ссылка $link уже указывает на $DshPluginDir — оставляю"
    } else {
      try {
        $item = Get-PathItem $link
        if (-not $item) { throw "ссылка исчезла" }
        Remove-DshReparsePoint $link $item
      } catch {
        Fail "dsh: не удалось безопасно заменить существующую ссылку $link : $($_.Exception.Message)"
      }
      try {
        New-Item -ItemType Junction -Path $link -Target $DshPluginDir -ErrorAction Stop | Out-Null
      } catch {
        Fail "dsh: не удалось создать junction $link → $DshPluginDir : $($_.Exception.Message)"
      }
      Write-Host "   dsh: существующая ссылка $link пересоздана → $DshPluginDir"
    }
  } else {
    try {
      New-Item -ItemType Junction -Path $link -Target $DshPluginDir -ErrorAction Stop | Out-Null
    } catch {
      Fail "dsh: не удалось создать junction $link → $DshPluginDir : $($_.Exception.Message)"
    }
  }
  Write-Host "   dsh: плагин подключён в профиль $ResolvedDshProfile ($DshProfileDir) через fallback"
}

if ($DryRun) {
  Write-Host "== agent-guard dry-run (изменения НЕ вносятся): $HomeDir (etc $EtcDir, bin $BinDir); scope $Scope"
  Write-Host "   CLI: $CliPath ($CliKind); bun: $BunPath"
  if ((Test-Path $PolicyDest) -and (-not $PolicyExplicit)) {
    Write-Host "   политика: существующая $PolicyDest будет сохранена"
  } else {
    Write-Host "   политика: $PolicyFile -> $PolicyDest"
  }
  if ($ConfirmCmd) { Write-Host "   confirm_cmd: $ConfirmCmd" }
  if ($Targets -contains "dsh") { Write-Host "   dsh: файлы нативного плагина → $DshPluginDir (binPath: $DshBinPath)" }
  foreach ($name in $Targets) {
    if ($name -eq "dsh") {
      Install-DshPlugin $true
      continue
    }
    if ($name -eq "opencode") {
      if (Test-Path (Join-Path $Project ".opencode")) { Write-Host "   opencode: будет записан $(Join-Path $Project '.opencode\plugins\agent-guard.ts')" }
      else { Write-Host "   opencode: нет $Project\.opencode — пропуск" }
      continue
    }
    $file = @(Get-HarnessFiles $name) | Select-Object -First 1
    try { Invoke-Cli @("merge-hooks", $name, $file, "--bin", $BinLink, "--dry-run") | Out-Null }
    catch { }
    if ($LASTEXITCODE -ne 0) { Fail "merge-hooks --dry-run не прошёл для $name" }
  }
  if ($Targets.Count -eq 0) { Write-Host "   адаптеры не обнаружены: укажи -Harness opencode|claude|codex|copilot|cursor|gemini|dsh|all" }
  Write-Host "== dry-run завершён: покажи план человеку и запусти без -DryRun"
  foreach ($t in $TempFiles) { try { Remove-Item -Force $t -ErrorAction SilentlyContinue } catch { } }
  exit 0
}

Write-Host "== agent-guard install: $HomeDir (etc $EtcDir, bin $BinDir); scope $Scope"

# --- 4. Каталоги и ACL (до копирования файлов) ---
foreach ($d in @($HomeDir, $EtcDir, $BinDir)) {
  if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}
function Set-GuardAcl([string]$dir) {
  if ($Scope -ne "System") { return }
  try {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $rules = @(
      @("S-1-5-32-544", "FullControl"),
      @("S-1-5-18", "FullControl"),
      @("S-1-5-32-545", "ReadAndExecute")
    )
    foreach ($r in $rules) {
      $sid = New-Object System.Security.Principal.SecurityIdentifier($r[0])
      $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $r[1], "ContainerInherit,ObjectInherit", "None", "Allow")
      $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $dir -AclObject $acl
  } catch {
    Write-Host "   WARN: не удалось применить ACL к $dir : $($_.Exception.Message)"
  }
}
foreach ($d in @($HomeDir, $EtcDir, $BinDir)) { Set-GuardAcl $d }

# --- 5. Копирование ядра ---
$SrcDir = Join-Path $HomeDir "src"
New-Item -ItemType Directory -Force -Path $SrcDir, (Join-Path $HomeDir "adapters\opencode") | Out-Null
$installedFiles = New-Object System.Collections.ArrayList

if ($CliKind -eq "binary") {
  Copy-Item -Force $ExeSource $ExeDest
  [void]$installedFiles.Add($ExeDest)
  # Убираем старый agent-guard.exe (rc.1), который по PATH перехватывал .cmd-обёртку.
  if ((Test-Path $LegacyExe) -and ($NoRoot -or $Scope -ne "System" -or $IsAdmin)) {
    try { Remove-Item -Force $LegacyExe -ErrorAction SilentlyContinue } catch { }
  }
} else {
  Copy-Item -Force (Join-Path $ScriptDir "src\core.ts") (Join-Path $SrcDir "core.ts")
  Copy-Item -Force (Join-Path $ScriptDir "src\runtime.ts") (Join-Path $SrcDir "runtime.ts")
  Copy-Item -Force (Join-Path $ScriptDir "src\cli.ts") (Join-Path $SrcDir "cli.ts")
  Copy-Item -Force (Join-Path $ScriptDir "src\merge.ts") (Join-Path $SrcDir "merge.ts")
  # адаптер OpenCode тоже нужен
  Copy-Item -Force (Join-Path $ScriptDir "adapters\opencode\plugin.template.ts") (Join-Path $HomeDir "adapters\opencode\plugin.template.ts")
}
# Исходники кладём, если они есть рядом (нужны OpenCode-плагину и проверяются манифестом).
foreach ($f in @("core.ts","runtime.ts","cli.ts","merge.ts")) {
  $srcFile = Join-Path $ScriptDir "src\$f"
  $dst = Join-Path $SrcDir $f
  if (-not (Test-Path $dst)) {
    if (Test-Path $srcFile) { Copy-Item -Force $srcFile $dst }
  }
  if ((Test-Path $dst) -and (-not $installedFiles.Contains($dst))) { [void]$installedFiles.Add($dst) }
}
$tplDest = Join-Path $HomeDir "adapters\opencode\plugin.template.ts"
if (-not (Test-Path $tplDest)) {
  $tplSrc = Join-Path $ScriptDir "adapters\opencode\plugin.template.ts"
  if (Test-Path $tplSrc) { Copy-Item -Force $tplSrc $tplDest }
}
if (Test-Path $tplDest) { [void]$installedFiles.Add($tplDest) }

# Нативный DSH-плагин (bundle): package.json + lib/index.js + cordis.patch.yml с путём к ядру (binary) или обёртке (bun+src)
$DshPluginLib = Join-Path $DshPluginDir "lib"
New-Item -ItemType Directory -Force -Path $DshPluginLib | Out-Null
$dshPluginFiles = @(
  @("package.json", (Join-Path $DshPluginDir "package.json")),
  @("lib\index.js", (Join-Path $DshPluginLib "index.js")),
  @("README.md", (Join-Path $DshPluginDir "README.md"))
)
foreach ($pair in $dshPluginFiles) {
  $rel = $pair[0]; $dstFile = $pair[1]
  $srcFile = Join-Path $ScriptDir ("adapters\dsh\" + $rel)
  if (-not (Test-Path $srcFile)) {
    $urlRel = $rel.Replace("\", "/")
    $tmpDl = $dstFile + ".download"
    if (Download-File ($RawBase + "/adapters/dsh/" + $urlRel) $tmpDl) { $srcFile = $tmpDl }
  }
  if (Test-Path $srcFile) { Copy-Item -Force $srcFile $dstFile }
  if (Test-Path $dstFile) { [void]$installedFiles.Add($dstFile) }
}
$dshBinYaml = $DshBinPath.Replace("'", "''")
$dshPatchText = @(
  "- insert:",
  "    - id: agent-guard",
  "      name: agent-guard-dsh",
  "      config:",
  "        binPath: '$dshBinYaml'",
  "        timeoutMs: 15000"
) -join "`n"
$DshRenderedPatch = Join-Path $DshPluginDir "cordis.patch.yml"
Write-Utf8 $DshRenderedPatch ($dshPatchText + "`n")
[void]$installedFiles.Add($DshRenderedPatch)

# Обёртка .cmd с фиксированными путями (не зависит от env агента)
$wrapper = @(
  "@echo off",
  "set `"AGENT_GUARD_HOME=$HomeDir`"",
  "set `"AGENT_GUARD_CONFIG=$EtcDir\policy.json`"",
  "set `"AGENT_GUARD_MANIFEST=$EtcDir\manifest.sha256`"",
  $(if ($CliKind -eq "binary") { "`"%~dp0agent-guard-core.exe`" %*" } else { "`"$BunPath`" `"$SrcDir\cli.ts`" %*" })
) -join "`r`n"
Write-Utf8 $BinLink ($wrapper + "`r`n")
[void]$installedFiles.Add($BinLink)

# Политика и confirm.conf
if ((Test-Path $PolicyDest) -and (-not $PolicyExplicit)) {
  Write-Host "   политика уже есть — сохраняю $PolicyDest (замена: -Policy FILE или agent-guard policy-set FILE)"
} else {
  Copy-Item -Force $PolicyFile $PolicyDest
  Write-Host "   политика установлена из $PolicyFile"
}
[void]$installedFiles.Add($PolicyDest)
if ($ConfirmCmd) {
  $conf = Join-Path $EtcDir "confirm.conf"
  Write-Utf8 $conf ("confirm_cmd=" + $ConfirmCmd + "`r`n")
  [void]$installedFiles.Add($conf)
  Write-Host "   confirm_cmd записан в $conf"
} elseif (-not (Test-Path (Join-Path $EtcDir "confirm.conf"))) {
  $ex = Join-Path $EtcDir "confirm.conf.example"
  $lines = @(
    "# Скопируй в $EtcDir\confirm.conf и укажи скрипт независимого канала:",
    "# он получает сообщение с кодом на stdin и GUARD_CODE в env (например, Telegram).",
    "# Без confirm.conf смена политики невозможна.",
    "# confirm_cmd=C:\ProgramData\agent-guard\bin\confirm.cmd"
  )
  Write-Utf8 $ex (($lines -join "`r`n") + "`r`n")
}

# --- 6. Манифест (UTF-8 без BOM, sha256 пути) ---
$manifestLines = @()
foreach ($f in $installedFiles) {
  if (Test-Path $f) { $manifestLines += ((Sha256File $f) + "  " + $f) }
}
Write-Utf8 $ManifestDest (($manifestLines -join "`r`n") + "`r`n")
Write-Host "   манифест: $ManifestDest ($($manifestLines.Count) записей)"

# --- 7. Адаптеры ---
function Install-Opencode([string]$proj) {
  $ocDir = Join-Path $proj ".opencode"
  if (-not (Test-Path $ocDir)) { Write-Host "   opencode: нет $ocDir — пропуск"; return }
  $plugins = Join-Path $ocDir "plugins"
  New-Item -ItemType Directory -Force -Path $plugins | Out-Null
  $dst = Join-Path $plugins "agent-guard.ts"
  $tplPath = Join-Path $HomeDir "adapters\opencode\plugin.template.ts"
  if (-not (Test-Path $tplPath)) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $tplPath) | Out-Null
    if (-not (Download-File ($RawBase + "/adapters/opencode/plugin.template.ts") $tplPath)) {
      Write-Host "   opencode: нет шаблона плагина — пропуск"; return
    }
    foreach ($sf in @("core.ts","runtime.ts")) {
      $sd = Join-Path $SrcDir $sf
      if (-not (Test-Path $sd)) { [void](Download-File ($RawBase + "/src/" + $sf) $sd) }
    }
  }
  $runtime = (Join-Path $SrcDir "runtime.ts").Replace("\", "/")
  if ($runtime -notmatch "^/") { $runtime = "file:///" + $runtime }
  $tpl = Get-Content -Raw -Encoding UTF8 $tplPath
  $text = $tpl.Replace("__AGENT_GUARD_RUNTIME__", $runtime)
  if ((Test-Path $dst) -and ((Get-Content -Raw -Encoding UTF8 $dst) -ne $text)) {
    $ts = Get-Date -Format "yyyyMMdd-HHmmss"
    $bak = "$dst.bak-$ts"
    $n = 1
    while (Test-Path -LiteralPath $bak) { $bak = "$dst.bak-$ts-$n"; $n++ }
    try { Copy-Item -Force -LiteralPath $dst -Destination $bak -ErrorAction Stop }
    catch { Fail "не удалось сделать backup $dst : $($_.Exception.Message)" }
    Write-Host "   opencode: backup $bak"
  }
  Write-Utf8 $dst $text
  Write-Host "   opencode: подключён $dst"
}

foreach ($name in $Targets) {
  if ($name -eq "dsh") {
    Install-DshPlugin $false
    Remove-Item -Force $DshHooksFile -ErrorAction SilentlyContinue
    if (Test-Path $DshProfileDir) {
      Write-Host "   dsh: перезапусти DSH; нативный плагин слушает tools/pre-execute (fail-closed), режим — mode в политике"
    }
    continue
  }
  if ($name -eq "opencode") { Install-Opencode $Project; continue }
  $file = @(Get-HarnessFiles $name) | Select-Object -First 1
  if (-not $file) { Fail "неизвестный harness: $name" }
  $dir = Split-Path -Parent $file
  if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  try { Invoke-Cli @("merge-hooks", $name, $file, "--bin", $BinLink) | Out-Null } catch { }
  if ($LASTEXITCODE -ne 0) { Fail "не удалось настроить хук $name ($file)" }
}
if ($Targets.Count -eq 0) {
  Write-Host "   адаптеры не установлены: укажи -Harness opencode|claude|codex|copilot|cursor|gemini|dsh|all"
}

# --- 8. PATH (добавляем BinDir в пользовательский PATH, если ещё нет) ---
try {
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath) { $userPath = "" }
  $parts = @($userPath -split ';' | Where-Object { $_ -ne '' })
  $has = $false
  foreach ($p in $parts) { if ($p.TrimEnd('\') -ieq $BinDir.TrimEnd('\')) { $has = $true } }
  if (-not $has) {
    [Environment]::SetEnvironmentVariable("Path", (($parts + $BinDir) -join ';'), "User")
    New-Item -ItemType Directory -Force -Path $EtcDir | Out-Null
    Write-Utf8 $PathMarker ($BinDir + "`r`n")
    Write-Host "   PATH: добавлен $BinDir (новая консоль подхватит)"
  }
} catch { Write-Host "   WARN: PATH не изменён: $($_.Exception.Message)" }

# --- 9. Проверка ---
& $BinLink verify
if ($LASTEXITCODE -ne 0) { Fail "проверка целостности не пройдена" }
& $BinLink selftest
if ($LASTEXITCODE -ne 0) { Fail "самотест не пройден" }
$ver = (& $BinLink version) 2>$null
Write-Host "== готово: agent-guard установлен ($ver)"

foreach ($t in $TempFiles) { try { Remove-Item -Force $t -ErrorAction SilentlyContinue } catch { } }
