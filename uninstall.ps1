# uninstall.ps1 — откат установки agent-guard на Windows (PowerShell 5.1+), без WSL.
# Убирает хуки/адаптеры agent-guard из конфигов harness, DSH-плагин, PATH (если добавлял установщик),
# bin/ядро. По умолчанию политика и журналы сохраняются; -Purge удаляет и их.
#
#   .\uninstall.ps1 [-Project DIR] [-DshProfile NAME] [-HomeDir DIR] [-EtcDir DIR] [-BinDir DIR]
#                   [-TargetHome DIR] [-Scope Auto|System|User] [-DryRun] [-Purge] [-NoRoot]
#
#   -DryRun — только показать план, ничего не меняет.
#   -Purge  — удалить также политику/confirm/state/logs (для User scope это %LOCALAPPDATA%\agent-guard).
#   -DshProfile — чистить только указанный профиль DSH (по умолчанию — все найденные профили).

[CmdletBinding()]
param(
  [string]$Project = (Get-Location).Path,
  [string]$DshProfile = "",
  [string]$HomeDir = "",
  [string]$EtcDir = "",
  [string]$BinDir = "",
  [string]$TargetHome = $env:USERPROFILE,
  [ValidateSet("Auto","System","User")]
  [string]$Scope = "Auto",
  [switch]$DryRun,
  [switch]$Purge,
  [switch]$NoRoot
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$hadFailure = $false

function Write-Err([string]$msg) { [Console]::Error.WriteLine($msg) }
function Fail([string]$msg) { Write-Err "ОШИБКА: $msg"; exit 1 }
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
function Test-UnderDir([string]$child, [string]$parent) {
  $c = (Resolve-FullPath $child).TrimEnd('\')
  $p = (Resolve-FullPath $parent).TrimEnd('\')
  if ($c -ieq $p) { return $true }
  return ($c.Length -gt $p.Length -and $c.Substring(0, $p.Length + 1) -ieq ($p + '\'))
}

$IsAdmin = Test-Admin
if ($Scope -eq "Auto") { if ($IsAdmin) { $Scope = "System" } else { $Scope = "User" } }
if (-not $NoRoot -and -not $DryRun -and $Scope -eq "System" -and -not $IsAdmin) {
  Fail "Для удаления системной установки нужны права администратора (запусти PowerShell от имени администратора) или -Scope User."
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
$ExeDest = Join-Path $BinDir "agent-guard-core.exe"
$LegacyExe = Join-Path $BinDir "agent-guard.exe"
$PolicyDest = Join-Path $EtcDir "policy.json"
$ManifestDest = Join-Path $EtcDir "manifest.sha256"
$PathMarker = Join-Path $EtcDir "path-added.txt"
$StateDir = Join-Path $env:LOCALAPPDATA "agent-guard"
$DshHome = if ($env:DSH_HOME) { Resolve-FullPath $env:DSH_HOME } else { Join-Path $TargetHome ".dsh" }
$DshProfilesDir = Join-Path $DshHome "profiles"

# CLI для безопасного удаления хуков/плагина берём из репозитория (bun+src) или установленного exe.
$CliKind = ""
$CliPath = ""
$BunPath = ""
$RepoCli = Join-Path $ScriptDir "src\cli.ts"
$bunCmd = Get-Command bun -ErrorAction SilentlyContinue
if ($bunCmd -and (Test-Path $RepoCli)) {
  $CliKind = "bun"; $BunPath = $bunCmd.Source; $CliPath = Resolve-FullPath $RepoCli
} elseif (Test-Path $ExeDest) {
  $CliKind = "exe"; $CliPath = $ExeDest
} elseif (Test-Path $LegacyExe) {
  $CliKind = "exe"; $CliPath = $LegacyExe
} elseif (Test-Path $BinLink) {
  $CliKind = "cmd"; $CliPath = $BinLink
} else {
  Fail "Не найден CLI agent-guard (ни bun+src, ни $ExeDest). Нужен bun или установленный agent-guard; удаление хуков без него небезопасно."
}

function Invoke-Cli {
  param([string[]]$CliArgs)
  if ($script:CliKind -eq "bun") { & $script:BunPath $script:CliPath @CliArgs }
  else { & $script:CliPath @CliArgs }
}

function Remove-Hooks([string]$kind, [string]$file) {
  if (-not (Test-Path $file)) { Write-Host "   ${kind}: $file нет — пропуск"; return }
  $a = @("remove-hooks", $kind, $file)
  if ($DryRun) { $a += "--dry-run" }
  try { Invoke-Cli $a | Out-Null } catch { }
  if ($LASTEXITCODE -ne 0) {
    $script:hadFailure = $true
    Write-Host "   WARN: не удалось безопасно очистить $file ($kind)"
  }
}

function Remove-DshPlugins {
  if (-not (Test-Path $DshProfilesDir)) { Write-Host "   dsh: профили $DshProfilesDir не найдены — пропуск"; return }
  foreach ($p in (Get-ChildItem -Path $DshProfilesDir -Directory -ErrorAction SilentlyContinue)) {
    if ($DshProfile -and $DshProfile -ne "auto" -and $p.Name -ne $DshProfile) { continue }
    $pkg = Join-Path $p.FullName "package.json"
    if (Test-Path $pkg) {
      $a = @("dsh-profile-remove", $p.FullName)
      if ($DryRun) { $a += "--dry-run" }
      try { Invoke-Cli $a | Out-Null } catch { }
      if ($LASTEXITCODE -ne 0) {
        $script:hadFailure = $true
        Write-Host "   WARN: не удалось обновить $pkg"
      }
    }
    $link = Join-Path $p.FullName "node_modules\agent-guard-dsh"
    $item = Get-Item -Force -LiteralPath $link -ErrorAction SilentlyContinue
    if ($item) {
      if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($DryRun) {
          Write-Host "   dsh: [dry-run] будет удалена ссылка $link"
        } else {
          try {
            # Directory.Delete удаляет только junction/symlink, не содержимое цели.
            [System.IO.Directory]::Delete($link, $false)
            Write-Host "   dsh: удалена ссылка $link"
          } catch {
            $script:hadFailure = $true
            Write-Host "   WARN: не удалось удалить ссылку $link : $($_.Exception.Message)"
          }
        }
      } else {
        Write-Host "   dsh: WARN: $link не является ссылкой — не удаляю"
      }
    }
  }
}

Write-Host "== agent-guard uninstall ($(if ($DryRun) { 'dry-run, изменения НЕ вносятся' } else { 'реальный откат' })): $HomeDir (etc $EtcDir, bin $BinDir); scope $Scope"

# 1. Адаптеры и хуки — до удаления ядра.
Remove-Hooks "claude" (Join-Path $TargetHome ".claude\settings.json")
Remove-Hooks "codex" (Join-Path $TargetHome ".codex\hooks.json")
Remove-Hooks "copilot" (Join-Path $TargetHome ".copilot\hooks\agent-guard.json")
Remove-Hooks "gemini" (Join-Path $TargetHome ".gemini\settings.json")
$cursorFiles = New-Object System.Collections.ArrayList
if (Test-Path (Join-Path $Project ".cursor")) { [void]$cursorFiles.Add((Join-Path $Project ".cursor\hooks.json")) }
if (Test-Path (Join-Path $TargetHome ".cursor")) { [void]$cursorFiles.Add((Join-Path $TargetHome ".cursor\hooks.json")) }
foreach ($cf in $cursorFiles) { Remove-Hooks "cursor" $cf }
Remove-DshPlugins

$ocPlugin = Join-Path $Project ".opencode\plugins\agent-guard.ts"
if (Test-Path $ocPlugin) {
  if ($DryRun) { Write-Host "   opencode: [dry-run] будет удалён $ocPlugin" }
  else { Remove-Item -Force $ocPlugin; Write-Host "   opencode: удалён $ocPlugin" }
} else {
  Write-Host "   opencode: $ocPlugin не найден — пропуск"
}

if ($hadFailure) {
  Fail "не все хуки/плагины удалось убрать; ядро и bin НЕ удалены, чтобы не оставить harness без guard."
}

# 2. PATH: удаляем только если установщик оставил маркер path-added.txt.
if (Test-Path $PathMarker) {
  $marked = ""
  try { $marked = (Get-Content -Raw -Encoding UTF8 $PathMarker).Trim() } catch { }
  if ($DryRun) {
    Write-Host "   PATH: [dry-run] будет удалён $BinDir из пользовательского PATH (по маркеру $PathMarker)"
  } elseif ($marked -and ($marked.TrimEnd('\') -ieq $BinDir.TrimEnd('\'))) {
    try {
      $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
      if ($userPath) {
        $parts = @($userPath -split ';' | Where-Object { $_ -ne '' -and ($_.TrimEnd('\') -ine $BinDir.TrimEnd('\')) })
        [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
        Write-Host "   PATH: удалён $BinDir (новая консоль подхватит)"
      }
    } catch { Write-Host "   WARN: PATH не изменён: $($_.Exception.Message)" }
    Remove-Item -Force $PathMarker -ErrorAction SilentlyContinue
  } else {
    Write-Host "   PATH: маркер указывает на другой путь ($marked) — не меняю"
  }
} else {
  Write-Host "   PATH: маркер $PathMarker не найден — PATH не меняю"
}

# 3. bin/ядро/адаптеры
if ($DryRun) {
  if (Test-Path $BinLink) { Write-Host "   bin: [dry-run] будет удалён $BinLink" }
  if (Test-Path $ExeDest) { Write-Host "   bin: [dry-run] будет удалён $ExeDest" }
  if (Test-Path $LegacyExe) { Write-Host "   bin: [dry-run] будет удалён legacy $LegacyExe" }
  if (Test-Path (Join-Path $HomeDir "src")) { Write-Host "   ядро: [dry-run] будет удалён $(Join-Path $HomeDir 'src')" }
  if (Test-Path (Join-Path $HomeDir "adapters")) { Write-Host "   ядро: [dry-run] будет удалён $(Join-Path $HomeDir 'adapters')" }
} else {
  if (Test-Path $BinLink) { Remove-Item -Force $BinLink; Write-Host "   bin: удалён $BinLink" }
  if (Test-Path $ExeDest) { Remove-Item -Force $ExeDest; Write-Host "   bin: удалён $ExeDest" }
  if (Test-Path $LegacyExe) { Remove-Item -Force $LegacyExe; Write-Host "   bin: удалён legacy $LegacyExe" }
  if (Test-Path $BinDir) {
    $remaining = @(Get-ChildItem -Force -Path $BinDir -ErrorAction SilentlyContinue)
    if (($remaining.Count -eq 0) -and (Test-UnderDir $BinDir $HomeDir)) {
      Remove-Item -Force $BinDir -ErrorAction SilentlyContinue
    }
  }
  $srcDir = Join-Path $HomeDir "src"
  if (Test-Path $srcDir) { Remove-Item -Recurse -Force $srcDir; Write-Host "   ядро: удалён $srcDir" }
  $adaptersDir = Join-Path $HomeDir "adapters"
  if (Test-Path $adaptersDir) { Remove-Item -Recurse -Force $adaptersDir; Write-Host "   ядро: удалён $adaptersDir" }
}

# 4. Политика/журналы: по умолчанию сохраняем, -Purge удаляет.
if ($Purge) {
  if ($DryRun) {
    Write-Host "   purge: [dry-run] будет удалён $EtcDir (политика/confirm/manifest)"
    if (Test-Path $StateDir) { Write-Host "   purge: [dry-run] будет удалён $StateDir (журналы/ack)" }
    if ($HomeDir -ine $EtcDir -and $HomeDir -ine $StateDir -and (Test-Path $HomeDir)) {
      Write-Host "   purge: [dry-run] будет удалён $HomeDir"
    }
  } else {
    $homeIfEmpty = $false
    if (Test-Path $EtcDir) {
      $hasGuardFiles = (Test-Path $PolicyDest) -or (Test-Path $ManifestDest) -or (Test-Path (Join-Path $EtcDir "confirm.conf")) -or (Test-Path $PathMarker)
      if ($hasGuardFiles) {
        Remove-Item -Recurse -Force $EtcDir
        Write-Host "   purge: удалён $EtcDir"
      }
    }
    if ((Test-Path $StateDir) -and ((Resolve-FullPath $StateDir) -ine (Resolve-FullPath $EtcDir))) {
      Remove-Item -Recurse -Force $StateDir
      Write-Host "   purge: удалён $StateDir"
    }
    if ((Test-Path $HomeDir) -and ((Resolve-FullPath $HomeDir) -ine (Resolve-FullPath $EtcDir)) -and ((Resolve-FullPath $HomeDir) -ine (Resolve-FullPath $StateDir))) {
      $left = @(Get-ChildItem -Force -Path $HomeDir -ErrorAction SilentlyContinue)
      if ($left.Count -eq 0) { Remove-Item -Force $HomeDir -ErrorAction SilentlyContinue }
      else { Write-Host "   purge: в $HomeDir остались файлы — не удаляю каталог целиком" }
    }
  }
} else {
  Write-Host "   сохранено (удалить: -Purge): политика/confirm в $EtcDir; журналы/ack в $StateDir"
}

if ($DryRun) {
  Write-Host "== dry-run завершён: покажи план человеку и запусти без -DryRun"
} else {
  Write-Host "== готово: agent-guard удалён (перезапусти harness; бэкапы конфигов .bak-* оставлены рядом с файлами)"
}
