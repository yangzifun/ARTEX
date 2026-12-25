#requires -Version 5.1
<#
.SYNOPSIS
  ARTEX VulnHub managed build - PowerShell front-end (Windows).

.DESCRIPTION
  Thin PowerShell launcher for scripts/build-vulnhub.sh. It locates Git for
  Windows' bash.exe (Git Bash) and runs the single bash implementation from the
  repository root, so `scripts/build-vulnhub.sh` remains the source of truth.
  Requires Git for Windows (or set ARTEX_BASH to an MSYS/Git bash.exe).

  All arguments and environment variables are passed through unchanged:
    .\scripts\build-vulnhub.ps1 --help
    .\scripts\build-vulnhub.ps1 --version 0.3.43-vulnhub.19
    $env:ARTEX_ALLOW_GO_MISMATCH = '1'
    .\scripts\build-vulnhub.ps1 --skip-web

  Do NOT use C:\Windows\System32\bash.exe (WSL): it does not reliably see the
  Windows Go/Node toolchain or environment variables used by this build. If
  Git Bash is not installed, run the script from Git Bash directly or install
  Git for Windows.

.NOTES
  Exit code: the bash script's exit code (0 = success).
#>

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$bashScript = 'scripts/build-vulnhub.sh'

function Resolve-GitBash {
  $candidates = New-Object System.Collections.Generic.List[string]
  if ($env:ARTEX_BASH) { $candidates.Add($env:ARTEX_BASH) }

  $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:LOCALAPPDATA 'Programs'))
  foreach ($root in $roots) {
    if (-not $root) { continue }
    $candidates.Add((Join-Path $root 'Git\bin\bash.exe'))
    $candidates.Add((Join-Path $root 'Git\usr\bin\bash.exe'))
  }

  $git = Get-Command git -ErrorAction SilentlyContinue
  if ($git) {
    $gitRoot = Split-Path -Parent (Split-Path -Parent $git.Source)
    $candidates.Add((Join-Path $gitRoot 'bin\bash.exe'))
    $candidates.Add((Join-Path $gitRoot 'usr\bin\bash.exe'))
  }

  foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $candidate }
  }

  # Fall back to `bash` on PATH only when it is an MSYS/Git Bash, not WSL.
  $bash = Get-Command bash -ErrorAction SilentlyContinue
  if ($bash -and ($bash.Source -notmatch '\\System32\\')) {
    return $bash.Source
  }
  return $null
}

$bashExe = Resolve-GitBash
if (-not $bashExe) {
  Write-Error @'
Git Bash (bash.exe) was not found. This PowerShell wrapper runs scripts/build-vulnhub.sh with Git for Windows' bash.
Install Git for Windows, or set ARTEX_BASH to the full path of Git's bash.exe, e.g.:
  $env:ARTEX_BASH = 'C:\Program Files\Git\bin\bash.exe'
Alternatively run the build from Git Bash directly:
  ./scripts/build-vulnhub.sh
'@
  exit 1
}

Push-Location -LiteralPath $repoRoot
try {
  & $bashExe $bashScript @args
  $code = $LASTEXITCODE
}
finally {
  Pop-Location
}
exit $code
