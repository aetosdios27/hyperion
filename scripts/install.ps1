#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'aetosdios27/hyperion'
$Target = 'x86_64-pc-windows-msvc'
$InstallDir = if ($env:HYPERION_INSTALL_DIR) {
    $env:HYPERION_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'hyperion\bin'
}

if ([System.Environment]::Is64BitOperatingSystem -eq $false) {
    throw 'Unsupported architecture: Hyperion requires 64-bit Windows (x86_64).'
}

function Resolve-Version {
    if ($env:HYPERION_VERSION) {
        if ($env:HYPERION_VERSION.StartsWith('v')) {
            return $env:HYPERION_VERSION
        }
        return "v$($env:HYPERION_VERSION)"
    }

    $headers = @{ Accept = 'application/vnd.github+json' }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    if (-not $release.tag_name) {
        throw 'Could not determine latest release version from GitHub API.'
    }
    return [string]$release.tag_name
}

$Version = Resolve-Version
$Archive = "hyperion-$Version-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hyperion-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $Archive
    $SumsPath = Join-Path $TempDir 'SHA256SUMS.txt'

    Write-Host "Downloading Hyperion $Version ($Target)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedSha = $null
    foreach ($line in Get-Content -Path $SumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Archive) {
                $ExpectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedSha) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt."
    }

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 checksum mismatch for $Archive (expected $ExpectedSha, got $ActualSha)."
    }

    $ExtractDir = Join-Path $TempDir 'extracted'
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExeSrc = Join-Path $ExtractDir 'hyperion.exe'
    $ExeDst = Join-Path $InstallDir 'hyperion.exe'
    $HypDst = Join-Path $InstallDir 'hyp.exe'
    Copy-Item -Path $ExeSrc -Destination $ExeDst -Force
    Copy-Item -Path $ExeSrc -Destination $HypDst -Force

    Write-Host "Installed hyperion $Version to $ExeDst (alias: hyp.exe)"

    $UserPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [System.Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
        Write-Host "Added $InstallDir to your user PATH. Open a new terminal to run 'hyperion' or 'hyp'."
    }

    Write-Host ''
    Write-Host 'Installation complete! Get started with:'
    Write-Host '  hyp init; hyp doctor'
    Write-Host '  hyp <your-agent>   # e.g. hyp codex, hyp opencode, hyp claude, hyp python agent.py'
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
