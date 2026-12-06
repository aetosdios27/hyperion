#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'aetosdios27/hyperion'
$Target = 'x86_64-pc-windows-msvc'
# Note: On Windows, Hyperion installs by default into %LOCALAPPDATA%\hyperion\bin,
# which is user-writable. Windows does not yet have a kernel-enforced --strict sandbox;
# use `hyp docker run` or a remote VM + `hyp gateway` for hard isolation.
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

    $RequireProvenance = $env:HYPERION_REQUIRE_PROVENANCE -eq '1'
    $GhCmd = Get-Command gh -ErrorAction SilentlyContinue
    $GhSupportsAttestation = $false
    if ($GhCmd) {
        & $GhCmd.Source attestation --help *> $null
        if ($LASTEXITCODE -eq 0) {
            $GhSupportsAttestation = $true
        }
    }

    if ($GhSupportsAttestation) {
        Write-Host "Verifying GitHub SLSA build provenance for $Archive..."
        & $GhCmd.Source attestation verify $ArchivePath --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml"
        if ($LASTEXITCODE -ne 0) {
            throw "SLSA provenance verification failed for $Archive."
        }
        Write-Host "Verified SLSA build provenance for $Archive via gh attestation."
    } elseif ($RequireProvenance) {
        throw "HYPERION_REQUIRE_PROVENANCE=1 is set, but 'gh' CLI with 'gh attestation' support was not found."
    } else {
        Write-Host "Note: 'gh' CLI (with 'gh attestation' support) not found; skipping SLSA provenance verification (SHA-256 verified)."
        Write-Host "      Install GitHub CLI ('gh') and set `$env:HYPERION_REQUIRE_PROVENANCE='1' to require provenance verification."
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
    Write-Host "Note: Installed to $InstallDir (user-writable; default %LOCALAPPDATA%\hyperion\bin)."
    Write-Host '      Windows does not yet have a kernel-enforced --strict sandbox; use `hyp docker run` or a remote VM + `hyp gateway` for hard isolation.'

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
