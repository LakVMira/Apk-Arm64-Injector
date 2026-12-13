param(
    [switch]$SkipVenv
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not $SkipVenv) {
    if (-not (Test-Path ".venv")) {
        $PythonLauncher = Get-Command python -ErrorAction SilentlyContinue
        if (-not $PythonLauncher) {
            $PythonLauncher = Get-Command py -ErrorAction SilentlyContinue
        }
        if (-not $PythonLauncher) {
            throw "Python 3.11+ was not found on PATH"
        }
        & $PythonLauncher.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)"
        if ($LASTEXITCODE -ne 0) {
            throw "Python 3.11+ is required"
        }
        & $PythonLauncher.Source -m venv .venv
    }
}

$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    throw "Virtual environment Python not found at $Python"
}

& $Python -m pip install --upgrade pip setuptools wheel
& $Python -m pip install -r requirements.txt

$Java = Get-Command java -ErrorAction SilentlyContinue
if (-not $Java) {
    Write-Warning "JDK 17+ was not found on PATH. Install a JDK and reopen the terminal."
} else {
    $javaVersion = & java -version 2>&1 | Select-Object -First 1
    Write-Host "Java: $javaVersion"
}

$SdkCandidates = @()
if ($env:ANDROID_HOME) { $SdkCandidates += (Join-Path $env:ANDROID_HOME "build-tools") }
if ($env:LOCALAPPDATA) { $SdkCandidates += (Join-Path $env:LOCALAPPDATA "Android\Sdk\build-tools") }
$SdkCandidates += "C:\Android\Sdk\build-tools"

$ZipAlign = Get-Command zipalign.exe -ErrorAction SilentlyContinue
$Apksigner = Get-Command apksigner.bat -ErrorAction SilentlyContinue

foreach ($candidate in $SdkCandidates) {
    if ((Test-Path $candidate) -and -not $ZipAlign) {
        $versionDirs = Get-ChildItem $candidate -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending
        foreach ($versionDir in $versionDirs) {
            $zipCandidate = Join-Path $versionDir.FullName "zipalign.exe"
            $signCandidate = Join-Path $versionDir.FullName "apksigner.bat"
            if (Test-Path $zipCandidate) { $ZipAlign = Get-Item $zipCandidate }
            if (Test-Path $signCandidate) { $Apksigner = Get-Item $signCandidate }
            if ($ZipAlign -and $Apksigner) { break }
        }
    }
}

if (-not $ZipAlign) { Write-Warning "zipalign.exe was not found on PATH or in Android SDK locations." }
else { Write-Host "zipalign: $($ZipAlign.Source)" }
if (-not $Apksigner) { Write-Warning "apksigner.bat was not found on PATH or in Android SDK locations." }
else { Write-Host "apksigner: $($Apksigner.Source)" }

Write-Host "Setup complete. Launch with: .\.venv\Scripts\python.exe -m src.app"
