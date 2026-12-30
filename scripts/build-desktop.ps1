param(
    [switch]$NoShortcut,
    [switch]$NoLaunch
)

$ErrorActionPreference = "Stop"

# Ensure standard Go / Wails locations are in PATH when double-clicked from Explorer
$extraPaths = @(
    "C:\Program Files\Go\bin",
    (Join-Path $env:USERPROFILE "go\bin"),
    "C:\Program Files\nodejs"
)
foreach ($p in $extraPaths) {
    if ((Test-Path $p) -and ($env:PATH -notlike "*$p*")) {
        $env:PATH = "$p;$env:PATH"
    }
}

$repoRoot   = Split-Path -Parent $PSScriptRoot
$desktopDir = Join-Path $repoRoot "desktop"
$exePath    = Join-Path $desktopDir "build\bin\PachinGo.exe"
$iconPath   = Join-Path $desktopDir "build\windows\icon.ico"

Write-Host "==> Compilation de l'application native PachinGo.exe..." -ForegroundColor Cyan
# Ferme proprement une instance en cours de PachinGo.exe pour eviter le verrouillage Windows du fichier .exe
$running = Get-Process -Name "PachinGo" -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "==> Fermeture de l'instance PachinGo en cours avant mise a jour..." -ForegroundColor Yellow
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}
Push-Location $desktopDir
try {
    # -s (-skipbindings) contourne le bug de gcimporter interne a Wails CLI face a Go 1.26+
    # ("internal error: package 'context' without types was imported from ...")
    if (Get-Command wails -ErrorAction SilentlyContinue) {
        wails build -clean -s
    } else {
        $LASTEXITCODE = 1
    }

    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exePath)) {
        Write-Host "==> Repli sur la compilation directe Go + Vite (mode production GUI)..." -ForegroundColor Yellow
        Push-Location (Join-Path $desktopDir "frontend")
        try {
            npm.cmd run build
            if ($LASTEXITCODE -ne 0) {
                throw "Echec du build frontend Vite (code $LASTEXITCODE)."
            }
        } finally {
            Pop-Location
        }
        $binDir = Split-Path -Parent $exePath
        if (-not (Test-Path $binDir)) {
            New-Item -ItemType Directory -Path $binDir -Force | Out-Null
        }
        go build -trimpath -tags "desktop,production" -ldflags "-s -w -H windowsgui" -o $exePath .
        if ($LASTEXITCODE -ne 0) {
            throw "Echec de 'go build' (code $LASTEXITCODE)."
        }
    }
} finally {
    Pop-Location
}

if (-not (Test-Path $exePath)) {
    throw "Binaire attendu introuvable : $exePath"
}

Write-Host "==> Binaire genere : $exePath" -ForegroundColor Green

# Cross-compile static Linux pachingo-helper binaries next to PachinGo.exe & in repo bin/
$outBinDir = Split-Path -Parent $exePath
$repoBinDir = Join-Path $repoRoot "bin"
New-Item -ItemType Directory -Path $repoBinDir -Force | Out-Null
Push-Location $repoRoot
try {
    foreach ($arch in @("amd64", "arm64")) {
        $helperName = "pachingo-helper-linux-$arch"
        $repoHelper = Join-Path $repoBinDir $helperName
        $exeHelper  = Join-Path $outBinDir $helperName
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"
        $env:GOARCH = $arch
        go build -trimpath -ldflags "-s -w" -o $repoHelper .\cmd\pachingo-helper
        if ($LASTEXITCODE -eq 0 -and (Test-Path $repoHelper)) {
            Copy-Item -Path $repoHelper -Destination $exeHelper -Force
        }
    }
} finally {
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}

if (-not $NoShortcut) {
    # Copy multi-res icon into build\bin with a fresh filename to bust Windows Explorer's icon cache
    $freshIconPath = Join-Path (Split-Path -Parent $exePath) "PachinGo-v2.ico"
    if (Test-Path $iconPath) {
        Copy-Item -Path $iconPath -Destination $freshIconPath -Force
    }

    $wsh = New-Object -ComObject WScript.Shell
    $shortcutTargets = @(
        (Join-Path ([Environment]::GetFolderPath("Desktop")) "PachinGo.lnk"),
        (Join-Path ([Environment]::GetFolderPath("Programs")) "PachinGo.lnk")
    )

    foreach ($lnkPath in $shortcutTargets) {
        if (Test-Path $lnkPath) {
            Remove-Item -Path $lnkPath -Force -ErrorAction SilentlyContinue
        }
        $sc = $wsh.CreateShortcut($lnkPath)
        $sc.TargetPath = $exePath
        $sc.WorkingDirectory = $repoRoot
        if (Test-Path $freshIconPath) {
            $sc.IconLocation = "$freshIconPath,0"
        } elseif (Test-Path $iconPath) {
            $sc.IconLocation = "$iconPath,0"
        }
        $sc.Description = "PachinGo - Patch management & inventaire SSH"
        $sc.Save()
        Write-Host "==> Raccourci mis a jour : $lnkPath" -ForegroundColor Green
    }

    # Notify Windows Shell to refresh shortcut icons immediately
    $ie4u = Join-Path $env:SystemRoot "System32\ie4uinit.exe"
    if (Test-Path $ie4u) {
        Start-Process -FilePath $ie4u -ArgumentList "-show" -NoNewWindow -Wait -ErrorAction SilentlyContinue
    }
}

if (-not $NoLaunch) {
    Write-Host "==> Ouverture de PachinGo..." -ForegroundColor Cyan
    Start-Process -FilePath $exePath -WorkingDirectory $repoRoot
}
