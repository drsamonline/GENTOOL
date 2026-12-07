param(
    [string]$PythonExe = "",
    [switch]$SkipGui
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

function Resolve-Python {
    param([string]$Preferred)
    if ($Preferred -and (Test-Path $Preferred)) {
        return $Preferred
    }
    if ($env:GENTOOL_PYTHON -and (Test-Path $env:GENTOOL_PYTHON)) {
        return $env:GENTOOL_PYTHON
    }
    $uvRoot = Join-Path $env:APPDATA "uv\python"
    if (Test-Path $uvRoot) {
        $found = Get-ChildItem -Path $uvRoot -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) {
            try {
                & $found.FullName -c "import pefile, capstone" 2>$null
                if ($LASTEXITCODE -eq 0) { return $found.FullName }
            } catch {}
        }
    }
    foreach ($candidate in @("python", "python3")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                & $cmd.Source -c "import encodings" 2>$null
                if ($LASTEXITCODE -eq 0) { return $cmd.Source }
            } catch {}
        }
    }
    $pyCmd = Get-Command "py" -ErrorAction SilentlyContinue
    if ($pyCmd) {
        return $pyCmd.Source
    }
    throw "No working Python interpreter found. Set -PythonExe or GENTOOL_PYTHON."
}

$Py = Resolve-Python -Preferred $PythonExe
Write-Host "[1/5] Using Python: $Py"

Write-Host "[2/5] Building 32-bit IAT shim (bin/wincompat32.dll)..."
& $Py (Join-Path $Root "src\gentool_cli.py") build-shim --out (Join-Path $BinDir "wincompat32.dll")
if ($LASTEXITCODE -ne 0) { throw "build-shim failed with exit code $LASTEXITCODE" }

$csc32 = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
$csc64 = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (Test-Path $csc32) {
    Write-Host "[3/5] Compiling 32-bit injector launcher (bin/WinCompatLaunch32.exe)..."
    & $csc32 /nologo /platform:x86 /target:winexe /optimize+ `
        ("/out:" + (Join-Path $BinDir "WinCompatLaunch32.exe")) `
        (Join-Path $Root "src\wincompat_launcher\WinCompatLaunch32.cs")
    if ($LASTEXITCODE -ne 0) { throw "WinCompatLaunch32 compilation failed" }
} else {
    Write-Warning "32-bit csc.exe not found at $csc32; skipping WinCompatLaunch32.exe"
}

if (Test-Path $csc64) {
    Write-Host "[4/5] Compiling 64-bit setup & patcher stubs..."
    & $csc64 /nologo /platform:x64 /target:winexe /optimize+ `
        /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll `
        ("/out:" + (Join-Path $BinDir "GenericSetupStub.exe")) `
        (Join-Path $Root "src\packager_stubs\GenericSetupStub.cs")
    if ($LASTEXITCODE -ne 0) { throw "GenericSetupStub compilation failed" }

    & $csc64 /nologo /platform:x64 /target:winexe /optimize+ `
        /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll `
        ("/out:" + (Join-Path $BinDir "GenericPatchStub.exe")) `
        (Join-Path $Root "src\packager_stubs\GenericPatchStub.cs")
    if ($LASTEXITCODE -ne 0) { throw "GenericPatchStub compilation failed" }
} else {
    Write-Warning "64-bit csc.exe not found at $csc64; skipping x64 packager stubs"
}

if (-not $SkipGui) {
    $rustc = Get-Command "rustc" -ErrorAction SilentlyContinue
    if ($rustc) {
        Write-Host "[5/5] Compiling native Win32 GUI (bin/gentool-gui.exe)..."
        $guiOut = Join-Path $BinDir "gentool-gui.exe"
        $guiSrc = Join-Path $Root "src\gentool_gui\main.rs"
        # Single source of truth for the version string baked into the GUI.
        $env:GENTOOL_VERSION = (Get-Content (Join-Path $Root "src\gentool\VERSION") -Raw).Trim()
        & $rustc.Source --edition 2021 --target x86_64-pc-windows-gnu -O `
            -C link-arg=-Wl,--subsystem,windows `
            -o $guiOut $guiSrc
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "x86_64-pc-windows-gnu GUI build failed; retrying with the host toolchain."
            & $rustc.Source --edition 2021 -O -C link-arg=/SUBSYSTEM:WINDOWS `
                -o $guiOut $guiSrc
            if ($LASTEXITCODE -ne 0) { throw "gentool-gui compilation failed" }
        }
    } else {
        Write-Warning "rustc not found; skipping gentool-gui.exe"
    }
}

Write-Host "Build complete -> $BinDir"
Get-ChildItem -Path $BinDir | Select-Object Name, Length | Format-Table -AutoSize
