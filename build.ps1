$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'Build the Windows executable on Windows.'
}

$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    throw 'Create .venv and install .[build] first; see README.md.'
}

Push-Location $PSScriptRoot
try {
    & $python -B -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) {
        throw 'Tests failed. Release build stopped.'
    }

    & $python -B -m PyInstaller --noconfirm --onefile --windowed --noupx `
        --name Pyudonim --distpath dist --workpath 'build\pyinstaller' `
        --specpath build 'Launch Pyudonim.pyw'
    if ($LASTEXITCODE -ne 0) {
        throw 'Executable packaging failed.'
    }

    $executable = Join-Path $PSScriptRoot 'dist\Pyudonim.exe'
    $hash = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText(
        (Join-Path $PSScriptRoot 'dist\SHA256SUMS.txt'),
        "$hash  Pyudonim.exe`n",
        [System.Text.Encoding]::ASCII
    )
    Get-Item -LiteralPath $executable
    Write-Output 'Build complete. Verify the executable before publishing a release.'
}
finally {
    Pop-Location
}
