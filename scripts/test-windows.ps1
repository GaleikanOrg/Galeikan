$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

Push-Location $projectRoot
try {
    cargo build --lib --locked
    if ($LASTEXITCODE -ne 0) { throw 'Galeikan decoder library build failed' }

    cargo test --locked @args
    if ($LASTEXITCODE -ne 0) { throw 'Galeikan tests failed' }
} finally {
    Pop-Location
}
