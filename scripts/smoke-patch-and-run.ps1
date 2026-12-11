$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$validationRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot 'dist\local-validation'))
$smokeRoot = [IO.Path]::GetFullPath((Join-Path $validationRoot "patch-smoke-$PID"))
if (-not $smokeRoot.StartsWith($validationRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Smoke path escaped validation directory'
}
if (Test-Path -LiteralPath $smokeRoot) { throw "Smoke path already exists: $smokeRoot" }
$cli = Join-Path $projectRoot 'target\release\galeikan.exe'
if (-not (Test-Path -LiteralPath $cli)) { throw "Missing release CLI: $cli" }
if (-not (Get-Command gcc.exe -ErrorAction SilentlyContinue)) { throw 'Windows GCC is required for this smoke test' }
New-Item -ItemType Directory -Path $smokeRoot | Out-Null
try {
    $script = Join-Path $smokeRoot 'patch_marker.gaks'
    Copy-Item -LiteralPath (Join-Path $projectRoot 'examples\patch_and_run\patch_marker.gaks') -Destination $script
    $marker = Join-Path $smokeRoot 'marker.exe'
    & gcc -O0 -o $marker (Join-Path $projectRoot 'examples\patch_and_run\marker.c')
    if ($LASTEXITCODE -ne 0 -or (& $marker) -ne 'GALEIKAN_DEMO_OLD') { throw 'Fixture build failed' }
    & $cli check $script --native
    if ($LASTEXITCODE -ne 0) { throw 'Native preflight failed' }

    foreach ($engine in @('ast', 'vm')) {
        $patched = Join-Path $smokeRoot "patched-$engine.exe"
        & $cli run $script --engine $engine --allow-read $smokeRoot --allow-write $smokeRoot -- $marker $patched | Out-Null
        if ($LASTEXITCODE -ne 0 -or (& $patched) -ne 'GALEIKAN_DEMO_NEW') {
            throw "$engine patch or execution failed"
        }
    }

    & $cli build $script | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Bundle build failed' }
    $bundle = [IO.Path]::ChangeExtension($script, '.gakb')
    $patchedBundle = Join-Path $smokeRoot 'patched-bundle.exe'
    & $cli exec $bundle --allow-read $smokeRoot --allow-write $smokeRoot -- $marker $patchedBundle | Out-Null
    if ($LASTEXITCODE -ne 0 -or (& $patchedBundle) -ne 'GALEIKAN_DEMO_NEW') {
        throw 'Bundle patch or execution failed'
    }

    & $cli compile $script | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Native compile failed' }
    $patchedNative = Join-Path $smokeRoot 'patched-native.exe'
    & "$script.exe" --allow-read $smokeRoot --allow-write $smokeRoot -- $marker $patchedNative | Out-Null
    if ($LASTEXITCODE -ne 0 -or (& $patchedNative) -ne 'GALEIKAN_DEMO_NEW') {
        throw 'Native patch or execution failed'
    }
    Write-Output 'AST, VM, bundle, native, and patched executable: passed'
} finally {
    if (Test-Path -LiteralPath $smokeRoot) {
        if (-not $smokeRoot.StartsWith($validationRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Smoke cleanup path escaped validation directory'
        }
        Remove-Item -LiteralPath $smokeRoot -Recurse -Force
    }
}
