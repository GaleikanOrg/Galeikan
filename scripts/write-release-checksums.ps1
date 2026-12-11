param([string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dist = if ($OutputDirectory) { [IO.Path]::GetFullPath($OutputDirectory) } else { Join-Path $projectRoot 'dist' }
$manifest = Get-Content -LiteralPath (Join-Path $projectRoot 'Cargo.toml') -Raw
if ($manifest -notmatch '(?m)^version\s*=\s*"([^"]+)"\s*$') { throw 'Missing Galeikan version' }
$version = $Matches[1]
$channel = (Get-Content -LiteralPath (Join-Path $projectRoot 'packaging\release-channel.txt') -Raw).Trim()
if ($channel -notmatch '^(stable|preview[1-9][0-9]*)$') { throw 'Invalid release channel' }
$suffix = if ($channel -eq 'stable') { '' } else { "-$channel" }
$debVersion = if ($channel -eq 'stable') { $version } else { "$version.$channel" }
$language = Get-Content -LiteralPath (Join-Path $projectRoot 'editors\vscode\galeikan\package.json') -Raw | ConvertFrom-Json
$theme = Get-Content -LiteralPath (Join-Path $projectRoot 'editors\vscode\galeikan-eclipse\package.json') -Raw | ConvertFrom-Json
$names = @(
    "Galeikan-$version$suffix-windows-x64-setup.exe",
    "galeikan_${debVersion}_amd64.deb",
    "galeikan-language-$($language.version).vsix",
    "galeikan-eclipse-$($theme.version).vsix"
)
$lines = foreach ($name in $names) {
    $path = Join-Path $dist $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing release asset: $path" }
    '{0}  {1}' -f (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(), $name
}
$checksums = Join-Path $dist 'SHA256SUMS.txt'
[IO.File]::WriteAllText($checksums, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
Write-Output $checksums
