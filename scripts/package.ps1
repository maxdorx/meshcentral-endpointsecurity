param(
    [string]$Version = "",
    # Build into dist/ only and leave the committed release-assets/ ZIP alone
    # (used by the tests).
    [switch]$NoChannel
)

# Builds the release ZIP in the layout MeshCentral's plugin installer expects:
# one top-level folder (stripped on install), directory entries before the
# files they contain, and '/' separators.

$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = (Get-Content -LiteralPath (Join-Path $project "package.json") -Raw | ConvertFrom-Json).version
}
$manifestVersion = (Get-Content -LiteralPath (Join-Path $project "config.json") -Raw | ConvertFrom-Json).version
if ($manifestVersion -ne $Version) { throw "config.json version $manifestVersion does not match package version $Version." }

$dist = Join-Path $project "dist"
$stage = Join-Path $dist (".endpointsecurity-stage-" + [guid]::NewGuid().ToString("N"))
$archive = Join-Path $dist "MeshCentral-EndpointSecurity-$Version.zip"
$latestArchive = Join-Path $dist "MeshCentral-EndpointSecurity.zip"
$channelDir = Join-Path $project "release-assets"
$channelArchive = Join-Path $channelDir "MeshCentral-EndpointSecurity.zip"

$files = @(
    'endpointsecurity.js', 'config.json', 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE', 'SECURITY.md',
    'lib\constants.js', 'lib\util.js', 'lib\vault.js', 'lib\recoverykey.js', 'lib\store.js', 'lib\normalize.js',
    'lib\policy.js', 'lib\operations.js', 'lib\agentbridge.js', 'lib\keys.js', 'lib\service.js',
    'modules_meshcore\endpointsecurity.js',
    'views\endpointsecurity.handlebars'
)

foreach ($relative in $files) {
    $source = Join-Path $project $relative
    if (-not (Test-Path -LiteralPath $source)) { throw "Missing release file: $relative" }
    $target = Join-Path $stage $relative
    New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
    Copy-Item -LiteralPath $source -Destination $target
}

New-Item -ItemType Directory -Path $dist -Force | Out-Null
if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$stream = [System.IO.File]::Open($archive, [System.IO.FileMode]::CreateNew)
try {
    $zip = [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        $zip.CreateEntry('endpointsecurity/') | Out-Null
        Get-ChildItem -LiteralPath $stage -Recurse -Directory | Sort-Object FullName | ForEach-Object {
            $relative = 'endpointsecurity/' + $_.FullName.Substring($stage.Length).TrimStart([char[]]'\/').Replace('\', '/') + '/'
            $zip.CreateEntry($relative) | Out-Null
        }
        Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
            $relative = 'endpointsecurity/' + $_.FullName.Substring($stage.Length).TrimStart([char[]]'\/').Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $relative, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }

$resolvedDist = (Resolve-Path -LiteralPath $dist).Path.TrimEnd([char[]]'\/')
$resolvedStage = (Resolve-Path -LiteralPath $stage).Path
if (-not $resolvedStage.StartsWith($resolvedDist + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Package staging path is outside the dist directory.'
}
Remove-Item -LiteralPath $resolvedStage -Recurse -Force
Copy-Item -LiteralPath $archive -Destination $latestArchive -Force
if (-not $NoChannel) {
    New-Item -ItemType Directory -Path $channelDir -Force | Out-Null
    Copy-Item -LiteralPath $archive -Destination $channelArchive -Force
}

# .NET directly: Get-FileHash is missing when Windows PowerShell 5.1 inherits a PowerShell 7 module path (GitHub runners).
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $hash = -join ($sha.ComputeHash([System.IO.File]::ReadAllBytes($archive)) | ForEach-Object { $_.ToString("X2") }) } finally { $sha.Dispose() }
Write-Output $archive
Write-Output $latestArchive
if (-not $NoChannel) { Write-Output $channelArchive }
Write-Output "SHA-256 $hash"
