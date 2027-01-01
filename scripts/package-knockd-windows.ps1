# Build and probe the exact Windows download before it joins the Linux artifacts.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Revision,
    [string]$TargetDir = (Join-Path $PSScriptRoot '../target')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'crates/knockd/Cargo.toml'
$target = 'x86_64-pc-windows-gnu'
$env:STOA_GIT_SHA = $Revision

$metadata = cargo metadata --locked --no-deps --format-version 1 --manifest-path $manifest
if ($LASTEXITCODE) { throw 'Could not read the knockd version' }
$version = (($metadata | ConvertFrom-Json).packages | Where-Object name -eq 'knockd').version
cargo build --locked --release -p knockd --manifest-path $manifest --target $target --target-dir $TargetDir
if ($LASTEXITCODE) { throw 'Windows knockd build failed' }

$binary = Join-Path $TargetDir "$target/release/knockd.exe"
$license = Join-Path $root 'LICENSE'
$archive = Join-Path $TargetDir 'knockd-x86_64-windows.zip'
Compress-Archive -LiteralPath $binary, $license -DestinationPath $archive -Force
$zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
try {
    if (($zip.Entries.FullName | Sort-Object) -join ',' -cne 'knockd.exe,LICENSE') {
        throw 'Expected only knockd.exe and LICENSE at the root of the archive'
    }
} finally {
    $zip.Dispose()
}

# Check the extracted files with only Windows system directories on PATH.
# A DLL from the runner's compiler must not mask a missing dependency.
$probe = Join-Path $TargetDir 'windows-archive-check'
Expand-Archive -LiteralPath $archive -DestinationPath $probe -Force
foreach ($file in $binary, $license) {
    $copy = Join-Path $probe (Split-Path -Leaf $file)
    if ((Get-FileHash -LiteralPath $file).Hash -ne (Get-FileHash -LiteralPath $copy).Hash) {
        throw "Archive did not preserve $(Split-Path -Leaf $file)"
    }
}
$oldPath = $env:PATH
Push-Location -LiteralPath $probe
try {
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $actual = & .\knockd.exe --version
    if ($LASTEXITCODE -or ($actual -join "`n") -cne "knockd $version ($Revision)") {
        throw "Unexpected Windows knockd version: $actual"
    }
    Write-Output $actual
} finally {
    $env:PATH = $oldPath
    Pop-Location
}
