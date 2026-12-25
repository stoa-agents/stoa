# Same entry point as scripts/verify.sh (the one CI runs); this only finds bash.
#   scripts/verify.ps1 [-Quick] [-Remote HOST] [-- command...]
param([switch]$Quick, [string]$Remote, [Parameter(ValueFromRemainingArguments)][string[]]$Rest)
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$bash = (Get-Command bash -ErrorAction SilentlyContinue).Source
if (-not $bash) { Write-Error 'bash not found: install Git for Windows or WSL, or run scripts/verify.sh on a Linux machine with Docker'; exit 2 }
$a = @()
if ($Quick) { $a += '--quick' }
if ($Remote) { $a += '--remote', $Remote }
if ($Rest) { $a += $Rest }
& $bash "$root/scripts/verify.sh" @a
exit $LASTEXITCODE
