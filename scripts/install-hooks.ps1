# Installs .git/hooks/pre-commit calling scripts/privacy-scan.ps1 (idempotent).
$root = (git rev-parse --show-toplevel).Trim()
$hooks = Join-Path $root '.git/hooks'
New-Item -ItemType Directory -Force $hooks | Out-Null
$body = @'
#!/bin/sh
# stoa privacy pre-commit (managed by scripts/install-hooks.ps1)
root=$(git rev-parse --show-toplevel)
if command -v pwsh >/dev/null 2>&1; then PS=pwsh; else PS=powershell; fi
exec "$PS" -NoProfile -File "$root/scripts/privacy-scan.ps1"
'@
[IO.File]::WriteAllText((Join-Path $hooks 'pre-commit'), ($body -replace "`r`n","`n"), (New-Object Text.UTF8Encoding $false))
Write-Output "installed $hooks/pre-commit"
