<#
Generic privacy scan. Scans staged diff (added lines), staged file names,
commit message file (optional), and branch name for token shapes, private keys,
personal paths and stray e-mail addresses (same rules as privacy-audit.sh).
Usage: privacy-scan.ps1 [-DryRun] [-All] [CommitMsgFile]
Use the exit code (0 clean, 1 hit, 2 error); do not pipe it, a pipe hides the status.
Allowlist: optional scripts/privacy-allowlist.txt (override: env STOA_ALLOWLIST), lines
"relative/path|literal" or "*|literal"; a hit in file content is suppressed only when the
file matches AND the offending line contains the literal. "#" = comment.
Output never includes full matched text (6-char masked preview only).
#>
param([switch]$DryRun, [switch]$All, [Parameter(Position=0)][string]$MsgFile)
$ErrorActionPreference = 'Stop'
$rules = @(
  @('token', 'gh[pousr]_[A-Za-z0-9]{36,}'),
  @('token', 'github_pat_[A-Za-z0-9_]{20,}'),
  @('token', 'AKIA[0-9A-Z]{16}'),
  @('token', 'xox[baprs]-[A-Za-z0-9-]{10,}'),
  @('token', 'sk-[A-Za-z0-9]{32,}'),
  @('private key', '-----BEGIN [A-Z ]*PRIVATE KEY-----'),
  @('personal path', '(?i)\b[a-z]:\\users\\(?!public\b|default\b)[a-z0-9._-]+\\'),
  @('personal path', '/Users/(?!Shared\b)[A-Za-z0-9._-]+/')
) | ForEach-Object { ,@($_[0], [regex]::new($_[1])) }
$emailRx = [regex]::new('[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')
$emailOk = [regex]::new('(?i)(^|\.)(users\.noreply\.github\.com|example\.(com|org|net|invalid)|[a-z]+\.invalid|[a-z]+\.test|localhost)$')
$al = $env:STOA_ALLOWLIST
if (-not $al) { $al = Join-Path (Split-Path -Parent $PSCommandPath) 'privacy-allowlist.txt' }
$allow = @()
if (Test-Path $al) {
  foreach ($l in [IO.File]::ReadAllLines($al)) {
    $t = $l.TrimEnd("`r")
    if (-not $t.Trim() -or $t.TrimStart().StartsWith('#')) { continue }
    $i = $t.IndexOf('|'); if ($i -lt 1 -or $i -eq $t.Length - 1) { continue }
    $allow += ,@($t.Substring(0,$i).Trim(), $t.Substring($i+1))
  }
}
function Test-Allowed($file, $text) {
  if (-not $file) { return $false }
  foreach ($a in $allow) {
    if (($a[0] -eq '*' -or $a[0] -eq $file) -and $text.Contains($a[1])) { return $true }
  }
  return $false
}
function Mask($s) { if ($s.Length -gt 6) { $s.Substring(0,6) + '...' } else { $s.Substring(0,[Math]::Min(2,$s.Length)) + '***' } }
$script:hits = 0
function Test-Text($where, $text, $file = $null) {
  if (Test-Allowed $file $text) { return }
  foreach ($r in $rules) {
    $m = $r[1].Match($text)
    if ($m.Success) { Write-Output ("{0} {1} [{2}]" -f $where, $r[0], (Mask $m.Value)); $script:hits++ }
  }
  foreach ($m in $emailRx.Matches($text)) {
    if (-not $emailOk.IsMatch($m.Groups[1].Value)) { Write-Output ("{0} e-mail [{1}]" -f $where, (Mask $m.Value)); $script:hits++ }
  }
}
function Test-Binary($bytes) { return ($bytes | Select-Object -First 8000) -contains 0 }

$branch = (git rev-parse --abbrev-ref HEAD 2>$null)
$files = if ($All) { @(git ls-files) } else { @(git diff --cached --name-only --diff-filter=ACMR) }
if ($DryRun) {
  "mode: $(if ($All) {'all tracked'} else {'staged diff'})"
  "files to scan: $($files.Count)"
  "rules: $($rules.Count + 1)"
  "commit message file: $(if ($MsgFile) {$MsgFile} else {'(none)'})"
  "branch: scanned"
  exit 0
}
if ($branch) { Test-Text 'branch' $branch }
foreach ($f in $files) { Test-Text "$f (name)" $f }
if ($MsgFile -and (Test-Path $MsgFile)) {
  $n = 0; foreach ($l in [IO.File]::ReadAllLines($MsgFile)) { $n++; Test-Text "${MsgFile}:$n" $l }
}
if ($All) {
  foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
    $b = [IO.File]::ReadAllBytes($f); if (Test-Binary $b) { continue }
    $n = 0; foreach ($l in [IO.File]::ReadAllLines($f)) { $n++; Test-Text "${f}:$n" $l $f }
  }
} else {
  $cur = $null; $ln = 0
  foreach ($l in (git diff --cached -U0 --no-color --text)) {
    if ($l.StartsWith('+++ ')) { $cur = if ($l -eq '+++ /dev/null') { $null } else { $l.Substring(6) }; continue }
    if ($l.StartsWith('--- ') -or $l.StartsWith('diff ')) { continue }
    if ($l -match '^@@ -\S+ \+(\d+)') { $ln = [int]$Matches[1]; continue }
    if ($l.StartsWith('+') -and $cur) { Test-Text "${cur}:$ln" $l.Substring(1) $cur; $ln++ }
  }
}
if ($script:hits -gt 0) { Write-Output "privacy-scan: $($script:hits) hit(s). Commit blocked."; exit 1 }
Write-Output 'privacy-scan: clean'
exit 0
