#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the knock tunnel as a Windows service and `knockd serve` as a
  per-user, at-logon task. Idempotent: re-running updates both.

.DESCRIPTION
  knockd runs entirely in user context: it needs the user's Claude/Codex
  logins to launch agents, so there is no local privilege boundary to defend.
  Run this from an elevated PowerShell AS THE USER that owns those logins; the
  elevated account must match -User or the script aborts.

  * cloudflared service (needs admin): runs `cloudflared tunnel run`.
  * knockd task, registered under -User, at logon, RunLevel Limited, restarts
    on failure. knockd is a console-subsystem program, so the task starts it
    through `conhost.exe --headless` (Windows 10 1809+/11): no console window
    appears and there is no window to close by accident. Fallback if your
    Windows lacks it: use `powershell.exe -WindowStyle Hidden -Command "& 'knockd.exe' serve ..."`
    as the task action.
  * Launched agent sessions are started with CREATE_BREAKAWAY_FROM_JOB, so
    restarting the task does not kill them. Still, do not re-run this
    installer while an agent is mid-run: it stops and restarts `serve`.

  MIGRATION: earlier versions registered `knockd serve` as a SYSTEM task named
  'knockd'. If one exists this script says so, stops it and replaces it
  (Register-ScheduledTask -Force) with the per-user task. It only does so when
  YOU run it explicitly. An old SYSTEM serve process that is still running may
  keep holding the port; the script checks and tells you.

  A logon task only runs while you are logged on. Running "whether logged on or
  not" needs a stored credential (Windows keeps your password), which is why
  it is not the default.

  Log: <KnockdHome>\install.log
#>
param(
    [string]$Cloudflared  = (Join-Path $env:USERPROFILE '.local\bin\cloudflared.exe'),
    [string]$Knockd       = (Join-Path $env:USERPROFILE '.local\bin\knockd.exe'),
    [string]$TunnelConfig = (Join-Path $env:USERPROFILE '.cloudflared\config.yml'),
    [string]$TunnelName   = 'knockd-tunnel',
    [string]$KnockdHome   = (Join-Path $env:USERPROFILE '.knockd'),
    [string]$User         = "$env:USERDOMAIN\$env:USERNAME"
)
$ErrorActionPreference = 'Stop'
try {
    $current = "$env:USERDOMAIN\$env:USERNAME"
    if ($User -ine $current) {
        throw "this shell is elevated as '$current' but the knockd login owner is '$User'. Re-run elevated as '$User' (or pass the right -User and paths). Nothing was changed."
    }
    foreach ($p in $Cloudflared, $Knockd, $TunnelConfig, $KnockdHome) {
        if (-not (Test-Path $p)) { throw "missing: $p" }
    }
    Start-Transcript -Path (Join-Path $KnockdHome 'install.log') -Force | Out-Null

    # --- Cloudflare tunnel service ---
    $svc = 'cloudflared-knock'
    $bin = "`"$Cloudflared`" tunnel --no-autoupdate --config `"$TunnelConfig`" run $TunnelName"
    if (Get-Service $svc -ErrorAction SilentlyContinue) {
        sc.exe config $svc binPath= $bin start= auto | Out-Null
    } else {
        New-Service -Name $svc -DisplayName "Cloudflare Tunnel $TunnelName" `
            -Description 'Public https ingress for knockd' `
            -BinaryPathName $bin -StartupType Automatic | Out-Null
    }
    sc.exe failure $svc reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
    Restart-Service $svc

    # --- knockd serve as a per-user at-logon task ---
    $existing = Get-ScheduledTask -TaskName 'knockd' -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Principal.UserId -match 'SYSTEM') {
            Write-Output 'Migrating: the existing task "knockd" runs as SYSTEM; stopping it and replacing it with a per-user task.'
        }
        Stop-ScheduledTask -TaskName 'knockd' -ErrorAction SilentlyContinue
    }
    $conhost   = Join-Path $env:SystemRoot 'System32\conhost.exe'
    $action    = New-ScheduledTaskAction -Execute $conhost -Argument "--headless `"$Knockd`" serve --home `"$KnockdHome`""
    $trigger   = New-ScheduledTaskTrigger -AtLogOn -User $User
    $settings  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                    -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
                    -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -Hidden
    $principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName 'knockd' -Action $action -Trigger $trigger -Settings $settings `
        -Principal $principal -Description 'knockd serve: stoa knock receiver (user context)' -Force | Out-Null
    Start-ScheduledTask -TaskName 'knockd'

    Start-Sleep -Seconds 5
    Get-Service $svc | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Output
    $info = Get-ScheduledTask knockd | Get-ScheduledTaskInfo
    $info | Format-List LastRunTime, LastTaskResult | Out-String | Write-Output
    # 0 = ok, 267009 (0x41301) = currently running
    if ($info.LastTaskResult -ne 0 -and $info.LastTaskResult -ne 267009) {
        Write-Output "WARNING: the knockd task reported result $($info.LastTaskResult)."
    }

    # Is the configured port bound by the NEW process?
    $cfgPath = Join-Path $KnockdHome 'config.json'
    if (Test-Path $cfgPath) {
        $listen = (Get-Content $cfgPath -Raw | ConvertFrom-Json).listen
        $port = [int]($listen -split ':')[-1]
        $conn = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $conn) {
            Write-Output "WARNING: nothing is listening on port $port ($listen). Check <KnockdHome>\knockd.log."
        } else {
            $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
            if ($proc -and $proc.StartTime -ge (Get-Date).AddSeconds(-60)) {
                Write-Output "OK: port $port is bound by the new knockd (pid $($proc.Id))."
            } else {
                Write-Output "WARNING: port $port is held by an older process (pid $($conn.OwningProcess), started $($proc.StartTime)). An old serve (e.g. the former SYSTEM task) is still running: stop it (elevated: Stop-Process -Id $($conn.OwningProcess)) and restart the task: Stop-ScheduledTask knockd; Start-ScheduledTask knockd."
            }
        }
    }
    Write-Output 'INSTALL_OK'
} catch {
    Write-Output "INSTALL_FAILED: $_"
} finally {
    try { Stop-Transcript | Out-Null } catch {}
}
