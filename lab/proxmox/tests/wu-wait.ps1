# A Windows 11 build waits for Windows Update before the plants (lab/fast/run.ps1 Wait-WindowsUpdateDone), and the host shows it
# (Get-PveWuWaitMinutes, Get-PveBuildPhase). Made-up guest answers and a made-up clock; nothing is contacted.
#   pwsh -NoProfile -File lab/proxmox/tests/wu-wait.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }

# The guest functions, taken out of run.ps1 (the script itself builds when it runs).
$run = Join-Path $PSScriptRoot '../../fast/run.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($run, [ref]$null, [ref]$null)
foreach ($want in 'Wait-WindowsUpdateDone', 'Clear-UpdateLeftovers', 'Clear-RoomAtEnd') {
  $fn = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $want }, $true))
  if ($fn.Count -ne 1) { throw "run.ps1 has no function $want" }
  . ([scriptblock]::Create($fn[0].Extent.Text))
}
$wuMark = Join-Path ([IO.Path]::GetTempPath()) "bf-wu-wait-test-$PID.json"

# One step of the made-up clock is 30 s (the guest sleeps 30 s a round). $States: what the guest answers at minute 0, 1, 2 ...
$script:clock = [datetime]'2026-12-29T02:00:00'
function Set-Case([scriptblock]$State, [switch]$KeepMark) {
  if (-not $KeepMark) { Remove-Item $wuMark -Force -ErrorAction SilentlyContinue; $script:clock = [datetime]'2026-12-29T02:00:00' }
  $script:state = $State; $script:sleeps = 0
}
function Invoke-Wait([int]$Limit = 45, [scriptblock]$Install = { $null }) {
  Wait-WindowsUpdateDone $Limit -Probe { $m = ($script:clock - [datetime]'2026-12-29T02:00:00').TotalMinutes; & $script:state $m } `
    -Now { $script:clock } -Sleep { $script:clock = $script:clock.AddSeconds(30); $script:sleeps++ } -Install $Install 6>$null
}
function S([bool]$Busy = $false, [double]$Cpu = 0, [bool]$Reboot = $false) { [pscustomobject]@{ busy = $Busy; cpu = $Cpu; reboot = $Reboot } }
function Mark { Get-Content $wuMark -Raw | ConvertFrom-Json }

# Nothing to do: two quiet minutes, then the build goes on.
Set-Case { S }
Check 'idle at once: done' (Invoke-Wait) 'done'
Check 'idle at once: 2 min' (Mark).minutes 2
Check 'idle at once: no restart' (Mark).restarted $false

# The installer is busy for 10 minutes, then idle.
Set-Case { param($m) S -Busy ($m -lt 10) }
Check 'busy, then done' (Invoke-Wait) 'done'
Check 'busy, then done: 12 min' (Mark).minutes 12
Check 'busy, then done: the end is written' (Mark).end 'done'

# TiWorker uses the processor for 20 minutes (its CPU seconds climb), the installer reports idle all along.
Set-Case { param($m) S -Cpu ([Math]::Min($m, 20) * 30) }
Check 'TiWorker working counts as busy' (Invoke-Wait) 'done'
Check 'TiWorker working: 22 min' (Mark).minutes 22

# Its own install job runs for 15 minutes.
$job = [pscustomobject]@{ State = 'Running' }
Set-Case { param($m) if ($m -ge 15) { $job.State = 'Completed' }; S }
Check 'the install job counts as busy' (Invoke-Wait -Install { $job }) 'done'
Check 'the install job: 17 min' (Mark).minutes 17

# A restart is pending: one restart, then the wait goes on from the same start after the boot.
Set-Case { param($m) S -Busy ($m -lt 5) -Reboot $true }
Check 'restart pending: restart' (Invoke-Wait) 'restart'
Check 'restart pending: the mark says restarted' (Mark).restarted $true
$script:clock = $script:clock.AddMinutes(3)   # the reboot
Set-Case { S } -KeepMark
Check 'after the restart: done' (Invoke-Wait) 'done'
Check 'after the restart: minutes from the first start' (Mark).minutes 12
Check 'after the restart: restarted stays' (Mark).restarted $true

# A restart still pending after its one restart: no second restart.
Set-Case { S -Reboot $true }
Check 'still pending: restart' (Invoke-Wait) 'restart'
Set-Case { S -Reboot $true } -KeepMark
Check 'still pending after one restart: done, no second restart' (Invoke-Wait) 'done'

# Busy for ever: the limit.
Set-Case { S -Busy $true }
Check 'busy for ever: limit' (Invoke-Wait) 'limit'
Check 'busy for ever: 45 min' (Mark).minutes 45
Check 'busy for ever: the end is written' (Mark).end 'limit'
Check 'busy for ever: the guest slept 30 s a round' $script:sleeps 90

# The time is up and a restart is pending (the installer never came to rest): the restart is still made, once, and what follows gets
# 20 minutes to settle; then the build goes on in any case.
Set-Case { S -Busy $true -Reboot $true }
Check 'limit with a restart pending: restart' (Invoke-Wait) 'restart'
Check 'limit with a restart pending: at 45 min' (($script:clock - [datetime]'2026-12-29T02:00:00').TotalMinutes) 45
$script:clock = $script:clock.AddMinutes(3)
Set-Case { param($m) S -Busy ($m -lt 55) } -KeepMark
Check 'after the late restart: it may settle' (Invoke-Wait) 'done'
Check 'after the late restart: 57 min' (Mark).minutes 57
Set-Case { S -Busy $true -Reboot $true }
$null = Invoke-Wait
Set-Case { S -Busy $true -Reboot $true } -KeepMark
Check 'only one late restart: then the limit' (Invoke-Wait) 'limit'
Check 'only one late restart: 65 min' (Mark).minutes 65

# The limit counts over the boots: a restart at minute 40, and the next boot reaches the limit after 5 more minutes.
Set-Case { param($m) S -Busy ($m -lt 38) -Reboot $true }
Check 'late restart' (Invoke-Wait) 'restart'
Set-Case { S -Busy $true } -KeepMark
Check 'the limit counts over both boots' (Invoke-Wait) 'limit'
Check 'the limit counts over both boots: 45 min' (Mark).minutes 45

# The guest's clock is set 3 hours back (or forward) in the middle of the wait, or over the restart: the minutes go on as if nothing was.
foreach ($h in -3, 3) {
  Set-Case { S -Busy $true }; $script:hop = $h
  $got = Wait-WindowsUpdateDone 45 -Probe { S -Busy $true } -Now { $script:clock } -Install { $null } -Sleep {
    $script:sleeps++; $script:clock = $script:clock.AddSeconds(30); if ($script:sleeps -eq 20) { $script:clock = $script:clock.AddHours($script:hop) } } 6>$null
  Check "clock $h h in the wait: the limit" $got 'limit'
  Check "clock $h h in the wait: 90 rounds" $script:sleeps 90
  Set-Case { param($m) S -Busy ($m -lt 5) -Reboot $true }; $null = Invoke-Wait
  $script:clock = $script:clock.AddHours($h)
  Set-Case { S } -KeepMark
  Check "clock $h h over the restart: done" (Invoke-Wait) 'done'
  Check "clock $h h over the restart: 11 min" (Mark).minutes 11
}
Remove-Item $wuMark -Force -ErrorAction SilentlyContinue

# Room on the disk: only as much clean-up as is needed.
function Invoke-Room([double[]]$Gb) { $script:gb = $Gb; $script:ran = @(); Clear-UpdateLeftovers -Free { $script:gb[$script:ran.Count] } -Do { param($e, $a, $l) $script:ran += $e } 6>$null }
Check 'room enough: nothing done' "$(Invoke-Room 12.3) $($script:ran -join ',')" '12.3 '
Check 'the downloads are enough' "$(Invoke-Room 7.5, 8.6) $($script:ran -join ',')" '8.6 cmd.exe'
Check 'the reserved storage too' "$(Invoke-Room 1.2, 2.4, 8.1) $($script:ran -join ',')" '8.1 cmd.exe,dism.exe'
Check 'the component store too' "$(Invoke-Room 1.2, 2.4, 6.4, 8.8) $($script:ran -join ',')" '8.8 cmd.exe,dism.exe,dism.exe'
Check 'all four, and what is left is said' "$(Invoke-Room 1.2, 2.4, 4.4, 5.1, 6.9) $($script:ran -join ',')" '6.9 cmd.exe,dism.exe,dism.exe,compact.exe'
$script:args4 = @(); $null = Clear-UpdateLeftovers -Free { 2 } -Do { param($e, $a, $l) $script:args4 += $a } 6>$null
Check 'the reserved storage goes before the component store' "$([array]::IndexOf(@($script:args4 -match 'Dummy|/Online' | ForEach-Object { if ($_ -match 'ReservedStorage') { 'r' } else { 'c' } }), 'r'))" '0'
Check 'one that fails does not stop the build' "$(Clear-UpdateLeftovers -Free { 2 } -Do { throw 'x' } 6>$null)" '2'

# At the end of the build: the same clean-up once more, and nothing it does fails the build.
$script:gb = @(1.5, 2.6, 9.0); $script:ran = @()
Check 'end: room made before the snapshot' "$(Clear-RoomAtEnd -Free { $script:gb[$script:ran.Count] } -Do { param($e, $a, $l) $script:ran += $e } 6>$null) $($script:ran -join ',')" '9 cmd.exe,dism.exe'
Check 'end: enough room, nothing done' "$(Clear-RoomAtEnd -Free { 12 } -Do { throw 'not called' } 6>$null)" '12'
Check 'end: a clean-up that breaks does not fail the build' "$(try { Clear-RoomAtEnd -Free { throw 'no volume' } 6>$null; 'kept' } catch { 'failed' })" 'kept'
Check 'run.ps1 calls it after Windows Update is resumed and before the shut-down' ([bool]((Get-Content $run -Raw) -match '(?s)Resume-WindowsUpdate\s*\r?\n\$null = Clear-RoomAtEnd.*Stop-Computer -Force\s*$')) 'True'
# The host: which builds wait, and what the phase says.
. (Join-Path $PSScriptRoot '../pve.ps1')
Check 'Windows 11 waits' (Get-PveWuWaitMinutes "name: x`nos: windows-11`n") $PveWuWaitMinutes
Check 'Windows Server does not' (Get-PveWuWaitMinutes "name: x`nos: windows-server-2022`n") 0
Check 'Linux does not' (Get-PveWuWaitMinutes "name: x`nos: ubuntu-24.04`n") 0
$w = "waiting for Windows Update before the plants (at most $PveWuWaitMinutes min)"
Check 'phase: a wait line sets it' (Get-PveBuildPhase 'BF-WU: waiting for Windows Update before the plants (3 of 45 min; installing)' '') $w
Check 'phase: the same wait keeps it' (Get-PveBuildPhase 'BF-WU: waiting for Windows Update (4 of 45 min)' $w) $null
Check 'phase: the restart line keeps it' (Get-PveBuildPhase 'BF-WU: a restart is pending: restarting once (this task runs again)' $w) $null
Check 'phase: the build after it' (Get-PveBuildPhase 'BF-WU: Windows Update done after 12 min' $w) 'building'
Check 'phase: an ordinary line without a wait' (Get-PveBuildPhase 'step 3 of 80' '') $null

if ($script:fail) { "$($script:fail) of $($script:n) checks failed"; exit 1 }
"wu-wait: all $($script:n) checks pass"
