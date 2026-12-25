# Starting a job in a Windows guest that is slow: no Proxmox needed, a few seconds. pwsh -NoProfile -File lab/proxmox/tests/job-start.ps1
$ErrorActionPreference = 'Stop'; $script:n = 0; $script:fail = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ceq "$Want") { "ok   $What" } else { $script:fail++; "FAIL $What`n       got:  $Got`n       want: $Want" } }
. "$PSScriptRoot/../pve.ps1"
function Get-PveNodePath { '/nodes/x' }
function Get-PveStudentPassword { 'made-up' }
function Start-Sleep([double]$Seconds) { $script:clock += $Seconds }

# a file the agent still holds from a write that timed out
$script:answers = 'got timeout', 'The process cannot access the file because it is being used by another process.', ''; $script:asked = 0
$script:files = @()
function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) { $script:files += $Body.file; $a = $script:answers[[Math]::Min($script:asked++, $script:answers.Count - 1)]; if ($a) { throw $a } }
$err = try { Write-PveGuestFile 1 'C:\x' 'text'; '' } catch { "$_" }
Check 'a file still in use is written again' "$err|$script:asked" '|3'
$script:answers = , 'Permission check failed'; $script:asked = 0
$err = try { Write-PveGuestFile 1 'C:\x' 'text'; '' } catch { "$_" }
Check 'any other error is not retried' "$err|$script:asked" 'Permission check failed|1'

$script:answers = 'got timeout', 'being used by another process', ''; $script:asked = 0; $script:files = @()
$got = Write-PveGuestFile 1 'C:\d\run.*.ps1' 'text'
Check 'a name with * is a new file on every try, and the last one is returned' "$(@($script:files | Sort-Object -Unique).Count) $($got -ceq $script:files[-1]) $($got -match '^C:\\d\\run\.[0-9a-f]{6}\.ps1$')" '3 True True'

# a task that starts $delay seconds after it was asked to, and never once it is deleted
$script:answers = , ''
function schtasks.exe {
  $global:LASTEXITCODE = 0
  if ($args -contains '/create') { $script:made = "$args" }
  if ($args -contains '/run') { $script:runs++; if ($script:runs -gt $script:ignored -and $null -eq $script:due) { $script:due = $script:clock + $script:delay } }
  if ($args -contains '/delete') { Test-Path x | Out-Null; $script:deletedAt = $script:clock }
}
function Test-Path { if ($null -ne $script:due -and $null -eq $script:deletedAt -and $script:clock -ge $script:due) { $script:began = $true }; -not $script:began }
function Get-ItemProperty { }
function Invoke-PveGuest([int]$Id, [string]$Script, [int]$TimeoutSec = 300) { if ($Script -match 'schtasks') { & ([scriptblock]::Create($Script)) } }
function Start-Case([double]$Delay, [int]$Ignored = 0) {
  $script:clock = 0; $script:runs = 0; $script:due = $script:deletedAt = $null; $script:began = $false; $script:delay = $Delay; $script:ignored = $Ignored
  Start-PveStudentJob 1 t 'x' | Out-Null
}
Start-Case 1; Check 'a quick start: begun, and the task is gone at once' "$script:began $($script:deletedAt -le 3)" 'True True'
Check 'the task runs the file that was written' $script:made.Contains("-File $($script:files[-1]) ") 'True'
Start-Case 40; Check 'a slow start is waited for' "$script:began $script:runs" 'True 1'
Start-Case 10 1; Check 'a start that got lost is asked for once more' "$script:began $script:runs" 'True 2'
Start-Case 9999; Check 'one that never starts is given up and removed' "$script:began $($script:deletedAt -gt 100 -and $script:deletedAt -lt 240)" 'False True'
# the scoring engine's Defender exclusion
$script:asked = 0; $script:replies = @(); $script:waits = @()
function Invoke-PveGuest([int]$Id, [string]$Script, [int]$TimeoutSec = 300) { $script:sent = $Script; $script:waits += $TimeoutSec; $r = $script:replies[[Math]::Min($script:asked++, $script:replies.Count - 1)]; if ($r -like 'throw*') { throw $r }; $r }
$script:replies = , "True`r`n"; $script:clock = 0
Check 'the exclusion is set in one call' "$(Add-PveEngineExclusion 1) $script:asked" 'True 1'
Check 'it names the engine file and nothing wider' ([regex]::Matches($script:sent, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value }) 'C:\Bluefire\bluefire-engine.exe'
$script:asked = 0; $script:replies = 'throw 0x800106ba', 'False', 'True'
Check 'a Defender that is still starting is asked again' "$(Add-PveEngineExclusion 1) $script:asked" 'True 3'
$script:asked = 0; $script:replies = , 'throw 0x800106ba'; $script:clock = 0
Check 'one that never answers: a warning, and the round goes on' "$(Add-PveEngineExclusion 1 3>$null) $script:asked $($script:clock -le 60)" 'False 6 True'
$script:asked = 0; $script:waits = @(); $script:clock = 0; [void](Add-PveEngineExclusion 1 3>$null)
Check 'a slow guest gets minutes on the later tries' "$($script:waits[0]) $($script:waits[-1])" '60 240'
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
