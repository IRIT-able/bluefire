# The answer of a guest command is its own, never one that was left under the same process number (Wait-PveGuestAnswer).
# A stand-in Proxmox API; nothing is contacted.   pwsh -NoProfile -File lab/proxmox/tests/guest-answer.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
. (Join-Path $PSScriptRoot '../pve.ps1'); . (Join-Path $PSScriptRoot '../pvel.ps1')
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
function Get-PveNodePath { '/nodes/x' }
function Get-PveGuestShell([int]$Id) { '/bin/bash' }
function Start-Sleep { param([Parameter(Position = 0)]$Seconds, $Milliseconds) }
function Get-Thrown([scriptblock]$Do) { try { & $Do | Out-Null; 'nothing' } catch { "$_" } }
# Each exec gives process number 7. $queue: the answers kept under it, oldest first; {TAG} becomes the tag of the last command.
function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) {
  if ($Path -match 'agent/exec$') {
    $script:execs++; $c = $Body.command
    $text = if ($c -contains '-EncodedCommand') { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($c[-1])) } else { $c[-1] }
    $script:tag = [regex]::Match($text, 'BF#[0-9a-f]{12}').Value; $script:tags += $script:tag
    if ($script:perExec) { $script:queue = @($script:perExec[[Math]::Min($script:execs, $script:perExec.Count) - 1]) }
    return [pscustomobject]@{ pid = 7 }
  }
  if (-not $script:queue.Count) { throw 'Agent error: PID 7 does not exist' }
  $a = $script:queue[0]
  if ($a -eq 'busy') { $script:queue = @($script:queue | Select-Object -Skip 1); throw 'got timeout' }
  if ($a -eq 'running') { if ($script:endless) { $script:late++; if ($script:late -gt 3) { $script:clock = $script:clock.AddHours(1) } } else { $script:queue = @($script:queue | Select-Object -Skip 1) }; return [pscustomobject]@{ exited = 0 } }
  $script:queue = @($script:queue | Select-Object -Skip 1)
  [pscustomobject]@{ exited = 1; exitcode = $a.code; 'out-data' = $a.out.Replace('{TAG}', $script:tag); 'err-data' = $a.err }
}
$script:clock = Get-Date
function Get-Date { $script:clock }
function Set-Case($Queue, $PerExec) { $script:execs = 0; $script:tags = @(); $script:late = 0; $script:endless = $false; $script:queue = @($Queue); $script:perExec = $PerExec }
function A([string]$Out, [int]$Code = 0, [string]$Err = '') { @{ out = $Out; code = $Code; err = $Err } }

foreach ($k in 'windows', 'linux') {
  $run = if ($k -eq 'windows') { { Invoke-PveGuest 1 'Get-Thing' 60 6>$null } } else { { Invoke-PveGuestSh 1 'thing' 60 } }
  Set-Case @('running', (A "{TAG}`r`nTrue`r`n")); Check "$k : its own answer, without the tag" (& $run) 'True'
  Set-Case @((A "True`r`n"), 'running', (A "{TAG}`r`nFalse`r`n")); Check "$k : an old answer without a tag is dropped" (& $run) 'False'
  Set-Case @((A "BF#000000000000`nTrue"), (A 'gone' 1), (A "{TAG}`nFalse")); Check "$k : old answers with another tag, and an old error" (& $run) 'False'
  Set-Case @((A "$([char]0xFEFF){TAG}`r`none`r`ntwo")); Check "$k : a byte order mark, and two lines" (& $run) "one`r`ntwo"
  Set-Case @((A '{TAG}')); Check "$k : no output" (& $run) ''
  Set-Case @('busy', (A "{TAG}`nok")); Check "$k : a busy agent is asked again" (& $run) 'ok'
  Set-Case @((A "{TAG}`nhalf" 3 'boom')); Check "$k : its own error is thrown" (Get-Thrown $run) 'guest command exited 3: boom half'
  Set-Case @((A '' 1 'parser error')); Check "$k : an error before the tag could be printed is thrown" (Get-Thrown $run) 'guest command exited 1: parser error '
  Set-Case @('running'); $script:endless = $true; Check "$k : a command that does not end" (Get-Thrown $run) 'guest command still running after 60 s'
}
Set-Case @() @(@(), @((A "{TAG}`nagain"))); Check 'windows: a command the agent lost runs again' "$(Invoke-PveGuest 1 'x' 60 6>$null) $script:execs" 'again 2'
Check '... with a tag of its own' (@($script:tags | Select-Object -Unique).Count) 2
Set-Case @() @(@((A 'True')), @((A "{TAG}`nFalse"))); Check 'windows: only an old answer, its own was lost: runs again' "$(Invoke-PveGuest 1 'x' 60 6>$null) $script:execs" 'False 2'
"guest-answer: $script:n checks, $script:fail failed"; exit $(if ($script:fail) { 1 } else { 0 })
