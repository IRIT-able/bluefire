# A Windows round on a slow node: the engine's service, given up by Windows at boot (45 s), is started again while Start-PveRound waits.
#   pwsh -NoProfile -File lab/proxmox/tests/engine-start.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../pve.ps1'), [ref]$null, [ref]$null)
$fn = @{}; foreach ($f in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$f.Name] = $f.Extent.Text }
if (-not $fn['Start-PveStoppedEngine']) { 'engine-start: pve.ps1 has no function Start-PveStoppedEngine'; exit 1 }
. ([scriptblock]::Create($fn['Start-PveStoppedEngine']))

# The guest code itself, against a made-up service.
function Invoke-PveGuest([int]$Id, [string]$Code, [int]$Timeout) { & ([scriptblock]::Create($Code)) }
function Get-Service { if ($script:state) { [pscustomobject]@{ Status = $script:state } } }
function Start-Service { $script:starts++; $script:state = 'Running' }
$script:starts = 0; $script:state = 'Stopped'
Check 'a stopped service is started and said' (Start-PveStoppedEngine 1) 'started again, now Running'; Check 'once' $script:starts 1
Check 'a running one is left alone' (Start-PveStoppedEngine 1) ''; Check 'still once' $script:starts 1
$script:state = 'StartPending'; Check 'one that is starting is left alone' (Start-PveStoppedEngine 1) ''; Check 'still once (starting)' $script:starts 1
$script:state = $null; Check 'no such service: nothing' (Start-PveStoppedEngine 1) ''; Check 'nothing started' $script:starts 1
function Invoke-PveGuest { throw 'QEMU guest agent is not running' }
Check 'an agent that is away does not end the wait' (Start-PveStoppedEngine 1) ''

# Start-PveRound uses it inside its wait, and only while the engine does not answer.
$r = $fn['Start-PveRound']; $w = $r.IndexOf('api/round'); $u = $r.IndexOf('Start-PveStoppedEngine'); $e = $r.IndexOf('was not ready after')
Check 'called while waiting for the engine' ($w -gt 0 -and $u -gt $w -and $u -lt $e) $true
Check 'not while it answers' ($r -match '-not \$r -and \(Get-Date\) -gt \$look') $true
if ($script:fail) { "engine-start: $script:fail of $script:n checks failed"; exit 1 }
"engine-start: $script:n checks passed"
