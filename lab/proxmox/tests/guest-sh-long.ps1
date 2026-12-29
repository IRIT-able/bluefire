# A long command to a FreeBSD guest goes over as a file in pieces: the agent's port takes no long line. No Proxmox needed.
#   pwsh -NoProfile -File lab/proxmox/tests/guest-sh-long.ps1
$ErrorActionPreference = 'Stop'; $script:n = 0; $script:fail = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ceq "$Want") { "ok   $What" } else { $script:fail++; "FAIL $What`n       got:  $Got`n       want: $Want" } }
. "$PSScriptRoot/../pvel.ps1"
$script:Sent = [Collections.Generic.List[string]]::new(); $script:Files = @{}; $script:Bsd = $true; $script:Exit = 0
function Get-PveNodePath { '/nodes/none' }
function Test-PveIdBsd([int]$Id) { $script:Bsd }
function Get-PveGuestShell([int]$Id) { '/bin/sh' }
function New-PveGuestTag { 'TAG' }
# the guest: joins the pieces and runs what a call names, so that the whole way is played
function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) {
  $script:Sent.Add((ConvertTo-Json $Body -Compress -Depth 5))
  if ($Path -match 'file-write') { $script:Files[$Body.file] = $Body.content; return }
  $c = $Body.command[2] -replace "^echo 'TAG'`n", ''; $script:Out = ''; $script:Exit = 0
  if ($c -match "^rm -f '(.+?)'\.bfpart\*$") { foreach ($k in @($script:Files.Keys | Where-Object { $_ -like "$($Matches[1]).bfpart*" })) { $script:Files.Remove($k) } }
  elseif ($c -match "^cat '(.+?)'\.bfpart") { $p = $Matches[1]; $parts = @($script:Files.Keys | Where-Object { $_ -like "$p.bfpart*" } | Sort-Object); $script:Files[$p] = (@($parts | ForEach-Object { $script:Files[$_] }) -join ''); foreach ($k in $parts) { $script:Files.Remove($k) } }
  elseif ($c -match '^/bin/sh (\S+); r=\$\?; rm -f (\S+); exit \$r$') { $script:Out = $script:Files[$Matches[1]]; $script:Files.Remove($Matches[2]); if ($script:Out -match 'exit 7$') { $script:Exit = 7 } }
  else { $script:Out = $c }
  @{ pid = 1 }
}
function Wait-PveGuestAnswer { @{ exited = 1; exitcode = $script:Exit; 'out-data' = $script:Out; 'err-data' = '' } }
$long = "x='" + ('a b"$c\d ' * 500) + "'`necho done"
Check 'a long command arrives whole' ((Invoke-PveGuestSh 1 $long) -ceq $long) 'True'
Check 'no request was longer than the port takes' ((($script:Sent | Measure-Object Length -Maximum).Maximum) -lt 1800) 'True'
Check 'nothing stays behind on the guest' $script:Files.Count 0
$script:Sent.Clear(); $null = Invoke-PveGuestSh 1 'uptime'
Check 'a short command is sent as before, in one request' "$($script:Sent.Count) $($script:Files.Count)" '1 0'
$t = try { $null = Invoke-PveGuestSh 1 ($long + "`nexit 7"); 'did not throw' } catch { "$_" }
Check 'a failing long command still fails with its status' ($t -match '^guest command exited 7') 'True'
$script:Bsd = $false; $script:Sent.Clear(); $null = Invoke-PveGuestSh 1 $long
Check 'Linux: long commands go as before' $script:Sent.Count 1
"$($script:n) checks, $($script:fail) failed"; exit [int]($script:fail -gt 0)
