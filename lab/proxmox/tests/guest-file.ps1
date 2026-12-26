# Writing files into a Linux or FreeBSD guest in pieces: no Proxmox needed, a second. pwsh -NoProfile -File lab/proxmox/tests/guest-file.ps1
$ErrorActionPreference = 'Stop'; $script:n = 0; $script:fail = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ceq "$Want") { "ok   $What" } else { $script:fail++; "FAIL $What`n       got:  $Got`n       want: $Want" } }
. "$PSScriptRoot/../pvel.ps1"
$script:bsd = $false; $script:fs = @{}; $script:biggest = 0; $script:writes = 0
function Test-PveIdBsd([int]$Id) { $script:bsd }
function Write-PveGuestFile([int]$Id, [string]$Path, [string]$Text) {
  if ($Text.Length -gt 61440) { throw 'value may only be 61440 characters long' }
  $script:fs[$Path] = $Text; $script:writes++; $script:biggest = [Math]::Max($script:biggest, $Text.Length)
}
function Invoke-PveGuestSh([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {   # just the two commands the writer uses
  if ($Script -match "cat '([^']+)'\.bfpart\* > '([^']+)'") {
    $from = $Matches[1]; $to = $Matches[2]
    $script:fs[$to] = -join ($script:fs.Keys | Where-Object { $_.StartsWith("$from.bfpart") } | Sort-Object | ForEach-Object { $script:fs[$_] })
  }
  if ($Script -match "rm -f '([^']+)'\.bfpart\*") { $p = $Matches[1]; foreach ($k in @($script:fs.Keys | Where-Object { $_.StartsWith("$p.bfpart") })) { $script:fs.Remove($k) } }
}
function Send-Case([bool]$Bsd, [int]$Length) {
  $script:bsd = $Bsd; $script:biggest = 0; $script:writes = 0
  $sb = [Text.StringBuilder]::new(); for ($i = 0; $sb.Length -lt $Length; $i++) { [void]$sb.Append("line $i`n") }
  $t = $sb.ToString().Substring(0, $Length)
  Write-PveLinuxGuestFile 1 '/d/run.sh' $t
  "same=$($script:fs['/d/run.sh'] -ceq $t) files=$($script:fs.Count)"
}
Check 'Linux: a small file goes in one write' "$(Send-Case $false 1000) $script:writes" 'same=True files=1 1'
Check 'Linux: a full piece still goes in one write' "$(Send-Case $false 40000) $script:writes" 'same=True files=1 1'
Check 'Linux: a file over the limit arrives whole, in pieces' "$(Send-Case $false 95001) $script:writes $script:biggest" 'same=True files=1 3 40000'
Check 'FreeBSD: small pieces, more than 100 of them in order' "$(Send-Case $true 130001) $script:writes $script:biggest" 'same=True files=1 109 1200'
$script:fs['/d/run.sh.bfpart002'] = 'left over'; $script:fs['/d/run.sh.bfpart007'] = 'left over'
Check 'pieces left by a write that broke off are not joined in' (Send-Case $false 50000) 'same=True files=1'
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
