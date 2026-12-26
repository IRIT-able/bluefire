# Which template a scenario's target line picks: no Proxmox needed, a second. pwsh -NoProfile -File lab/proxmox/tests/target-os.ps1
$ErrorActionPreference = 'Stop'; $script:n = 0; $script:fail = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ceq "$Want") { "ok   $What" } else { $script:fail++; "FAIL $What`n       got:  $Got`n       want: $Want" } }
. "$PSScriptRoot/../pvel.ps1"
$script:file = [IO.Path]::GetTempFileName()
function Get-PveScenarioFile([string]$Name) { $script:file }
function Get-Os([string]$Yaml) { Set-Content $script:file "name: made-up`n$Yaml`nchecks: []"; try { Get-PveLinuxOs x } catch { "$_" } }
try {
  Check 'the usual spelling' (Get-Os 'target: {os: debian, versions: ["12"]}') 'debian12'
  Check 'quoted keys and values' (Get-Os 'target: {"os": "debian", "versions": ["12"]}') 'debian12'
  Check 'single quotes' (Get-Os "target: {'os': 'ubuntu', 'versions': ['22.04']}") 'ubuntu2204'
  Check 'keys on lines of their own' (Get-Os "target:`n  os: mint`n  versions:`n    - `"21.3`"") 'mint213'
  Check 'a list in brackets on its own line' (Get-Os "target:`n  os: ubuntu`n  versions: [`"24.04`"]") 'ubuntu2404'
  Check 'Windows is not Linux' (Get-Os 'target: {os: windows, versions: ["11"]}') 'no Linux template for windows 11'
  Check 'no target at all' (Get-Os 'title: "x"') 'x has no Linux target'
} finally { Remove-Item $script:file }
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
