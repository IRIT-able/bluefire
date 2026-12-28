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
  # The player's account line: whatever spelling, one clean line comes out and the keys around it stay.
  $want = "title: x|you: {name: $TplUser}|checks: []"
  $you = [ordered]@{ 'one line' = 'you: {name: pat}'; 'one line with a comment' = 'you: {name: pat}   # the player'; 'a block' = "you:`n  name: pat`n  groups: [sudo]"
    'a block with an empty line in it' = "you:`n  name: pat`n  `n  full: Pat"; 'braces over several lines' = "you: {`n  name: pat,`n  full: Pat`n}"; 'a quoted key' = '"you": {"name": "pat"}' }
  foreach ($k in $you.Keys) { Check "you: $k" ((Set-PveScenarioStudent "title: x`n$($you[$k])`nchecks: []") -replace "`n", '|') $want }
  Check 'you: Windows line ends' ((Set-PveScenarioStudent "title: x`r`nyou:`r`n  name: pat`r`nchecks: []") -replace "`r?`n", '|') $want
  Check 'you: another key that starts the same stays' (Set-PveScenarioStudent "youth: 1`ntitle: x") "youth: 1`ntitle: x"
} finally { Remove-Item $script:file }
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
