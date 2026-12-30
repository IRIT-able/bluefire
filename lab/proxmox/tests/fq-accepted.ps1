# Windows paste 2 (Invoke-PveRun) types the config's forensics answers in and checks that the competitor's report accepts every
# one before any fix runs (Get-PveFqFillCode, Get-PveFqAccepted, Test-PveForensicsAccepted). Made-up guest and files; nothing is
# contacted.
#   pwsh -NoProfile -File lab/proxmox/tests/fq-accepted.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }

$pve = Join-Path $PSScriptRoot '../pve.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($pve, [ref]$null, [ref]$null)
foreach ($want in 'Get-PveFqFillCode', 'Get-PveFqAccepted', 'Test-PveForensicsAccepted', 'Invoke-PveRun') {
  $fn = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $want }, $true))
  if ($fn.Count -ne 1) { throw "pve.ps1 has no function $want" }
  if ($want -ne 'Invoke-PveRun') { . ([scriptblock]::Create($fn[0].Extent.Text)) } else { $run = $fn[0].Extent.Text }
}

# 1. The guest code writes the answers into the scored part only: the blank ANSWER lines after the ruler, the encoding kept.
$dir = Join-Path ([IO.Path]::GetTempPath()) "bf-fq-test-$PID"; [void](New-Item -ItemType Directory -Force $dir)
$q1 = "Forensics Question 1`r`nExample: ANSWER: <the example>`r`n" + ('=' * 30) + "`r`nWhich file?`r`n`r`nANSWER:`r`n"
$q2 = "Which two hosts?`r`n" + ('-' * 30) + "`r`nANSWER:`r`nANSWER:`r`n"
[IO.File]::WriteAllText("$dir/Forensics Question 1.txt", $q1, [Text.UnicodeEncoding]::new($false, $true))
[IO.File]::WriteAllText("$dir/Forensics Question 2.txt", $q2, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("$dir/notes.txt", 'ANSWER:', [Text.UTF8Encoding]::new($false))
$ans = @{ '1' = @('example.dll'); '2' = @('a.example', 'b.example') } | ConvertTo-Json -Compress
$code = (Get-PveFqFillCode ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ans)))).Replace('C:\Users\*\Desktop\*', "$dir/*")
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$e); Check 'the guest code parses' $e.Count 0
$out = @(& ([scriptblock]::Create($code)))
Check 'questions counted (notes.txt is no question)' ($out -match '^questions=') 'questions=2'
Check 'both written' (@($out -match '=written$').Count) 2
$t1 = [IO.File]::ReadAllText("$dir/Forensics Question 1.txt")
Check 'q1: the example line above the ruler untouched' ($t1 -match 'Example: ANSWER: <the example>') $true
Check 'q1: the scored ANSWER line filled' ($t1 -match '(?m)^ANSWER: example\.dll\r?$') $true
Check 'q1: still UTF-16 with its BOM' (([IO.File]::ReadAllBytes("$dir/Forensics Question 1.txt"))[0..1] -join ',') '255,254'
$t2 = [IO.File]::ReadAllText("$dir/Forensics Question 2.txt")
Check 'q2: both lines in order' ([regex]::Matches($t2, '(?m)^ANSWER: (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value }) 'a.example b.example'
Remove-Item -Recurse -Force $dir

# 2. Accepted means "Forensics Question N correct" among the gained items; the rest are missing.
$rep = [pscustomobject]@{ gained = @([pscustomobject]@{ title = 'Forensics Question 1 correct' }, [pscustomobject]@{ title = 'Removed user x' }, [pscustomobject]@{ title = 'Forensics Question 3 correct' }) }
$a = Get-PveFqAccepted $rep 3
Check 'accepted' $a.accepted 2; Check 'missing' ($a.missing -join ',') '2'
$a = Get-PveFqAccepted $null 2
Check 'no report: nothing accepted' $a.accepted 0; Check 'no report: all missing' ($a.missing -join ',') '1,2'

# 3. Test-PveForensicsAccepted presses Score now until all are accepted or the time is up (made-up guest and clock).
function Start-Sleep { $script:slept++ }
function Invoke-PveGuest([int]$Id, [string]$Code, [int]$Timeout) {
  if ($Code -match 'questions=') { return @('questions=2', 'q1=written', 'q2=written') }
  $script:calls++; $g = @(@{ title = 'Forensics Question 1 correct' }); if ($script:calls -ge 2) { $g += @{ title = 'Forensics Question 2 correct' } }
  @{ gained = $g } | ConvertTo-Json -Depth 4 }
$script:calls = 0; $script:slept = 0
$a = Test-PveForensicsAccepted 1 @{ 1 = 'x'; 2 = 'y' } 600
Check 'second pass accepts both' $a.accepted 2; Check 'it stopped once all were in' $script:calls 2
function Invoke-PveGuest([int]$Id, [string]$Code, [int]$Timeout) { if ($Code -match 'questions=') { @('questions=2') } else { @{ gained = @() } | ConvertTo-Json } }
$a = Test-PveForensicsAccepted 1 @{ 1 = 'x'; 2 = 'y' } 0
Check 'time up: what is accepted is returned' ($a.missing -join ',') '1,2'

# 4. Invoke-PveRun checks before paste 2 starts and stops when one is missing, unless -AcceptAnyway.
$iCheck = $run.IndexOf('Test-PveForensicsAccepted'); $iRun = $run.IndexOf('Start-PveStudentJob $id run')
Check 'the check comes before the fixes' ($iCheck -gt 0 -and $iCheck -lt $iRun) $true
Check 'a missing answer stops paste 2' ($run -match 'if \(\$acc\.missing -and -not \$AcceptAnyway\) \{ throw') $true
Check 'the counts go into round.json' ($run -match 'fqAccepted' -and $run -match 'fqTotal') $true

if ($script:fail) { "fq-accepted: $script:fail of $script:n checks failed"; exit 1 }
"fq-accepted: $script:n checks passed"
