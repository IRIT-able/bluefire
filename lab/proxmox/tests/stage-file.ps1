# The guest build's status file: a reader that holds it open does not end the build. Runs on the controller, in a temporary folder.
#   pwsh -NoProfile -File lab/proxmox/tests/stage-file.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
$run = Join-Path $PSScriptRoot '../../fast/run.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($run, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Write-StageFile' }, $true); if (-not $f) { 'stage-file: run.ps1 has no Write-StageFile'; exit 1 }
. ([scriptblock]::Create($f.Extent.Text))
$d = Join-Path ([IO.Path]::GetTempPath()) "bf-stage-$PID"; $s = "$d/status.json"
Write-StageFile '{"a":1}' $s; Check 'written, folder made' (Get-Content $s) '{"a":1}'
$script:left = 2; $script:calls = 0
function Set-Content { $script:calls++; if ($script:left-- -gt 0) { throw [IO.IOException]::new('in use') } }
Check 'in use twice: tried again, nothing said' "$(Write-StageFile '{"a":2}' $s)|$script:calls" '|3'
$script:left = 99; $script:calls = 0; Check 'in use for good: said, not thrown' "$(Write-StageFile '{"a":3}' $s 2)|$script:calls" 'BF-NOTE: the status file could not be written|2'
Remove-Item Function:Set-Content
Remove-Item -Recurse -Force $d
Check 'no bare write is left' ((Get-Content $run -Raw) -match 'Set-Content C:.ProgramData.Bluefire.status') $false
if ($script:fail) { "stage-file: $script:fail of $script:n checks failed"; exit 1 }
"stage-file: $script:n checks passed"
