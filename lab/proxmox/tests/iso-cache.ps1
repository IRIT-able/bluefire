# Old tools CDs leave the controller's cache; the newest and anything else stay. In a temporary folder.
#   pwsh -NoProfile -File lab/proxmox/tests/iso-cache.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../pve.ps1'), [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Remove-PveOldToolsIsos' }, $true); if (-not $f) { 'iso-cache: pve.ps1 has no Remove-PveOldToolsIsos'; exit 1 }
. ([scriptblock]::Create($f.Extent.Text))
$d = Join-Path ([IO.Path]::GetTempPath()) "bf-iso-$PID"; [void](New-Item -ItemType Directory -Force $d)
1..5 | ForEach-Object { $x = "$d/bf-ptools-0000000$_.iso"; Set-Content $x $_; (Get-Item $x).LastWriteTime = (Get-Date).AddDays(-$_) }
foreach ($o in 'bf-scen-old.iso', 'bf-ptools-00000009.iso.part12') { Set-Content "$d/$o" x; (Get-Item "$d/$o").LastWriteTime = (Get-Date).AddDays(-30) }
Remove-PveOldToolsIsos $d
Check 'the three newest stay, the others go' ((Get-ChildItem "$d/bf-ptools-????????.iso").Name -join ' ') 'bf-ptools-00000001.iso bf-ptools-00000002.iso bf-ptools-00000003.iso'
Check 'other files stay' (@(Get-ChildItem $d | Where-Object Name -match 'scen|part').Count) 2
6..8 | ForEach-Object { Set-Content "$d/bf-ptools-0000000$_.iso" $_ }; Remove-PveOldToolsIsos $d 1
Check 'one of the last hours stays, a build may be sending it' (@(Get-ChildItem "$d/bf-ptools-????????.iso").Count) 3
Remove-PveOldToolsIsos "$d/none"; Check 'no folder: nothing' $true $true
Remove-Item -Recurse -Force $d
if ($script:fail) { "iso-cache: $script:fail of $script:n checks failed"; exit 1 }
"iso-cache: $script:n checks passed"
