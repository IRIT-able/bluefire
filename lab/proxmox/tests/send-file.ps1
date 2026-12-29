# Send-PveFile: two builds that send the same tools CD at once. Made-up Proxmox answers; nothing is contacted.
#   pwsh -NoProfile -File lab/proxmox/tests/send-file.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
. (Join-Path $PSScriptRoot '../pve.ps1')
$f = Join-Path ([IO.Path]::GetTempPath()) "bf-send-test-$PID.iso"; Set-Content $f 'x' -NoNewline
$vol = "store:iso/$(Split-Path $f -Leaf)"
function Get-PveNodePath { '/nodes/n' }; function Get-PveUrl { 'https://h' }; function Get-PveToken { 't' }; function Start-Sleep { $script:slept++ }
function Invoke-Pve($Method, $Path) { $script:asked++; if ($Method -eq 'GET') { & $script:content } }
function curl { $script:sent++; $global:LASTEXITCODE = 0; '{"data":"UPID:x"}' }; Set-Alias curl.exe curl
function Wait-PveTask { if ($script:taskError) { throw $script:taskError } }
function Set-Case([scriptblock]$Content, [string]$TaskError) { $script:content = $Content; $script:taskError = $TaskError; $script:asked = $script:sent = $script:slept = 0 }
function Send([switch]$Replace) { try { Send-PveFile $f 'store' 'iso' -Replace:$Replace } catch { "threw: $_" } }

Set-Case { } ''
Check 'a new file is sent' "$(Send) $script:sent" "$vol 1"
Set-Case { [pscustomobject]@{ volid = $vol; size = 1 } } ''
Check 'one that is there is not sent again' "$(Send) $script:sent" "$vol 0"
$race = "copy failed: cp: cannot create regular file 'x.iso': File exists"
Set-Case { if ($script:asked -gt 3) { [pscustomobject]@{ volid = $vol; size = 1 } } } $race
Check 'the other build is still copying: wait for it' "$(Send) $script:sent" "$vol 1"
Check 'it waited' ($script:slept -ge 1) $true
Set-Case { if ($script:asked -gt 1) { [pscustomobject]@{ volid = $vol; size = 0 } } } $race
Check 'a copy that never gets complete: an error after 5 minutes' "$(Send)".StartsWith("threw: $race (another build") $true
Check 'it asked 60 times' $script:slept 60
Set-Case { } 'copy failed: No space left on device'
Check 'another error is thrown at once' "$(Send) $script:slept" 'threw: copy failed: No space left on device 0'
Set-Case { } $race
Check 'a scenario CD (-Replace) never takes a copy of someone else' "$(Send -Replace) $script:slept" "threw: $race 0"
Remove-Item $f
if ($script:fail) { "send-file: $script:fail of $script:n failed"; exit 1 }; "send-file: all $script:n checks pass"
