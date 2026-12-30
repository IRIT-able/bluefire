# A Windows 11 clone's disk grows past its template's, and C: takes the new room. Made-up Proxmox and guest.
#   pwsh -NoProfile -File lab/proxmox/tests/clone-disk.ps1
$ErrorActionPreference = 'Stop'; $script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ne "$Want") { $script:fail++; "FAIL $What : got '$Got', want '$Want'" } }
function Take([string]$File, [string]$Name) {
  $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $File), [ref]$null, [ref]$null)
  $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $Name }, $true); if (-not $f) { throw "$File has no function $Name" }; $f.Extent.Text }
. ([scriptblock]::Create((Take '../pve.ps1' 'Set-PveCloneDisk'))); . ([scriptblock]::Create((Take '../../fast/run.ps1' 'Expand-SystemDrive')))
function Get-PveNodePath { '/nodes/x' }
function Get-PveCfg { $script:cfg }
function Wait-PveTask($t) { $script:waited = "$t" }
function Invoke-Pve([string]$M, [string]$P, $B) { if ($M -eq 'GET') { return [pscustomobject]@{ sata0 = "s:1/base.qcow2/9/vm-9-disk-1.qcow2,discard=on,size=$($script:size)G" } }; $script:put = "$P $($B.disk) $($B.size)"; 'UPID:x:1' }
function Try-It($Os, $Size, $Cfg) { $script:size = $Size; $script:cfg = [pscustomobject]$Cfg; $script:put = ''; $script:waited = ''; Set-PveCloneDisk 9 $Os; "$script:put|$script:waited" }
Check 'Windows 11: 40 to 56 GB, and it waits' (Try-It 'win11' 40 @{}) '/nodes/x/qemu/9/resize sata0 56G|UPID:x:1'
Check 'the size comes from pve.json' (Try-It 'win11' 40 @{ win11DiskGB = 64 }) '/nodes/x/qemu/9/resize sata0 64G|UPID:x:1'
Check 'never smaller' (Try-It 'win11' 80 @{}) '|'
Check 'a server keeps its disk' (Try-It 'ws2022' 32 @{}) '|'

function Update-HostStorageCache { }
function Get-Partition { param($DriveLetter, $DiskNumber) $c = [pscustomobject]@{ DiskNumber = 0; Offset = 1GB; Size = $script:have; Type = 'Basic' }; if ($DriveLetter) { $c } else { $c; if ($script:rec) { [pscustomobject]@{ DiskNumber = 0; Offset = 1GB + $script:have; Size = 1GB; Type = $script:rec } } } }
function Get-Disk { param($Number) [pscustomobject]@{ Size = 60GB } }
function reagentc.exe { $script:re += "$args "; if ("$args" -eq '/info' -and $script:stuck) { 'location: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE' } }
function Remove-Partition { param([switch]$Confirm, $ErrorAction) $script:gone = $true; $script:rec = $null }
$script:rec = $null; $script:re = ''; $script:gone = $false; $script:stuck = $false
function Get-PartitionSupportedSize { [pscustomobject]@{ SizeMax = $script:max } }
function Resize-Partition { param($DriveLetter, $Size) if ($script:refuse) { throw 'refused' }; $script:to = $Size }
$script:have = 39GB; $script:max = 55GB; $script:to = 0; $script:refuse = $false
Check 'C: takes the new room' "$(Expand-SystemDrive) $($script:to / 1GB)" 'BF-DISK: C: grown from 39 to 55 GB 55'
Check 'no recovery partition: reagentc is not asked' "$script:re" ''
$script:rec = 'Recovery'; Check 'a recovery partition behind C: goes, its files move first' "$(Expand-SystemDrive)|$script:re|$script:gone" 'BF-DISK: C: grown from 39 to 55 GB|/disable /info /enable |True'
$script:rec = 'Recovery'; $script:gone = $false; $script:stuck = $true; $null = Expand-SystemDrive; Check 'recovery files that do not move keep their partition' $script:gone $false
$script:stuck = $false; $script:rec = 'Basic'; $script:gone = $false; $null = Expand-SystemDrive; Check 'any other partition behind C: stays' $script:gone $false; $script:rec = $null
$script:have = 55GB; $script:to = 0; Check 'nothing left: nothing done' "$(Expand-SystemDrive)$script:to" '0'
$script:have = 39GB; $script:refuse = $true; Check 'a refusal is said and does not end the build' "$(Expand-SystemDrive)" 'BF-DISK: C: not grown (refused)'
$new = Take '../pve.ps1' 'New-PvePracticeVm'; Check 'before the first start' ($new.IndexOf('Set-PveCloneDisk') -gt 0 -and $new.IndexOf('Set-PveCloneDisk') -lt $new.IndexOf('/status/start')) $true
if ($script:fail) { "clone-disk: $script:fail of $script:n checks failed"; exit 1 }
"clone-disk: $script:n checks passed"
