# Tools CD entry point. Started at boot by the template's bf-launch task (as the
# student account, elevated, no window). Reads the scenario CD (label BFSCEN),
# builds, removes every trace and shuts down. On any failure it leaves the VM
# running and the reason in C:\Windows\Temp\bf-build.log.
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\bf-build.log'
Start-Transcript $log -Force | Out-Null
# Defender's cloud ML flags new builds of our own unsigned Go tools (Trojan:Win32/Bearfoos.A!ml, Behavior:Win32/DefenseEvasion.A!ml)
# and kills the build half way. Exclude the build folder and process only while building; removed on every exit path.
$bfExcl = @{ ExclusionPath = 'C:\bf'; ExclusionProcess = 'C:\bf\bluefire.exe' }
function Remove-BuildExclusion { Remove-MpPreference @bfExcl -ErrorAction SilentlyContinue }
# Windows Update installing a cumulative update mid-build (Setup log: UpdateAgentLCU) pends a reboot, and every
# feature change after that fails ("parent features are disabled") or hangs past the engine's 20-min limit.
# Pause it only while building: services stopped and disabled, their start types put back on every exit path.
$wuSvcs = 'wuauserv', 'UsoSvc'
$wuWas = @{}
function Suspend-WindowsUpdate {
  foreach ($n in $wuSvcs) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    if (-not (Test-Path $k)) { continue }
    $wuWas[$n] = Get-ItemProperty $k -Name Start, DelayedAutostart -ErrorAction SilentlyContinue
    sc.exe config $n start= disabled | Out-Null
    Stop-Service $n -Force -ErrorAction SilentlyContinue
  }
  "Windows Update paused for the build: $(($wuWas.Keys | ForEach-Object { "$_ Start=$($wuWas[$_].Start)" }) -join ', ')"
}
# Exact registry values back (Start, and DelayedAutostart when it was set), so delayed-auto stays delayed-auto.
function Resume-WindowsUpdate {
  foreach ($n in @($wuWas.Keys)) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    Set-ItemProperty $k -Name Start -Value $wuWas[$n].Start -Type DWord -ErrorAction SilentlyContinue
    if ($null -ne $wuWas[$n].DelayedAutostart) { Set-ItemProperty $k -Name DelayedAutostart -Value $wuWas[$n].DelayedAutostart -Type DWord -ErrorAction SilentlyContinue }
  }
  $wuWas.Clear()
}
# A Server clone's first boot throws away PowerShell's precompiled .NET libraries and queues them for an idle moment. A
# build that ends before that moment ships an image where every PowerShell start takes 1.4 s instead of 0.2-0.4 s, and a
# scoring pass (dozens of starts) minutes instead of seconds. Compile what a fresh PowerShell loads uncompiled, now;
# nothing to do costs one PowerShell start.
function Complete-PowerShellNgen([bool]$Domain) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $need = @(powershell.exe -NoProfile -NonInteractive -Command {
    param($ad)
    Get-LocalUser -ErrorAction SilentlyContinue | Select-Object -First 1 | ConvertTo-Json -Depth 1 | Out-Null
    if ($ad) { Import-Module ActiveDirectory -ErrorAction SilentlyContinue }
    $native = @((Get-Process -Id $PID).Modules.ModuleName)
    [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GlobalAssemblyCache -and $native -notcontains ($_.GetName().Name + '.ni.dll') } | ForEach-Object { $_.FullName }
  } -args $Domain)
  $bad = @(foreach ($a in $need) { & "$env:windir\Microsoft.NET\Framework64\v4.0.30319\ngen.exe" install $a /nologo 2>&1 | Out-Null; if ($LASTEXITCODE) { ($a -split ',')[0] } })
  "PowerShell libraries: $($need.Count) loaded uncompiled, compiled in $([int]$sw.Elapsed.TotalSeconds) s$(if ($bad) { "; left as they are: $($bad -join ', ')" })"
}
# Windows 11 builds (meta.json wuWaitMinutes, set by the Proxmox host): a fresh clone of the template installs the month's
# cumulative update in its first hour, so a round's audit on it took 30-50 min instead of 5-10. Before the plants, Windows
# Update installs what it offers now; nothing is switched off and the template stays as it is. Done when the installer is idle,
# TiWorker and TrustedInstaller use no processor for 2 minutes and no restart is pending. One restart when one is pending; at
# most wuWaitMinutes over all boots, then the build goes on and says so. When the time is up with a restart pending, that restart is
# still made and gets up to 20 minutes to settle: with one pending, the next MSI setup of the build waits until it times out.
# The result stays in $wuMark for the host.
$wuMark = 'C:\Windows\Temp\bf-wu-wait.json'
function Get-WuState {
  $busy = try { [bool](New-Object -ComObject Microsoft.Update.Installer).IsBusy } catch { $false }
  $cpu = [double](@(Get-Process TiWorker, TrustedInstaller -ErrorAction SilentlyContinue) | Measure-Object CPU -Sum).Sum
  $cv = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
  $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
  [pscustomobject]@{ busy = $busy; cpu = $cpu
    reboot = (Test-Path "$cv\Component Based Servicing\RebootPending") -or (Test-Path "$cv\WindowsUpdate\Auto Update\RebootRequired") -or [bool]@($pfro | Where-Object { $_ }).Count }
}
# Search, download and install what Windows Update gives every machine by itself (what Settings > Check for updates does), in the
# background. Never a new Windows version, a preview or an optional update: the image stays the version the scenario was made for.
# An update with licence terms of its own is left out too.
function Start-WuInstall {
  Start-Job {
    $s = New-Object -ComObject Microsoft.Update.Session
    $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and IsAssigned=1 and BrowseOnly=0 and Type='Software'")
    $take = New-Object -ComObject Microsoft.Update.UpdateColl; $left = @()
    foreach ($u in $r.Updates) {
      $upgrade = @($u.Categories | Where-Object { $_.CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' }).Count -or $u.Title -match '(?i)feature update|\bpreview\b|^Windows 11, version'
      if ($upgrade -or -not $u.EulaAccepted) { $left += $u.Title } else { [void]$take.Add($u) }
    }
    $note = if ($left) { "; left out: $($left -join ' | ')" }
    if (-not $take.Count) { return "Windows Update offers nothing to install$note" }
    $d = $s.CreateUpdateDownloader(); $d.Updates = $take; [void]$d.Download()
    $i = $s.CreateUpdateInstaller(); $i.Updates = $take; $x = $i.Install()
    "$($take.Count) update(s) installed, result code $($x.ResultCode), restart needed: $($x.RebootRequired)$note"
  }
}
# Returns 'done', 'limit' or 'restart' (the caller restarts; this task runs again and the wait goes on from $wuMark).
# lab/proxmox/tests/wu-wait.ps1 replaces $Probe, $Now, $Sleep and $Install.
function Wait-WindowsUpdateDone([int]$Limit, [scriptblock]$Probe = { Get-WuState }, [scriptblock]$Now = { Get-Date },
    [scriptblock]$Sleep = { Start-Sleep 30 }, [scriptblock]$Install = { Start-WuInstall }) {
  $m = if (Test-Path $wuMark) { Get-Content $wuMark -Raw | ConvertFrom-Json } else { [pscustomobject]@{ last = (& $Now).ToString('o'); elapsed = 0.0; restarted = $false; late = $false; minutes = 0; end = '' } }
  $grace = if ($m.late) { 20 } else { 0 }
  # Minutes are added up round by round, never read off the clock: a clone starts some hours off and is set right in the middle of
  # the wait ("-88 of 60 min"). A step the clock cannot have made counts as one sleep, or as 2 minutes over a restart.
  $el = [double]$m.elapsed; $last = [datetime]$m.last; $jump = if ($el) { 2 } else { 0.5 }
  $job = & $Install; $told = $false; $quiet = $null; $lastCpu = $null; $said = -1.0
  while ($true) {
    $tNow = & $Now; $step = ($tNow - $last).TotalMinutes; $last = $tNow
    if ($step -lt 0 -or $step -gt 10) { $step = $jump }
    $jump = 0.5; $el += $step; $min = [int][Math]::Floor($el + 0.001)
    if ($min -ge $Limit + $grace) { $end = 'limit'; if (-not $m.late -and (& $Probe).reboot) { $m.late = $true; $end = 'restart' }; break }
    $s = & $Probe
    $jobBusy = $job -and "$($job.State)" -eq 'Running'
    if ($job -and -not $jobBusy -and -not $told) { $told = $true
      if ($job -is [System.Management.Automation.Job]) { Write-Host "BF-WU: $(@(Receive-Job $job 2>&1) -join '; ')" } }
    $cpuBusy = $null -ne $lastCpu -and ($s.cpu - $lastCpu) -ge 1; $lastCpu = $s.cpu
    if ($jobBusy -or $s.busy -or $cpuBusy) { $quiet = $null }
    elseif ($null -eq $quiet) { $quiet = $el }
    elseif (($el - $quiet) -ge 1.999) { $end = if ($s.reboot -and -not $m.restarted) { 'restart' } else { 'done' }; break }
    if ($said -lt 0 -or ($el - $said) -ge 0.999) { $said = $el
      Write-Host "BF-WU: waiting for Windows Update before the plants ($min of $Limit min; $(@($(if ($jobBusy) { 'installing' }), $(if ($s.busy) { 'installer busy' }), $(if ($cpuBusy) { 'TiWorker working' }), $(if ($s.reboot) { 'restart pending' })) -ne $null -join ', '))" }
    & $Sleep
  }
  $m.elapsed = $el; $m.last = $last.ToString('o')
  if ($end -eq 'restart') { $m.restarted = $true } else { $m.minutes = $min; $m.end = $end }
  $m | ConvertTo-Json -Compress | Set-Content $wuMark
  if ($end -eq 'done') { Write-Host "BF-WU: Windows Update done after $min min$(if ($m.restarted) { ' (one restart)' })" }
  elseif ($end -eq 'limit') { Write-Host "BF-WU: Windows Update still busy after $Limit min: the build goes on without waiting longer" }
  $end
}
# Room for the scenario's programs. A big monthly update leaves 1 to 2 GB free on a 40 GB clone, and then every installer ends with
# exit 1603. Below $Want GB: the downloaded packages go, then the 5 to 7 GB Windows keeps aside for its next updates (reserved
# storage: no program can use them, and a practice VM gets no next update), then the component store's old versions, then Windows'
# own files are kept compressed; each only while it is still needed, each with a time limit. Returns the free GB. Nothing a player
# or a check looks at.
# lab/proxmox/tests/wu-wait.ps1 replaces $Free and $Do.
function Clear-UpdateLeftovers([double]$Want = 8, [scriptblock]$Free = { [Math]::Round((Get-Volume -DriveLetter C).SizeRemaining / 1GB, 1) },
    [scriptblock]$Do = { param($exe, $a, $limit) $p = Start-Process $exe $a -PassThru -WindowStyle Hidden; if (-not $p.WaitForExit($limit * 60000)) { try { $p.Kill() } catch { } } }) {
  $was = $gb = & $Free; $did = @()
  foreach ($x in @(
      @('downloaded updates', 'cmd.exe', '/c rd /s /q C:\Windows\SoftwareDistribution\Download', 5),
      @('reserved storage given back', 'dism.exe', '/Online /Set-ReservedStorageState /State:Disabled /Quiet /NoRestart', 10),
      @('old component versions', 'dism.exe', '/Online /Cleanup-Image /StartComponentCleanup /ResetBase /Quiet /NoRestart', 30),
      @('Windows files compressed', 'compact.exe', '/compactos:always', 20))) {
    if ($gb -ge $Want) { break }
    try { & $Do $x[1] $x[2] $x[3] | Out-Null; $did += $x[0] } catch { $did += "$($x[0]) failed: $_" }
    $gb = & $Free
  }
  Write-Host "BF-DISK: $gb GB free on C:$(if ($did) { " (was $was; $($did -join ', '))" })"
  $gb
}
# The same once more at the very end, before the ready state the 'practice' snapshot is taken from: the scenario's programs may
# have filled the disk again, and no round should start on a nearly full disk. It never fails a build that is otherwise complete.
function Clear-RoomAtEnd([double]$Want = 8, [scriptblock]$Free, [scriptblock]$Do) {
  $a = @{ Want = $Want }; if ($Free) { $a.Free = $Free }; if ($Do) { $a.Do = $Do }
  try { Clear-UpdateLeftovers @a } catch { Write-Host "BF-DISK: the clean-up at the end did not run ($_); the build is kept" }
}
# The clone's disk may be bigger than the template's (lab/proxmox Set-PveCloneDisk): C: takes the room behind it. Windows 11's
# setup puts its recovery partition right behind C:, in the way: the recovery files move to C: (reagentc) and that partition goes.
# Never fails a build.
function Expand-SystemDrive {
  try {
    Update-HostStorageCache -ErrorAction SilentlyContinue
    $c = Get-Partition -DriveLetter C -ErrorAction Stop; $size = $c.Size
    $behind = Get-Partition -DiskNumber $c.DiskNumber | Where-Object { $_.Offset -gt $c.Offset } | Sort-Object Offset | Select-Object -First 1
    $moved = $false
    if ($behind -and $behind.Type -eq 'Recovery' -and (Get-Disk -Number $c.DiskNumber).Size - $behind.Offset - $behind.Size -gt 1GB) {
      reagentc.exe /disable | Out-Null
      if ("$(reagentc.exe /info)" -notmatch 'partition\d+\\Recovery') { $behind | Remove-Partition -Confirm:$false -ErrorAction Stop; $moved = $true }
    }
    $max = (Get-PartitionSupportedSize -DriveLetter C -ErrorAction Stop).SizeMax
    if ($max - $size -gt 1GB) { Resize-Partition -DriveLetter C -Size $max -ErrorAction Stop; "BF-DISK: C: grown from $([int]($size / 1GB)) to $([int]($max / 1GB)) GB" }
    if ($moved) { reagentc.exe /enable | Out-Null }
  } catch { "BF-DISK: C: not grown ($_)" }
}
# The status file is only for whoever watches: a reader that has it open just now must not end the build.
function Write-StageFile([string]$Text, [string]$File = 'C:\ProgramData\Bluefire\status.json', [int]$Tries = 5) {
  for ($i = 1; $i -le $Tries; $i++) {
    try { New-Item -ItemType Directory -Force (Split-Path $File) -ErrorAction Stop | Out-Null; Set-Content -LiteralPath $File $Text -ErrorAction Stop; return } catch { if ($i -lt $Tries) { Start-Sleep -Milliseconds 400 } }
  }
  "BF-NOTE: the status file could not be written"
}
function Stop-Failed([string]$Why) { Remove-BuildExclusion; Resume-WindowsUpdate; "BF-FAILED: $Why"
  Write-StageFile '{"stage":"failed"}'   # lab/proxmox/STATUS.md
  Stop-Transcript | Out-Null; exit 1 }

$tools = Split-Path -Parent $PSCommandPath
$scen = (Get-Volume | Where-Object FileSystemLabel -eq 'BFSCEN' | Select-Object -First 1).DriveLetter
if (-not $scen) { Stop-Failed 'no scenario CD (label BFSCEN) attached' }
$meta = Get-Content "${scen}:\meta.json" -Raw | ConvertFrom-Json

Expand-SystemDrive
# Stage 1: give the clone its own computer name, then reboot (this task runs again).
if ($env:COMPUTERNAME -ne $meta.hostname) {
  "renaming $env:COMPUTERNAME -> $($meta.hostname)"
  Rename-Computer -NewName $meta.hostname -Force
  Complete-PowerShellNgen $false   # before the reboot, so the promotion and the build run on it too
  Stop-Transcript | Out-Null
  Restart-Computer -Force
  exit 0
}

# Stage 2 (scenarios with domain:): promote to the first domain controller of a new forest, then reboot (this task runs again).
# After this reboot bf-launch still holds the local student's credential, which a DC no longer has: the Proxmox lab
# (Complete-PvePracticeVm) re-registers it as <NETBIOS>\student through the guest agent and starts it.
if ($meta.domain -and (Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) {
  "promoting $env:COMPUTERNAME to the domain controller of $($meta.domain)"
  Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-String
  # The built-in Administrator becomes the domain's; promotion refuses a blank or weak password on it.
  $dsrm = 'Bf#' + $meta.pass + 'aA1!'
  net.exe user Administrator $dsrm | Out-Null
  $nb = (($meta.domain -split '\.')[0] -replace '[^A-Za-z0-9]', '').ToUpper(); $nb = $nb.Substring(0, [Math]::Min(15, $nb.Length))
  Import-Module ADDSDeployment
  $r = Install-ADDSForest -DomainName $meta.domain -DomainNetbiosName $nb -InstallDns -SafeModeAdministratorPassword (ConvertTo-SecureString $dsrm -AsPlainText -Force) -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
  $r | Out-String
  if ("$($r.Status)" -ne 'Success') { Stop-Failed "domain controller promotion failed: $($r.Message)" }
  Stop-Transcript | Out-Null
  Restart-Computer -Force
  exit 0
}

# Stage 3: build.
if ($meta.wuWaitMinutes) {
  if ((Wait-WindowsUpdateDone ([int]$meta.wuWaitMinutes)) -eq 'restart') {
    Write-Host 'BF-WU: a restart is pending: restarting once (this task runs again)'; Stop-Transcript | Out-Null; Restart-Computer -Force; exit 0 }
  $gb = Clear-UpdateLeftovers
  if ($gb -lt 3) { Stop-Failed "the disk is full: $gb GB free on C: after Windows Update and the clean-up" }
}
if ($meta.domain) {
  # The first boot of a new DC takes minutes before Active Directory answers.
  for ($i = 0; $i -lt 60; $i++) { try { Get-ADDomain -ErrorAction Stop | Out-Null; break } catch { Start-Sleep 10 } }
  try { "domain $((Get-ADDomain -ErrorAction Stop).DNSRoot) is up" } catch { Stop-Failed "Active Directory did not come up after promotion: $_" }
}
Complete-PowerShellNgen ([bool]$meta.domain)   # what the first boots left or the domain controller role added
if ((Get-MpComputerStatus).IsTamperProtected) { Stop-Failed 'Tamper Protection is on in this template' }
if ($meta.iis) { Install-WindowsFeature Web-Server, Web-Ftp-Server, Web-Mgmt-Console | Out-String }

Add-MpPreference @bfExcl -ErrorAction SilentlyContinue
# Leave Windows Update alone when the scenario itself scores or plants something on it.
if ((Get-Content "${scen}:\scenario.yaml" -Raw) -notmatch '(?i)wuauserv|usosvc|windows-update') { Suspend-WindowsUpdate }
New-Item -ItemType Directory -Force C:\bf | Out-Null
Copy-Item "$tools\bluefire.exe", "$tools\bluefire-engine.exe" C:\bf\
# Scenarios use packages: {msi_cache: ./installers} (relative to C:\bf\scenario.yaml); C:\bf is deleted after the build.
# Only scenarios that name msi_cache read them: the others skip copying 700+ MB from the CD (a minute or more).
if ((Test-Path "$tools\installers") -and (Get-Content "${scen}:\scenario.yaml" -Raw) -match 'msi_cache') { Copy-Item "$tools\installers" C:\bf\ -Recurse }
Copy-Item "${scen}:\scenario.yaml" C:\bf\
New-Item -ItemType File -Force C:\bluefire-practice-vm | Out-Null
Set-Content C:\bf\pass.txt $meta.pass
Set-Location C:\bf
# Pipe through PowerShell so the transcript (and Watch-PracticeVm) sees each step as it happens.
.\bluefire.exe build scenario.yaml --seed $meta.seed --apply --debug-pass-file C:\bf\pass.txt 2>&1 | ForEach-Object { "$_" }
$rc = $LASTEXITCODE
Set-Location C:\
Remove-Item C:\bf -Recurse -Force -ErrorAction SilentlyContinue
if ($rc -ne 0) { Stop-Failed "bluefire build exited with $rc (it reverted itself; see above)" }
Remove-BuildExclusion
Resume-WindowsUpdate
$null = Clear-RoomAtEnd

# Clean up: the launcher, its task, setup leftovers and this log (it lists the answers).
schtasks.exe /delete /tn bf-launch /f | Out-Null
Remove-Item C:\Windows\bf-launch.cmd -Force -ErrorAction SilentlyContinue
Remove-Item C:\Windows\Panther\unattend*.xml, C:\Windows\Panther\Unattend\*.xml -Force -ErrorAction SilentlyContinue
Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -Recurse -Force -ErrorAction SilentlyContinue
Stop-Transcript | Out-Null
Remove-Item $log -Force
Stop-Computer -Force
