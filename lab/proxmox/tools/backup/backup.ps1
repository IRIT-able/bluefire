# Backup of the practice pipeline, pulled over SSH to a Windows PC: results, round log, task notes, round folders, blind
# scenarios and unpushed git work from both controllers. Windows PowerShell 5.1 or 7; needs ssh, tar and git on the PATH.
#   .\backup.ps1                                   back up now, check every copy, delete old versions
#   .\backup.ps1 -Status                           last success, last failure, versions kept   (exit 1 when stale or failing)
#   .\backup.ps1 -Restore D:\out [-Version S] [-HostName linux]   unpack a version (default: the newest) into a new folder, git repos too
#   .\backup.ps1 -Install   /   -Uninstall         the hourly scheduled task of the current user (no password, no window)
# Copy this folder to where the backups should live, copy backup.example.json to backup.json there and fill in the hosts.
# Nothing in the backup folder may be published: it holds blind scenarios and answers.
param([switch]$Status, [string]$Restore, [string]$Version, [string]$HostName, [switch]$Install, [switch]$Uninstall, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot; $Task = 'Bluefire pipeline backup'
$Work = Join-Path $Root '.work'; $StateFile = Join-Path $Root 'state.json'
$Utf8 = New-Object Text.UTF8Encoding $false
$Stamp = 'yyyy-MM-dd_HHmmss'

function Get-Config {
  $f = Join-Path $Root 'backup.json'; if (-not (Test-Path $f)) { throw "create $f first: copy backup.example.json and fill in the hosts" }
  $c = Get-Content $f -Raw | ConvertFrom-Json
  $h = [ordered]@{}; $c.hosts.PSObject.Properties | ForEach-Object { if ($_.Name -notmatch '^[a-z0-9-]+$') { throw "backup.json: host name '$($_.Name)' may only have a-z, 0-9 and -" }; $h[$_.Name] = $_.Value }
  @{ hosts = $h; hourlyDays = $(if ($c.hourlyDays) { [int]$c.hourlyDays } else { 2 }); dailyDays = $(if ($c.dailyDays) { [int]$c.dailyDays } else { 30 }) }
}
function Invoke-Tool([string]$Exe, [string]$Arguments, [string]$StdIn, [string]$StdOut, [int]$Minutes = 15) {
  # Straight to files: a PowerShell pipeline would damage binary output. Returns @{ code; err }.
  $err = Join-Path $Work 'stderr.txt'; $out = if ($StdOut) { $StdOut } else { Join-Path $Work 'stdout.txt' }
  $a = @{ FilePath = $Exe; ArgumentList = $Arguments; RedirectStandardOutput = $out; RedirectStandardError = $err; NoNewWindow = $true; PassThru = $true }
  if ($StdIn) { $a.RedirectStandardInput = $StdIn }
  $p = Start-Process @a; $null = $p.Handle   # the handle must be read now, or ExitCode stays empty in 5.1
  if (-not $p.WaitForExit($Minutes * 60000)) { $p.Kill(); return @{ code = -1; err = "$Exe did not finish in $Minutes min" } }
  $p.WaitForExit()
  @{ code = $p.ExitCode; err = "$(Get-Content $err -Raw)".Trim() }
}
function Get-Sha([string]$File) {
  $s = [Security.Cryptography.SHA256]::Create(); $f = [IO.File]::OpenRead($File)
  try { [BitConverter]::ToString($s.ComputeHash($f)).Replace('-', '').ToLowerInvariant() } finally { $f.Dispose(); $s.Dispose() }
}
function Expand-Archive2([string]$Tgz, [string]$To) {
  New-Item -ItemType Directory -Force $To | Out-Null
  $r = Invoke-Tool "$env:SystemRoot\System32\tar.exe" "-xzf `"$Tgz`" -C `"$To`""
  if ($r.code) { throw "the archive does not unpack (tar exit $($r.code)): $($r.err)" }
}
function Test-Tree([string]$Dir) {
  # Every file against the hash the controller took, every results line, every git bundle by really unpacking it.
  $m = Join-Path $Dir 'MANIFEST.sha256'; if (-not (Test-Path $m)) { throw 'the copy has no MANIFEST.sha256' }
  $n = 0
  foreach ($l in [IO.File]::ReadAllLines($m, $Utf8)) {
    if ($l -notmatch '^([0-9a-f]{64}) [ *]\./(.+)$') { throw "MANIFEST.sha256 has a line that cannot be read" }
    $want = $Matches[1]; $f = Join-Path $Dir ($Matches[2].Replace('/', '\'))
    if (-not [IO.File]::Exists($f)) { throw "missing after the copy: $($Matches[2])" }
    if ((Get-Sha $f) -ne $want) { throw "changed on the way: $($Matches[2])" }
    $n++
  }
  if (-not $n) { throw 'the copy is empty' }
  $rows = 0; $bad = 0; $res = Join-Path $Dir 'results.ndjson'
  if (Test-Path $res) { foreach ($l in [IO.File]::ReadAllLines($res, $Utf8)) { if ($l.Trim()) { try { $null = $l.Trim([char]0xFEFF, ' ') | ConvertFrom-Json; $rows++ } catch { $bad++ } } } }
  $b = 0
  foreach ($f in @(Get-ChildItem (Join-Path $Dir 'git') -Filter *.bundle -ErrorAction SilentlyContinue)) {
    $g = Join-Path $Work 'bundle.git'; Remove-Item $g -Recurse -Force -ErrorAction SilentlyContinue
    $r = Invoke-Tool git "init -q --bare `"$g`""; if ($r.code) { throw "git init failed: $($r.err)" }
    $r = Invoke-Tool git "-C `"$g`" bundle unbundle `"$($f.FullName)`""; if ($r.code) { throw "git bundle $($f.Name) is broken: $($r.err)" }
    Remove-Item $g -Recurse -Force; $b++
  }
  $count = { param($d) @(Get-ChildItem (Join-Path $Dir $d) -ErrorAction SilentlyContinue).Count }
  @{ files = $n; rows = $rows; badRows = $bad; rounds = (& $count 'rounds'); scenarios = (& $count 'scenarios'); bundles = $b
    notes = @(if (Test-Path "$Dir\NOTES.txt") { [IO.File]::ReadAllLines("$Dir\NOTES.txt", $Utf8) }) }
}
function Get-Versions([string]$Name) {
  Get-ChildItem (Join-Path $Root "versions\$Name") -Filter *.tar.gz -ErrorAction SilentlyContinue | ForEach-Object {
    $s = $_.Name -replace '\.tar\.gz$', ''; $t = [datetime]::MinValue
    if ([datetime]::TryParseExact($s, $Stamp, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$t)) { [pscustomobject]@{ stamp = $s; time = $t; path = $_.FullName; mb = [math]::Round($_.Length / 1MB, 1) } }
  } | Sort-Object time
}
function Remove-OldVersions([string]$Name, $Cfg, [datetime]$Now) {
  # All of the last hourlyDays, then the newest of each day for dailyDays. The newest version always stays.
  $all = @(Get-Versions $Name); if ($all.Count -lt 2) { return }
  $keep = @{}; $keep[$all[-1].stamp] = 1
  foreach ($v in $all) { if (($Now - $v.time).TotalDays -le $Cfg.hourlyDays) { $keep[$v.stamp] = 1 } }
  $all | Where-Object { ($Now.Date - $_.time.Date).TotalDays -le $Cfg.dailyDays } | Group-Object { $_.time.Date } | ForEach-Object { $keep[$_.Group[-1].stamp] = 1 }
  foreach ($v in $all) { if (-not $keep[$v.stamp]) { Remove-Item $v.path, "$($v.path).sha256" -Force -ErrorAction SilentlyContinue } }
}
function Show-Toast([string]$Title, [string]$Text) {
  if ($Quiet) { return }
  try {
    $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType = WindowsRuntime]
    $x = New-Object Windows.Data.Xml.Dom.XmlDocument
    $x.LoadXml("<toast scenario='reminder'><visual><binding template='ToastGeneric'><text>$([Security.SecurityElement]::Escape($Title))</text><text>$([Security.SecurityElement]::Escape($Text))</text></binding></visual><actions><action content='Close' arguments='x'/></actions></toast>")
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show((New-Object Windows.UI.Notifications.ToastNotification $x))
  } catch { }   # no desktop to show it on: the file and the exit code still say it
}
function Write-Log([string]$Line) { [IO.File]::AppendAllText((Join-Path $Root 'backup.log'), "$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))  $Line`r`n", $Utf8); $Line }

function Invoke-Backup {
  $cfg = Get-Config; $now = Get-Date; $stampNow = $now.ToString($Stamp)
  $st = @{ failures = 0; warned = ''; hosts = @{} }
  if (Test-Path $StateFile) { try { $o = Get-Content $StateFile -Raw | ConvertFrom-Json; $st.failures = [int]$o.failures; $st.warned = "$($o.warned)"; $o.hosts.PSObject.Properties | ForEach-Object { $st.hosts[$_.Name] = $_.Value } } catch { } }
  Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $Work | Out-Null
  $script = Join-Path $Work 'collect.sh'
  [IO.File]::WriteAllText($script, [IO.File]::ReadAllText((Join-Path $Root 'collect.sh')).Replace("`r", ''), $Utf8)
  $fails = @(); $warns = @(); $ok = @()
  foreach ($name in $cfg.hosts.Keys) {
    try {
      $ssh = "-o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 $($cfg.hosts[$name])"
      $tgz = Join-Path $Work "$name.tar.gz"
      for ($try = 1; ; $try++) {   # a controller that is rebooting or busy gets a second chance
        $r = Invoke-Tool ssh "$ssh `"nice -n 19 timeout 600 bash -s`"" $script $tgz
        if (-not $r.code) { break }
        if ($try -ge 2) { throw "ssh or the collection failed (exit $($r.code)): $($r.err)" }
        Start-Sleep 30
      }
      $dir = Join-Path $Work $name; Expand-Archive2 $tgz $dir
      $t = Test-Tree $dir
      $old = $st.hosts[$name]
      foreach ($x in $t.notes) { $warns += "$name : $x" }
      if ($t.badRows) { $warns += "$name : $($t.badRows) line(s) of results.ndjson are not valid JSON" }
      if ($old) { foreach ($k in 'rows', 'rounds') { if ($t.$k -lt $old.$k) { $warns += "$name : $k went down from $($old.$k) to $($t.$k); older versions still have them" } } }
      # Checked: now it becomes a version, and the plain copy in latest\ for reading and for misses.py.
      $vdir = Join-Path $Root "versions\$name"; New-Item -ItemType Directory -Force $vdir, (Join-Path $Root 'latest') | Out-Null
      $dst = Join-Path $vdir "$stampNow.tar.gz"
      Copy-Item $tgz "$dst.tmp"; $sha = Get-Sha "$dst.tmp"; if ($sha -ne (Get-Sha $tgz)) { throw 'the archive changed while it was stored (disk problem?)' }
      Move-Item "$dst.tmp" $dst; [IO.File]::WriteAllText("$dst.sha256", "$sha  $stampNow.tar.gz`n", $Utf8)
      $latest = Join-Path $Root "latest\$name"; if (Test-Path $latest) { Remove-Item $latest -Recurse -Force }; Move-Item $dir $latest
      $st.hosts[$name] = @{ rows = $t.rows; rounds = $t.rounds; time = $now.ToString('o') }
      Remove-OldVersions $name $cfg $now
      $ok += "$name : $($t.rows) result rows, $($t.rounds) round folders, $($t.scenarios) scenario files, $($t.bundles) git bundles; $($t.files) files checked, $([math]::Round((Get-Item $dst).Length / 1MB, 1)) MB, versions\$name\$stampNow.tar.gz"
    } catch { $fails += "$name : $($_.Exception.Message.Trim())" }
  }
  Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
  $when = $now.ToString('yyyy-MM-dd HH:mm:ss zzz')
  $flag = Join-Path $Root 'BACKUP-IS-FAILING.txt'
  if ($fails) {
    $st.failures++
    $text = "FAILED at $when (failure $($st.failures) in a row)`r`n" + (($fails + $ok + $warns) -join "`r`n") + "`r`n"
    [IO.File]::WriteAllText((Join-Path $Root 'LAST-FAILURE.txt'), $text, $Utf8); [IO.File]::WriteAllText($flag, $text, $Utf8)
    if ($st.failures -eq 1 -or $st.failures % 6 -eq 0) { Show-Toast 'Bluefire backup failed' ($fails -join '; ') }
  } else {
    $st.failures = 0
    [IO.File]::WriteAllText((Join-Path $Root 'LAST-SUCCESS.txt'), ("OK at $when`r`n" + (($ok + @($warns | ForEach-Object { "WARNING $_" })) -join "`r`n") + "`r`n"), $Utf8)
    Remove-Item $flag -ErrorAction SilentlyContinue
    $w = $warns -join '; '; if ($w -and $w -ne $st.warned) { Show-Toast 'Bluefire backup: done, with a warning' $w }; $st.warned = $w
    # A stamp on each controller, so something there can notice when this PC stops coming.
    New-Item -ItemType Directory -Force $Work | Out-Null
    foreach ($name in $cfg.hosts.Keys) { $null = Invoke-Tool ssh "-o BatchMode=yes -o ConnectTimeout=20 $($cfg.hosts[$name]) `"date -u +%Y-%m-%dT%H:%M:%SZ > ~/.bf-backup-last-success`"" -Minutes 1 }
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
  }
  [IO.File]::WriteAllText($StateFile, ($st | ConvertTo-Json -Depth 4), $Utf8)
  foreach ($x in $ok) { Write-Log "ok      $x" }; foreach ($x in $warns) { Write-Log "WARNING $x" }; foreach ($x in $fails) { Write-Log "FAILED  $x" }
  [int]($fails.Count -gt 0) | Set-Variable ExitCode -Scope Script
}

$script:ExitCode = 0
if ($Install) {
  $null = Get-Config
  # conhost --headless: a console program with no window at all (powershell -WindowStyle Hidden still flashes one).
  $a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -WorkingDirectory $Root
  $t = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddHours((Get-Date).Hour).AddMinutes(7) -RepetitionInterval (New-TimeSpan -Hours 1)
  $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 50)
  $p = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
  $null = Register-ScheduledTask -TaskName $Task -Action $a -Trigger $t -Settings $s -Principal $p -Force -Description 'Hourly pull of the Bluefire practice results, round logs, scenarios and unpushed git work. See README.txt beside the script.'
  "installed: '$Task', every hour at :07 while you are signed in (a missed run starts as soon as it can). Run it now: Start-ScheduledTask '$Task'"
} elseif ($Uninstall) { Unregister-ScheduledTask -TaskName $Task -Confirm:$false; "removed '$Task'; the backups stay" }
elseif ($Status) {
  $cfg = Get-Config
  foreach ($f in 'LAST-SUCCESS.txt', 'BACKUP-IS-FAILING.txt') { if (Test-Path "$Root\$f") { "--- $f"; Get-Content "$Root\$f" } }
  foreach ($n in $cfg.hosts.Keys) { $v = @(Get-Versions $n); "$n : $($v.Count) versions$(if ($v) { ", $($v[0].stamp) to $($v[-1].stamp), $([math]::Round(($v | Measure-Object mb -Sum).Sum)) MB" })" }
  $age = if (Test-Path "$Root\LAST-SUCCESS.txt") { ((Get-Date) - (Get-Item "$Root\LAST-SUCCESS.txt").LastWriteTime).TotalHours } else { 1e9 }
  if ($age -gt 3) { 'STALE: no successful backup in the last 3 hours'; $script:ExitCode = 1 }
  if (Test-Path "$Root\BACKUP-IS-FAILING.txt") { $script:ExitCode = 1 }
} elseif ($Restore) {
  $cfg = Get-Config; if ((Test-Path $Restore) -and (Get-ChildItem $Restore -Force)) { throw "$Restore is not empty: restore into a new folder" }
  New-Item -ItemType Directory -Force $Restore, $Work | Out-Null; $to = (Resolve-Path $Restore).Path
  foreach ($n in $(if ($HostName) { $HostName } else { $cfg.hosts.Keys })) {
    $v = @(Get-Versions $n | Where-Object { -not $Version -or $_.stamp -like "$Version*" }); if (-not $v) { throw "no version '$Version' of $n (see -Status, versions\$n)" }
    $v = $v[-1]
    $want = ([IO.File]::ReadAllText("$($v.path).sha256") -split '\s')[0]; if ((Get-Sha $v.path) -ne $want) { throw "$($v.path) no longer matches its .sha256: pick another -Version" }
    Expand-Archive2 $v.path "$to\$n"; $t = Test-Tree "$to\$n"
    foreach ($b in @(Get-ChildItem "$to\$n\git" -Filter *.bundle)) {
      $r = Invoke-Tool git "clone -q --no-checkout `"$($b.FullName)`" `"$to\$n\repos\$($b.BaseName)`""; if ($r.code) { throw "git clone of $($b.Name) failed: $($r.err)" }
    }
    "$n $($v.stamp): $($t.files) files restored and checked, $($t.rows) result rows, $($t.rounds) round folders, $($t.scenarios) scenario files, $($t.bundles) git repos (repos\, every branch as origin/<branch>) -> $to\$n"
  }
  Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
} else {
  $mx = New-Object Threading.Mutex $false, 'Local\BluefirePipelineBackup'
  if (-not $(try { $mx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $true })) { 'a backup is already running'; exit 0 }
  try { Invoke-Backup } catch {   # the tool itself broke: say it the same way
    $m = "FAILED at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`r`n$($_.Exception.Message)`r`n"
    [IO.File]::WriteAllText("$Root\LAST-FAILURE.txt", $m, $Utf8); [IO.File]::WriteAllText("$Root\BACKUP-IS-FAILING.txt", $m, $Utf8)
    Write-Log "FAILED  $($_.Exception.Message)"; Show-Toast 'Bluefire backup failed' $_.Exception.Message; $script:ExitCode = 1
  } finally { $mx.ReleaseMutex() }
}
exit $script:ExitCode
