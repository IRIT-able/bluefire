# Plays made-up Windows, Linux and FreeBSD rounds through the real round functions of pve.ps1 and pvel.ps1 against a fake
# guest in a temp folder, and checks what lands in results.ndjson. No Proxmox, no network, no VM, no real scenario.
#   pwsh -NoProfile -File lab/proxmox/tests/round-records.ps1        (Linux; needs git and python3)
$ErrorActionPreference = 'Stop'
foreach ($e in 'PVE_HOST', 'PVE_TOKEN_ID', 'PVE_TOKEN_SECRET', 'BF_RESULTS', 'BF_CPREPO', 'BF_CPZIP', 'BFL_CPREPO', 'BFL_CPBRANCH') { [Environment]::SetEnvironmentVariable($e, $null) }   # nothing here can reach the cluster
$src = Split-Path (Split-Path (Split-Path $PSScriptRoot))
$sb = Join-Path ([IO.Path]::GetTempPath()) "bf-rr-$PID"; $script:sb = $sb
$script:fail = 0; $script:n = 0
function Check([string]$What, $Got, $Want) { $script:n++; if ("$Got" -ceq "$Want") { "ok   $What" } else { $script:fail++; "FAIL $What`n       got:  $Got`n       want: $Want" } }

try {
  # ---------- a copy of lab/ with made-up settings, and a small fake toolkit in git ----------
  New-Item -ItemType Directory -Force "$sb/repo/scenarios", "$sb/home/student/Desktop", "$sb/run", "$sb/root", "$sb/bin", "$sb/Users/student/Desktop", "$sb/tk/windows", "$sb/tk/freebsd" | Out-Null
  Copy-Item "$src/lab" "$sb/repo/lab" -Recurse
  Remove-Item "$sb/repo/lab/proxmox/vms", "$sb/repo/lab/proxmox/rounds", "$sb/repo/lab/proxmox/results.ndjson", "$sb/repo/lab/proxmox/held-out.txt" -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory "$sb/repo/lab/proxmox/vms", "$sb/repo/lab/proxmox/rounds" | Out-Null
  '{ "node": "none", "pool": "colby-pool", "isoStorage": "none", "memoryMB": 1, "cores": 1, "cpBranch": "", "cpBranchBsd": "work" }' | Set-Content "$sb/repo/lab/proxmox/pve.json"
  '{ "studentPassword": "not-a-real-one" }' | Set-Content "$sb/repo/lab/practice-vms.json"
  $g = "git -C '$sb/tk' -c user.name=t -c user.email=t@t"
  Set-Content "$sb/tk/windows/CP-Run.ps1" "'v1'"; Set-Content "$sb/tk/windows/Forensics-Report.ps1" "'fr'"
  foreach ($d in "$sb/tk", "$sb/tk/freebsd") { Set-Content "$d/run-all.sh" "#!/bin/bash`necho run `$*; echo '10:00:00 x' > `"$sb/root/cp-log-1.txt`""; Set-Content "$d/config.conf.example" 'X=1'; }
  # The deep audits: made-up scripts in the real ones' shape. $sb/break holds how many more runs stop half-way.
  $fakeAudit = @'
#!/bin/bash
LOG=__SB__/root/__LOG__-$(date +%s%N).txt
line() { printf '%s\n' "$*" | tee -a "$LOG"; }
sec() { line "== $1 =="; }
n=$(cat __SB__/break 2>/dev/null || echo 0)
sec "R1 First part"; line '      /opt/made/up.sh'
[ "$n" -gt 0 ] && { echo $((n - 1)) >__SB__/break; exit 1; }
sec "R2 Second part"; line '[R2] [REPORT - human decision] [P1] service from no package: madeup-svc'; line '[R2] [REPORT - human decision] SECTION FAILED: made up reason'
sec "PRIORITISED FINDINGS (P1 first)  - took 0 min"; line '    1  P1  service from no package: madeup-svc'
line "RECON COMPLETE: all sections ran, 0 min (3 s)"
'@.Replace("`r", '').Replace('__SB__', $sb)
  Set-Content "$sb/tk/recon.sh" $fakeAudit.Replace('__LOG__', 'cp-recon'); Set-Content "$sb/tk/freebsd/full-audit.sh" $fakeAudit.Replace('__LOG__', 'cp-full-audit').Replace('"R1 ', '"A1 ').Replace('"R2 ', '"A2 ').Replace('RECON COMPLETE', 'AUDIT COMPLETE')
  $rule = '=' * 100; $script:WinHead = "Full audit now  Windows  DC=False`n"
  $script:WinParts = @("`n$rule`nACCOUNTS`n$rule`n  one`n", "`n$rule`nREGISTRY HARDENING`n$rule`n  !! P2 made-up policy off : HKLM\X\MadeUpValue = '0'`n", "`n$rule`nFLAGS (1) - paste this list back. Took 7 s. Full file: x`n$rule`n!! P2 made-up policy off : HKLM\X\MadeUpValue = '0'`n")
  Set-Content "$sb/tk/windows/Full-Audit.ps1" "Sec 'ACCOUNTS'`nif (`$IsDC) {`n    Sec 'AD GROUPS (nested)'`n}`nSec 'REGISTRY HARDENING'`nSec `"FLAGS (`$(`$flags.Count)) - paste`""
  Set-Content "$sb/tk/forensics-answer.py" @'
import glob, sys
print("fa tried")
for n in (1, 2, 5) if "--apply" in sys.argv else ():
    for f in glob.glob("__SB__/home/student/Desktop/Forensics Question %d.txt" % n):
        s = open(f).read(); open(f, "w").write(s.replace("ANSWER: <type your answer here>", "ANSWER: by-script"))
'@.Replace('__SB__', $sb)
  function Get-ThrownL([scriptblock]$Do) { try { $null = & $Do 3>&1; 'did not throw' } catch { "$_" } }
  Set-Content "$sb/tk/forensics-helpers.sh" "#!/bin/bash`necho `$1"
  Set-Content "$sb/tk/name with space.txt" 'x'
  bash -c "chmod +x '$sb'/tk/*.sh '$sb'/tk/freebsd/*.sh; git init -q -b main '$sb/tk' && $g add -A && $g commit -qm one && git -C '$sb/tk' branch work"
  $c1 = (git -C "$sb/tk" rev-parse main).Trim()
  bash -c "git -C '$sb/tk' archive --prefix=cp-linux-hardening-main/ -o '$sb/main.zip' main; git -C '$sb/tk' archive --prefix=cp-linux-hardening-main/ main | gzip > '$sb/main.tar.gz'"
  $h1 = (bash "$src/lab/proxmox/tools/toolkit-hash.sh" main "$sb/tk").Split(' ')[1]

  # ---------- the fake guest ----------
  $script:Eng = $null
  # What can go wrong with the engine: .down = it does not answer; .blips = that many more calls fail; .atScore = runs at the first "Score now", .atEnd at the end of the round
  function Set-FakeService([string]$State, [bool]$File = $true) {
    New-Item -ItemType Directory -Force "$sb/opt/bluefire" | Out-Null; Set-Content "$sb/svc" $State
    foreach ($f in 'bluefire-engine', 'bluefire-engine.exe') { if ($File) { Set-Content "$sb/opt/bluefire/$f" 'x' } else { Remove-Item "$sb/opt/bluefire/$f" -ErrorAction Ignore } }
  }
  function Test-FakeCall([string]$What) {
    if ($What -match '8640/score' -and $Eng.atScore) { $x = $Eng.atScore; $Eng.atScore = $null; & $x }
    if ($What -match '8640/review' -and $Eng.atEnd) { $x = $Eng.atEnd; $Eng.atEnd = $null; & $x }
    if ($What -match '8640') { if ($Eng.blips -gt 0) { $Eng.blips--; throw 'connection refused' }; if ($Eng.down) { throw 'connection refused' } }
    elseif ($script:AgentGone) { throw 'QEMU guest agent is not running' }
  }
  function Get-Service { $s = "$(Get-Content "$sb/svc")"; if ($s -ne 'missing') { [pscustomobject]@{ Status = $s } } }
  function Get-MpThreatDetection { }
  function Get-WinEvent {   # the shape of Defender's own events: one on another file (newer), one on the engine
    if ($script:FakeDefender -eq 'none') { Write-Error 'none' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }
    foreach ($p in 'file:_C:\Other\bluefire.txt', $(if ($script:FakeDefender -eq 'engine') { 'file:_C:\Bluefire\bluefire-engine.exe' })) {
      if ($p) { [pscustomobject]@{ TimeCreated = [datetime]'2026-01-01'; Xml = "<Event><EventData><Data Name='Threat Name'>Made:Up/Threat</Data><Data Name='Path'>$p</Data><Data Name='Action Name'>Quarantine</Data></EventData></Event>" } | Add-Member ScriptMethod ToXml { $this.Xml } -PassThru }
    }
  }
  function New-FakeEngine { Set-FakeService active; $script:FakeDefender = 'none'; $script:AgentGone = $false; $script:Slept = 0; $script:Eng = @{ started = $false; ended = $false; debugAsked = 0; points = 70; scored = 5; found = 3; max = 100 } }
  function Get-FakeJson([string]$Url) {
    if ($Url -match '/api/round') { return @{ ready = $true; gated = $true; started = $Eng.started } | ConvertTo-Json -Compress }
    # the made-up rounds have six questions; all six answers count as accepted (the check before the fixes, 9676a85)
    @{ points = $Eng.points; penalties = 0; max = $Eng.max; found = $Eng.found; scored = $Eng.scored; elapsed = 60; time_limit = 150; time_up = $Eng.ended; ended = $Eng.ended
       gained = @(1..6 | ForEach-Object { @{ title = "Forensics Question $_ correct"; points = 1 } }) } | ConvertTo-Json -Depth 4 -Compress
  }
  $script:Html = '<table>' + (('one|forensics.question|Made up A|fail|0|10', 'two|user.unauthorized|Made up B|pass|20|20', 'three|win.smartscreen|Made up C|fail (locked)|0|10',
    'p1|win.registry|Part 1|pass|0|0', 'p2|win.uac|Part 2|fail|0|0', 'reg|win.registry|Made up E (MadeUpValue)|fail|0|0', 'svc|service.prohibited|Made up F `madeup-svc`|fail|0|0', 'group:g|group|Group g|fail|10|20', 'keep|service.required|Penalty|fail|-5|-5', 'ok|service.prohibited|Made up D|pass|40|40' |
    ForEach-Object { $x = $_ -split '\|'; "<tr><td>$($x[0])<br><small>$($x[1])</small><br>$($x[2])</td><td class=`"x`">$($x[3])</td><td>$($x[4])</td><td>$($x[5])</td><td>e</td><td>f</td></tr>" }) -join '') + '</table>'
  Set-Content "$sb/bin/sudo" "#!/bin/bash`necho `"`$PATH`" >'$sb/sudo-path'`n[ `"`$1`" = -A ] && shift`nexec `"`$@`""
  Set-Content "$sb/bin/systemctl" "#!/bin/bash`n[ `"`$1`" = is-active ] && cat '$sb/svc'`nexit 1"; Set-Content "$sb/bin/service" "#!/bin/bash`ngrep -q '^active' '$sb/svc'"; Set-Content "$sb/bin/chown" "#!/bin/bash`nexit 0"
  Set-Content "$sb/bin/install" "#!/bin/bash`nfor a; do case `$a in /*) mkdir -p `"`$a`";; esac; done"
  Set-Content "$sb/bin/systemd-run" "#!/bin/bash`nexec /bin/bash `"`${@: -1}`""
  Set-Content "$sb/bin/daemon" "#!/bin/bash`nPATH='$sb/bin':/usr/bin:/bin exec /bin/bash `"`${@: -1}`""; Set-Content "$sb/bin/pgrep" "#!/bin/bash`nexit 1"
  Set-Content "$sb/bin/wget" "#!/bin/bash`ncat '$sb/main.tar.gz'"
  bash -c "chmod +x '$sb'/bin/*"

  . "$sb/repo/lab/proxmox/pvel.ps1"   # loads pve.ps1 too: the Linux host's own way in
  function Start-Sleep([double]$Seconds, [int]$Milliseconds) { $script:Slept += $Seconds }
  function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) { if ($Path -match '/content') { return @() }; if ($Path -match '/config$' -and $Method -eq 'GET') { return [pscustomobject]@{ ostype = $script:OsType } }; $null }
  function Wait-PveTask { }; function Stop-PveVm { }; function Wait-PveAgent { $true }; function Test-PveVmOurs { $true }
  function Convert-FakePath([string]$S) { $S.Replace('/home/student', "$sb/home/student").Replace('/var/run/bf-loop', "$sb/run").Replace('/run/bf-loop', "$sb/run").Replace('/var/log/', "$sb/varlog/").Replace('/root/', "$sb/root/").Replace('/opt/bluefire/', "$sb/opt/bluefire/").Replace('/usr/local/bin/bash', '/bin/bash').Replace('/usr/local/bin/python3', 'python3') }
  function Write-PveGuestFile([int]$Id, [string]$Path, [string]$Text) { [IO.File]::WriteAllText((Convert-FakePath $Path), (Convert-FakePath $Text)) }
  function Invoke-PveGuestSh([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {
    Test-FakeCall $Script
    if ($Script -match '127\.0\.0\.1:8640(/\S*?)[''" ]' -or $Script -match '127\.0\.0\.1:8640(/\S+)$') {
      $u = $Matches[1]
      if ($u -match '/start') { $Eng.started = $true; return '' }
      if ($u -match '/debug') { $Eng.debugAsked++; return $script:Html }
      if ($u -match '/review/key') { return '<html>key</html>' }
      if ($u -match '/review') { $Eng.ended = $true; return '200' }
      if ($u -match '/score') { return '' }
      return Get-FakeJson $u
    }
    $env:FAKE = Convert-FakePath $Script
    $o = bash -c "export PATH='$sb/bin':`$PATH; cd '$sb/home/student'; eval `"`$FAKE`"" 2>$null; if ($LASTEXITCODE) { throw "guest command exited $LASTEXITCODE" }
    ($o -join "`n").TrimEnd()
  }
  function Send-PveBsdToolkitCd([int]$Id, [string]$Br, [string]$Commit) { bash -c "git -C '$CpRepo' archive --prefix=$CpDirL/ '$Br' | gzip -9 > '$sb/home/student/.cptk.tgz'" }   # the real one needs a CD drive
  function Invoke-PveGuest([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {
    Test-FakeCall $Script
    if ($Script -match 'Get-Service BluefireEngine|Get-WinEvent') { return (& ([scriptblock]::Create($Script.Replace('C:\Bluefire\', "$sb/opt/bluefire/"))) | Out-String).Trim() }   # the real probes
    if ($Script -match 'ScoreReport\.html') { if (-not $script:LastReport) { throw 'no such file' }; return @{ at = '2001-02-03T04:05:06.0000000Z'; html = $script:LastReport } | ConvertTo-Json -Compress }   # what the engine left on the disk
    if ($Script -match '/api/round') { return Get-FakeJson '/api/round' }
    if ($Script -match '8640/start') { $Eng.started = $true; return '' }
    if ($Script -match '8640/score') { return Get-FakeJson '/api/report' }
    if ($Script -match '/review/key') { return '<html>key</html>' }
    if ($Script -match '8640/review') { $Eng.ended = $true; return @{ code = 200; rep = (Get-FakeJson '/api/report') } | ConvertTo-Json -Compress }
    if ($Script -match '8640/debug') { $Eng.debugAsked++; return @{ log = '[t] x 1s'; errors = ''; debug = $script:Html } | ConvertTo-Json -Compress }
    if ($Script -match 'log = if') { return @{ log = '[t] x 1s'; errors = ''; debug = '' } | ConvertTo-Json -Compress }
    if ($Script -match '/api/report') { return Get-FakeJson '/api/report' }
    if ($Script -match 'running in a new window') { return '0' }
    if ($Script -match 'Get-FileHash') { return (& ([scriptblock]::Create($Script.Replace('C:\Users', "$sb/Users"))) | Out-String).TrimEnd() }   # the real manifest script
    if ($Script -match 'Full-Audit-\*') { if ($script:AgentAway) { throw 'agent is away' }; return Get-Content "$sb/Users/student/Desktop/Full-Audit-1.txt" -Raw -ErrorAction Ignore }
    if ($Script -match 'Full-Audit\.ps1 -Raw') { return Get-Content "$sb/Users/student/Desktop/cp-linux-hardening-main/windows/Full-Audit.ps1" -Raw }
    'text'
  }
  function Start-PveStudentJob([int]$Id, [string]$Tag, [string]$Script) {
    $script:Jobs += "$Tag`n"
    if ($Tag -eq 'forensics') { bash -c "cd '$sb/Users/student/Desktop' && rm -rf cp-linux-hardening-main cp.zip && cp '$sb/main.zip' cp.zip && python3 -m zipfile -e cp.zip ."; if ($LASTEXITCODE) { throw 'fake unzip failed' } }
    if ($Tag -eq 'audit') {
      $n = [int](Get-Content "$sb/break" -ErrorAction Ignore); if ($n) { Set-Content "$sb/break" ($n - 1) }
      Set-Content "$sb/Users/student/Desktop/Full-Audit-1.txt" ($WinHead + $(if ($n) { $WinParts[0] } else { $WinParts -join '' }))
    }
    if ($Tag -eq 'run') { Set-Content "$sb/Users/student/Desktop/cp-linux-hardening-main/windows/cp-config.psd1" '@{}' }
  }
  function Wait-PveStudentJob { 'job output' }
  $script:Jobs = ''
  function New-FakeVm([string]$Name, [string]$Scenario, [string]$Os) { Save-PveVm @{ name = $Name; vmid = 1; scenario = $Scenario; seed = 7; os = $Os; status = 'ready'; coachDebugPassphrase = 'made-up' }; New-FakeEngine }
  function Last { Get-Content $Results | Select-Object -Last 1 | ConvertFrom-Json }
  Set-Content "$sb/cfg" 'X=1'
  function Reset-LinuxGuest { Remove-Item "$sb/home/student/cp-linux", "$sb/run", "$sb/root" -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$sb/run", "$sb/root" | Out-Null; Set-Content "$sb/home/student/Desktop/README.html" '<p>made up</p>' }

  # ---------- Windows ----------
  $CpRepo = "$sb/tk"; $script:OsType = 'win11'
  New-FakeVm bf-a madeup-a win11
  $null = Start-PveRound bf-a; $out = Invoke-PveRun bf-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: old fields kept' "$($r.score)/$($r.max) $($r.misses.Count) $($r.name)" '70/100 4 bf-a'
  Check 'win: commit read from the zip' $r.toolkitCommit $c1
  Check 'win: scriptsCommit is that commit, short' $r.scriptsCommit $c1.Substring(0, 7)
  Check 'win: hash equals toolkit-hash.sh' $r.toolkitHash $h1
  Check 'win: no overlay, first pass' "$($r.overlay) $($r.overlayFiles.Count) $($r.roundKind) $($r.firstPass) $($r.replay)" 'False 0 first True False'
  Check 'win: check types' "$($r.checkTypes.'forensics.question'.lost) $($r.checkTypes.group.lost) $($r.checkTypes.'win.uac'.partsMissed) $($r.checkTypes.'service.required'.penalty) $($r.missCount)" '10 10 1 -5 2'
  Check 'win: deep audit complete, sections and counts' "$($r.auditComplete) $($r.audit.run)/$($r.audit.expected) $($r.audit.sec) $($r.audit.p1)/$($r.audit.p2)/$($r.audit.p3) $($r.audit.attempts) $($r.audit.failed.Count)" 'True 2/2 7 0/1/0 1 0'
  Check 'win: coverage counts in the row, by category' "$(($r.auditCoverage.missed.PSObject.Properties.Name | Sort-Object) -join ',')" 'forensics,policies,services'
  Check 'win: coverage detail stays in the round folder' (Test-Path "$($r.dir)/audit-coverage.json") True
  Check 'win: old forms of the row''s fields are not text' ([bool]((Get-Content $Results -Tail 1) -match '@\{|System\.')) False
  Check 'win: coverage said on screen' ([bool]("$out" -match 'AUDIT COVERAGE of the misses: flagged \d+ / shown \d+ / not shown \d+')) True
  Check 'win: said on screen' ([bool]("$out" -match 'first pass, toolkit \w{7}, no overlay')) True
  $null = Complete-PveRun bf-a -SettleMinutes 0 3>&1
  Check 'win: collecting again stays a first pass' (Last).roundKind first
  New-FakeEngine
  $null = Start-PveRound bf-a; Set-Content "$sb/Users/student/Desktop/cp-linux-hardening-main/windows/CP-Run.ps1" "'v2'"; Set-Content "$sb/Users/student/Desktop/cp-linux-hardening-main/windows/New.ps1" "'n'"
  Set-Content "$sb/Users/student/Desktop/cp-linux-hardening-main/windows/cp-log-1.txt" 'a log is not an overlay'
  $null = Invoke-PveRun bf-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: overlay seen, files named' "$($r.overlay) $($r.overlayFiles -join ',')" 'True windows/CP-Run.ps1,windows/New.ps1'
  Check 'win: overlay changes the hash, not the commit' "$($r.toolkitHash -ne $h1) $($r.toolkitCommit)" "True $c1"
  Check 'win: second round is a replay' "$($r.roundKind) $($r.firstPass) $($r.replay)" 'replay False True'

  # the audit stops half-way: once is repaired by the second try, twice marks the row, and the round goes on
  Set-Content "$sb/break" 1; New-FakeVm bf-c madeup-c win11
  $s = Start-PveRound bf-c 3>&1; $null = Invoke-PveRun bf-c "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: incomplete audit is run again' "$($r.auditComplete) $($r.audit.attempts) $(Test-Path "$($r.dir)/audit-try1.txt") $([bool]("$s" -match 'running it once more'))" 'True 2 True True'
  Set-Content "$sb/break" 2; New-FakeVm bf-d madeup-d win11
  $s = Start-PveRound bf-d 3>&1; $out = Invoke-PveRun bf-d "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: still incomplete: row marked and scored' "$($r.auditComplete) $($r.audit.run)/$($r.audit.expected) $($r.audit.missing.Count) $($r.score)" 'False 1/2 2 70'
  Check 'win: and said twice' "$([bool]("$s" -match 'DEEP AUDIT INCOMPLETE')) $([bool]("$out" -match 'DEEP AUDIT INCOMPLETE'))" 'True True'
  $keepRep = ${function:Get-FakeJson}; $script:Short = $true
  function Get-FakeJson([string]$Url) { $j = & $keepRep $Url | ConvertFrom-Json; if ($Url -match 'report') { $j | Add-Member deadline ((Get-Date).AddMinutes(30).ToString('o')) -Force }; $j | ConvertTo-Json -Compress }
  $keepDl = ${function:Get-PveRoundDeadline}; function Get-PveRoundDeadline { (Get-Date).AddMinutes(30) }
  Set-Content "$sb/break" 1; New-FakeVm bf-e madeup-e win11
  $null = Start-PveRound bf-e 3>&1; $null = Invoke-PveRun bf-e "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: no second try when it would eat the time for paste 2' "$($r.auditComplete) $($r.audit.attempts)" 'False 1'
  Set-Item function:Get-PveRoundDeadline $keepDl; Set-Item function:Get-FakeJson $keepRep; Remove-Item "$sb/break"
  $script:AgentAway = $true; New-FakeVm bf-g madeup-g win11
  $null = Start-PveRound bf-g 3>&1; $null = Invoke-PveRun bf-g "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last; $script:AgentAway = $false
  Check 'win: audit text cannot be fetched: the round still counts its score, not its audit' "$($r.auditComplete) $($r.score)" 'False 70'

  # ---------- the engine is lost, or only looks like it ----------
  function Set-FakeClock([int]$Seconds) { [Threading.Thread]::Sleep(1000 * $Seconds) }   # round folders are named to the second
  function Get-Thrown([scriptblock]$Do) { try { $null = & $Do 3>&1; 'did not throw' } catch { "$_" } }
  function Test-Void([string]$What, [string]$Name, [string]$Thrown, [string]$Want) {   # $Want: 'voidAt|service|file|detected'
    $r = Last; $p = (Get-PveVm $Name)
    Check "$What" "$($r.void) [$($r.score)] [$($r.max)] $($r.voidAt)|$($r.engine.service)|$($r.engine.file)|$($r.defender.detected)" "True [] [] $Want"
    Check "${What}: thrown, phase clear, no step word in it, playable again" "$([bool]($Thrown -match 'VOID round, not a score')) $($p.status) $([bool]($p.phase -match '^VOID round, no score')) $([bool]($p.phase -match 'engine|settling|paste|hung|reverting|ending'))" 'True played True False'
    Check "${What}: under 3 minutes of waiting" ($script:Slept -lt 180) True
  }
  New-FakeVm bf-v1 madeup-v1 win11; $null = Start-PveRound bf-v1 3>&1
  $script:Slept = 0; $script:Jobs = ''; $Eng.down = $true; Set-FakeService Stopped $false; $script:FakeDefender = 'engine'
  $t = Get-Thrown { Invoke-PveRun bf-v1 "$sb/cfg" }
  Test-Void 'win: quarantined before paste 2' bf-v1 $t 'before paste 2|Stopped|False|True'
  Check 'win: paste 2 was not run; the threat is named' "[$($script:Jobs.Trim())] $((Last).defender.threat) $((Last).defender.action)" '[] Made:Up/Threat Quarantine'
  Check 'win: no report left on the disk: the void row just has no lastSeen' "[$((Last).lastSeen)]" '[]'
  $n0 = @(Get-Content $Results).Count; $script:Slept = 0; $t = Get-Thrown { Complete-PveRun bf-v1 }
  Check 'win: collecting a lost round again adds no second row' "$(@(Get-Content $Results).Count - $n0) $([bool]($t -match 'VOID'))" '0 True'
  Set-FakeClock 2; New-FakeVm bf-v1 madeup-v1 win11; $null = Start-PveRound bf-v1 3>&1; $null = Invoke-PveRun bf-v1 "$sb/cfg" -SettleMinutes 0 3>&1
  Check 'win: a void round is not a first pass: the next one is' "$((Last).roundKind) $((Last).score)" 'first 70'

  # ---------- a start that was cut off: the record still names the round before it ----------
  New-FakeVm bf-w madeup-w win11; $null = Start-PveRound bf-w 3>&1; $null = Invoke-PveRun bf-w "$sb/cfg" -SettleMinutes 0 3>&1; New-FakeEngine
  $old = (Get-PveVm bf-w).round; $n0 = @(Get-Content $Results).Count; $script:Jobs = ''
  $t = Get-Thrown { Invoke-PveRun bf-w "$sb/cfg" -SettleMinutes 0 }
  Check 'win: a round that has its row is not played again' "$([bool]($t -match 'has its results row already')) [$($script:Jobs.Trim())] $(@(Get-Content $Results).Count - $n0)" 'True [] 0'
  $keepAudit = ${function:Invoke-PveDeepAudit}; function Invoke-PveDeepAudit { throw 'cut off' }
  Set-FakeClock 2; $null = Get-Thrown { Start-PveRound bf-w }; Set-Item function:Invoke-PveDeepAudit $keepAudit; $script:Jobs = ''
  Check 'win: cut off: the record still names the old round' "$((Get-PveVm bf-w).round -eq $old)" True
  $t = Get-Thrown { Invoke-PveRun bf-w "$sb/cfg" -SettleMinutes 0 }; $t2 = Get-Thrown { Complete-PveRun bf-w -SettleMinutes 0 }
  Check 'win: cut off: neither run nor score touches it' "$([bool]($t -match 'was cut off')) $([bool]($t2 -match 'was cut off')) [$($script:Jobs.Trim())] $(@(Get-Content $Results).Count - $n0)" 'True True [] 0'
  $keepWait = ${function:Wait-PveAgent}; function Wait-PveAgent { throw 'cut off' }
  Get-ChildItem $Rounds -Directory -Filter 'bf-w-*' | Where-Object FullName -ne $old | Remove-Item -Recurse -Force
  $null = Get-Thrown { Start-PveRound bf-w }; Set-Item function:Wait-PveAgent $keepWait
  $t = Get-Thrown { Complete-PveRun bf-w -SettleMinutes 0 }
  Check 'win: cut off while booting: nothing is scored' "$([bool]($t -match 'has no open round')) $(@(Get-Content $Results).Count - $n0)" 'True 0'
  New-FakeEngine; Set-FakeClock 2; $null = Start-PveRound bf-w 3>&1; $null = Invoke-PveRun bf-w "$sb/cfg" -SettleMinutes 0 3>&1
  Check 'win: started again, it plays and scores' "$((Last).name) $((Last).score) $(@(Get-Content $Results).Count - $n0)" 'bf-w 70 1'

  New-FakeVm bf-v2 madeup-v2 win11; $null = Start-PveRound bf-v2 3>&1; $script:Slept = 0; $script:FakeDefender = 'other'
  $Eng.atScore = { $Eng.down = $true; Set-FakeService Stopped $false }
  Test-Void 'win: lost while settling, Defender hit another file' bf-v2 (Get-Thrown { Invoke-PveRun bf-v2 "$sb/cfg" }) 'while the score settled|Stopped|False|False'
  New-FakeVm bf-v3 madeup-v3 win11; $null = Start-PveRound bf-v3 3>&1; $script:Slept = 0
  $script:LastReport = "<div class=`"stats`">`n<div class=`"stat`"><b>41</b><small>points out of 90</small></div>`n<div class=`"stat`"><b>12 out of 20</b><small>scored vulnerabilities found</small></div>`n<div class=`"stat pen`"><b>3</b><small>penalty points</small></div>`n</div>"
  $Eng.atEnd = { $Eng.down = $true; Set-FakeService missing }
  Test-Void 'win: lost when the round was ended' bf-v3 (Get-Thrown { Invoke-PveRun bf-v3 "$sb/cfg" -SettleMinutes 0 }) 'when the round was ended|missing|True|False'
  $l = (Last).lastSeen
  Check 'win: a lost round keeps what the engine showed last, apart from the score' "$($l.score)/$($l.max) $($l.found)/$($l.scored) $($l.penalties) $([bool]$l.at) [$((Last).score)] $(Test-Path "$((Last).dir)/last-report.html")" '41/90 12/20 3 True [] True'
  Set-PveHeldOut madeup-lostheld | Out-Null; New-FakeVm bf-lh madeup-lostheld win11; $null = Start-PveRound bf-lh 3>&1; $script:Slept = 0; $Eng.atEnd = { $Eng.down = $true; Set-FakeService missing }
  $null = Get-Thrown { Invoke-PveRun bf-lh "$sb/cfg" -SettleMinutes 0 }
  Check 'win: held-out and lost: totals only, the page is not kept' "$((Last).name) $((Last).lastSeen.score) $(Test-Path "$((Last).dir)/last-report.html")" 'bf-lh 41 False'
  $script:LastReport = $null
  New-FakeVm bf-v4 madeup-v4 win11; $null = Start-PveRound bf-v4 3>&1; $Eng.atScore = { $Eng.blips = 5 }
  $null = Invoke-PveRun bf-v4 "$sb/cfg" -SettleMinutes 0 3>&1
  Check 'win: five failed reads with the service running are only a blip' "$((Last).name) $((Last).score) [$((Last).void)]" 'bf-v4 70 []'
  New-FakeVm bf-v5 madeup-v5 win11; $null = Start-PveRound bf-v5 3>&1; $Eng.atScore = { $Eng.blips = 2; Set-FakeService Stopped }
  $null = Invoke-PveRun bf-v5 "$sb/cfg" -SettleMinutes 0 3>&1
  Check 'win: two reads with the service down (a restart) are only a blip' "$((Last).name) $((Last).score)" 'bf-v5 70'
  New-FakeVm bf-v6 madeup-v6 win11; $null = Start-PveRound bf-v6 3>&1; $Eng.atScore = { $Eng.blips = 5; $script:AgentGone = $true; Set-FakeService Stopped $false }
  $realDate = ${function:Add-PveEngineMiss}; function Add-PveEngineMiss([hashtable]$Watch, [scriptblock]$Probe) { $x = & $realDate $Watch $Probe; if ($Eng.blips -le 0) { $script:AgentGone = $false; Set-FakeService Running }; $x }
  $null = Invoke-PveRun bf-v6 "$sb/cfg" -SettleMinutes 0 3>&1; Set-Item function:Add-PveEngineMiss $realDate
  Check 'win: an agent that says nothing decides nothing' "$((Last).name) $((Last).score)" 'bf-v6 70'

  # held-out: totals only
  $null = Set-PveHeldOut madeup-held; New-FakeVm bf-h madeup-held ws2022
  $null = Start-PveRound bf-h; $out = Invoke-PveRun bf-h "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win held-out: totals only' "$($r.score)/$($r.max) $($r.roundKind) $($r.heldOut) $($r.misses.Count) $($r.checkTypes) $($r.missCount)" '70/100 held-out True 0  2'
  Check 'win held-out: debug view never fetched, no key, nothing shown' "$($Eng.debugAsked) $(Test-Path "$($r.dir)/debug.html") $(Test-Path "$sb/repo/coach-keys/bf-h.key.html") $([bool]("$out" -match 'MISSES'))" '0 False False False'
  Check 'win held-out: audit completeness yes, coverage no' "$($r.auditComplete) [$($r.auditCoverage)] $(Test-Path "$($r.dir)/audit-coverage.json")" 'True [] False'
  Check 'held-out refused once scored' $(try { $null = Set-PveHeldOut madeup-a; 'allowed' } catch { 'refused' }) refused

  # the guest cannot say what it has: the round is still recorded, and says so
  $keep = ${function:Get-PveToolkitManifest}; function Get-PveToolkitManifest { throw 'agent is away' }
  New-FakeVm bf-b madeup-b win11
  $null = Start-PveRound bf-b 3>&1; $null = Invoke-PveRun bf-b "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: no manifest, row still written' "$($r.score) [$($r.toolkitCommit)] [$($r.toolkitHash)] [$($r.overlay)] $($r.scriptsCommit)" "70 [] [] [] $($c1.Substring(0, 7))"
  Set-Item function:Get-PveToolkitManifest $keep

  # ---------- Linux: GitHub main, then a copied branch that gets a fix between paste 1 and paste 2 ----------
  $script:OsType = 'l26'; Reset-LinuxGuest; New-FakeVm bfl-a madeup-l debian12
  # five questions: the script answers 1, 2 and 5; the player answers 3 and 4, corrects 2 and agrees on 5; 6 stays blank
  $fqText = { param($q) "Example`nANSWER: Silver`n====================`n$q`nANSWER: <type your answer here>`n" }
  1..6 | ForEach-Object { [IO.File]::WriteAllText("$sb/home/student/Desktop/Forensics Question $_.txt", (& $fqText "made-up question $_")) }
  $null = Start-PveLinuxRound bfl-a; $rd = (Get-PveVm bfl-a).round
  Check 'linux: the answer script is tried in paste 1, look only' "$([bool]((Get-Content "$rd/report.txt" -Raw) -match 'look only[\s\S]*fa tried')) $([bool]((Get-Content "$sb/home/student/Desktop/Forensics Question 1.txt" -Raw) -match 'by-script'))" 'True False'
  Set-Content "$rd/answers.json" 'not json'
  Check 'linux: broken answers stop the run before anything is changed' "$([bool]((Get-ThrownL { Invoke-PveLinuxRun bfl-a "$sb/cfg" -SettleMinutes 0 }) -match 'is not a JSON object')) $(Test-Path "$rd/run.out")" 'True False'
  Set-Content "$rd/answers.json" '{"2": "it''s \\made up", "3": ["one", "two"], "4": "\u00e9t\u00e9 $HOME", "5": "by-script", "9": "x"}'
  $out = Invoke-PveLinuxRun bfl-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  $got = 1..6 | ForEach-Object { ((Get-Content "$sb/home/student/Desktop/Forensics Question $_.txt" | Select-Object -Skip 3 | Where-Object { $_ -match '^ANSWER' }) -replace '^ANSWER: ') -join '+' }
  Check 'linux: script answers first, the player fills and corrects' ($got -join '|') "by-script|it's \made up|one+two|$([char]0xe9)t$([char]0xe9) `$HOME|by-script|<type your answer here>"
  Check 'linux: the example above the ruler is untouched' (Get-Content "$sb/home/student/Desktop/Forensics Question 3.txt" -TotalCount 2 | Select-Object -Last 1) 'ANSWER: Silver'
  Check 'linux: the row counts who answered; no answer is in the run log' "$($r.answeredBy.script) $($r.answeredBy.changed) $($r.answeredBy.player) $($r.answeredBy.same) $($r.answeredBy.blank) $([bool]((Get-Content "$rd/run.out" -Raw) -match 'made up'))" '1 1 2 1 1 False'
  Check 'linux: an answer without a question is named' ([bool]((Get-Content "$rd/run.out" -Raw) -match 'WARNING: an answer was given for question 9')) True
  Check 'linux: the helper file is gone' (Test-Path "$sb/home/student/.cache/fq-fill.py") False
  Check 'linux: old fields kept' "$($r.score)/$($r.max) $($r.misses.Count) $($r.runExit)" '70/100 4 0'
  Check 'linux main: commit and hash' "$($r.toolkitCommit) $($r.toolkitHash) $($r.scriptsCommit)" "$c1 $h1 $($c1.Substring(0, 7))"
  Check 'linux main: no overlay, first' "$($r.overlay) $($r.roundKind)" 'False first'
  Check 'linux: archive cleaned up' (Test-Path "$sb/home/student/.cptk.tgz") False
  Check 'linux: toolkit still ran (audit, recon)' "$([bool](Get-Content "$($r.dir)/recon.out" | Where-Object { $_ -match 'deep audit took \d+ s, exit 0' })) $([bool](Get-Content "$($r.dir)/run.out" | Where-Object { $_ -match 'run --apply' }))" 'True True'
  Check 'linux: deep audit complete; its failed section is named' "$($r.auditComplete) $($r.audit.run)/$($r.audit.expected) $($r.audit.sec) $($r.audit.p1) $($r.audit.failed -join ',')" 'True 2/2 3 1 R2'
  Check 'linux: a finding that names the target counts as flagged' "$($r.auditCoverage.missed.services.flagged) $($r.auditCoverage.flaggedP.P1)" '1 1'
  Reset-LinuxGuest; Set-Content "$sb/break" 1; New-FakeVm bfl-b madeup-m debian12
  $null = Start-PveLinuxRound bfl-b 3>&1; $null = Invoke-PveLinuxRun bfl-b "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'linux: incomplete audit is run again' "$($r.auditComplete) $($r.audit.attempts)" 'True 2'
  Reset-LinuxGuest; Set-Content "$sb/break" 2; New-FakeVm bfl-c madeup-n debian12
  $null = Start-PveLinuxRound bfl-c 3>&1; $null = Invoke-PveLinuxRun bfl-c "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'linux: still incomplete: marked, scored' "$($r.auditComplete) $($r.audit.run)/$($r.audit.expected) $($r.score)" 'False 1/2 70'
  Remove-Item "$sb/break"

  (Get-PveCfg).cpBranch = 'work'; Reset-LinuxGuest; New-FakeEngine
  $null = Start-PveLinuxRound bfl-a
  Add-Content "$sb/tk/recon.sh" '# a later fix'; bash -c "git -C '$sb/tk' checkout -q work && $g commit -qam two"; $c2 = (git -C "$sb/tk" rev-parse work).Trim()
  $null = Invoke-PveLinuxRun bfl-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  $h2 = (bash "$src/lab/proxmox/tools/toolkit-hash.sh" work "$sb/tk").Split(' ')[1]
  Check 'linux branch: the commit paste 2 played' "$($r.toolkitCommit) $($r.toolkitHash) $($r.scriptsCommit)" "$c2 $h2 work@$($c2.Substring(0, 7))"
  Check 'linux branch: replay, no overlay, source' "$($r.roundKind) $($r.overlay) $($r.toolkitSource)" 'replay False branch work'

  $null = Set-PveHeldOut madeup-lh; Reset-LinuxGuest; New-FakeVm bfl-h madeup-lh mint213
  $null = Start-PveLinuxRound bfl-h; $null = Invoke-PveLinuxRun bfl-h "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'linux held-out: totals only' "$($r.score)/$($r.max) $($r.roundKind) $($r.misses.Count) $($r.checkTypes) $($Eng.debugAsked) $(Test-Path "$($r.dir)/debug.html")" '70/100 held-out 0  0 False'

  Reset-LinuxGuest; New-FakeVm bfl-v1 madeup-lv1 debian12; $null = Start-PveLinuxRound bfl-v1 3>&1; $script:Slept = 0; $Eng.down = $true; Set-FakeService failed
  $t = Get-Thrown { Invoke-PveLinuxRun bfl-v1 "$sb/cfg" }
  Test-Void 'linux: stopped before paste 2' bfl-v1 $t 'before paste 2|failed|True|'
  Check 'linux: paste 2 was not run' (Test-Path "$((Last).dir)/run.out") False
  Reset-LinuxGuest; New-FakeVm bfl-w madeup-lw debian12; $null = Start-PveLinuxRound bfl-w 3>&1; $null = Invoke-PveLinuxRun bfl-w "$sb/cfg" -SettleMinutes 0 3>&1; New-FakeEngine
  $n0 = @(Get-Content $Results).Count; $t0 = Get-Thrown { Invoke-PveLinuxRun bfl-w "$sb/cfg" -SettleMinutes 0 }
  $keepAudit = ${function:Invoke-PveDeepAudit}; function Invoke-PveDeepAudit { throw 'cut off' }
  Reset-LinuxGuest; Set-FakeClock 2; $null = Get-Thrown { Start-PveLinuxRound bfl-w }; Set-Item function:Invoke-PveDeepAudit $keepAudit
  $t = Get-Thrown { Invoke-PveLinuxRun bfl-w "$sb/cfg" -SettleMinutes 0 }; $t2 = Get-Thrown { Complete-PveLinuxRun bfl-w -SettleMinutes 0 }
  Check 'linux: a round with a row, and one whose start was cut off, are neither run nor scored' "$([bool]($t0 -match 'has its results row already')) $([bool]($t -match 'was cut off')) $([bool]($t2 -match 'was cut off')) $(@(Get-Content $Results).Count - $n0)" 'True True True 0'
  Reset-LinuxGuest; New-FakeVm bfl-v2 madeup-lv2 debian12; $null = Start-PveLinuxRound bfl-v2 3>&1; $script:Slept = 0; $Eng.atScore = { $Eng.down = $true; Set-FakeService activating $false }
  Test-Void 'linux: file gone while settling' bfl-v2 (Get-Thrown { Invoke-PveLinuxRun bfl-v2 "$sb/cfg" }) 'while the score settled|activating|False|'
  Reset-LinuxGuest; New-FakeVm bfl-v3 madeup-lv3 debian12; $null = Start-PveLinuxRound bfl-v3 3>&1; $script:Slept = 0; $Eng.atEnd = { $Eng.down = $true; Set-FakeService inactive }
  Test-Void 'linux: lost when the round was ended' bfl-v3 (Get-Thrown { Invoke-PveLinuxRun bfl-v3 "$sb/cfg" -SettleMinutes 0 }) 'when the round was ended|inactive|True|'
  Reset-LinuxGuest; New-FakeVm bfl-v4 madeup-lv4 debian12; $null = Start-PveLinuxRound bfl-v4 3>&1; $Eng.atScore = { $Eng.blips = 9 }
  $null = Invoke-PveLinuxRun bfl-v4 "$sb/cfg" -SettleMinutes 0 3>&1
  Check 'linux: failed reads with the service running are only a blip' "$((Last).name) $((Last).score) [$((Last).void)]" 'bfl-v4 70 []'

  # A failed build keeps its whole log, in a file, and shows none of its lines
  '{ "name": "bfl-b", "vmid": 9, "linux": true, "scenario": "madeup-b", "status": "building", "created": "2026-01-01T00:00:00Z" }' | Set-Content "$sb/repo/lab/proxmox/vms/bfl-b.json"
  Set-Content "$sb/repo/scenarios/madeup-b.yaml" 'x: 1'; New-Item -ItemType Directory -Force "$sb/varlog" | Out-Null
  Set-Content "$sb/varlog/bf-build.log" "made-up-check: the real reason`nBF-FAILED: made-up build exited with 1"
  $o = "$(Complete-PveLinuxPracticeVm bfl-b 1)"; $lf = @(Get-ChildItem "$sb/repo/lab/proxmox/build-failures/bfl-b-*.log" -ErrorAction Ignore)
  Check 'failed build: the whole log is kept' "$($lf.Count) $([bool]($lf -and (Get-Content $lf[0] -Raw) -match 'the real reason'))" '1 True'
  Check 'failed build: the message names the file, not the check' "$([bool]($o -match 'build-failures')) $([bool]($o -match 'real reason'))" 'True False'
  Remove-Item "$sb/varlog/bf-build.log"; '{ "name": "bfl-b", "vmid": 9, "linux": true }' | ConvertFrom-Json | ForEach-Object { Check 'failed build: a log that cannot be read is said' ([bool]((Save-PveBuildLog $_) -match 'could not be saved')) True }

  # FreeBSD: other ostype, toolkit from the CD, freebsd/ folder
  $script:OsType = 'other'; $script:PveBsdIds = @{}; $GuestShellL.Clear(); Reset-LinuxGuest; New-FakeVm bfl-f madeup-f freebsd15
  $null = Start-PveLinuxRound bfl-f; $null = Invoke-PveLinuxRun bfl-f "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'freebsd: commit, hash, no overlay' "$($r.toolkitCommit) $($r.toolkitHash) $($r.overlay) $($r.score)" "$c2 $h2 False 70"
  Check 'freebsd: a job started with a bare PATH still finds what is in /usr/local/bin' ([bool]("$(Get-Content "$sb/sudo-path")" -match "^$([regex]::Escape("$sb/bin")):/usr/bin:/bin:.*:/usr/local/bin$")) True
  Check 'freebsd: deep audit complete' "$($r.auditComplete) $($r.audit.run)/$($r.audit.expected) $($r.audit.failed -join ',')" 'True 2/2 A2'

  Reset-LinuxGuest; New-FakeVm bfl-v5 madeup-fv freebsd15; $null = Start-PveLinuxRound bfl-v5 3>&1; $script:Slept = 0; $Eng.atScore = { $Eng.down = $true; Set-FakeService stopped }
  Test-Void 'freebsd: service stopped while settling' bfl-v5 (Get-Thrown { Invoke-PveLinuxRun bfl-v5 "$sb/cfg" }) 'while the score settled|inactive|True|'

  # ---------- a job still runs although the guest's own pgrep is broken (the fake one always fails) ----------
  $live = bash -c "mkdir -p '$sb/run'; sleep 60 >/dev/null 2>&1 & echo `$!"; Set-Content "$sb/run/t1.pid" $live
  Set-Content "$sb/run/t2.pid" 4194999; Remove-Item "$sb/run/t3.pid" -ErrorAction SilentlyContinue
  Check 'freebsd: alive, dead and missing pid file' ((1..3 | ForEach-Object { Invoke-PveGuestSh 1 "if $(Get-PveBsdAliveCmd "/var/run/bf-loop/t$_.pid"); then echo yes; else echo no; fi" }) -join ' ') 'yes no no'
  $script:BsdCmds = @(); $realW = ${function:Write-PveLinuxGuestFile}; $real = ${function:Invoke-PveGuestSh}
  function Invoke-PveGuestSh([int]$Id, [string]$Script, [int]$TimeoutSec = 300) { $script:BsdCmds += $Script; if ($Script -match 't1\.done') { 'True' } }
  $null = Wait-PveLinuxStudentJob ((Get-PveVm bfl-f).vmid) t1 1
  Check 'freebsd: waiting for a job runs no pgrep in the guest' "$($script:BsdCmds.Count -gt 0) $([bool]($script:BsdCmds -match 'pgrep'))" 'True False'
  $script:OsType = 'l26'; $script:PveBsdIds = @{}; $script:BsdCmds = @(); function Write-PveLinuxGuestFile { }; Start-PveLinuxStudentJob ((Get-PveVm bfl-a).vmid) t9 'true'
  Check 'linux: a job first keeps the desktop from suspending' ([bool]($script:BsdCmds -match 'systemd-inhibit --what=sleep:idle .*sleep infinity')) True
  $script:OsType = 'other'; $script:PveBsdIds = @{}; $script:BsdCmds = @(); Start-PveLinuxStudentJob ((Get-PveVm bfl-f).vmid) t9 'true'
  Check 'freebsd: no systemd there' ([bool]($script:BsdCmds -match 'systemd')) False
  ${function:Invoke-PveGuestSh} = $real; bash -c "kill $live" 2>$null; ${function:Write-PveLinuxGuestFile} = $realW

  # ---------- the report on these rows, and on old ones ----------
  '{"ts":"2026-01-01T00:00:00.1234567+00:00","name":"bf-old","scenario":"madeup-old","os":"win11","score":50,"penalties":0,"max":100,"misses":["x [fail] y: 0/5"],"note":"first pass","dir":"/nowhere"}' | Add-Content $Results
  'not json' | Add-Content $Results
  $j = python3 "$src/lab/proxmox/tools/misses.py" $Results --json 2>$null | ConvertFrom-Json
  Check 'report: first passes only, collected twice counted once; void rows not at all' $j.rounds 14
  Check 'report: held-out apart, totals only' "$($j.heldOut.Count) $($j.heldOut[0].score)" '2 70'
  Check 'report: platforms' (($j.platforms.PSObject.Properties.Name | Sort-Object) -join ',') 'freebsd,linux,windows'
  $f = $j.categories | Where-Object category -eq 'policies'
  Check 'report: group points go to the missed part' "$($f.lost) $($f.missed)" '216.7 39'   # 13 rounds x (10 secpol + 2 of the group's 3 missed parts), 3 missed each
  $t = python3 "$src/lab/proxmox/tools/misses.py" $Results 2>$null | Out-String
  Check 'report: rounds with an incomplete audit are named and left out' "$($j.audit.incomplete) $([bool]($t -match 'WARNING: 4 round\(s\) had a deep audit that did not finish .*NOT counted here'))" '4 True'
  Check 'report: or counted when asked' (python3 "$src/lab/proxmox/tools/misses.py" $Results --json --include-incomplete 2>$null | ConvertFrom-Json).rounds 18
  Check 'report: coverage per platform' "$($j.audit.platforms.linux.categories.services.flagged) $($j.audit.platforms.windows.notShown -gt 0)" '4 True'
  Check 'report: no ids, titles or scenario names' ([bool]($t -match 'Made up|madeup|Part 2|bf-|bfl-|debian12')) False
  # both parsers of the debug table agree
  Set-Content "$sb/debug.html" $script:Html
  $py = python3 -c "import sys,json; sys.path.insert(0,sys.argv[1]); import misses; print(json.dumps(misses.types_from_debug(open(sys.argv[2]).read()),separators=(',',':')))" "$src/lab/proxmox/tools" "$sb/debug.html"
  Check 'report: old rows are read the same way as new ones' $py (Get-PveCheckTypes $script:Html | ConvertTo-Json -Compress -Depth 4)
  # ---------- a round kept open for a hunt by hand ----------
  foreach ($k in @(@('bf-ko', 'win11', ''), @('bfl-ko', 'debian12', 'Linux'))) {
    Reset-LinuxGuest; Set-FakeClock 2; New-FakeVm $k[0] "madeup-$($k[0])" $k[1]; $null = & "Start-Pve$($k[2])Round" $k[0] 3>&1; $n0 = @(Get-Content $Results).Count
    $out = "$(& "Invoke-Pve$($k[2])Run" $k[0] "$sb/cfg" -SettleMinutes 0 -KeepOpen 3>&1)"; $v = Get-PveVm $k[0]
    Check "$($k[0]): kept open: not ended, no row, nothing that shows the misses" "$($Eng.ended) $($Eng.debugAsked) $(@(Get-Content $Results).Count - $n0) $($v.phase) $($out -match 'scripts alone 70/')" 'False 0 0 hunting live, the round stays open True'
    $Eng.points = 90; $null = & "Complete-Pve$($k[2])Run" $k[0] -SettleMinutes 0 -KeepOpen 3>&1
    Check "$($k[0]): a second look keeps the scripts' own score" "$((Get-Content "$($v.round)/alone.json" -Raw | ConvertFrom-Json).score) $($Eng.ended)" '70 False'
    $null = & "Complete-Pve$($k[2])Run" $k[0] -SettleMinutes 0 3>&1; $r = Last
    Check "$($k[0]): ended: both scores in the row" "$($Eng.ended) $(@(Get-Content $Results).Count - $n0) $($r.score) $($r.alone) $($r.alonePenalties) $($r.kind)" 'True 1 90 70 0 hard'
  }
  $keepRep2 = ${function:Get-FakeJson}; function Get-FakeJson([string]$Url) { $j = & $keepRep2 $Url | ConvertFrom-Json; if ($Url -match 'report') { $j.time_up = $true }; $j | ConvertTo-Json -Compress }
  Set-FakeClock 2; New-FakeVm bf-kt madeup-kt win11; $null = Start-PveRound bf-kt 3>&1; $null = Invoke-PveRun bf-kt "$sb/cfg" -SettleMinutes 0 -KeepOpen 3>&1; $r = Last
  Check 'time up: the round ends and is recorded even with -KeepOpen' "$($Eng.ended) $($r.name) $($r.alone)" 'True bf-kt 70'
  Set-Item function:Get-FakeJson $keepRep2

} catch { $script:fail++; "FAIL stopped: $_`n$($_.ScriptStackTrace)" }
finally { Remove-Item $sb -Recurse -Force -ErrorAction SilentlyContinue }
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
