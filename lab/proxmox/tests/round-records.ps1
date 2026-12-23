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
  foreach ($d in "$sb/tk", "$sb/tk/freebsd") { Set-Content "$d/run-all.sh" "#!/bin/bash`necho run `$*; echo '10:00:00 x' > `"$sb/root/cp-log-1.txt`""; Set-Content "$d/config.conf.example" 'X=1'; Set-Content "$d/full-audit.sh" "#!/bin/bash`necho fa" }
  Set-Content "$sb/tk/recon.sh" "#!/bin/bash`necho recon"; Set-Content "$sb/tk/forensics-helpers.sh" "#!/bin/bash`necho `$1"
  Set-Content "$sb/tk/name with space.txt" 'x'
  bash -c "chmod +x '$sb'/tk/*.sh '$sb'/tk/freebsd/*.sh; git init -q -b main '$sb/tk' && $g add -A && $g commit -qm one && git -C '$sb/tk' branch work"
  $c1 = (git -C "$sb/tk" rev-parse main).Trim()
  bash -c "git -C '$sb/tk' archive --prefix=cp-linux-hardening-main/ -o '$sb/main.zip' main; git -C '$sb/tk' archive --prefix=cp-linux-hardening-main/ main | gzip > '$sb/main.tar.gz'"
  $h1 = (bash "$src/lab/proxmox/tools/toolkit-hash.sh" main "$sb/tk").Split(' ')[1]

  # ---------- the fake guest ----------
  $script:Eng = $null
  function New-FakeEngine { $script:Eng = @{ started = $false; ended = $false; debugAsked = 0; points = 70; scored = 5; found = 3; max = 100 } }
  function Get-FakeJson([string]$Url) {
    if ($Url -match '/api/round') { return @{ ready = $true; gated = $true; started = $Eng.started } | ConvertTo-Json -Compress }
    @{ points = $Eng.points; penalties = 0; max = $Eng.max; found = $Eng.found; scored = $Eng.scored; elapsed = 60; time_limit = 150; time_up = $Eng.ended; ended = $Eng.ended } | ConvertTo-Json -Compress
  }
  $script:Html = '<table>' + (('one|forensics.question|Made up A|fail|0|10', 'two|user.unauthorized|Made up B|pass|20|20', 'three|win.secpol|Made up C|fail (locked)|0|10',
    'p1|win.registry|Part 1|pass|0|0', 'p2|win.uac|Part 2|fail|0|0', 'group:g|group|Group g|fail|10|20', 'keep|service.required|Penalty|fail|-5|-5', 'ok|service.prohibited|Made up D|pass|40|40' |
    ForEach-Object { $x = $_ -split '\|'; "<tr><td>$($x[0])<br><small>$($x[1])</small><br>$($x[2])</td><td class=`"x`">$($x[3])</td><td>$($x[4])</td><td>$($x[5])</td><td>e</td><td>f</td></tr>" }) -join '') + '</table>'
  Set-Content "$sb/bin/sudo" "#!/bin/bash`n[ `"`$1`" = -A ] && shift`nexec `"`$@`""
  Set-Content "$sb/bin/systemctl" "#!/bin/bash`nexit 1"; Set-Content "$sb/bin/chown" "#!/bin/bash`nexit 0"
  Set-Content "$sb/bin/install" "#!/bin/bash`nfor a; do case `$a in /*) mkdir -p `"`$a`";; esac; done"
  Set-Content "$sb/bin/systemd-run" "#!/bin/bash`nexec /bin/bash `"`${@: -1}`""
  Set-Content "$sb/bin/daemon" "#!/bin/bash`nexec /bin/bash `"`${@: -1}`""; Set-Content "$sb/bin/pgrep" "#!/bin/bash`nexit 1"
  Set-Content "$sb/bin/wget" "#!/bin/bash`ncat '$sb/main.tar.gz'"
  bash -c "chmod +x '$sb'/bin/*"

  . "$sb/repo/lab/proxmox/pvel.ps1"   # loads pve.ps1 too: the Linux host's own way in
  function Start-Sleep { }
  function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) { if ($Path -match '/content') { return @() }; if ($Path -match '/config$' -and $Method -eq 'GET') { return [pscustomobject]@{ ostype = $script:OsType } }; $null }
  function Wait-PveTask { }; function Stop-PveVm { }; function Wait-PveAgent { $true }; function Test-PveVmOurs { $true }
  function Convert-FakePath([string]$S) { $S.Replace('/home/student', "$sb/home/student").Replace('/var/run/bf-loop', "$sb/run").Replace('/run/bf-loop', "$sb/run").Replace('/root/', "$sb/root/").Replace('/usr/local/bin/bash', '/bin/bash').Replace('/usr/local/bin/python3', 'python3') }
  function Write-PveGuestFile([int]$Id, [string]$Path, [string]$Text) { [IO.File]::WriteAllText((Convert-FakePath $Path), (Convert-FakePath $Text)) }
  function Invoke-PveGuestSh([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {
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
    'text'
  }
  function Start-PveStudentJob([int]$Id, [string]$Tag, [string]$Script) {
    $script:Jobs += "$Tag`n"
    if ($Tag -eq 'forensics') { bash -c "cd '$sb/Users/student/Desktop' && rm -rf cp-linux-hardening-main cp.zip && cp '$sb/main.zip' cp.zip && python3 -m zipfile -e cp.zip ."; if ($LASTEXITCODE) { throw 'fake unzip failed' } }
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

  # held-out: totals only
  $null = Set-PveHeldOut madeup-held; New-FakeVm bf-h madeup-held ws2022
  $null = Start-PveRound bf-h; $out = Invoke-PveRun bf-h "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win held-out: totals only' "$($r.score)/$($r.max) $($r.roundKind) $($r.heldOut) $($r.misses.Count) $($r.checkTypes) $($r.missCount)" '70/100 held-out True 0  2'
  Check 'win held-out: debug view never fetched, no key, nothing shown' "$($Eng.debugAsked) $(Test-Path "$($r.dir)/debug.html") $(Test-Path "$sb/repo/coach-keys/bf-h.key.html") $([bool]("$out" -match 'MISSES'))" '0 False False False'
  Check 'held-out refused once scored' $(try { $null = Set-PveHeldOut madeup-a; 'allowed' } catch { 'refused' }) refused

  # the guest cannot say what it has: the round is still recorded, and says so
  $keep = ${function:Get-PveToolkitManifest}; function Get-PveToolkitManifest { throw 'agent is away' }
  New-FakeVm bf-b madeup-b win11
  $null = Start-PveRound bf-b 3>&1; $null = Invoke-PveRun bf-b "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'win: no manifest, row still written' "$($r.score) [$($r.toolkitCommit)] [$($r.toolkitHash)] [$($r.overlay)] $($r.scriptsCommit)" "70 [] [] [] $($c1.Substring(0, 7))"
  Set-Item function:Get-PveToolkitManifest $keep

  # ---------- Linux: GitHub main, then a copied branch that gets a fix between paste 1 and paste 2 ----------
  $script:OsType = 'l26'; Reset-LinuxGuest; New-FakeVm bfl-a madeup-l debian12
  $null = Start-PveLinuxRound bfl-a; $out = Invoke-PveLinuxRun bfl-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'linux: old fields kept' "$($r.score)/$($r.max) $($r.misses.Count) $($r.runExit)" '70/100 4 0'
  Check 'linux main: commit and hash' "$($r.toolkitCommit) $($r.toolkitHash) $($r.scriptsCommit)" "$c1 $h1 $($c1.Substring(0, 7))"
  Check 'linux main: no overlay, first' "$($r.overlay) $($r.roundKind)" 'False first'
  Check 'linux: archive cleaned up' (Test-Path "$sb/home/student/.cptk.tgz") False
  Check 'linux: toolkit still ran (audit, recon)' "$(Get-Content "$($r.dir)/recon.out") $([bool](Get-Content "$($r.dir)/run.out" | Where-Object { $_ -match 'run --apply' }))" 'recon True'

  (Get-PveCfg).cpBranch = 'work'; Reset-LinuxGuest; New-FakeEngine
  $null = Start-PveLinuxRound bfl-a
  Set-Content "$sb/tk/recon.sh" "#!/bin/bash`necho recon2"; bash -c "git -C '$sb/tk' checkout -q work && $g commit -qam two"; $c2 = (git -C "$sb/tk" rev-parse work).Trim()
  $null = Invoke-PveLinuxRun bfl-a "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  $h2 = (bash "$src/lab/proxmox/tools/toolkit-hash.sh" work "$sb/tk").Split(' ')[1]
  Check 'linux branch: the commit paste 2 played' "$($r.toolkitCommit) $($r.toolkitHash) $($r.scriptsCommit)" "$c2 $h2 work@$($c2.Substring(0, 7))"
  Check 'linux branch: replay, no overlay, source' "$($r.roundKind) $($r.overlay) $($r.toolkitSource)" 'replay False branch work'

  $null = Set-PveHeldOut madeup-lh; Reset-LinuxGuest; New-FakeVm bfl-h madeup-lh mint213
  $null = Start-PveLinuxRound bfl-h; $null = Invoke-PveLinuxRun bfl-h "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'linux held-out: totals only' "$($r.score)/$($r.max) $($r.roundKind) $($r.misses.Count) $($r.checkTypes) $($Eng.debugAsked) $(Test-Path "$($r.dir)/debug.html")" '70/100 held-out 0  0 False'

  # FreeBSD: other ostype, toolkit from the CD, freebsd/ folder
  $script:OsType = 'other'; $script:PveBsdIds = @{}; $GuestShellL.Clear(); Reset-LinuxGuest; New-FakeVm bfl-f madeup-f freebsd15
  $null = Start-PveLinuxRound bfl-f; $null = Invoke-PveLinuxRun bfl-f "$sb/cfg" -SettleMinutes 0 3>&1; $r = Last
  Check 'freebsd: commit, hash, no overlay' "$($r.toolkitCommit) $($r.toolkitHash) $($r.overlay) $($r.score)" "$c2 $h2 False 70"

  # ---------- the report on these rows, and on old ones ----------
  '{"ts":"2026-01-01T00:00:00.1234567+00:00","name":"bf-old","scenario":"madeup-old","os":"win11","score":50,"penalties":0,"max":100,"misses":["x [fail] y: 0/5"],"note":"first pass","dir":"/nowhere"}' | Add-Content $Results
  'not json' | Add-Content $Results
  $j = python3 "$src/lab/proxmox/tools/misses.py" $Results --json 2>$null | ConvertFrom-Json
  Check 'report: first passes only, collected twice counted once' $j.rounds 5
  Check 'report: held-out apart, totals only' "$($j.heldOut.Count) $($j.heldOut[0].score)" '2 70'
  Check 'report: platforms' (($j.platforms.PSObject.Properties.Name | Sort-Object) -join ',') 'freebsd,linux,windows'
  $f = $j.categories | Where-Object category -eq 'policies'
  Check 'report: group points go to the missed part' "$($f.lost) $($f.missed)" '80 8'   # 4 rounds x (10 secpol + 10 group)
  $t = python3 "$src/lab/proxmox/tools/misses.py" $Results 2>$null | Out-String
  Check 'report: no ids, titles or scenario names' ([bool]($t -match 'Made up|madeup|Part 2|bf-|bfl-|debian12')) False
  # both parsers of the debug table agree
  Set-Content "$sb/debug.html" $script:Html
  $py = python3 -c "import sys,json; sys.path.insert(0,sys.argv[1]); import misses; print(json.dumps(misses.types_from_debug(open(sys.argv[2]).read()),separators=(',',':')))" "$src/lab/proxmox/tools" "$sb/debug.html"
  Check 'report: old rows are read the same way as new ones' $py (Get-PveCheckTypes $script:Html | ConvertTo-Json -Compress -Depth 4)
} catch { $script:fail++; "FAIL stopped: $_`n$($_.ScriptStackTrace)" }
finally { Remove-Item $sb -Recurse -Force -ErrorAction SilentlyContinue }
"$($script:n) checks, $($script:fail) failed"
exit [int]($script:fail -gt 0)
