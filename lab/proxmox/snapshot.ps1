# Live data for the Bluefire dashboards: Get-BfLabSnapshot gathers what watch.ps1 shows (node, pool, per-VM load, build
# progress, round step, score, templates, latest results) and returns it as plain, JSON-serialisable objects.
# watch.ps1 renders it in the terminal; push.ps1 sends it to the web dashboard.   . .\lab\proxmox\snapshot.ps1
. (Join-Path $PSScriptRoot 'pvel.ps1')   # pve.ps1 + the Linux side (pool colby-linux): one snapshot for either pool
$script:SnapPveScript = Join-Path $PSScriptRoot 'pvel.ps1'

# State kept between calls, so repeated calls behave like the old watch loop: rates need the previous sample, guest probes
# run as background jobs and their last answer is reused until the next one lands.
$script:BfSnapState = @{ prev = @{}; seen = @{}; guest = @{}; guestAt = @{}; jobs = @{}; checks = @{} }

function Rate($Now, $Prev, $Secs) { if ($null -eq $Prev -or $Secs -le 0) { 0 } else { [Math]::Max(0, ($Now - $Prev) / 1MB / $Secs) } }
function Get-TotalChecks([string]$Scenario) {
  $checks = $script:BfSnapState.checks
  if (-not $checks.ContainsKey($Scenario)) {
    $o = & $BfExe validate (Join-Path $RepoDir "scenarios/$Scenario.yaml") 2>&1 | Out-String
    $checks[$Scenario] = if ($o -match '(\d+) checks') { [int]$matches[1] } else { 0 }
  }
  $checks[$Scenario]
}
function Test-LinuxVm($R, $V) { [bool]$V.linux -or $R.name -match '^(bfl-|tplL-)' }

# One guest-agent call per VM visit: build log tail, round-loop step, hardening log tail, live score.
$script:GuestProbe = @'
$ErrorActionPreference = 'SilentlyContinue'
$b = 'C:\Windows\Temp\bf-build.log'; $L = 'C:\Windows\Temp\bf-loop'
$build = if (Test-Path $b) { @(Get-Content $b | Where-Object { $_ -and $_ -notmatch '^\*+$|Version|PSEdition|PSCompatible|Serialization|WSManStack|PSRemoting|CLRVersion|^Start time|^Username|^RunAs|^Configuration|^Machine|^Host Application|^Process ID|transcript|^End time' }) } else { @() }
$step = if ((Test-Path "$L\run.out") -and -not (Test-Path "$L\run.done")) { 'run' } elseif ((Test-Path "$L\forensics.out") -and -not (Test-Path "$L\forensics.done")) { 'forensics' } else { '' }
$w = Get-ChildItem C:\Users\*\Desktop\cp-linux-hardening-*\windows -Directory | Select-Object -First 1
$log = if ($w) { Get-ChildItem $w.FullName -Filter 'cp-log-*.txt' | Sort-Object LastWriteTime | Select-Object -Last 1 }
$cp = if ($log) { @(Get-Content $log.FullName | Where-Object { $_ -match '^\[[+!*t]\]' } | ForEach-Object { [string]$_ }) } else { @() }
$rep = try { (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/report -TimeoutSec 4).Content | ConvertFrom-Json } catch { $null }
@{ launch = [bool](Get-ScheduledTask -TaskName bf-launch -ErrorAction SilentlyContinue); bluefire = (Test-Path C:\Bluefire)
   checks = @($build | Where-Object { $_ -match '^== \S+ \([^)]+\)$' -and $_ -notmatch '^== (accounts|README|scoring engine|cleanup)' }).Count
   stage = @($build | Where-Object { $_ -match '^== (accounts|README|scoring engine|cleanup)' } | Select-Object -Last 1) -join ''
   failed = @($build | Where-Object { $_ -match 'BF-FAILED' } | Select-Object -Last 1) -join ''
   tail = @($build | Where-Object { $_ -notmatch '__CHECKLINE__' } | Select-Object -Last 3 | ForEach-Object { [string]$_ }); step = $step   # no check ids on the dashboard
   cpFixed = @($cp -match '^\[\+\]').Count; cpWarn = @($cp -match '^\[!\]').Count
   cpLast = @($cp -notmatch '^\[t\]' | Select-Object -Last 2)
   score = if ($rep) { @{ p = $rep.points; pen = $rep.penalties; max = $rep.max; found = $rep.found; scored = $rep.scored; el = $rep.elapsed; lim = $rep.time_limit; wait = [bool]$rep.waiting; seq = $rep.seq } } } | ConvertTo-Json -Compress -Depth 4
'@

# The same fields from a Linux guest (bash + python3, both on every Ubuntu/Mint/Debian desktop): build log, round step
# (/run/bf-loop), cp-linux-hardening's log, live score.
$script:GuestProbe = $script:GuestProbe.Replace('__CHECKLINE__', $PveCheckLine.Replace("'", "''"))   # pve.ps1's filter

$script:GuestProbeL = @'
python3 - <<'PY'
import glob, json, os, re, urllib.request
def lines(p):
    try: return [l.rstrip('\n') for l in open(p, errors='replace')]
    except OSError: return []
build = [l for l in lines('/var/log/bf-build.log') if l.strip()]
L = '/run/bf-loop'
step = next((t for t in ('run', 'audit', 'forensics') if os.path.exists(f'{L}/{t}.out') and not os.path.exists(f'{L}/{t}.done')), '')
logs = sorted(glob.glob('/root/cp-log-*.txt'), key=os.path.getmtime)
cp = [l for l in lines(logs[-1])] if logs else []
st = [l for l in cp if re.match(r'^\d\d:\d\d:\d\d \[', l)]
try: rep = json.load(urllib.request.urlopen('http://127.0.0.1:8640/api/report', timeout=4))
except Exception: rep = None
print(json.dumps({
  'launch': os.path.exists('/etc/systemd/system/bf-launch.service'), 'bluefire': os.path.isdir('/opt/bluefire'),
  'checks': len([l for l in build if re.match(r'^== \S+ \([^)]+\)$', l) and not re.match(r'^== (accounts|README|scoring engine|cleanup)', l)]),
  'stage': next((l for l in reversed(build) if re.match(r'^== (accounts|README|scoring engine|cleanup)', l)), ''),
  'failed': next((l for l in reversed(build) if 'BF-FAILED' in l), ''), 'step': step,
  'tail': [l for l in build if not re.search(r'^== \S+ \([^)]*\) *$|^ +\S+ \([^)]*\): expected |check \S+ \([^)]*\): inject failed', l)][-3:],   # no check ids on the dashboard
  'cpFixed': sum('[CHANGED]' in l for l in st), 'cpWarn': sum(('[REPORT' in l or '[ERROR]' in l) for l in st), 'cpLast': st[-2:],
  'score': {'p': rep['points'], 'pen': rep['penalties'], 'max': rep['max'], 'found': rep['found'], 'scored': rep['scored'], 'el': rep['elapsed'],
            'lim': rep.get('time_limit'), 'wait': bool(rep.get('waiting')), 'seq': rep.get('seq')} if rep else None}))
PY
'@

# -StatusFile: the same fields from two fixed, answer-free files read with agent/file-read (VM.GuestAgent.FileRead, no
# exec; lab/proxmox/STATUS.md): the engine's/build's status.json and the round loop's step file. No log lines, no
# hardening-log counts: a build log names the planted checks.
function Get-BfGuestStatus([int]$Id, [bool]$Linux) {
  # stage and step come from inside the guest: keep them short, printable text (the dashboard renders them as plain text too).
  # Defined here, not at script level: this function runs in a thread job that only loads pvel.ps1 (see $GuestStatusFn).
  function Limit-Text($T) { $t = ("$T" -replace '[^\x20-\x7E]', '').Trim(); if ($t.Length -gt 64) { $t.Substring(0, 64) } else { $t } }
  $f, $sf = if ($Linux) { '/var/lib/bluefire/status.json', '/var/run/bf-loop/step' } else { 'C:\ProgramData\Bluefire\status.json', 'C:\Windows\Temp\bf-loop\step' }
  # No status.json yet (booting, an image built before it existed, agent down, no FileRead): the error ends the job without
  # output and the VM shows 'checking…'. No step file is the normal case outside a round.
  $st = Read-PveGuestFile $Id $f | ConvertFrom-Json; $sc = $st.score
  @{ launch = $true; bluefire = ($st.stage -eq 'scoring'); checks = [int]$st.done; total = [int]$st.total
     stage = $(if ($st.stage -notin 'checks', 'failed', 'scoring') { Limit-Text $st.stage } else { '' }); failed = $(if ($st.stage -eq 'failed') { 'build failed' } else { '' })
     tail = @(); step = Limit-Text "$(try { Read-PveGuestFile $Id $sf } catch { })".Trim(); cpFixed = $null; cpWarn = $null; cpLast = @()
     score = if ($sc) { @{ p = $sc.points; pen = $sc.penalties; max = $sc.max; found = $sc.found; scored = $sc.scored; el = $sc.elapsed; lim = $sc.time_limit; wait = [bool]$sc.waiting; seq = $sc.seq } } } | ConvertTo-Json -Compress -Depth 4
}
$script:GuestStatusFn = ${function:Get-BfGuestStatus}.ToString()

# Shape (all plain values; see push.ps1 for what the web dashboard adds):
#   as_of ISO time, error string|null, node {...}|null, pool {...}|null (first of pools), pools [ {...} per practice pool ], cluster { nodes[], vms[] (every visible VM, any pool), storages[] }, vms [ per-VM objects ], templates [ {id,name,running} ],
#   results [ last 6 rows of results.ndjson ]
function Get-BfLabSnapshot([switch]$NoGuest, [switch]$StatusFile) {
  # -NoGuest: never run the guest-agent probe (it is /agent/exec: a script as SYSTEM/root inside each practice VM, which
  # needs VM.GuestAgent.Unrestricted). Use it with a read-only token; build/round/score fields then stay empty unless
  # -StatusFile also fills them from the guest's status files (file-read only; see Get-BfGuestStatus).
  $S = $script:BfSnapState; $now = Get-Date; $PveScript = $script:SnapPveScript
  $GuestProbe = $script:GuestProbe; $GuestProbeL = $script:GuestProbeL; $GuestStatusFn = $script:GuestStatusFn   # for the thread jobs' $using:
  $snap = [ordered]@{ as_of = $now.ToString('o'); error = $null; node = $null; pool = $null; pools = @(); cluster = $null; vms = @(); templates = @(); results = @() }
  try {
    $c = Get-PveCfg
    $node = Invoke-Pve GET "$(Get-PveNodePath)/status"
    $sto = Invoke-Pve GET "$(Get-PveNodePath)/storage/$($c.storage)/status"
    $DiskLimitGB = if ($c.diskLimitGB) { $c.diskLimitGB } else { 600 }   # pool caps (Ian's colby-limits hookscript): set them in pve.json
    $RunLimit = if ($c.runningLimit) { $c.runningLimit } else { 3 }   # 3 running VMs per pool: Windows 6 cores / 16 GB each, Linux 4 cores / 6 GB each
    $CoreLimit = if ($c.coreLimit) { $c.coreLimit } else { 30 }; $RamLimitGB = if ($c.ramLimitGB) { $c.ramLimitGB } else { 66 }
    # Both practice pools: the Windows pool from pve.json plus the Linux one (pve.json "pools" overrides the list).
    $Pools = @(if ($c.pools) { $c.pools } else { $c.pool, 'colby-linux' }) | Select-Object -Unique
    $all = @(Invoke-Pve GET '/cluster/resources')   # everything the token can see: nodes, every VM (any pool or none), storage
    $res = @($all | Where-Object { $_.type -in 'qemu', 'lxc' -and $_.pool -in $Pools } | Sort-Object vmid)
  } catch { $snap.error = "$_" }
  $vms = @{}; foreach ($v in Get-PveVms) { try { $vms[[int]$v.VmId] = Get-PveVm $v.Name } catch { } }   # a state file deleted meanwhile (Remove-PveVm) is skipped

  if (-not $snap.error) {
    $cpu = $node.cpu * 100; $mem = 100 * $node.memory.used / $node.memory.total
    $snap.node = [ordered]@{ name = $c.node; cpu_pct = $cpu; mem_pct = $mem; mem_used_gb = $node.memory.used / 1GB; mem_total_gb = $node.memory.total / 1GB
      storage = $c.storage; storage_used_gb = $sto.used / 1GB; storage_total_gb = $sto.total / 1GB }
    # ponytail: every pool uses pve.json's caps (Ian's hookscript gives each pool the same limits today); per-pool caps in pve.json if that changes
    $snap.pools = @(foreach ($pn in $Pools) {
      $pr = @($res | Where-Object pool -eq $pn); $decl = ($pr | Measure-Object maxdisk -Sum).Sum / 1GB
      $on = @($pr | Where-Object status -eq 'running'); $cores = [int]($on | Measure-Object maxcpu -Sum).Sum; $ramGB = [double]($on | Measure-Object maxmem -Sum).Sum / 1GB
      [ordered]@{ name = $pn; cores = $cores; core_limit = $CoreLimit; ram_gb = $ramGB; ram_limit_gb = $RamLimitGB; decl_disk_gb = $decl; disk_limit_gb = $DiskLimitGB
        running = $on.Count; run_limit = $RunLimit
        near_limit = [bool]($on.Count -ge $RunLimit -or $cores -gt $CoreLimit * 0.85 -or $ramGB -gt $RamLimitGB * 0.85 -or $decl -gt $DiskLimitGB * 0.9) }
    })
    $snap.pool = $snap.pools[0]   # older readers
    # The whole cluster as the Proxmox tree shows it. Nodes without Sys.Audit for this token report status only (no load).
    $gb = { param($b) if ($b) { $b / 1GB } else { $null } }
    $snap.cluster = [ordered]@{
      nodes = @($all | Where-Object type -eq 'node' | Sort-Object node | ForEach-Object { [ordered]@{ name = $_.node; status = $_.status
        cpu_pct = $(if ($null -ne $_.cpu) { $_.cpu * 100 } else { $null }); mem_used_gb = (& $gb $_.mem); mem_total_gb = (& $gb $_.maxmem); uptime_s = $_.uptime } })
      vms = @($all | Where-Object { $_.type -in 'qemu', 'lxc' } | Sort-Object node, vmid | ForEach-Object { [ordered]@{ id = [int]$_.vmid; name = $_.name; node = $_.node
        type = $_.type; status = $_.status; template = [bool]$_.template; pool = $_.pool; cpu_pct = $(if ($null -ne $_.cpu) { $_.cpu * 100 } else { $null })
        mem_gb = (& $gb $_.mem); mem_max_gb = (& $gb $_.maxmem); disk_max_gb = (& $gb $_.maxdisk); uptime_s = $_.uptime } })
      storages = @($all | Where-Object type -eq 'storage' | ForEach-Object { [ordered]@{ id = $_.storage; node = $_.node; status = $_.status; used_gb = (& $gb $_.disk); total_gb = (& $gb $_.maxdisk) } })
    }

    # Guest data: one background thread per running VM (a guest-agent call takes 4+ s); a snapshot never waits for it.
    $running = @($res | Where-Object { $_.status -eq 'running' -and -not $_.template })
    foreach ($r in $running) {
      $id = [int]$r.vmid; $j = $S.jobs[$id]
      if ($j -and $j.State -ne 'Running') {
        $o = Receive-Job $j -ErrorAction SilentlyContinue; Remove-Job $j -Force; $S.jobs.Remove($id)
        if ($o) { try { $S.guest[$id] = "$o" | ConvertFrom-Json; $S.guestAt[$id] = $now } catch { } }
      }
      if ($S.jobs.ContainsKey($id)) { continue }
      # A guest probe starts a process in the guest and reads its logs: at most one every 20 s per VM, however often
      # the snapshot is taken (watch.ps1 redraws every few seconds), so the dashboard does not slow the build it shows.
      if ($S.guestAt[$id] -and ($now - $S.guestAt[$id]).TotalSeconds -lt 20) { continue }
      $lin = Test-LinuxVm $r $vms[$id]
      if ($StatusFile) { $S.jobs[$id] = Start-ThreadJob { . $using:PveScript; & ([scriptblock]::Create($using:GuestStatusFn)) $using:id $using:lin } }
      elseif (-not $NoGuest) {
        $S.jobs[$id] = if ($lin) { Start-ThreadJob { . $using:PveScript; Invoke-PveGuestSh $using:id $using:GuestProbeL 25 } }
                       else { Start-ThreadJob { . $using:PveScript; Invoke-PveGuest $using:id $using:GuestProbe 25 } }
      }
    }

    $out = [Collections.Generic.List[object]]::new(); $tpls = [Collections.Generic.List[object]]::new(); $live = @{}
    foreach ($r in $res) {
      $id = [int]$r.vmid; $p = $S.prev[$id]; $secs = if ($p) { ($now - $p.At).TotalSeconds } else { 0 }
      $dr = Rate ($r.diskread + $r.diskwrite) $p.Disk $secs; $nr = Rate ($r.netin + $r.netout) $p.Net $secs
      $S.prev[$id] = @{ At = $now; Disk = $r.diskread + $r.diskwrite; Net = $r.netin + $r.netout }
      $v = $vms[$id]
      if (-not $v -and -not $r.template -and $r.name -match '^bfl?-(.+)-s(\d+)$') {   # made by another machine's pipeline: no state file here
        $key = $matches[1]
        $sc = if ($r.name -like 'bfl-*') { Get-ChildItem (Join-Path $RepoDir 'scenarios') -Filter "$key-*.yaml" -ErrorAction SilentlyContinue | Select-Object -First 1 }   # Linux: the OS is in the name
              else { Get-ChildItem (Join-Path $RepoDir 'scenarios') -Filter "win*-$key-*.yaml" -ErrorAction SilentlyContinue | Sort-Object { $_.Name -notmatch '-hard' } | Select-Object -First 1 }
        $g0 = $S.guest[$id]
        $st = if (-not $g0) { 'checking…' } elseif ($g0.launch -and -not $g0.bluefire) { 'building' } elseif ($g0.step -or ($g0.score -and -not $g0.score.wait)) { 'playing' } else { 'built' }   # round clock running = playing
        $v = @{ name = $r.name; scenario = $(if ($sc) { $sc.BaseName } else { '' }); status = $st; created = $now.AddSeconds(-$r.uptime).ToString('o'); other = $true }
        if ($st -eq 'playing' -and $r.status -eq 'running' -and $g0.score.max -and $g0.score.el) {   # remember the other host's round; logged when it ends
          $live[$r.name] = 1; $sg = $g0.score
          $S.seen[$r.name] = [ordered]@{ ts = $now.ToString('o'); name = $r.name; scenario = $v.scenario; score = $sg.p + $sg.pen; points = $sg.p; penalties = $sg.pen; max = $sg.max; found = $sg.found; scored = $sg.scored
            pct = [math]::Round(100 * ($sg.p + $sg.pen) / $sg.max, 1); roundSec = $sg.el; runSec = 0; missCount = $sg.scored - $sg.found; misses = @(); host = 'other'; note = 'last score seen by watch.ps1' }
        }
      }
      if ($r.template) { $tpls.Add([ordered]@{ id = $id; name = $r.name; running = ($r.status -eq 'running') }); continue }
      $st = if ($v) { $v.status } else { '' }
      $grp = if ($r.status -ne 'running') { 4 } elseif ($st -eq 'playing') { 1 } elseif ($st -in 'building', 'failed', 'timeout') { 2 } else { 3 }   # 1 playing, 2 building, 3 up, 4 off
      $lin = Test-LinuxVm $r $v
      $o = [ordered]@{ id = $id; name = $r.name; pool = $r.pool; status = $r.status; state = $st; group = $grp; practice = [bool]$v; linux = $lin
        who = $(if ($v.other) { 'other host' } elseif ($v) { 'this PC' } else { 'not a practice VM' }); scenario = $v.scenario
        cpu_pct = $r.cpu * 100; mem_gb = $r.mem / 1GB; disk_mbs = $dr; net_mbs = $nr; uptime_s = $r.uptime
        guest_ready = $false; guest_age_s = $null; build = $null; phase = $null; phase_s = $null; round = $null; score = $null }
      $out.Add($o)
      if ($r.status -ne 'running' -or -not $v) { continue }
      $g = $S.guest[$id]
      if ($S.guestAt[$id]) { $o.guest_age_s = ($now - $S.guestAt[$id]).TotalSeconds }
      if (-not $g) { continue }   # waiting for the guest agent (booting or rebooting)
      $o.guest_ready = $true

      if ($v.status -eq 'building') {
        $total = if ($g.total) { $g.total } else { Get-TotalChecks $v.scenario }; $el = $now - [datetime]$v.created
        $pct, $what = if ($g.failed) { 100, 'FAILED' }
          elseif ($g.stage -match 'cleanup') { 97, 'cleanup' } elseif ($g.stage -match 'scoring engine') { 94, 'installing the scoring engine' }
          elseif ($g.stage -match 'README') { 92, 'writing the README' }
          elseif ($g.checks) { (35 + [int](55 * $g.checks / [Math]::Max($total, $g.checks))), ('check {0}/{1}' -f $g.checks, $total) }
          elseif ($g.stage -match 'accounts') { 33, 'creating accounts' }
          elseif (@($g.tail).Count) { [int][Math]::Min(30, 2 * $el.TotalMinutes), $(if ($lin) { 'rename / starting the build' } else { 'rename / IIS / starting the build' }) }
          else { [int][Math]::Min(25, 2 * $el.TotalMinutes), 'booting, waiting for bf-launch' }
        $left = if ($pct -ge 35 -and $pct -lt 100) { [TimeSpan]::FromMinutes($el.TotalMinutes / $pct * (100 - $pct)) } else { [TimeSpan]::FromMinutes([Math]::Max(1, 25 - $el.TotalMinutes)) }
        $o.build = [ordered]@{ pct = $pct; what = $what; elapsed_s = $el.TotalSeconds; left_s = $left.TotalSeconds; eta = ($now + $left).ToString('o'); failed = [bool]$g.failed; tail = @($g.tail | ForEach-Object { "$_" }) }
        continue
      }
      if ($v.phase) { $o.phase = $v.phase; $o.phase_s = ($now - [datetime]$v.phaseAt).TotalSeconds }
      $o.round = [ordered]@{ step = "$($g.step)"; cp_fixed = $g.cpFixed; cp_warn = $g.cpWarn; cp_last = @($g.cpLast | ForEach-Object { "$_" }) }
      if ($g.score) {
        $s = $g.score; $tot = $s.p + $s.pen
        $o.score = [ordered]@{ total = $tot; pct = $(if ($s.max) { 100 * $tot / $s.max } else { 0 }); points = $s.p; penalties = $s.pen; max = $s.max; found = $s.found; scored = $s.scored
          seq = $s.seq; round_s = $s.el; limit_min = $s.lim; waiting = [bool]$s.wait }
      }
    }
    # ponytail: only rounds that end while this snapshot loop is running get logged; the other host's own results.ndjson is the full record
    foreach ($k in @($S.seen.Keys | Where-Object { -not $live[$_] })) { $S.seen[$k] | ConvertTo-Json -Compress -Depth 3 | Add-Content $Results; $S.seen.Remove($k) }
    $snap.vms = @($out | Sort-Object { $_.group }, { $_.name }); $snap.templates = @($tpls)
  }
  # Scores only: misses (the missed checks and their descriptions) and seed are answer-key material and never leave this machine.
  $snap.results = @(Get-Content $Results -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '"void":true' } | Select-Object -Last 6 | ForEach-Object { $_ | ConvertFrom-Json | Select-Object ts, name, scenario, score, points, penalties, max, found, scored, pct, roundSec, host })
  $snap
}
