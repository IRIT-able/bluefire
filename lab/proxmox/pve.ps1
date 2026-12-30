# Bluefire practice VMs on Ian's Proxmox cluster: lab/local (VMware) ported to the Proxmox API.  PowerShell 7:
#   . .\lab\proxmox\pve.ps1
#   Once:     env PVE_HOST, PVE_TOKEN_ID, PVE_TOKEN_SECRET; lab\proxmox\pve.json (Get-PveInfo shows the cluster); New-PveTemplate ws2022 ; New-PveTemplate win11 ; Complete-PveTemplate <os>
#   Build:    New-PvePracticeVms <blind scenario>, <blind scenario>   (public ones are refused; -AllowPublic for engine and build tests)
#   A round:  Start-PveRound <name>   (README + forensics report land in lab\proxmox\rounds\...)
#             write the config from those two files, then  Invoke-PveRun <name> <config.psd1>   (score -> results.ndjson)
#requires -Version 7
. (Join-Path (Split-Path $PSScriptRoot) 'local\local.ps1')   # New-IsoFromFolder, Get-LocalState (student password), $RepoDir, $IsoDir, $VmRoot
$ErrorActionPreference = 'Stop'
$PveDir   = $PSScriptRoot
$PveVmDir = Join-Path $PveDir 'vms'        # <name>.json per practice VM: parallel builds never share a state file
$Rounds   = Join-Path $PveDir 'rounds'
$Results  = if ($env:BF_RESULTS) { $env:BF_RESULTS } else { Join-Path $PveDir 'results.ndjson' }   # BF_RESULTS: a writable path when the code dir is read-only (the bf-push service)
$CpRepo   = if ($env:BF_CPREPO) { $env:BF_CPREPO } elseif ($IsWindows) { 'C:\Users\Admin\Claude Code\Windows hardening automation\latest' } else { Join-Path $HOME 'cp-linux-hardening' }   # local checkout: the commit recorded when the guest cannot name the one it downloaded
$CpZip    = if ($env:BF_CPZIP) { $env:BF_CPZIP } else { 'https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/main.zip' }   # the branch zip the guest downloads: set BF_CPZIP to the branch the rounds should test
# GitHub names the unpacked folder <repo>-<branch with / as ->; the Windows scripts are in its windows folder.
$CpDir    = if ($CpZip -match '^https://github\.com/[^/]+/([^/]+)/archive/refs/heads/(.+)\.zip$') { "$($Matches[1])-$($Matches[2] -replace '/', '-')\windows" } else { 'cp-linux-hardening-improve-audit-and-reports\windows' }

# ---------- API ----------
function Get-PveCfg {
  # pve.json: node, storage (VM disks), isoStorage, pool, templates {win11, ws2022}, memoryMB, cores
  # (Get-PveInfo lists what the cluster has). The host and token come from environment variables.
  if (-not $script:PveCfg) {
    $f = Join-Path $PveDir 'pve.json'; if (-not (Test-Path $f)) { throw "create $f first: copy pve.example.json and fill it in (lab/proxmox/RUNBOOK.md)" }
    $script:PveCfg = Get-Content $f -Raw | ConvertFrom-Json -AsHashtable
    # AGENTS.md: the pipeline touches only these two pools. A typo here would put clones, rollbacks and deletes elsewhere.
    if ($script:PveCfg.pool -notin 'colby-pool', 'colby-linux') { $p = $script:PveCfg.pool; $script:PveCfg = $null; throw "pve.json pool is '$p': only colby-pool (Windows) or colby-linux (Linux/FreeBSD) may be used" }
  }
  $script:PveCfg
}

# ---------- round length: pve.json roundMinutes ----------
# Every practice image is built with time_limit = roundMinutes (150 when pve.json leaves it out; 0 keeps each
# scenario's own time_limit). The round then runs on the engine's clock: each host step waits for what is left of it,
# and when the time runs out the engine freezes the score as a real competition does.
function Get-PveRoundMinutes { $c = Get-PveCfg; if ($null -ne $c['roundMinutes']) { [int]$c['roundMinutes'] } else { 150 } }
function Set-PveScenarioTimeLimit([string]$Yaml) {
  $m = Get-PveRoundMinutes; if ($m -le 0) { return $Yaml }
  $flow = '(?m)^engine:[ \t]*\{[^}\r\n]*'
  if ($Yaml -match "$flow\btime_limit:") { return $Yaml -replace "($flow\btime_limit:[ \t]*)\d+", "`${1}$m" }
  if ($Yaml -match '(?m)^engine:[ \t]*\{[ \t]*\}') { return $Yaml -replace '(?m)^engine:[ \t]*\{[ \t]*\}', "engine: {time_limit: $m}" }
  if ($Yaml -match '(?m)^engine:[ \t]*\{') { return $Yaml -replace '(?m)^engine:[ \t]*\{[ \t]*', "engine: {time_limit: $m, " }
  if ($Yaml -match '(?m)^engine:[ \t]*\r?$') {   # block style
    if ($Yaml -match '(?m)^[ \t]+time_limit:[ \t]*\d+') { return $Yaml -replace '(?m)^([ \t]+time_limit:[ \t]*)\d+', "`${1}$m" }
    return $Yaml -replace '(?m)^engine:[ \t]*(\r?)$', "engine:`$1`n  time_limit: $m"
  }
  "$($Yaml.TrimEnd())`nengine: {time_limit: $m}`n"
}
function Set-PveScenarioStudent([string]$Yaml) {
  # The player's account is the template's own. "you" may be one line, a block of indented lines, a {...} over several
  # lines, or have a quoted key: all of it is replaced, since a left-over line makes the file invalid YAML.
  $Yaml -replace '(?m)^["'']?you["'']?:[ \t]*(?:\{[^}]*\}[^\r\n]*|[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)', "you: {name: $TplUser}"
}
function Get-PveRoundDeadline($Rep) {   # when the engine's clock runs out, from /api/report; $null = the image has no time_limit
  if (-not $Rep -or -not $Rep.time_limit) { return $null }
  (Get-Date).AddSeconds([int]$Rep.time_limit * 60 - [int64]$Rep.elapsed)
}
function Get-PveStepMinutes($Deadline, [int]$Fallback) {   # a step's wait: what is left of the round, or its old fixed cap without a limit
  if (-not $Deadline) { return $Fallback }
  [Math]::Max(0, [int][Math]::Ceiling(([datetime]$Deadline - (Get-Date)).TotalMinutes))
}
function Test-PveTimeUp($Deadline) { [bool]($Deadline -and (Get-Date) -ge [datetime]$Deadline) }
function Get-PveEnv([string]$N) {   # setx values reach new shells only: also read the user scope directly (Windows)
  $v = [Environment]::GetEnvironmentVariable($N); if (-not $v -and $IsWindows) { $v = [Environment]::GetEnvironmentVariable($N, 'User') }; $v
}
function Get-PveToken {
  # The user sets these (setx); never typed in chat. Token id = user@realm!name.
  $id = Get-PveEnv PVE_TOKEN_ID; $sec = Get-PveEnv PVE_TOKEN_SECRET
  if ($id -notmatch '^[^@\s]+@[^!\s]+![^=\s]+$' -or -not $sec) { throw 'set PVE_HOST, PVE_TOKEN_ID (user@realm!name) and PVE_TOKEN_SECRET, then open a new shell' }
  "$id=$sec"
}
function Get-PveUrl {
  $h = Get-PveEnv PVE_HOST; if (-not $h) { throw 'set PVE_HOST (the cluster address)' }
  if ($h -notmatch '^https?://') { $h = "https://${h}:8006" }
  $h.TrimEnd('/')
}
function Invoke-Pve([string]$Method, [string]$Path, [hashtable]$Body) {
  $p = @{ Method = $Method; Uri = "$(Get-PveUrl)/api2/json$Path"; Headers = @{ Authorization = "PVEAPIToken=$(Get-PveToken)" }; SkipCertificateCheck = $true; SkipHeaderValidation = $true; TimeoutSec = 120 }
  if ($Body) { $p.Body = $Body | ConvertTo-Json -Depth 5 -Compress; $p.ContentType = 'application/json' }
  # Network drops (Tailscale reconnecting) are retried for up to ~10 min ($PveRetries tries, default 40); answers from Proxmox itself are not.
  for ($i = 1; ; $i++) {
    try { return (Invoke-RestMethod @p).data }
    catch {
      $net = $_.Exception -is [System.Net.Http.HttpRequestException] -or $_.Exception.InnerException -is [System.Net.Sockets.SocketException] -or "$_" -match 'connection attempt failed|timed out|No such host|actively refused'
      # Our own 120 s limit: the request may have reached Proxmox, so only a GET is safe to send again.
      $hung = $_.Exception -is [System.Threading.Tasks.TaskCanceledException] -or "$_" -match 'HttpClient\.Timeout'
      if ($hung) { $net = $Method -eq 'GET' }
      if (-not $net -or $_.Exception.Response -or $i -ge $(if ($null -ne $PveRetries) { $PveRetries } else { 40 })) { throw }   # set $PveRetries to fail faster
      Start-Sleep 15
    }
  }
}
function Get-PveInfo {
  # What the cluster offers, to fill pve.json: nodes (RAM/CPU), storages (content types), bridges, ISOs.
  foreach ($n in Invoke-Pve GET '/nodes') {
    "node $($n.node) [$($n.status)]  cpu $($n.maxcpu)  ram $([int]($n.mem / 1GB))/$([int]($n.maxmem / 1GB)) GB used"
    if ($n.status -ne 'online') { continue }
    try {   # a node the token sees but cannot use (e.g. storage 'not available on node') is skipped, not fatal
      Invoke-Pve GET "/nodes/$($n.node)/storage" | ForEach-Object { "  storage $($_.storage) ($($_.type)) content=$($_.content) free $([int]($_.avail / 1GB)) GB$(if ($_.shared) { ' shared' })" }
      Invoke-Pve GET "/nodes/$($n.node)/network?type=any_bridge" | ForEach-Object { "  bridge $($_.iface) $($_.cidr)" }
      Invoke-Pve GET "/nodes/$($n.node)/storage" | Where-Object { $_.content -match 'iso' -and $_.active } | ForEach-Object { Invoke-Pve GET "/nodes/$($n.node)/storage/$($_.storage)/content?content=iso" } | ForEach-Object { "  iso $($_.volid)" }
    } catch { "  (not usable with this token: $(("$_" -split "`n")[0]))" }
  }
  "cluster: $((Invoke-Pve GET '/cluster/resources?type=vm' | Measure-Object).Count) VMs; PVE $((Invoke-Pve GET '/version').version)"
}
function Get-PveNodePath { "/nodes/$((Get-PveCfg).node)" }   # ponytail: one node; per-node templates if 4 VMs don't fit on one
function Wait-PveTask([string]$Upid, [int]$Minutes = 30) {
  $end = (Get-Date).AddMinutes($Minutes)
  do { Start-Sleep 2; $s = Invoke-Pve GET "/nodes/$($Upid.Split(':')[1])/tasks/$([uri]::EscapeDataString($Upid))/status" } while ($s.status -eq 'running' -and (Get-Date) -lt $end)
  if ($s.exitstatus -ne 'OK') { throw "Proxmox task $Upid : $($s.status) $($s.exitstatus)" }
}
function Send-PveFile([string]$File, [string]$Storage, [string]$Content, [string]$Name = (Split-Path $File -Leaf), [switch]$Replace) {
  # Upload an ISO (content iso) or a disk image (content import) unless the storage already has it. Returns the volume id.
  # -Replace: a file whose name does not change with its content (a scenario or install CD) is deleted and sent again,
  # so a copy left by a failed earlier attempt is never reused.
  # Two builds started together send the same tools CD: Proxmox refuses the second copy ("File exists"). It waits for the first one
  # (up to 5 minutes) and uses that: the name holds the content's hash, and the size must be the file's.
  $vol = "${Storage}:$Content/$Name"
  if (Invoke-Pve GET "$(Get-PveNodePath)/storage/$Storage/content?content=$Content" | Where-Object volid -eq $vol) {
    if (-not $Replace) { return $vol }
    Wait-PveTask (Invoke-Pve DELETE "$(Get-PveNodePath)/storage/$Storage/content/$([uri]::EscapeDataString($vol))")
  }
  $h = Join-Path ([IO.Path]::GetTempPath()) "pve-hdr-$PID.txt"; Set-Content $h "Authorization: PVEAPIToken=$(Get-PveToken)"   # header file: the token stays off the command line
  try { $r = & $(if ($IsWindows) { 'curl.exe' } else { 'curl' }) -sS -k --fail-with-body -H "@$h" -F "content=$Content" -F "filename=@$File;filename=$Name" "$(Get-PveUrl)/api2/json$(Get-PveNodePath)/storage/$Storage/upload" }
  finally { Remove-Item $h }
  $bad = if ($LASTEXITCODE) { "upload of $File failed: $r" } else { try { Wait-PveTask ($r | ConvertFrom-Json).data 120 | Out-Null } catch { "$_" } }
  if (-not $bad) { return $vol }
  if ($Replace -or $bad -notmatch '(?i)file exists|already exists') { throw $bad }
  $size = (Get-Item -LiteralPath $File).Length
  for ($i = 0; $i -lt 60; $i++) {
    $have = Invoke-Pve GET "$(Get-PveNodePath)/storage/$Storage/content?content=$Content" | Where-Object volid -eq $vol
    if ($have -and [int64]$have.size -eq $size) { return $vol }
    Start-Sleep 5
  }
  throw "$bad (another build was sending it, but it is not complete after 5 minutes)"
}
function Remove-PveVolume([string]$Vol) {
  $st = $Vol.Split(':')[0]; try { Wait-PveTask (Invoke-Pve DELETE "$(Get-PveNodePath)/storage/$st/content/$([uri]::EscapeDataString($Vol))") } catch { "could not delete $Vol : $_" }
}
function Get-PveStatus([int]$Id) { (Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/status/current").status }
function Wait-PveStopped([int]$Id, [int]$Minutes) {
  $end = (Get-Date).AddMinutes($Minutes); while ((Get-PveStatus $Id) -ne 'stopped') { if ((Get-Date) -gt $end) { return $false }; Start-Sleep 5 }; $true
}
function Stop-PveVm([int]$Id, [switch]$Hard) {
  if ((Get-PveStatus $Id) -eq 'stopped') { return }
  if (-not $Hard) { try { Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/status/shutdown" @{ timeout = 300 }) 6; return } catch { } }
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/status/stop")
}

# ---------- guest agent ----------
function Test-PveAgent([int]$Id) { try { Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/agent/ping" | Out-Null; $true } catch { $false } }
function Wait-PveAgent([int]$Id, [int]$Minutes = 15) {
  $end = (Get-Date).AddMinutes($Minutes); while (-not (Test-PveAgent $Id)) { if ((Get-Date) -gt $end) { return $false }; Start-Sleep 5 }; $true
}
function Wait-PveGuestAnswer([int]$Id, [string]$GuestPid, [string]$Tag, [datetime]$End, [scriptblock]$Pause = { Start-Sleep 1 }) {
  # The answer of one guest command. The agent keeps the answer of a command nobody asked about any more (its caller had timed
  # out), and Windows hands out process numbers again: a later command with that number then got the OLD answer. A job's wait
  # read "True" that way while the job still ran, and a README came back as "True". So each command prints its own tag first,
  # and an answer without it is dropped: asking once more gives the next answer kept under that number.
  $stray = $null
  while ($true) {
    & $Pause
    $s = $null
    try { $s = Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/agent/exec-status?pid=$GuestPid" } catch {
      # No more answers under this number, and the last one had no tag but an error: the command failed before it could print it.
      if ($stray -and $stray.exitcode -and "$_" -match 'PID \S+ does not exist') { return $stray }
      if ("$_" -notmatch 'got timeout|guest agent is not running') { throw }
    }
    if ($s.exited) {
      $out = "$($s.'out-data')".TrimStart([char]0xFEFF)
      if ($out.StartsWith($Tag)) { $s.'out-data' = $out.Substring($Tag.Length) -replace '^\r?\n', ''; return $s }
      $stray = $s
    }
    if ((Get-Date) -gt $End) { return $null }
  }
}
function New-PveGuestTag { 'BF#' + [guid]::NewGuid().ToString('n').Substring(0, 12) }
function Invoke-PveGuest([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {
  # PowerShell inside the guest as SYSTEM. Returns its output; throws if it fails. Keep $Script under ~10 KB (command line).
  # The Windows 11 agent can restart while a command runs and forget it ("PID ... does not exist"): run it again, at most
  # three times. Callers are reads, /f creates and deletes, or a student job whose script deletes itself when it starts.
  for ($try = 1; ; $try++) {
  $tag = New-PveGuestTag
  $pre = "`$ErrorActionPreference='Stop'; `$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; [Console]::Out.WriteLine('$tag')`n"
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($pre + $Script))
  try {
    for ($i = 1; ; $i++) {   # a busy guest (hardening run) can time the agent out: retry a few times
      try { $r = Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/agent/exec" @{ command = @('powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) }; break }
      catch { if ($i -ge 4 -or "$_" -notmatch 'got timeout|guest agent is not running') { throw }; Start-Sleep 20 }
    }
    $s = Wait-PveGuestAnswer $Id $r.pid $tag (Get-Date).AddSeconds($TimeoutSec)
    break
  } catch { if ($try -ge 3 -or "$_" -notmatch 'PID \S+ does not exist') { throw }; Write-Host "VM $Id : the guest agent lost the command ($($_.ToString().Trim())), running it again"; Start-Sleep 15 }
  }
  if (-not $s.exited) { throw "guest command still running after $TimeoutSec s" }
  if ($s.exitcode) { throw "guest command exited $($s.exitcode): $($s.'err-data') $($s.'out-data')" }
  "$($s.'out-data')".TrimEnd()
}
function Write-PveGuestFile([int]$Id, [string]$Path, [string]$Text) {
  # The Windows 11 agent restarts now and then: writing the same file again is harmless. A write that timed out can still
  # hold the file ("being used by another process") for a while, or until the agent restarts. A '*' in $Path becomes a new
  # random part on every try, so a held file cannot block the next one; the path that was written is then returned.
  for ($i = 1; ; $i++) {
    $file = $Path.Replace('*', [guid]::NewGuid().ToString('n').Substring(0, 6))
    try { Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/agent/file-write" @{ file = $file; content = $Text } | Out-Null; if ($file -ne $Path) { $file }; break }   # API limit ~60 KB
    catch { if ($i -ge 6 -or "$_" -notmatch 'got timeout|guest agent is not running|being used by another process') { throw }; Start-Sleep 20 }
  }
}
function Read-PveGuestFile([int]$Id, [string]$Path) {   # agent/file-read: needs VM.GuestAgent.FileRead, not exec. Throws if the file is missing.
  (Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/agent/file-read?file=$([uri]::EscapeDataString($Path))").content
}
function Start-PveStudentJob([int]$Id, [string]$Tag, [string]$Script) {
  # Run $Script as the student in an elevated PowerShell, the way the competitor pastes it. A one-shot scheduled task
  # starts it and is deleted at once (a deleted task keeps running), so the hardening run never sees it.
  $d = 'C:\Windows\Temp\bf-loop'
  Invoke-PveGuest $Id "New-Item -ItemType Directory -Force $d | Out-Null; Remove-Item $d\$Tag.* -Force -ErrorAction SilentlyContinue; if (Test-Path $d\$Tag.out, $d\$Tag.done -PathType Leaf | Where-Object { `$_ }) { throw 'the last job''s output is still in use' }; exit 0" | Out-Null
  $ps = Write-PveGuestFile $Id "$d\$Tag.*.ps1" "Remove-Item -LiteralPath `$PSCommandPath -Force`r`nSet-Content $d\step '$Tag'`r`n& {`r`n$Script`r`n} *>&1 | Out-File -Encoding utf8 $d\$Tag.out`r`nSet-Content $d\$Tag.done 'done'`r`nRemove-Item $d\step -Force`r`n"
  $pw = Get-PveStudentPassword
  Invoke-PveGuest $Id @"
`$ErrorActionPreference = 'Continue'   # schtasks warns on stderr ("/ST is earlier than current time"); that is not a failure
# A hardening run sets Lsa DisableDomainCreds=1 ("do not store passwords"), and then a task cannot keep the student's
# password: a second run on the same VM failed with "cannot find the file". Lower it while the task starts, then restore.
`$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; `$ddc = (Get-ItemProperty `$lsa -ErrorAction SilentlyContinue).DisableDomainCreds
if (`$ddc) { Set-ItemProperty `$lsa DisableDomainCreds 0 }
schtasks.exe /create /tn bf-loop-$Tag /ru $TplUser /rp '$pw' /rl highest /sc once /st 00:00 /f /tr 'cmd.exe /c powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ps <NUL' 2>&1 | Out-Null
# A deleted task that has not started yet never does, and a slow guest can need a minute: the job's first act is to delete
# its script, so wait for that (asking for the start once more on the way) before the task goes.
`$r = schtasks.exe /run /tn bf-loop-$Tag 2>&1; `$failed = `$LASTEXITCODE
for (`$n = 1; -not `$failed -and `$n -le 180 -and (Test-Path $ps); `$n++) {
  Start-Sleep 1
  if (`$n -eq 60) { schtasks.exe /run /tn bf-loop-$Tag 2>&1 | Out-Null }   # ignored while the first one still runs
}
schtasks.exe /delete /tn bf-loop-$Tag /f 2>&1 | Out-Null
if (`$ddc) { Set-ItemProperty `$lsa DisableDomainCreds `$ddc }
if (`$failed) { throw `"schtasks /run: `$r`" }
"@ | Out-Null
}
function Wait-PveStudentJob([int]$Id, [string]$Tag, [int]$Minutes, [switch]$Soft) {
  # -Soft: $Minutes is what is left of the round. Running out is the round ending, not an error: collect what is there.
  $d = 'C:\Windows\Temp\bf-loop'; $end = (Get-Date).AddMinutes($Minutes)
  # The agent can stop answering for minutes while CP-Run works the guest hard: that is "not done yet", not a failure.
  # 'gone': no .done and no process runs the job's script (its wrapper was killed): stop waiting once that has held for
  # 45 s over at least two checks (a busy guest can take that long to launch the task's PowerShell).
  $probe = "if (Test-Path $d\$Tag.done) { 'True' } elseif (-not (Get-CimInstance Win32_Process -Filter `"Name='powershell.exe'`" | Where-Object { `$_.CommandLine -like '*bf-loop\$Tag.*ps1*' })) { 'gone' } else { 'False' }"
  $gone = 0; $goneAt = $null
  while ($true) {
    $s = $(try { Invoke-PveGuest $Id $probe 60 } catch { 'busy' })
    if ($s -eq 'True') { break }
    if ($s -eq 'gone') {
      if (-not $goneAt) { $goneAt = Get-Date }
      if (++$gone -ge 2 -and ((Get-Date) - $goneAt).TotalSeconds -ge 45) {
        # The wrapper deletes its own .ps1 as its first step and then opens .out: a script and no .out = the task never ran
        # it (queued, or refused). A script beside an .out is one that an earlier try could not write or delete.
        # Delete it in the same call, so a task that starts late cannot run the job unwatched.
        $waiting = try { Invoke-PveGuest $Id "if ((Test-Path $d\$Tag.*ps1) -and -not (Test-Path $d\$Tag.out)) { Remove-Item $d\$Tag.*ps1 -Force -ErrorAction SilentlyContinue; 'True' } else { 'False' }" 60 } catch { 'busy' }
        if ($waiting -eq 'True') { throw "$Tag : the scheduled task never started the job (removed its script from $d)" }
        if ($waiting -eq 'False') { Write-Warning "$Tag : the job's wrapper is gone without finishing; collecting what it left"; break }
      }
    } else { $gone = 0; $goneAt = $null }
    if ((Get-Date) -gt $end) {
      if ($Soft) { Write-Warning "$Tag : the round's time ran out while it was still running; collecting what it wrote"; break }
      throw "$Tag still running after $Minutes min"
    }
    Start-Sleep $(if (((Get-Date) - $end.AddMinutes(-$Minutes)).TotalSeconds -lt 90) { 5 } else { 10 })   # short jobs end quickly
  }
  Invoke-PveGuest $Id "if (Test-Path $d\$Tag.out) { Get-Content $d\$Tag.out -Raw -Encoding utf8 }; Remove-Item $d\$Tag.*, $d\step -Force -ErrorAction SilentlyContinue; exit 0" 120
}

# ---------- templates: fresh unattended installs on the cluster (lab/fast's method; same answer file + setup as the VMware ones) ----------
# Build-log lines that name a check: "== <id> (<type>)", the sanity pass's "  <id> (<type>): expected ...", and
# "check <id> (<type>): inject failed". Every view of a build log on the host drops them (blind play). Section lines
# ("== accounts", "== README", ...) carry no id and stay.
$PveCheckLine = '^== (?!(accounts|README|scoring engine|cleanup)\b)\S+ \([^)]+\)\s*$|^\s+\S+ \([^)]+\): expected |check \S+ \([^)]+\): inject failed'
$PveCheckLineSh = '^== [^ ]+ \([^)]*\) *$|^ +[^ ]+ \([^)]*\): expected |check [^ ]+ \([^)]*\): inject failed'   # grep -E form (keeps the section lines: they have no "(type)")
function Get-PveTemplateId([string]$Os) { (Get-PveCfg).templates[$Os] }
function Get-PveStudentPassword { (Get-Content (Join-Path $LabDir 'practice-vms.json') -Raw | ConvertFrom-Json).studentPassword }   # every Proxmox template's student
function New-PveTemplate([ValidateSet('win11', 'ws2022')][string]$Os) {
  # Install from the OS ISO on colby-storage with an answer CD (student account, first-logon lab/fast/template-setup.ps1:
  # virtio guest tools = guest agent + console clipboard, bf-launch task). Server powers off when done; Win 11 waits at the
  # desktop for Tamper Protection to be switched off by hand. Then Complete-PveTemplate.
  $c = Get-PveCfg; $pw = Get-PveStudentPassword; $esc = { [System.Security.SecurityElement]::Escape($args[0]) }
  $dir = Join-Path ([IO.Path]::GetTempPath()) "bf-tpl-$Os"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $dir | Out-Null
  $pe = if ($Os -eq 'win11') { $i = 0; ('BypassTPMCheck', 'BypassSecureBootCheck', 'BypassRAMCheck', 'BypassStorageCheck', 'BypassCPUCheck' | ForEach-Object { $i++; "<RunSynchronousCommand wcm:action=`"add`"><Order>$i</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v $_ /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>" }) -join '' } else { '' }
  $pk = if ($Os -eq 'win11') { "<ProductKey><Key>$Win11Key</Key><WillShowUI>OnError</WillShowUI></ProductKey>" } else { '' }
  (Get-Content (Join-Path $LabDir 'autounattend.template.xml') -Raw).
    Replace('{{PE_COMMANDS}}', $(if ($pe) { "<RunSynchronous>$pe</RunSynchronous>" } else { '' })).Replace('{{PRODUCT_KEY}}', $pk).
    Replace('{{IMAGE_KEY}}', $OsImage[$Os][0]).Replace('{{IMAGE_NAME}}', $OsImage[$Os][1]).Replace('{{HOST}}', "TPL-$Os".ToUpper()).
    Replace('{{USER}}', $TplUser).Replace('{{PASSWORD}}', (& $esc $pw)).Replace('{{ADMIN_PASSWORD}}', (& $esc $pw)) | Set-Content "$dir\autounattend.xml" -Encoding utf8
  (Get-Content (Join-Path $LabDir 'fast\template-setup.ps1') -Raw).Replace('{{USER}}', $TplUser).Replace('{{PASSWORD}}', $pw.Replace("'", "''")).
    Replace('{{SHUTDOWN}}', $(if ($Os -eq 'win11') { '# Win 11 stays logged in so Tamper Protection can be switched off' } else { 'Stop-Computer -Force' })) | Set-Content "$dir\bf-setup.ps1" -Encoding utf8
  $iso = Join-Path $IsoDir "bf-tplans-$Os.iso"; New-IsoFromFolder $dir $iso 'BFSETUP'; Remove-Item $dir -Recurse -Force
  try { $ans = Send-PveFile $iso $c.isoStorage iso } finally { Remove-Item $iso }   # holds the student password
  $id = [int](Invoke-Pve GET '/cluster/nextid')
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu" @{
      vmid = $id; name = "tpl2-$Os"; pool = $c.pool; ostype = 'win11'; machine = 'q35'; bios = 'ovmf'; cpu = 'x86-64-v2-AES'; cores = 2; memory = 4096; balloon = 0
      efidisk0 = "$($c.storage):1,efitype=4m,pre-enrolled-keys=1,format=qcow2"; sata0 = "$($c.storage):$(@{ win11 = 40; ws2022 = 32 }[$Os]),format=qcow2,discard=on"
      ide2 = "$($c.isoStorage):iso/$(@{ win11 = 'win11.iso'; ws2022 = 'ws2022-eval.iso' }[$Os]),media=cdrom"; ide0 = "$ans,media=cdrom"; ide1 = "$($c.virtioIso),media=cdrom"
      vga = 'std,clipboard=vnc'; agent = '1'; net0 = $c.net; boot = 'order=ide2;sata0' })
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  $t0 = Get-Date; while (((Get-Date) - $t0).TotalSeconds -lt 25) { try { Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/sendkey" @{ key = 'ret' } | Out-Null } catch { }; Start-Sleep -Milliseconds 800 }   # "Press any key to boot from CD"
  $f = Join-Path $PveDir 'pve.json'; $j = Get-Content $f -Raw | ConvertFrom-Json -AsHashtable; if (-not $j.newTemplates) { $j.newTemplates = @{} }; $j.newTemplates[$Os] = $id; $j | ConvertTo-Json | Set-Content $f; $script:PveCfg = $null
  "tpl2-$Os = VM $id installing." + $(if ($Os -eq 'win11') { " In its console: 'I don't have a product key' when Setup asks; at the desktop turn Tamper Protection off; then Complete-PveTemplate win11." } else { ' It powers off when ready (~25 min): Complete-PveTemplate ws2022.' })
}
function Complete-PveTemplate([ValidateSet('win11', 'ws2022')][string]$Os, [int]$WaitMinutes = 60) {
  # Wait for the install to finish (Server powers off; Win 11 is shut down here), check the guest agent was installed,
  # drop the CDs, make it the template new practice VMs clone from, delete its answer CD.
  $c = Get-PveCfg; $id = $c.newTemplates[$Os]
  if ($Os -eq 'win11') {
    if (-not (Wait-PveAgent $id 5)) { throw "tpl2-win11 (VM $id): no guest agent: setup not finished?" }
    $tp = Invoke-PveGuest $id '(Get-MpComputerStatus).IsTamperProtected' 60
    if ($tp -ne 'False') { throw "tpl2-win11: Tamper Protection is still on: switch it off in the console first" }
    Stop-PveVm $id
  }
  elseif (-not (Wait-PveStopped $id $WaitMinutes)) { throw "tpl2-ws2022 (VM $id) still running after $WaitMinutes min: look at its console" }
  $ans = ((Invoke-Pve GET "$(Get-PveNodePath)/qemu/$id/config").ide0 -split ',')[0]
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ delete = 'ide0,ide1'; ide2 = 'none,media=cdrom'; boot = 'order=sata0' } | Out-Null
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/template")
  if ($ans -match 'bf-tplans') { Remove-PveVolume $ans }
  $f = Join-Path $PveDir 'pve.json'; $j = Get-Content $f -Raw | ConvertFrom-Json -AsHashtable; $j.templates[$Os] = $id; $j | ConvertTo-Json | Set-Content $f; $script:PveCfg = $null
  "tpl2-$Os (VM $id) is now the $Os template (pve.json)"
}

# ---------- practice VMs ----------
function Get-PveVm([string]$Name) { $f = Join-Path $PveVmDir "$Name.json"; if (-not (Test-Path $f)) { throw "no practice VM $Name" }; Get-Content $f -Raw | ConvertFrom-Json -AsHashtable }
function Save-PveVm([hashtable]$V) {
  # Write then rename: a shell killed mid-write must not leave a cut file (it holds the coach's debug passphrase).
  New-Item -ItemType Directory -Force $PveVmDir | Out-Null; $f = Join-Path $PveVmDir "$($V.name).json"
  $V | ConvertTo-Json | Set-Content "$f.$PID.tmp"; Move-Item -Force "$f.$PID.tmp" $f
}
function Set-PvePhase([string]$Name, [string]$Phase) {   # what the host side of a round is doing, for watch.ps1
  $v = Get-PveVm $Name; $v.phase = $Phase; $v.phaseAt = (Get-Date).ToString('o'); Save-PveVm $v
}
function Get-PveVms { Get-ChildItem $PveVmDir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object { $v = Get-Content $_ -Raw | ConvertFrom-Json; [pscustomobject]@{ Name = $v.name; VmId = $v.vmid; Status = $v.status; Scenario = $v.scenario; Seed = $v.seed } } }

function Remove-PveOldToolsIsos([string]$Dir, [int]$Keep = 3) {
  # Every change of the builder or run.ps1 makes a new tools CD of 1.2 GB; 36 of them once filled the controller's disk. The newest
  # ones stay (parallel builds may still send one), the others are made again when they are needed. A file in use is left alone.
  Get-ChildItem (Join-Path $Dir 'bf-ptools-????????.iso') -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip $Keep |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddHours(-6) } | Remove-Item -Force -ErrorAction SilentlyContinue
}
function Get-PveToolsIso {
  # lab/fast/run.ps1 without its final power-off: the host checks the build through the guest agent, then shuts it down.
  $run = (Get-Content (Join-Path $LabDir 'fast\run.ps1') -Raw) -replace '(?m)^Stop-Computer -Force\s*$', '# the Proxmox host verifies the build, then powers off'
  $bins = "$RepoDir\dist\windows\bluefire.exe", "$RepoDir\dist\windows\bluefire-engine.exe"
  $inst = @(Get-ChildItem "$RepoDir\installers" -File -ErrorAction SilentlyContinue | Sort-Object Name)
  $h = (@($bins | ForEach-Object { (Get-FileHash $_).Hash }) + @($inst | ForEach-Object { "$($_.Name):$($_.Length)" }) + $run) -join ''
  $h = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($h)))).Hash.Substring(0, 8).ToLower()
  $iso = Join-Path $IsoDir "bf-ptools-$h.iso"
  if (-not (Test-Path $iso)) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) "bf-ptools-cd-$PID"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $dir | Out-Null
    Copy-Item $bins $dir; Set-Content "$dir\run.ps1" $run; Set-Content "$dir\bftools.txt" 'Bluefire tools CD'
    if ($inst) { New-Item -ItemType Directory "$dir\installers" | Out-Null; Copy-Item $inst.FullName "$dir\installers" }
    New-IsoFromFolder $dir "$iso.part$PID" 'BFTOOLS'; Remove-Item $dir -Recurse -Force
    Move-Item -Force "$iso.part$PID" $iso   # only a complete ISO gets the final name (a killed run once left a truncated one; parallel builders may race to it)
  }
  (Get-Item $iso).LastWriteTime = Get-Date   # used now: the newest
  Remove-PveOldToolsIsos $IsoDir
  Send-PveFile $iso (Get-PveCfg).isoStorage iso
}

# Windows 11 builds wait for Windows Update before the plants (lab/fast/run.ps1 Wait-WindowsUpdateDone): a fresh clone otherwise
# installs the month's cumulative update during the first round. At most this many minutes, and 20 more after a late restart; the
# build's own limit grows by both.
$PveWuWaitMinutes = 60
function Get-PveWuWaitMinutes([string]$Yaml) { if ($Yaml -match 'os:\s*windows' -and $Yaml -notmatch 'os:\s*windows-server') { $PveWuWaitMinutes } else { 0 } }

function New-PveScenarioIso([string]$Scenario, [int]$Seed, [string]$Name) {
  # Scenario CD (scenario with login = student, seed, coach passphrase, hostname) + answer key. Returns @{ vol; pass }.
  $yaml = Set-PveScenarioTimeLimit (Set-PveScenarioStudent (Get-Content "$RepoDir\scenarios\$Scenario.yaml" -Raw))
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "bf-scen-$Name"; Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $tmp | Out-Null
  Set-Content "$tmp\scenario.yaml" $yaml -NoNewline
  $bf = $BfExe; $scn = Join-Path $tmp 'scenario.yaml'   # native exe: no backslash paths
  & $bf validate $scn | Out-Null; if ($LASTEXITCODE) { throw "$Scenario does not validate" }
  # A missing installer fails the build inside the VM, after a clone and two boots: find it now. No names in the
  # message: they hint at a check. Exit 3 only (a blind tree's older bluefire has no --installers and exits 2).
  & $bf validate $scn --seed $Seed --installers "$RepoDir/installers" 2>&1 | Out-Null
  if ($LASTEXITCODE -eq 3) { Remove-Item $tmp -Recurse -Force; throw "$Scenario needs an old installer that is not in $RepoDir/installers (copy the installers folder from another build host; see its SOURCES.md)" }
  # The answer key stays on the image until the round ends. Save-PveAnswerKey writes it after the score.
  $pass = [guid]::NewGuid().ToString('N')
  $hostname = ('BF-' + ($Name -replace '^bf-', '' -replace '[^A-Za-z0-9-]', '')).ToUpper(); $hostname = $hostname.Substring(0, [Math]::Min(15, $hostname.Length)).TrimEnd('-')
  @{ seed = $Seed; pass = $pass; hostname = $hostname; wuWaitMinutes = (Get-PveWuWaitMinutes $yaml); iis = [bool]($yaml -match 'critical:\s*\[[^\]]*\b(iis|ftp)\b'); domain = $(if ($yaml -match '(?m)^domain:\s*["'']?([A-Za-z0-9.-]+)') { $Matches[1] } else { '' }) } | ConvertTo-Json | Set-Content "$tmp\meta.json"
  $iso = Join-Path $IsoDir "bf-scen-$Name.iso"; New-IsoFromFolder $tmp $iso 'BFSCEN'; Remove-Item $tmp -Recurse -Force
  try { $vol = Send-PveFile $iso (Get-PveCfg).isoStorage iso -Replace } finally { Remove-Item $iso }   # it holds the answers; -Replace: never boot a CD left by an earlier attempt
  @{ vol = $vol; pass = $pass }
}

$BuildProbe = @'
$t = Get-ScheduledTask -TaskName bf-launch -ErrorAction SilentlyContinue
$log = if (Test-Path C:\Windows\Temp\bf-build.log) { Get-Content C:\Windows\Temp\bf-build.log -Tail 400 | Where-Object { $_ -notmatch '__CHECKLINE__' } } else { @() }
@{ host = $env:COMPUTERNAME; launch = [bool]$t; running = ($t.State -eq 'Running'); building = (Test-Path C:\bf)
   failed = "$(@($log | Select-String 'BF-FAILED') | Select-Object -Last 1)"; last = "$($log | Where-Object { $_ -and $_ -notmatch '^\*+$' } | Select-Object -Last 1)"   # strings: an empty pipeline would serialize as {} (truthy)
   bluefire = (Test-Path C:\Bluefire); readme = @(Get-ChildItem C:\Users\*\Desktop\README.html -ErrorAction SilentlyContinue).Count
   fq = @(Get-ChildItem 'C:\Users\*\Desktop\Forensics Question*.txt' -ErrorAction SilentlyContinue).Count
   role = [int](Get-CimInstance Win32_ComputerSystem).DomainRole; boot = "$((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o'))" } | ConvertTo-Json -Compress
'@

$BuildProbe = $BuildProbe.Replace('__CHECKLINE__', $PveCheckLine.Replace("'", "''"))

# Only blind scenarios are built and played (Colby, 2026-12-22): one whose yaml is in the public repo is refused before
# anything is uploaded or cloned. Public = in scenarios/ of the checkout these scripts were loaded from, which the
# runbooks keep on the public main; $RepoDir may point at a blind tree, and that tree carries the public ones too.
# -AllowPublic, or "allowPublicScenarios": true in pve.json, turns the check off for engine and build tests.
$PvePublicDir = Join-Path (Split-Path (Split-Path $PveDir)) 'scenarios'
function Assert-PveBlindScenario([string[]]$Scenarios, [switch]$AllowPublic) {
  if ($AllowPublic -or (Get-PveCfg).allowPublicScenarios -eq $true) { return }
  $pub = @($Scenarios | Where-Object { Test-Path -LiteralPath (Join-Path $PvePublicDir "$_.yaml") })
  if ($pub) { throw "public scenario, not built: $($pub -join ', '). Only blind scenarios are built and played. For an engine or build test add -AllowPublic (or allowPublicScenarios: true in pve.json). If this is a blind scenario, load the scripts from the public main checkout and point `$RepoDir at the blind tree (public list: $PvePublicDir)." }
}

function Set-PveCloneDisk([int]$Id, [string]$Os) {
  # A Windows 11 clone gets a bigger disk than its template (pve.json win11DiskGB, 56 without it): a monthly update leaves 2 GB free
  # on the template's 40 GB, and then no program can be installed. run.ps1 stretches C: over it. A disk can only grow. Server clones
  # keep theirs (15 GB free after the updates).
  if ($Os -ne 'win11') { return }
  $gb = [int]$(if ((Get-PveCfg).win11DiskGB) { (Get-PveCfg).win11DiskGB } else { 56 }); $n = "$(Get-PveNodePath)/qemu/$Id"
  $now = "$((Invoke-Pve GET "$n/config").sata0)"
  if ($now -match 'size=(\d+)G' -and [int]$Matches[1] -lt $gb) { $t = Invoke-Pve PUT "$n/resize" @{ disk = 'sata0'; size = "${gb}G" }; if ("$t" -match '^UPID:') { Wait-PveTask $t } }
}
function New-PvePracticeVm {
  param([Parameter(Mandatory)][string]$Scenario, [int]$Seed = (Get-Random -Minimum 1 -Maximum 99999), [string]$Name, [int]$TimeoutMinutes = 90, [switch]$AllowPublic)
  Assert-PveBlindScenario $Scenario -AllowPublic:$AllowPublic
  $src = "$RepoDir\scenarios\$Scenario.yaml"; if (-not (Test-Path $src)) { throw "no scenario $src" }
  if (-not $Name) { $Name = "bf-$($Scenario -replace '^(windows\d+|winserver\d+)-','' -replace '-(hard|medium|easy)$','')-s$Seed" }
  $yaml = Get-Content $src -Raw
  $os = if ($yaml -match 'os:\s*windows-server') { 'ws2022' } elseif ($yaml -match 'os:\s*windows') { 'win11' } else { throw 'only Windows scenarios use the templates' }
  if (Test-Path (Join-Path $PveVmDir "$Name.json")) { throw "$Name already exists (Remove-PveVm $Name)" }
  $tools = Get-PveToolsIso
  $scen = New-PveScenarioIso $Scenario $Seed $Name

  # Linked clone of the template. nextid can race with a parallel build: retry.
  for ($i = 0; ; $i++) {
    $id = [int](Invoke-Pve GET '/cluster/nextid')
    $c = Get-PveCfg; $body = @{ newid = $id; name = $Name; pool = $c.pool; full = [int][bool]$c.fullClone }
    if ($c.fullClone) { $body.storage = $c.storage; $body.format = 'qcow2' }
    try { Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$(Get-PveTemplateId $os)/clone" $body) 30; break }
    catch {
      if ($i -ge 5 -or "$_" -notmatch 'already exists|lock') {
        # A clone POST that timed out may still have made the VM: keep its state (failed) so Remove-PveVm deletes it and
        # its CD. Otherwise delete the CD now: it holds the answers.
        if (Test-PveCloneMade $id $Name) { Save-PveVm @{ name = $Name; vmid = $id; os = $os; scenario = $Scenario; seed = $Seed; coachDebugPassphrase = $scen.pass; scenVol = $scen.vol; status = 'failed'; error = "clone did not finish: $_ (Remove-PveVm $Name)"; created = (Get-Date).ToString('o') } }
        else { Remove-PveVolume $scen.vol | Out-Null }
        throw
      }
      Start-Sleep (Get-Random -Minimum 2 -Maximum 8)
    }
  }
  # State first: if anything below fails, Remove-PveVm can still find and delete this VM and its CD.
  $v = @{ name = $Name; vmid = $id; os = $os; scenario = $Scenario; seed = $Seed; coachDebugPassphrase = $scen.pass; scenVol = $scen.vol; key = "coach-keys\$Name.key.html"; status = 'building'; created = (Get-Date).ToString('o') }
  Save-PveVm $v
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ ide2 = "$tools,media=cdrom"; ide3 = "$($scen.vol),media=cdrom"; memory = (Get-PveCfg).memoryMB; cores = (Get-PveCfg).cores; boot = 'order=sata0' } | Out-Null
  Set-PveCloneDisk $id $os
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  "$Name (VM $id, seed $Seed) building..."
  Complete-PvePracticeVm $Name $TimeoutMinutes
}

function Save-PveBuildLog($V) {
  # Keep the whole build log of a failed build before anybody deletes the VM: BF-FAILED only says "see above". The log names
  # the checks, so it goes to a file of its own (git-ignored) and never on the screen. Returns the text to add to the message.
  $dir = Join-Path $PveDir 'build-failures'; $f = Join-Path $dir ("$($V.name)-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
  try {
    $t = if ($V.linux) { Invoke-PveGuestSh $V.vmid 'tail -c 400000 /var/log/bf-build.log' 120 }
         else { Invoke-PveGuest $V.vmid "Get-Content 'C:\Windows\Temp\bf-build.log' -Tail 4000 | Out-String -Width 400" 120 }
    if (-not "$t".Trim()) { throw 'the log is empty' }
    New-Item -ItemType Directory -Force $dir | Out-Null; Set-Content $f $t
    "`n  Full build log (names the checks: for a scenario writer or a subagent, not for the player): $f"
  } catch { "`n  The build log could not be saved: $($_.Exception.Message)" }
}

# The build phase for the last line of the guest's build log: $null when it stays as it is.
function Get-PveBuildPhase([string]$Last, [string]$Phase) {
  if ($Last -match '^BF-WU: waiting') { $w = "waiting for Windows Update before the plants (at most $PveWuWaitMinutes min)"; if ($Phase -ne $w) { return $w } }
  elseif ($Phase -like 'waiting for Windows Update*' -and $Last -and $Last -notmatch '^BF-WU: (a restart|waiting)') { return 'building' }
  $null
}

function Complete-PvePracticeVm([string]$Name, [int]$TimeoutMinutes = 90) {
  # Drive the build (bf-launch: run 1 renames + reboots, run 2 builds) and accept it only when the guest shows a real
  # build: bf-launch gone (run.ps1 deletes it on success), C:\Bluefire, README.html and the Forensics Question files.
  # A power-off or a quiet VM is not proof (a VMware build once powered off after 6 min with nothing built).
  $v = Get-PveVm $Name; $id = $v.vmid; $t0 = Get-Date; $end = $t0.AddMinutes($TimeoutMinutes + $(if ($v.os -eq 'win11') { $PveWuWaitMinutes + 25 } else { 0 })); $kick = [datetime]::MinValue; $kickBoot = $null; $gone = 0
  if (-not (Test-PveVmOurs $id $Name)) { throw "$Name : VM $id no longer exists" }
  $wantFq = $v.scenario -and ((Get-Content "$RepoDir\scenarios\$($v.scenario).yaml" -Raw) -match 'type:\s*forensics\.')
  while ($true) {
    if ((Get-Date) -gt $end) { $v.status = 'timeout'; Save-PveVm $v; return "$Name : no finished build after $TimeoutMinutes min (Watch-PveVm $Name)$(Save-PveBuildLog $v)" }
    $p = try { Invoke-PveGuest $id $BuildProbe 60 | ConvertFrom-Json } catch { $null }   # null: booting / rebooting
    if ($p.failed) { $v.status = 'failed'; $v.error = $p.failed; Save-PveVm $v; return "$Name FAILED: $($p.failed)  (VM left running; Watch-PveVm $Name)$(Save-PveBuildLog $v)" }
    if ($p -and -not $p.launch) {
      if ($p.bluefire -and $p.readme -and (-not $wantFq -or $p.fq)) { break }
      # A probe during the rename/promotion reboot can miss the task while the Task Scheduler stops: only 3 in a row count.
      if (++$gone -lt 3) { Start-Sleep 20; continue }
      $v.status = 'failed'; $v.error = "bf-launch is gone but the build is incomplete: $($p | ConvertTo-Json -Compress)"; Save-PveVm $v
      return "$Name FAILED: $($v.error)$(Save-PveBuildLog $v)"
    }
    if ($p) { $gone = 0 }
    # The guest's Windows Update wait (one log line a minute): the phase says so, so a quiet build is not taken for a stuck one.
    if ($p) { $ph = Get-PveBuildPhase "$($p.last)" "$($v.phase)"; if ($null -ne $ph) { Set-PvePhase $Name $ph; $v = Get-PveVm $Name } }
    # domain: scenarios. run.ps1 promoted the server and rebooted; bf-launch still holds the local student's credential,
    # which a domain controller no longer has (4625, 0xC0000064), so it never starts again. Once per VM, re-register it as
    # <NETBIOS>\student with the template password. The password goes in a file the script reads and deletes at once:
    # never on a command line, in the build log or in the transcript.
    if ($p -and $p.role -ge 4 -and -not $v.dcRelaunch -and -not $p.running -and -not $p.building) {
      # A new file name each try: an agent file-open that timed out on the host can stay open in the guest, and that
      # file can then never be opened again ("being used by another process"; a DC build retried 56 times).
      $pf = "C:\Windows\Temp\bf-relaunch-$([guid]::NewGuid().ToString('n').Substring(0, 8)).txt"
      try {
        Write-PveGuestFile $id $pf (Get-PveStudentPassword)
        $r = Invoke-PveGuest $id (@'
$f = '__PF__'; $pw = (Get-Content -LiteralPath $f -Raw).Trim(); Remove-Item -LiteralPath $f -Force
Remove-Item C:\Windows\Temp\bf-relaunch*.txt -Force -ErrorAction SilentlyContinue   # earlier tries' files
try {
  $dom = Get-ADDomain; $nb = $dom.NetBIOSName
  # The build edits the domain's GPOs (CN=Policies): built-in Administrators may not, Domain Admins may. On a real
  # competition DC the student is a domain admin too. Group found by SID (-512), so any OS language works.
  $da = Get-ADGroup "$($dom.DomainSID)-512"
  if (-not (Get-ADGroupMember $da | Where-Object SamAccountName -eq 'student')) { Add-ADGroupMember $da -Members student }
  Set-ScheduledTask -TaskName bf-launch -User "$nb\student" -Password $pw | Out-Null
  Start-ScheduledTask -TaskName bf-launch
  $t = Get-ScheduledTask -TaskName bf-launch
  "student in $($da.Name); bf-launch now runs as $($t.Principal.UserId) ($($t.Principal.RunLevel)), state $($t.State)"
} finally { $pw = $null }
'@ -replace '__PF__', $pf) 120
        $v.dcRelaunch = (Get-Date).ToString('s'); Save-PveVm $v
        Write-Host "$Name : domain controller promoted - $r"
      } catch {
        try { Invoke-PveGuest $id "Remove-Item C:\Windows\Temp\bf-relaunch*.txt -Force -ErrorAction SilentlyContinue" 60 | Out-Null } catch { }
        Write-Host "$Name : bf-launch re-registration after promotion failed (will retry): $_"
      }
    }
    # The startup trigger often does not fire on these clones: start bf-launch once per boot when nothing runs (right
    # after the rename reboot, not up to 4 min later), and again if a boot's start was lost for 8 min.
    if ($p -and -not $p.running -and -not $p.building -and ($p.boot -ne $kickBoot -or ((Get-Date) - $kick).TotalMinutes -gt 8)) {
      $kick = Get-Date; $kickBoot = $p.boot
      try { Invoke-PveGuest $id 'schtasks.exe /run /tn bf-launch | Out-Null' 30 | Out-Null } catch { $kickBoot = $null }
    }
    Start-Sleep 10
  }
  # tpl2-win11 may carry a one-shot helper task from making the template (it opened Defender settings): not part of the image.
  try { Invoke-PveGuest $id 'schtasks.exe /delete /tn bf-open-tp /f 2>$null | Out-Null; $true' 60 | Out-Null } catch { }
  [void](Add-PveEngineExclusion $id)   # part of the image, so it holds from the first second of every round
  $wu = try { "$(Invoke-PveGuest $id 'if (Test-Path C:\Windows\Temp\bf-wu-wait.json) { Get-Content C:\Windows\Temp\bf-wu-wait.json -Raw; Remove-Item C:\Windows\Temp\bf-wu-wait.json -Force }' 60)".Trim() | Where-Object { $_ } | ConvertFrom-Json } catch { $null }
  if ($wu) { $v = Get-PveVm $Name; $v.phase = ''; $v.wuWaitMinutes = [int]$wu.minutes; $v.wuWaitEnd = "$($wu.end)"; $v.wuRestarted = [bool]$wu.restarted; Save-PveVm $v }
  "$Name built in $([int]((Get-Date) - $t0).TotalMinutes) min ($($p.fq) forensics questions$(if ($wu) { "; waited $([int]$wu.minutes) min for Windows Update$(if ($wu.end -eq 'limit') { ', its limit' })$(if ($wu.restarted) { ', one restart' })" })); shutting down..."
  Stop-PveVm $id
  if ((Get-PveStatus $id) -ne 'stopped') { throw "$Name did not shut down" }
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ delete = 'ide2,ide3' } | Out-Null
  Remove-PveVolume $v.scenVol
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/snapshot" @{ snapname = 'practice' })
  $v.status = 'ready'; $v.buildMinutes = [int]((Get-Date) - [datetime]$v.created).TotalMinutes; Save-PveVm $v
  "DONE: $Name ready (snapshot 'practice'). Key: $($v.key)"
}

# The build jobs re-load pve.ps1, which resets $RepoDir and $BfExe: each job takes the caller's values back, so a blind
# tree swapped in after loading (RUNBOOK-WINDOWS-HOST.md section 4) is what the jobs build from.
function Start-PveJobQueue([object[]]$Items, [scriptblock]$Start) {
  # $Start is run once per item ($args[0]) and returns a build job. A job starts only when the pool has room under its
  # running-VM cap (pve.json runningLimit, default 3; a start over it is refused, or the hookscript stops the newest VM),
  # counting every VM running in the pool (rounds, a failed build left running) plus our jobs whose VM is not up yet
  # (no output yet, or for 30 s after, while /cluster/resources catches up). Each job's output is shown as it ends.
  $c = Get-PveCfg; $lim = if ($c.runningLimit) { $c.runningLimit } else { 3 }
  $jobs = [System.Collections.Generic.List[object]]::new(); $upAt = @{}
  foreach ($it in $Items) {
    $said = $false
    while ($true) {
      $jobs | Where-Object { $_.State -ne 'Running' -and $_.HasMoreData } | Receive-Job -ErrorAction Continue
      foreach ($j in $jobs) { if (-not $upAt[$j.Id] -and $j.ChildJobs[0].Output.Count) { $upAt[$j.Id] = Get-Date } }
      $pre = @($jobs | Where-Object { $_.State -eq 'Running' -and (-not $upAt[$_.Id] -or ((Get-Date) - $upAt[$_.Id]).TotalSeconds -lt 30) }).Count
      $on = try { @(Invoke-Pve GET '/cluster/resources?type=vm' | Where-Object { $_.pool -eq $c.pool -and $_.status -eq 'running' }).Count } catch { $lim }
      if ($on + $pre -lt $lim) { break }
      if (-not $said) { Write-Host "pool $($c.pool): $on running, $pre starting, cap $lim. $it waits for room."; $said = $true }
      Start-Sleep 15
    }
    $jobs.Add((& $Start $it))
  }
  $jobs | Receive-Job -Wait -AutoRemoveJob -ErrorAction Continue   # one failed build must not hide the others' results
}

function Resume-PvePracticeVms([string[]]$Names, [int]$TimeoutMinutes = 90) {
  # Pick builds back up (e.g. after this shell died), one job each.
  $me = Join-Path $PveDir 'pve.ps1'
  $jobs = foreach ($n in $Names) { Start-Job -Name $n { . $using:me; $RepoDir = $using:RepoDir; $BfExe = $using:BfExe; Complete-PvePracticeVm $using:n $using:TimeoutMinutes } }
  $jobs | Receive-Job -Wait -AutoRemoveJob -ErrorAction Continue   # one failed build must not hide the others' results
}

function New-PvePracticeVms([string[]]$Scenarios, [int]$TimeoutMinutes = 90, [switch]$AllowPublic) {
  Assert-PveBlindScenario $Scenarios -AllowPublic:$AllowPublic   # the whole batch, before the first upload
  # Build several at once, one PowerShell job each, as many at a time as the pool has room for (Start-PveJobQueue); the
  # rest start as room frees up.
  $me = Join-Path $PveDir 'pve.ps1'
  Get-PveToolsIso | Out-Null   # upload the tools CD once, before the jobs race for it
  Start-PveJobQueue $Scenarios { $s = $args[0]; Start-Job -Name $s { . $using:me; $RepoDir = $using:RepoDir; $BfExe = $using:BfExe; New-PvePracticeVm $using:s -TimeoutMinutes $using:TimeoutMinutes -AllowPublic:$using:AllowPublic } }
}

function Watch-PveVm([string]$Name, [int]$Lines = 15) {
  $id = (Get-PveVm $Name).vmid
  "$Name (VM $id): $(Get-PveStatus $id)"
  # Lines naming a check stay off the host's screen ($PveCheckLine), for blind play.
  try { Invoke-PveGuest $id "if (Test-Path C:\Windows\Temp\bf-build.log) { Get-Content C:\Windows\Temp\bf-build.log | Where-Object { `$_ -notmatch '$($PveCheckLine.Replace("'", "''"))' } | Select-Object -Last $Lines } else { '(no build log)' }" 60 } catch { '(guest agent not answering)' }
}

function Test-PveCloneMade([int]$Id, [string]$Name) {
  # After a clone that failed or whose POST timed out: did VM $Id named $Name get made anyway? (config is read live.)
  try { (Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/config").name -eq $Name } catch { $false }
}

function Test-PveVmOurs([int]$Id, [string]$Name) {
  # $true when VM $Id is $Name in this pool, $false when there is no such VM. Throws when the id now belongs to another
  # VM: vmids are reused (nextid hands out the lowest free one), so a stale vms/<name>.json could name someone else's VM.
  # /cluster/resources comes from a status broadcast (every ~10 s): a VM cloned a moment ago may be missing or nameless.
  for ($i = 0; $i -lt 10; $i++) {
    $r = Invoke-Pve GET '/cluster/resources?type=vm' | Where-Object vmid -eq $Id
    if ($r -and $r.name) { break }
    Start-Sleep 3
  }
  if (-not $r) { return $false }
  if ($r.name -ne $Name -or $r.pool -ne (Get-PveCfg).pool) { throw "VM $Id is '$($r.name)' in pool '$($r.pool)', not $Name in $((Get-PveCfg).pool): refusing to touch it (stale vms/$Name.json?)" }
  $true
}

function Remove-PveVm([string]$Name) {
  $v = Get-PveVm $Name; $id = $v.vmid
  if (-not (Test-PveVmOurs $id $Name)) { $id = $null }   # already gone: just clean up the state
  if ($id) { try { Stop-PveVm $id -Hard; Wait-PveTask (Invoke-Pve DELETE "$(Get-PveNodePath)/qemu/$($id)?purge=1&destroy-unreferenced-disks=1") } catch { if ("$_" -notmatch 'does not exist') { throw } } }
  if ($v.status -ne 'ready' -and $v.scenVol) { Remove-PveVolume $v.scenVol }
  Remove-Item (Join-Path $PveVmDir "$Name.json")
  "deleted $Name"
}

# ---------- a round ----------
function Get-PveReport([int]$Id) { Invoke-PveGuest $Id '(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/report).Content' 60 | ConvertFrom-Json }

function Add-PveEngineExclusion([int]$Id) {
  # Defender's machine learning takes the unsigned scoring engine for malware now and then (Trojan:Win32/Bearfoos.A!ml), and
  # the round has no score. Exclude that one file, nothing else: Defender keeps watching the rest of the practice VM. The
  # toolkit keeps exclusions that name Bluefire. True when it is in place; a Defender that is still starting is asked again.
  $s = "`$f = 'C:\Bluefire\bluefire-engine.exe'; if (@((Get-MpPreference).ExclusionPath) -notcontains `$f) { Add-MpPreference -ExclusionPath `$f }; @((Get-MpPreference).ExclusionPath) -contains `$f"
  for ($i = 1; $i -le 6; $i++) {
    $why = 'not in the list afterwards'
    # A guest on a slow disk (a backup on the host) needs minutes for its first Defender cmdlet: give the later tries more time.
    try { if ("$(Invoke-PveGuest $Id $s $(if ($i -le 2) { 60 } else { 240 }))".Trim() -eq 'True') { return $true } } catch { $why = "$_".Trim() }
    if ($i -lt 6) { Start-Sleep 10 }
  }
  Write-Warning "VM $Id : no Defender exclusion for the scoring engine ($why); Defender may remove it"
  $false
}
function Start-PveStoppedEngine([int]$Id) {
  # Windows starts the engine's service once at boot and gives up after 45 s (System log 7009 and 7000). While a backup slows the
  # node's disk the engine needs longer, and nothing starts it again: do it here. Says when it did; never throws.
  $s = "`$s = Get-Service BluefireEngine -ErrorAction SilentlyContinue; if (`$s.Status -eq 'Stopped') { Start-Service BluefireEngine -ErrorAction SilentlyContinue; 'started again, now ' + (Get-Service BluefireEngine).Status }"
  try { "$(Invoke-PveGuest $Id $s 180)".Trim() } catch { '' }
}
function Start-PveRound([string]$Name) {
  # Revert to 'practice', boot, press Start round once the engine is ready, read the README and run paste 1 (download the
  # scripts + Forensics-Report) as the student. Leaves readme.txt and report.txt in a new rounds\ folder.
  $v = Get-PveVm $Name; $id = $v.vmid
  if ($v.status -notin 'ready', 'played') { throw "$Name is $($v.status), not ready" }
  # One retry: a reverted guest sometimes hangs on its first boot (0% CPU, memory full, agent silent).
  for ($try = 1; ; $try++) {
    Set-PvePhase $Name $(if ($try -gt 1) { 'first boot hung - reverting and booting again' } else { 'reverting to practice and booting' })
    if (-not (Test-PveVmOurs $id $Name)) { throw "$Name : VM $id no longer exists" }
    Stop-PveVm $id -Hard
    Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/snapshot/practice/rollback")
    Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ memory = (Get-PveCfg).memoryMB; cores = (Get-PveCfg).cores } | Out-Null
    Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
    $r = $null
    if (Wait-PveAgent $id $(if ($try -gt 1) { 15 } else { 8 })) {   # a healthy revert answers in 1-3 min; a hung first boot never does. The retry gets 15 min (a loaded node).
      [void](Add-PveEngineExclusion $id)   # at once: Defender has removed an engine 3 min after the boot
      Set-PvePhase $Name 'waiting for the engine''s first scoring pass'
      $end = (Get-Date).AddMinutes(20); $look = (Get-Date).AddMinutes(1)
      while ($true) {
        $r = try { Invoke-PveGuest $id '(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/round).Content' 30 | ConvertFrom-Json } catch { $null }
        if ($r.ready -or (Get-Date) -gt $end) { break }
        if (-not $r -and (Get-Date) -gt $look) { $m = Start-PveStoppedEngine $id; if ($m) { Write-Host "$Name : the engine's service was stopped after the boot: $m" }; $look = (Get-Date).AddMinutes(1) }
        Start-Sleep 5
      }
    }
    if ($r.ready) { break }
    if ($try -ge 2) { throw "$Name : the engine was not ready after 20 min (twice; the first boot was retried)" }
    Write-Host "$Name : no engine after boot $try (hung first boot?) - reverting and booting once more"
  }
  # The Start round button is a plain form POST to /start from 127.0.0.1 (no team ID on these scenarios).
  if ($r.gated -and -not $r.started) { Invoke-PveGuest $id "Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/start -Body @{ team = '' } | Out-Null" 60 | Out-Null }
  $t0 = Get-Date
  $dir = Join-Path $Rounds ("$Name-{0:yyyyMMdd-HHmmss}" -f $t0); New-Item -ItemType Directory -Force $dir | Out-Null
  $html = Invoke-PveGuest $id 'Get-Content (Get-ChildItem C:\Users\*\Desktop\README.html | Select-Object -First 1).FullName -Raw -Encoding utf8' 60
  Set-Content "$dir\readme.html" $html
  Set-Content "$dir\readme.txt" ([Net.WebUtility]::HtmlDecode(($html -replace '(?s)<(script|style).*?</\1>', '' -replace '<(br|/p|/li|/h\d|/tr|/div)[^>]*>', "`n" -replace '<li[^>]*>', '  - ' -replace '<[^>]+>', '' -replace '(\r?\n\s*){3,}', "`n`n")).Trim())
  # The engine's clock (time_limit, set from roundMinutes at build) bounds every step from here on.
  $dl = Get-PveRoundDeadline $(try { Get-PveReport $id } catch { $null }); $soft = $null -ne $dl
  Start-PveStudentJob $id forensics "cd `$HOME\Desktop; [Net.ServicePointManager]::SecurityProtocol='Tls12'; iwr $CpZip -OutFile cp.zip -UseBasicParsing; Expand-Archive cp.zip . -Force; cd $CpDir; powershell -ExecutionPolicy Bypass -File .\Forensics-Report.ps1"
  $out = Wait-PveStudentJob $id forensics (Get-PveStepMinutes $dl 40) -Soft:$soft   # 40 without a limit: a busy shared node took over 20 min
  Set-Content "$dir\forensics.out" $out
  Save-PveToolkitManifest $dir delivered { Get-PveToolkitManifest $id }
  $timeUp = Test-PveTimeUp $dl
  if (-not $timeUp) {
    # The guest agent can drop out for a moment ("PID ... does not exist", "agent is not running") while the guest is
    # still busy after the report: retry, so a blip does not leave the round without report.txt and round.json.
    for ($try = 1; ; $try++) {
      try {
        $rep = Invoke-PveGuest $id 'Get-Content (Get-ChildItem C:\Users\*\Desktop\Forensics-Report-*.txt | Sort-Object LastWriteTime | Select-Object -Last 1).FullName -Raw -Encoding utf8; Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; exit 0' 60   # no notepad left (Win11's exits on its own) = failed last command = exit 1
        break
      } catch {
        if ($try -ge 5) { throw }
        Write-Host "$Name : fetching the report failed ($($_.Exception.Message.Trim())), retry $try of 4 in 20 s"
        Start-Sleep 20
      }
    }
    Set-Content "$dir\report.txt" $rep
    # The forensics report is not the audit. Full-Audit walks the image and writes the P1/P2/P3 list; it takes as long as the image needs.
    Set-PvePhase $Name 'paste 1: Full-Audit (every persistence place, account, and policy)'
    Invoke-PveDeepAudit $dir audit $dl -StartIt { Start-PveStudentJob $id audit "cd `$HOME\Desktop\$CpDir; powershell -ExecutionPolicy Bypass -File .\Full-Audit.ps1" } `
      -WaitIt { Wait-PveStudentJob $id audit (Get-PveStepMinutes $dl 120) -Soft:$soft } `
      -ReadText { Invoke-PveGuest $id '$f = Get-ChildItem C:\Users\*\Desktop\Full-Audit-*.txt | Sort-Object LastWriteTime | Select-Object -Last 1; if ($f) { Get-Content $f.FullName -Raw -Encoding utf8 }; Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; exit 0' 120 } `
      -ReadScript { Invoke-PveGuest $id "Get-Content C:\Users\*\Desktop\$CpDir\Full-Audit.ps1 -Raw -Encoding utf8" 60 }
    $timeUp = Test-PveTimeUp $dl
  }
  if (-not (Test-Path "$dir\audit-check.json")) { '{ "complete": false, "run": 0, "expected": 0, "why": "not run: the round time ran out first" }' | Set-Content "$dir\audit-check.json" }
  $line = Get-PveAuditLine (Get-PveAuditCheck $dir); if ($line -match 'INCOMPLETE|UNKNOWN') { Write-Warning "$Name : $line" } else { $line }
  @{ name = $Name; vmid = $id; scenario = $v.scenario; seed = $v.seed; os = $v.os; started = $t0.ToString('o'); forensicsSec = [int]((Get-Date) - $t0).TotalSeconds
     deadline = $(if ($dl) { $dl.ToString('o') }); timeUp = $timeUp } | ConvertTo-Json | Set-Content "$dir\round.json"
  $v = Get-PveVm $Name; $v.status = 'playing'; $v.round = $dir; $v.phaseAt = (Get-Date).ToString('o')
  $v.phase = if ($timeUp) { 'round time ran out during paste 1: Complete-PveRun records the score' } else { 'waiting for the config (README + report ready)' }; Save-PveVm $v
  if ($timeUp) { "$Name : the round's time ran out during paste 1. Record the score with  Complete-PveRun $Name"; return }
  if ($dl) { "Time left: $(Get-PveStepMinutes $dl 0) min (the engine freezes the score at $($dl.ToString('HH:mm')))" }
  "README: $dir\readme.txt"
  "Report: $dir\report.txt"
  "Audit:  $dir\audit.txt"
  "Next: write the config from the README, the forensics report, and audit.txt, then  Invoke-PveRun $Name <config.psd1>"
}

# ---------- what a round played, and how it counts ----------
# The toolkit is identified by what the guest really has: the commit id GitHub (and `git archive`) writes into the
# archive, and a hash over every file. "Delivered" is taken right after the unpack, "played" right before paste 2, so
# files changed in between (tools/overlay.ps1, a hand edit) show up. tools/toolkit-hash.sh gives the hash of any commit.
$HeldOutFile = Join-Path $PveDir 'held-out.txt'   # one blind scenario per line; git-ignored like the results

function Get-PveToolkitManifest([int]$Id) {   # 'commit <sha>', then '<sha256> <path>' per file of the unpacked toolkit
  $root = ($CpDir -split '\\')[0]
  Invoke-PveGuest $Id @"
`$d = (Get-ChildItem C:\Users\*\Desktop\$root -Directory | Select-Object -First 1).FullName
`$z = Join-Path (Split-Path `$d) 'cp.zip'; `$c = ''
if (Test-Path `$z) { `$b = [IO.File]::ReadAllBytes(`$z); if (`$b.Length -gt 40) { `$c = [Text.Encoding]::ASCII.GetString(`$b, `$b.Length - 40, 40) } }
"commit `$c"
Get-ChildItem `$d -Recurse -File -Force | ForEach-Object { "`$((Get-FileHash -LiteralPath `$_.FullName -Algorithm SHA256).Hash) `$(`$_.FullName.Substring(`$d.Length + 1).Replace('\', '/'))" }
"@ 90
}
function ConvertFrom-PveToolkitManifest([string]$Text) {   # -> @{ commit; files = path -> sha256 }
  $m = @{ commit = $null; files = [Collections.Generic.Dictionary[string, string]]::new() }
  foreach ($l in $Text -split "`r?`n") {
    if ($l -match '^commit ([0-9a-f]{40})$') { $m.commit = $Matches[1] }
    elseif ($l -match '^([0-9a-fA-F]{64})\s+\*?(?:\./)?(.+)$') { $m.files[$Matches[2]] = $Matches[1].ToLowerInvariant() }
  }
  $m
}
function Get-PveToolkitHash($Files) {   # sha256 over the sorted '<sha256> <path>' lines
  $lines = [string[]]@($Files.GetEnumerator() | ForEach-Object { "$($_.Value) $($_.Key)" }); [Array]::Sort($lines, [StringComparer]::Ordinal)
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n"))).ToLowerInvariant()
}
function Save-PveToolkitManifest([string]$Dir, [string]$Stage, [scriptblock]$Read) {
  # $Stage: delivered or played. A round never fails over its bookkeeping: without a manifest the row says so.
  Remove-Item "$Dir/toolkit-$Stage.txt" -ErrorAction SilentlyContinue
  for ($try = 1; $try -le 2; $try++) {
    try { $t = "$(& $Read)"; if ((ConvertFrom-PveToolkitManifest $t).files.Count) { Set-Content "$Dir/toolkit-$Stage.txt" $t; return }; $why = 'no files listed' } catch { $why = $_.Exception.Message.Trim() }
    if ($try -lt 2) { Start-Sleep 5 }
  }
  Write-Warning "could not read the toolkit version in the guest ($Stage): $why"
}
function Get-PveToolkitRecord([string]$Dir, [string]$Source) {
  # The row's toolkit fields. overlay is $null (unknown) when either manifest is missing.
  $m = @{}; foreach ($s in 'delivered', 'played') { if (Test-Path "$Dir/toolkit-$s.txt") { $m[$s] = ConvertFrom-PveToolkitManifest (Get-Content "$Dir/toolkit-$s.txt" -Raw) } }
  $d = $m['delivered']; $p = $m['played']; $changed = @(); $overlay = $null; $files = $null
  if ($d -and $p -and $p.commit -and $p.commit -ne $d.commit) { $d = $p }   # Linux paste 2 unpacked a newer copy of the branch: that is what was delivered
  elseif ($d -and $p -and -not $p.commit) { $p.commit = $d.commit }
  if ($d -and $p) {
    # The configs, logs and reports a round writes beside the scripts are not part of the toolkit: only files that came
    # with it, and scripts added to it, count.
    $files = [Collections.Generic.Dictionary[string, string]]::new()
    foreach ($k in $d.files.Keys) { if ($p.files.ContainsKey($k)) { $files[$k] = $p.files[$k] }; if (-not $p.files.ContainsKey($k) -or $p.files[$k] -ne $d.files[$k]) { $changed += $k } }
    foreach ($k in $p.files.Keys) { if (-not $d.files.ContainsKey($k) -and $k -match '\.(ps1|psm1|sh|py)$') { $files[$k] = $p.files[$k]; $changed += $k } }
    $overlay = $changed.Count -gt 0
  } elseif ($p) { $files = $p.files } elseif ($d) { $files = $d.files }
  $any = if ($p) { $p } else { $d }
  [ordered]@{ toolkitCommit = $(if ($any) { $any.commit }); toolkitHash = $(if ($files) { Get-PveToolkitHash $files }); toolkitSource = $Source
    overlay = $overlay; overlayFiles = @($changed | Sort-Object) }
}

# ---------- the deep read-only audit: did it finish, and what did it show? ----------
# Full-Audit.ps1 (Windows, audit.txt), recon.sh --deep (Linux) or full-audit.sh (FreeBSD; both recon.txt). A round whose
# audit did not run to the end is not a normal round: it is tried once more if the clock allows, and the row says so.
# tools/audit.py takes the sections it must have from the script the guest ran, and after scoring matches every check to
# the audit's text. Nothing here may stop a round: what cannot be read or checked is a warning and an empty field.
function Invoke-PveAuditPy([string[]]$PyArgs) {
  $py = @(Get-Command python3, python -CommandType Application -ErrorAction Ignore | Where-Object Source -notlike '*WindowsApps*')[0]
  if (-not $py) { throw 'python3 is not installed on this host' }
  $o = @(& $py.Source (Join-Path $PveDir 'tools/audit.py') @PyArgs 2>&1 | ForEach-Object { "$_" })
  if ($LASTEXITCODE) { throw "tools/audit.py: $($o | Select-Object -Last 1)" }
  $o
}
function Read-PveSoft([string]$What, [scriptblock]$Read) {   # a guest read that must not stop the round: the agent can drop out for a moment
  for ($i = 1; $i -le 4; $i++) {
    try { return "$((& $Read) -join "`n")" } catch { $why = $_.Exception.Message.Trim() }
    if ($i -lt 4) { Start-Sleep 20 }
  }
  Write-Warning "could not read $What in the guest: $why"; ''
}
function Test-PveDeepAudit([string]$Dir, [string]$File, [int]$Sec) {
  # complete is $null when it is not known, which is not the same as not complete.
  $src = @(Get-ChildItem "$Dir/audit-script.*" -ErrorAction Ignore)[0]
  if (-not $src) {
    $none = -not "$(Get-Content "$Dir/$File.txt" -Raw)".Trim()
    return [pscustomobject]@{ complete = $(if ($none) { $false }); run = 0; expected = 0; sec = $Sec; why = $(if ($none) { 'there is no audit text' } else { 'the audit script could not be read in the guest' }) }
  }
  try { Invoke-PveAuditPy 'verify', '--script', $src.FullName, '--audit', "$Dir/$File.txt", '--out', "$Dir/$File.out", '--sec', "$Sec" | Select-Object -Last 1 | ConvertFrom-Json }
  catch { [pscustomobject]@{ complete = $null; sec = $Sec; why = "not checked: $($_.Exception.Message.Trim())" } }
}
function Invoke-PveDeepAudit([string]$Dir, [string]$File, $Deadline, [scriptblock]$StartIt, [scriptblock]$WaitIt, [scriptblock]$ReadText, [scriptblock]$ReadScript, [switch]$Started) {
  # Writes $File.txt, $File.out, audit-script.* and audit-check.json (the best of at most two attempts).
  $best = $null
  for ($n = 1; $n -le 2; $n++) {
    if ($n -eq 2) { foreach ($e in 'txt', 'out') { Move-Item "$Dir/$File.$e" "$Dir/$File-try1.$e" -Force } }
    $at = Get-Date; $o = ''
    try { if ($n -eq 2 -or -not $Started) { & $StartIt | Out-Null }; $o = (& $WaitIt) -join "`n" } catch { Write-Warning "the deep audit's job failed: $($_.Exception.Message.Trim())"; $o = "$_" }
    $sec = [int]((Get-Date) - $at).TotalSeconds
    Set-Content "$Dir/$File.out" $o
    Set-Content "$Dir/$File.txt" (Read-PveSoft 'the deep audit' $ReadText)
    if (-not (Test-Path "$Dir/audit-script.*")) {
      $src = Read-PveSoft 'the audit script' $ReadScript
      if ($src.Trim()) { Set-Content "$Dir/audit-script.$(if ($src -match '^\s*#!') { 'sh' } else { 'ps1' })" $src }
    }
    $c = Test-PveDeepAudit $Dir $File $sec
    if ($n -eq 2 -and -not $c.complete -and [int]$best.run -ge [int]$c.run) { foreach ($e in 'txt', 'out') { Move-Item "$Dir/$File-try1.$e" "$Dir/$File.$e" -Force } }   # no better: keep the first
    else { $best = $c }
    $best | Add-Member attempts $n -Force
    $best | ConvertTo-Json -Depth 4 | Set-Content "$Dir/audit-check.json"
    # Not again when it is complete, when nobody can tell, when there is no audit in this toolkit, or when a second try would eat paste 2's time.
    if ($best.complete -ne $false -or -not $best.expected -or ($Deadline -and (Get-PveStepMinutes $Deadline 0) -lt $sec / 60 + 45)) { break }
    if ($n -eq 1) { Write-Warning "the deep audit is not complete ($($best.why): $($best.missing -join '; ')); running it once more" }
  }
}
function Get-PveAuditCheck([string]$Dir) { if (Test-Path "$Dir/audit-check.json") { Get-Content "$Dir/audit-check.json" -Raw | ConvertFrom-Json } }
function Get-PveAuditLine($C) {   # one line for the screen
  if (-not $C) { return 'deep audit: not checked (paste 1 ran with older scripts)' }
  if ($null -eq $C.complete) { return "deep audit: UNKNOWN, $($C.why)" }
  $s = "$($C.run)/$($C.expected) sections, $(if ($null -ne $C.sec) { "$($C.sec) s" } else { 'time unknown' }), P1 $([int]$C.p1) / P2 $([int]$C.p2) / P3 $([int]$C.p3)"
  $f = "$(if ($C.failed) { "; sections that reported a failure: $($C.failed -join ', ')" })$(if ($C.skipped) { "; skipped checks in: $($C.skipped -join ', ')" })"
  if ($C.complete) { "deep audit: complete, $s$f" } else { "DEEP AUDIT INCOMPLETE, not a normal round: $($C.why); missing: $($C.missing -join '; '); $s$f" }
}
function Get-PveAuditCoverage($Row) {
  # Counts per category: flagged, shown, notShown, unsure, for missed and fixed checks. The detail stays in the round folder (audit-coverage.json).
  $a = @('coverage', $Row.dir)
  $y = @("$RepoDir/scenarios", "$RepoDir/lab/scenarios-hand" | ForEach-Object { Join-Path $_ "$($Row.scenario).yaml" } | Where-Object { Test-Path $_ })[0]
  if ($y -and (Test-Path $BfExe)) { $a += '--scenario', $y, '--seed', "$($Row.seed)", '--bluefire', $BfExe }
  try { Invoke-PveAuditPy $a | Select-Object -Last 1 | ConvertFrom-Json } catch { Write-Warning "the checks were not matched to the audit: $($_.Exception.Message.Trim())"; $null }
}
function Get-PveCoverageLine($Row) {
  if (-not $Row.auditCoverage) { return }
  $n = @{ flagged = 0; shown = 0; notShown = 0; unsure = 0 }
  foreach ($cat in $Row.auditCoverage.missed.PSObject.Properties) { foreach ($k in @($n.Keys)) { $n[$k] += $cat.Value.$k } }
  "AUDIT COVERAGE of the misses: flagged $($n.flagged) / shown $($n.shown) / not shown $($n.notShown)$(if ($n.unsure) { " / unsure $($n.unsure) (python3 lab/proxmox/tools/audit.py show $($Row.dir), then settle)" })"
}

function Get-PveResultRows {   # results.ndjson as objects; a broken line is skipped, not fatal
  if (Test-Path $Results) { Get-Content $Results | Where-Object { $_.Trim() } | ForEach-Object { try { $_.TrimStart([char]0xFEFF) | ConvertFrom-Json } catch { } } }
}
function Get-PveScoredRows([string]$Scenario) { @(Get-PveResultRows | Where-Object { $_.scenario -eq $Scenario -and $null -ne $_.max -and -not $_.void -and -not $_.buildFailed -and -not $_.invalid -and $_.host -ne 'other' }) }
function Test-PveHeldOut([string]$Scenario) { (Test-Path $HeldOutFile) -and ($Scenario -in @(Get-Content $HeldOutFile | ForEach-Object { $_.Trim() })) }
function Set-PveHeldOut([string]$Scenario) {
  # Mark a blind scenario held-out BEFORE it is played: its rounds record only totals. Misses, the debug view and the answer key are not collected.
  if (Test-PveHeldOut $Scenario) { "$Scenario is already held-out"; return }
  if (Get-PveScoredRows $Scenario) { throw "$Scenario has already been scored, so it cannot be held-out" }
  Add-Content $HeldOutFile $Scenario; "$Scenario is held-out: only its totals will be recorded"
}
function Get-PveRoundKind([string]$Scenario, [string]$Dir, [string]$Note) {
  # first, replay or held-out. Any earlier scored round of the scenario (any seed) makes this one a replay; a second
  # collection of the same round (same folder) keeps the first one's kind.
  $rows = Get-PveScoredRows $Scenario
  $same = @($rows | Where-Object { $_.dir -eq $Dir -and $_.roundKind }); if ($same) { return $same[-1].roundKind }
  if (@($rows | Where-Object dir -ne $Dir) -or ($Note -match 'replay' -and $Note -notmatch 'first pass')) { return 'replay' }
  if (Test-PveHeldOut $Scenario) { 'held-out' } else { 'first' }
}
function Add-PveRoundFields($Row, [string]$DebugHtml, [string]$Source) {
  # Adds the fields both platforms share. Everything that was in the row before keeps its name and meaning.
  $held = Test-PveHeldOut $Row.scenario
  $kind = Get-PveRoundKind $Row.scenario $Row.dir $Row.note
  $Row.roundKind = $kind; $Row.firstPass = $kind -ne 'replay'; $Row.replay = $kind -eq 'replay'; $Row.heldOut = $held
  $Row.missCount = $Row.scored - $Row.found
  if ($held) { $Row.misses = @() } else { $Row.checkTypes = Get-PveCheckTypes $DebugHtml }
  $t = Get-PveToolkitRecord $Row.dir $Source
  foreach ($k in $t.Keys) { $Row[$k] = $t[$k] }
  $Row.audit = Get-PveAuditCheck $Row.dir; $Row.auditComplete = $(if ($Row.audit) { $Row.audit.complete })   # $null = not known
  $Row.auditCoverage = $(if (-not $held -and (Test-Path "$($Row.dir)/debug.html")) { Get-PveAuditCoverage $Row })
}
function Get-PveRoundLabel($Row) {
  $k = if ($Row.heldOut -and $Row.replay) { 'held-out, replay' } elseif ($Row.heldOut) { 'held-out (totals only)' } elseif ($Row.replay) { 'replay' } else { 'first pass' }
  $o = if ($null -eq $Row.overlay) { 'overlay unknown' } elseif ($Row.overlay) { "with overlay: $($Row.overlayFiles -join ', ')" } else { 'no overlay' }
  "$k, toolkit $(if ($Row.toolkitCommit) { $Row.scriptsCommit } else { "$($Row.scriptsCommit) (not confirmed in the guest)" }), $o; $(Get-PveAuditLine $Row.audit)"
}
function Get-PveCheckTypes([string]$DebugHtml) {
  # Per check type of the coach debug view: checks, missed, points lost, points possible, penalty. No ids or titles:
  # tools/misses.py groups these into forensics, accounts, services and so on.
  $o = [ordered]@{}
  foreach ($m in [regex]::Matches($DebugHtml, '<tr><td>([^<]*)<br><small>([^<]*)</small><br>(.*?)</td><td class="[^"]*">([^<]*)</td><td>(-?\d+)</td><td>(-?\d+)</td>')) {
    $type = $m.Groups[2].Value; $pts = [int]$m.Groups[5].Value; $worth = [int]$m.Groups[6].Value; $state = $m.Groups[4].Value
    if (-not $o.Contains($type)) { $o[$type] = [ordered]@{ checks = 0; missed = 0; lost = 0; max = 0; penalty = 0; parts = 0; partsMissed = 0 } }
    $e = $o[$type]
    if ($pts -lt 0) { $e.penalty += $pts }
    elseif ($state -match 'deduped' -or $worth -lt 0) { }
    elseif ($worth) { $e.checks++; $e.max += $worth; if ($pts -lt $worth) { $e.missed++; $e.lost += $worth - $pts } }
    else { $e.parts++; if ($state -ne 'pass') { $e.partsMissed++ } }   # worth 0: part of a group; the points are on the 'group' line
  }
  $o
}

function Get-PveMisses([string]$DebugHtml) {
  # Rows of the coach debug view ("every check") that are not fully earned, and active penalties.
  [regex]::Matches($DebugHtml, '<tr><td>([^<]*)<br><small>([^<]*)</small><br>(.*?)</td><td class="[^"]*">([^<]*)</td><td>(-?\d+)</td><td>(-?\d+)</td>') |
    Where-Object { [int]$_.Groups[5].Value -lt 0 -or ([int]$_.Groups[6].Value -gt 0 -and [int]$_.Groups[5].Value -lt [int]$_.Groups[6].Value) } |
    ForEach-Object { '{0} [{1}] {2}: {3}/{4}' -f $_.Groups[1].Value, $_.Groups[4].Value, [Net.WebUtility]::HtmlDecode($_.Groups[3].Value), $_.Groups[5].Value, $_.Groups[6].Value }
}

# ---------- is the scoring program still there? ----------
# A guest whose engine is gone (Defender quarantined it, someone removed it) never reports again. One failed read is an agent
# blip and means nothing. Three failed reads with no good one between them, each with the guest itself saying that the
# service is down or its file is gone, end the round as void: a row without a score. An agent that says nothing decides nothing.
function Get-PveEngineState([int]$Id) {
  Invoke-PveGuest $Id "`$s = Get-Service BluefireEngine -ErrorAction SilentlyContinue; @{ service = `$(if (`$s) { `"`$(`$s.Status)`" } else { 'missing' }); file = (Test-Path -LiteralPath C:\Bluefire\bluefire-engine.exe) } | ConvertTo-Json -Compress" 60 | ConvertFrom-Json
}
function Get-PveEngineDetection([int]$Id) {   # did Defender log a detection on the engine's own path? detected = $null: could not tell
  Invoke-PveGuest $Id @'
$rx = '\\Bluefire\\bluefire-engine'; $seen = $false; $hit = $null
try {
  $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117 } } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } })
  $seen = $true
  foreach ($e in $ev) {   # newest first
    $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d["$($x.Name)"] = "$($x.'#text')" }
    if ($d['Path'] -match $rx) { $hit = @{ at = $e.TimeCreated.ToString('o'); threat = $d['Threat Name']; action = $d['Action Name'] }; break }
  }
} catch { }
if (-not $hit) { try {
  $t = Get-MpThreatDetection | Where-Object { "$($_.Resources)" -match $rx } | Sort-Object InitialDetectionTime | Select-Object -Last 1; $seen = $true
  if ($t) { $hit = @{ at = $t.InitialDetectionTime.ToString('o'); threat = "$((Get-MpThreat -ThreatID $t.ThreatID).ThreatName)"; action = '' } }
} catch { } }
@{ detected = $(if ($hit) { $true } elseif ($seen) { $false }); at = $hit.at; threat = $hit.threat; action = $hit.action } | ConvertTo-Json -Compress
'@ 90 | ConvertFrom-Json
}
function Add-PveEngineMiss([hashtable]$Watch, [scriptblock]$Probe) {   # after a failed read; $true = the engine is lost. A good read resets $Watch.gone to 0.
  $s = try { & $Probe } catch { $null }
  if ($s) {
    if (-not $s.file -or $s.service -notin 'Running', 'StartPending', 'active', 'activating', 'reloading') { $Watch.gone++; $Watch.state = $s } else { $Watch.gone = 0 }
  }
  $Watch.gone -ge 3
}
function Assert-PveEngine($V, [string]$When, [int]$RunSec, [string]$Note, [scriptblock]$Read, [scriptblock]$Probe, [scriptblock]$Defender) {
  # Returns when the engine reports, or when nobody can say that it is lost (the caller goes on as before). Otherwise ends the round as void.
  $w = @{ gone = 0 }
  for ($i = 1; $i -le 3; $i++) {
    if ($(try { & $Read } catch { $null })) { return }
    if (Add-PveEngineMiss $w $Probe) { Stop-PveVoidRound $V $When $RunSec $Note $w.state $Defender }
    if ($i -lt 3) { Start-Sleep 15 }
  }
  Write-Warning "$($V.name) : the scoring program did not answer 3 times $When, but the guest does not say it is gone; carrying on"
}
function Assert-PveOpenRound($V, [switch]$Again) {
  # The VM record names a round only once its start step has finished. A start that is cut off leaves the record on the
  # round before it, whose clock ran out long ago: that would write a false score. So: the round must be the VM's newest
  # folder, and it must not have its row yet. -Again: a scored round may be collected again, but not once a new start has
  # reverted the VM (status 'played' with a phase that is not 'settling'), and not when it is void.
  $n = $V.name; $dir = $V.round
  if (-not $dir) { throw "$n has no round; start one first" }
  $new = Get-ChildItem $Rounds -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^$([regex]::Escape($n))-\d{8}-\d{6}$" } | Sort-Object Name | Select-Object -Last 1
  if ($new -and $new.Name -gt (Split-Path $dir -Leaf)) { throw "$n : the start of its newest round ($($new.Name)) was cut off before it finished, and the VM record still names $(Split-Path $dir -Leaf). Nothing was run or scored. Start the round again (it reverts the VM first)." }
  if ($Again) {
    if ($V.status -eq 'played' -and $V.phase -and $V.phase -notmatch '^(settling|hunting)') { throw "$n has no open round: its last start did not finish, or the round is void ($($V.phase)). Nothing was scored." }
    return
  }
  if (Get-PveResultRows | Where-Object { $_.dir -and (Split-Path $_.dir -Leaf) -eq (Split-Path $dir -Leaf) }) { throw "$n : the round $(Split-Path $dir -Leaf) has its results row already; start a new round to play again" }
}

function ConvertFrom-PveScoreReport([string]$Html) {   # the totals in the engine's ScoreReport.html; $null when they are not all there
  $n = { param($rx) if ($Html -match "(?s)$rx") { $Matches[1..9] } }
  $p = & $n '<b>\s*(-?\d+)\s*</b>\s*<small>\s*points out of (\d+)'; $f = & $n '<b>\s*(\d+) out of (\d+)\s*</b>\s*<small>\s*scored vulnerabilities'; $x = & $n '<b>\s*(\d+)\s*</b>\s*<small>\s*penalty points'
  if (-not $p -or -not $f -or -not $x) { return }
  [ordered]@{ score = [int]$p[0]; max = [int]$p[1]; found = [int]$f[0]; scored = [int]$f[1]; penalties = [int]$x[0] }
}
function Get-PveLastReport([int]$Id) {
  # The score report the engine last wrote stays on the disk when the engine itself is removed (the competitor's page, not the answer key).
  $r = Invoke-PveGuest $Id '$f = Get-Item -LiteralPath C:\Bluefire\ScoreReport.html; @{ at = $f.LastWriteTimeUtc.ToString("o"); html = [IO.File]::ReadAllText($f.FullName) } | ConvertTo-Json -Compress' 60 | ConvertFrom-Json
  $t = ConvertFrom-PveScoreReport $r.html; if (-not $t) { return }
  $t.at = $r.at; @{ totals = $t; html = $r.html }
}

function Stop-PveVoidRound($V, [string]$When, [int]$RunSec, [string]$Note, $State, [scriptblock]$Defender) {
  # Writes one void row (no score, no max: nothing counts it), sets the phase, and throws.
  $n = $V.name; $dir = $V.round
  if (Test-Path "$dir/score.json") { throw "$n : the scoring program is gone, but this round has its score already ($dir/score.json); no void row was written" }
  $d = $null; if ($Defender) { $d = try { & $Defender } catch { $null }; if (-not $d) { $d = [pscustomobject]@{ detected = $null } } }
  $why = "scoring program lost $When" + ": $(if (-not $State.file) { 'its file is gone' } else { 'its file is there' }), service $("$($State.service)".ToLower())" +
    $(if (-not $Defender) { '' } elseif ($d.detected) { "; Defender logged a detection on it ($($d.threat))" } elseif ($null -eq $d.detected) { '; could not ask whether Defender detected it' } else { '; no Defender detection on it' })
  if (-not (Get-PveResultRows | Where-Object { $_.void -and $_.dir -eq $dir })) {
    $row = [ordered]@{
      ts = (Get-Date).ToString('o'); name = $n; scenario = $V.scenario; seed = $V.seed; os = $V.os; void = $true; voidReason = $why; voidAt = $When
      score = $null; points = $null; penalties = $null; max = $null; pct = $null; misses = @(); runSec = $RunSec
      engine = [ordered]@{ service = $State.service; file = [bool]$State.file }; note = $Note; dir = $dir
    }
    if ($Defender) { $row.defender = $d }
    # What the engine showed last, for diagnosis only: not a score, because later work may have moved it. Held-out: the totals only.
    if ($Defender -and ($l = try { Get-PveLastReport $V.vmid } catch { $null })) {
      $row.lastSeen = $l.totals
      if (-not (Test-PveHeldOut $V.scenario)) { $l.html | Set-Content "$dir/last-report.html" }
    }
    $row | ConvertTo-Json -Compress -Depth 4 | Add-Content $Results
  }
  # 'played' lets Start-PveRound revert and play it again. The watchers read steps from words in the phase ('engine', 'settling', 'paste 2'): use none of them.
  $x = Get-PveVm $n; $x.status = 'played'; $x.phase = "VOID round, no score: the scoring program is gone ($(if ($d.detected) { 'Defender detected it' } elseif (-not $State.file) { 'file missing' } else { 'service stopped' }))"; $x.phaseAt = (Get-Date).ToString('o'); Save-PveVm $x
  throw "$n : VOID round, not a score: $why. Do not run Complete again; revert and replay it, or rebuild the image if the program is lost again."
}

function Save-PveAloneScore([string]$Dir, $Rep) {
  # What the scripts and the answers got before anyone hunts by hand. The first one stays: a later call must not pass a
  # hunted score off as the scripts'. $true = the round can stay open (its time is not up).
  $f = "$Dir/alone.json"
  if (-not (Test-Path $f)) { [ordered]@{ at = (Get-Date).ToString('o'); score = $Rep.points + $Rep.penalties; penalties = $Rep.penalties; max = $Rep.max } | ConvertTo-Json -Compress | Set-Content $f }
  -not $Rep.time_up -and -not $Rep.ended
}
function Add-PveAloneScore($Row, [string]$Dir) {
  if (-not (Test-Path "$Dir/alone.json")) { return }
  $a = Get-Content "$Dir/alone.json" -Raw | ConvertFrom-Json; $Row.alone = $a.score; $Row.alonePenalties = $a.penalties; $Row.kind = 'hard'
}

# The forensics answers of a config (ForensicsAnswers) typed into the question files on the desktops, as a player types them:
# only the ANSWER lines of the scored part (after the ruler or 'The scored question appears below'), blank ones first. Returns
# the guest code; the base64 is the answers as JSON ({"1": ["..."]}).
function Get-PveFqFillCode([string]$B64) {
@"
`$a = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$B64')) | ConvertFrom-Json
`$files = @(Get-ChildItem -Path C:\Users\*\Desktop\* -File -ErrorAction SilentlyContinue | Where-Object { `$_.Name -match '^Forensics?\s*Question\s*(\d+)' })
"questions=`$(`$files.Count)"
foreach (`$f in `$files) {
  `$n = [int]([regex]::Match(`$f.Name,'(\d+)').Value); `$given = @(`$a."`$n" | Where-Object { `$_ })
  if (-not `$given) { "q`$n=no answer in config"; continue }
  `$b = [IO.File]::ReadAllBytes(`$f.FullName)
  `$enc = if (`$b.Length -ge 2 -and `$b[0] -eq 0xFF -and `$b[1] -eq 0xFE) { [Text.Encoding]::Unicode } elseif (`$b.Length -ge 3 -and `$b[0] -eq 0xEF -and `$b[1] -eq 0xBB -and `$b[2] -eq 0xBF) { New-Object Text.UTF8Encoding `$true } else { New-Object Text.UTF8Encoding `$false }
  `$t = `$enc.GetString(`$b); if (`$t.Length -and `$t[0] -eq [char]0xFEFF) { `$t = `$t.Substring(1) }
  `$at = 0; foreach (`$r in [regex]::Matches(`$t,'(?im)^[ \t]*(?:[=\-_*#]{20,}|.*\bscored question (?:appears|is|begins|starts) below\b.*)[ \t]*\r?$')) { if (`$t.Substring(`$r.Index + `$r.Length) -match '(?im)^[ \t]*ANSWER[ \t]*:') { `$at = `$r.Index + `$r.Length } }
  `$m = @([regex]::Matches(`$t,'(?im)^([ \t]*ANSWER[ \t]*:)[ \t]*([^\r\n]*?)[ \t]*(?=\r?$)') | Where-Object { `$_.Index -ge `$at })
  `$blank = @(`$m | Where-Object { `$_.Groups[2].Value -eq '' -or `$_.Groups[2].Value -match '^<.*>$' })
  `$tg = if (`$blank.Count) { `$blank } else { @(`$m | Select-Object -Last `$given.Count) }
  if (-not `$tg) { "q`$n=no ANSWER line"; continue }
  `$ed = @(); for (`$i = 0; `$i -lt [Math]::Min(`$tg.Count, `$given.Count); `$i++) { `$ed += ,@(`$tg[`$i], `$given[`$i]) }
  foreach (`$e in @(`$ed | Sort-Object { `$_[0].Index } -Descending)) { `$t = `$t.Substring(0,`$e[0].Index) + "`$(`$e[0].Groups[1].Value) `$(`$e[1])" + `$t.Substring(`$e[0].Index + `$e[0].Length) }
  [IO.File]::WriteAllBytes(`$f.FullName, `$enc.GetPreamble() + `$enc.GetBytes(`$t)); "q`$n=written"
}
"@
}
# The accepted ones: the 'Forensics Question N correct' titles the competitor's report lists as gained.
function Get-PveFqAccepted($Report, [int]$Total) {
  $ok = @($Report.gained | ForEach-Object { if ("$($_.title)" -match '^Forensics Question (\d+) correct') { [int]$Matches[1] } } | Sort-Object -Unique)
  [pscustomobject]@{ accepted = $ok.Count; total = $Total; missing = @(1..([Math]::Max($Total, 1)) | Where-Object { $Total -ge 1 -and $_ -notin $ok }) }
}
function Test-PveForensicsAccepted([int]$Id, $Answers, [int]$WaitSec = 90) {
  $ans = @{}; foreach ($k in $Answers.Keys) { $ans["$([int]"$k")"] = @($Answers[$k] | ForEach-Object { "$_" }) }
  $w = Invoke-PveGuest $Id (Get-PveFqFillCode ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($ans | ConvertTo-Json -Compress))))) 120
  $w | Where-Object { $_ -notmatch '=written$|^questions=' } | ForEach-Object { Write-Warning "forensics: $_" }
  $total = [int](([regex]::Match(($w -join "`n"), 'questions=(\d+)')).Groups[1].Value)
  if ($total -lt 1) { throw 'forensics: no question files on the desktops (the check could not run)' }
  $deadline = (Get-Date).AddSeconds($WaitSec)
  do {   # the engine may take a pass or two to read the files
    Start-Sleep 15
    $r = try { Invoke-PveGuest $Id 'Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/score | Out-Null; (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/report).Content' 120 | ConvertFrom-Json } catch { $null }
    $acc = if ($r) { Get-PveFqAccepted $r $total } else { Get-PveFqAccepted $null $total }
  } while ($acc.missing -and (Get-Date) -lt $deadline)
  $acc
}

function Invoke-PveRun([string]$Name, [string]$Config, [int]$SettleMinutes = 3, [string]$Note = '', [switch]$KeepOpen, [switch]$AcceptAnyway) {
  # -KeepOpen (hard images): the scripts' own score goes to alone.json and the round stays open for a hunt by hand; Complete-PveRun ends it.
  # Paste 2 as the student: write the config (base64, as the one-paste command does) and run CP-Run.ps1 -ForensicsDone.
  # Then wait for the score to reach max or stop moving, collect timings/errors/misses and append to results.ndjson.
  $v = Get-PveVm $Name; Assert-PveOpenRound $v; $id = $v.vmid; $dir = $v.round; $rj = Get-Content "$dir\round.json" -Raw | ConvertFrom-Json
  $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path $Config)))
  if ((Resolve-Path $Config).Path -ne [IO.Path]::GetFullPath("$dir/cp-config.psd1")) { Copy-Item $Config "$dir\cp-config.psd1" }
  $dl = $rj.deadline
  if (Test-PveTimeUp $dl) { Write-Warning "$Name : the round's time is up; recording the score without running CP-Run"; Complete-PveRun $Name 0 $SettleMinutes $Note; return }
  Assert-PveEngine $v 'before paste 2' 0 $Note { Get-PveReport $id } { Get-PveEngineState $id } { Get-PveEngineDetection $id }
  Save-PveToolkitManifest $dir played { Get-PveToolkitManifest $id }   # after any overlay, right before it runs
  # The answers must be ACCEPTED before any fix: a fix made before its question is answered costs a penalty. Type them in now,
  # press Score now and count what the competitor's report lists; fewer than all stops here (no fix has run), unless
  # -AcceptAnyway (the player looked again and gave up on the rest). As Invoke-PveLinuxRun.
  $cfgFq = try { (Import-PowerShellDataFile (Resolve-Path $Config) -ErrorAction Stop).ForensicsAnswers } catch { Write-Warning "$Name : no ForensicsAnswers read from $Config ($($_.Exception.Message)); the answers are not checked"; $null }
  if ($cfgFq -and $cfgFq.Count) {
    $acc = Test-PveForensicsAccepted $id $cfgFq
    $rj | Add-Member -Force -NotePropertyName fqAccepted -NotePropertyValue $acc.accepted; $rj | Add-Member -Force -NotePropertyName fqTotal -NotePropertyValue $acc.total
    $rj | ConvertTo-Json | Set-Content "$dir\round.json"
    "$Name : forensics $($acc.accepted) of $($acc.total) accepted before the fixes$(if ($acc.missing) { " (not accepted: $($acc.missing -join ', '))" })"
    if ($acc.missing -and -not $AcceptAnyway) { throw "$Name : not every forensics answer is accepted; no fix has run. Correct the answers in $Config and run again, or pass -AcceptAnyway" }
  }
  $t1 = Get-Date
  Set-PvePhase $Name 'CP-Run (paste 2)'
  Start-PveStudentJob $id run "cd `$HOME\Desktop\$CpDir; [IO.File]::WriteAllBytes(`"`$PWD\cp-config.psd1`",[Convert]::FromBase64String('$b64')); powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone"
  Wait-PveStudentJob $id run (Get-PveStepMinutes $dl 45) -Soft:($null -ne $dl) | Set-Content "$dir\run.out"
  $runSec = [int]((Get-Date) - $t1).TotalSeconds
  $ko = if ($KeepOpen) { @{ KeepOpen = $true } } else { @{} }
  Complete-PveRun $Name $runSec $SettleMinutes $Note @ko
}

function Complete-PveRun([string]$Name, [int]$RunSec = 0, [int]$SettleMinutes = 3, [string]$Note = '', [switch]$KeepOpen) {
  # After paste 2: wait for the score to reach max or stop moving, end the round, collect, append to results.ndjson.
  # Settling presses the engine's own "Score now" (POST /score, a competitor's button) between reads, so "stopped moving"
  # means at least two more full scoring passes with the same score and $SettleMinutes with no change. Re-runnable.
  $v = Get-PveVm $Name; Assert-PveOpenRound $v -Again; $id = $v.vmid; $dir = $v.round; $rj = Get-Content "$dir\round.json" -Raw | ConvertFrom-Json
  if (-not $RunSec -and (Test-Path "$dir\run.out")) { $RunSec = [int]((Get-Item "$dir\run.out").LastWriteTime - (Get-Item "$dir\cp-config.psd1").LastWriteTime).TotalSeconds }
  $runSec = $RunSec
  Assert-PveEngine $v 'after paste 2' $RunSec $Note { Get-PveReport $id } { Get-PveEngineState $id } { Get-PveEngineDetection $id }

  # Background windows (app updates, features, Defender scan) keep scoring after the main run: wait until max or quiet.
  Set-PvePhase $Name "settling: run done, waiting until the score hits max or stays put $SettleMinutes min (background windows still score)"
  # A window still working (a 20-minute LibreOffice MSI) can score after the score has stood still, so 'quiet' only counts
  # once every window the run started ("<title> running in a new window") has logged "===== <title>   finished"
  # (except the Defender scan window).
  $pendingProbe = @"
`$w = Join-Path (Get-ChildItem C:\Users\*\Desktop\$CpDir -Directory | Select-Object -First 1).FullName ''
`$started = @(Get-ChildItem `$w -Filter 'cp-log-*.txt' | Select-String -Pattern '\[\+\] (.+) running in a new window' | ForEach-Object { `$_.Matches[0].Groups[1].Value } | Where-Object { `$_ -notmatch 'Defender' } | Sort-Object -Unique)   # a full Defender scan runs for hours and scores nothing
`$errs = (Get-ChildItem C:\Users\*\Desktop\CP-Errors-*.txt -ErrorAction SilentlyContinue | Get-Content -ErrorAction SilentlyContinue) -join "``n"
@(`$started | Where-Object { `$errs -notmatch ('===== ' + [regex]::Escape(`$_) + '\s+finished') }).Count
"@
  $last = $null; $since = Get-Date; $same = 0; $hardEnd = (Get-Date).AddMinutes(45); $pending = 0; $rep = $null; $watch = @{ gone = 0 }
  if ($rj.deadline -and ([datetime]$rj.deadline).AddMinutes(5) -lt $hardEnd) { $hardEnd = ([datetime]$rj.deadline).AddMinutes(5) }   # the score is final at the deadline
  while ($true) {
    # One synchronous scoring pass, then its report. A failed read keeps the last good report: one agent blip at the
    # end must not record an empty score. Failed reads with the engine gone end the round as void.
    $r2 = try { Invoke-PveGuest $id 'Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/score | Out-Null; (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/report).Content' 900 | ConvertFrom-Json } catch { $null }
    if (-not $r2) { if (Add-PveEngineMiss $watch { Get-PveEngineState $id }) { Stop-PveVoidRound $v 'while the score settled' $RunSec $Note $watch.state { Get-PveEngineDetection $id } } }
    else {
      $rep = $r2; $watch.gone = 0
      $sig = "$($rep.points)/$($rep.penalties)"; if ($sig -ne $last) { $last = $sig; $since = Get-Date; $same = 0 } else { $same++ }
      if (($rep.points -ge $rep.max -and $rep.penalties -eq 0) -or $rep.time_up) { break }
      # A failed probe is "unknown", not "none": it never lets the round settle (the end that follows cannot be undone).
      $pending = try { [int](Invoke-PveGuest $id $pendingProbe 60 | Select-Object -Last 1) } catch { -1 }
      if ($pending -lt 0) { }
      elseif ($pending) { $since = Get-Date; $same = 0; Set-PvePhase $Name "settling: $pending background window(s) still working (app updates, features, Defender scan)" }
      elseif ($same -ge 2 -and ((Get-Date) - $since).TotalMinutes -ge $SettleMinutes) { break }
    }
    if ((Get-Date) -gt $hardEnd) { break }
    Start-Sleep 15
  }
  if (-not $rep) { throw "$Name : no score report from the engine while settling; run Complete-PveRun $Name again" }
  if ($KeepOpen -and (Save-PveAloneScore $dir $rep)) {
    Set-PvePhase $Name 'hunting live, the round stays open'
    "$Name : scripts alone $($rep.points + $rep.penalties)/$($rep.max). The round is still open$(if ($rj.deadline) { " until $(([datetime]$rj.deadline).ToString('HH:mm'))" }). Hunt with what a player sees, then end it with  Complete-PveRun $Name"; return
  }

  # End the round before anything shows the misses: the engine scores once more, then freezes the score for good, so
  # the row records the final score and nothing seen below can still change it. A frozen pass is instant, so /debug
  # after this does not cost another full pass.
  # An image built before the review page existed answers 404: it keeps the settled report and has no key to save.
  Set-PvePhase $Name 'ending the round (one last scoring pass), then collecting'
  $endScript = @'
try { Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/review -Body @{ confirm = 'end' } | Out-Null; $code = 200 }
catch { $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
@{ code = $code; rep = (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/api/report).Content } | ConvertTo-Json -Compress
'@
  try { $e = Invoke-PveGuest $id $endScript 1200 | ConvertFrom-Json }
  catch {
    $why = $_.Exception.Message.Trim()
    Assert-PveEngine $v 'when the round was ended' $RunSec $Note { Get-PveReport $id } { Get-PveEngineState $id } { Get-PveEngineDetection $id }
    throw "$Name : could not end the round ($why); nothing was collected. Run Complete-PveRun $Name again"
  }
  # time_up read after the end is true for every ended round: record whether the clock ran out from the settled report
  # (before the end) or the deadline itself, so a round that reached max early is not logged as timed out.
  $timeUp = [bool]$rep.time_up -or (Test-PveTimeUp $rj.deadline)
  $noReview = $e.code -eq 404
  if ($noReview) { Write-Warning "$Name : this image has no review page (built before it existed): the round stays open, and there is no answer key" }
  else {
    $r2 = $e.rep | ConvertFrom-Json
    if (-not $r2.ended) { throw "$Name : the engine did not end the round (HTTP $($e.code)); nothing was collected. Run Complete-PveRun $Name again" }
    $rep = $r2
  }
  $rep | ConvertTo-Json -Depth 6 | Set-Content "$dir\score.json"

  # Run log [t] timings, CP-Errors, coach debug view (misses: diagnosis only, after the run; never for a held-out scenario).
  $held = Test-PveHeldOut $v.scenario
  $guest = Invoke-PveGuest $id @"
`$w = Join-Path (Get-ChildItem C:\Users\*\Desktop\$CpDir -Directory | Select-Object -First 1).FullName ''
`$logs = Get-ChildItem `$w -Filter 'cp-log-*.txt' | Sort-Object LastWriteTime   # background windows (Defender, features) write their own logs: take the main run's
`$main = @(`$logs | Where-Object { Select-String -LiteralPath `$_.FullName -Pattern 'Automatic run finished' -SimpleMatch -Quiet })
`$log = if (`$main) { `$main[-1] } else { `$logs | Select-Object -Last 1 }
`$err = Get-ChildItem C:\Users\*\Desktop\CP-Errors-*.txt | Sort-Object LastWriteTime | Select-Object -Last 1
`$dbg = $(if ($held) { "''" } else { "(Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/debug -Body @{ pass = '$($v.coachDebugPassphrase)' }).Content" })
@{ log = if (`$log) { [IO.File]::ReadAllText(`$log.FullName) }; errors = if (`$err) { [IO.File]::ReadAllText(`$err.FullName) }; debug = `$dbg } | ConvertTo-Json -Compress
"@ 600 | ConvertFrom-Json   # /debug's pass is frozen now: it returns at once
  if (-not $held -and $guest.debug -notmatch '<tr>') { Write-Warning "$Name : /debug gave no check table (wrong passphrase in vms\$Name.json?): misses not recorded" }
  Set-Content "$dir\cp-log.txt" $guest.log; Set-Content "$dir\cp-errors.txt" $guest.errors; if (-not $held) { Set-Content "$dir\debug.html" $guest.debug }
  $misses = @(Get-PveMisses $guest.debug)
  $timings = @("$($guest.log)" -split "`r?`n" | Where-Object { $_ -match '^\[t\]' } | ForEach-Object { $_.Trim() })
  $tk = Get-PveToolkitRecord $dir
  $commit = if ($tk.toolkitCommit) { $tk.toolkitCommit.Substring(0, 7) } else { git -C $CpRepo rev-parse --short HEAD }   # toolkitCommit $null in the row = this is only the local checkout's commit
  $row = [ordered]@{
    ts = (Get-Date).ToString('o'); name = $Name; scenario = $v.scenario; seed = $v.seed; os = $v.os
    score = $rep.points + $rep.penalties; points = $rep.points; penalties = $rep.penalties; max = $rep.max; found = $rep.found; scored = $rep.scored
    pct = if ($rep.max) { [math]::Round(100 * ($rep.points + $rep.penalties) / $rep.max, 1) } else { 0 }
    roundSec = $rep.elapsed; forensicsSec = $rj.forensicsSec; runSec = $runSec; totalSec = [int]((Get-Date) - [datetime]$rj.started).TotalSeconds
    timeLimit = $rep.time_limit; timeUp = $timeUp
    timings = $timings; misses = $misses; scriptsCommit = $commit; note = $Note; dir = $dir
  }
  Add-PveAloneScore $row $dir
  Add-PveRoundFields $row $guest.debug $CpZip
  $row | ConvertTo-Json -Compress -Depth 6 | Add-Content $Results
  $v = Get-PveVm $Name; $v.status = 'played'; $v.phase = ''; Save-PveVm $v
  "$Name : $($row.score)/$($row.max) ($($row.pct)%)  round $([int]($rep.elapsed / 60)) min, run $([int]($runSec / 60)) min"
  "Recorded as: $(Get-PveRoundLabel $row)"; Get-PveCoverageLine $row
  if ($misses) { 'MISSES:'; $misses | ForEach-Object { "  $_" } }
  if (-not $noReview -and -not $held) { Save-PveAnswerKey $Name }   # the round is already ended: this fetches the key
}

function Save-PveAnswerKey([string]$Name) {
  # Ends the round on the image (the score freezes), then saves /review/key. Nothing here runs at build time.
  $v = Get-PveVm $Name; $id = $v.vmid
  $dir = Join-Path $RepoDir 'coach-keys'
  New-Item -ItemType Directory -Force $dir | Out-Null
  $script = @'
Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1:8640/review -Body @{ confirm = 'end' } | Out-Null
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8640/review/key).Content
'@
  $html = Invoke-PveGuest $id $script 600   # ending the round runs one last full scoring pass: minutes on a domain controller
  if ($html -notmatch '(?i)<html') { throw "no answer key from /review/key for $Name. The round may still be open, or this image was built with --no-review." }
  $out = Join-Path $dir "$Name.key.html"
  Set-Content -Encoding utf8 $out $html
  "Answer key: $out"
}
