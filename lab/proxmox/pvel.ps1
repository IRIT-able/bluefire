# Bluefire LINUX practice VMs on Ian's Proxmox cluster (pool colby-linux). PowerShell 7 on a Linux controller:
#   . ./lab/proxmox/pvel.ps1
#   Once per OS:  New-PveLinuxTemplate ubuntu2404   (unattended install, ~30-60 min)  then  Complete-PveLinuxTemplate ubuntu2404
#   Build:        New-PveLinuxPracticeVms <blind scenario>, <blind scenario>   (public ones are refused; -AllowPublic for engine and build tests)
#   A round:      Start-PveLinuxRound <name> ; write config.conf from rounds/<dir>/readme.txt + audit.txt ; Invoke-PveLinuxRun <name> <config.conf>
# Reuses pve.ps1's API layer (token, tasks, uploads, power, guest agent ping, per-VM state files, results.ndjson).
# Every ISO this side creates is named bfl-*; bf-* ISOs belong to the Windows side and are never touched here.
. (Join-Path $PSScriptRoot 'pve.ps1')
$LinDir   = Join-Path $PSScriptRoot 'linux'
$OsIsoDir = if ($env:BFL_ISODIR) { $env:BFL_ISODIR } else { Join-Path $HOME 'bfl-iso' }   # verified vendor ISOs (fetched once)
$CpTarUrl = 'https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/main.tar.gz'
$CpDirL   = 'cp-linux-hardening-main'
# Rounds normally download cp-linux-hardening main. To test fixes that are not merged yet, set cpBranch in pve.json
# (or $env:BFL_CPBRANCH) to a branch of the local checkout ($env:BFL_CPREPO, default ~/cp-linux-hardening): it is
# copied into the VM through the guest agent instead, and its commit is what results.ndjson records.
$CpRepo = if ($env:BFL_CPREPO) { $env:BFL_CPREPO } else { Join-Path $HOME 'cp-linux-hardening' }
# Hand-made scenarios hold their answers, so they live outside the public scenarios/ folder (git-excluded).
# Read from $RepoDir at each call, so a blind tree swapped in after loading (and passed into build jobs) is used.
function Get-PveScenarioFile([string]$Scenario) {
  $dirs = @((Join-Path $RepoDir 'scenarios'), (Join-Path $RepoDir 'lab/scenarios-hand'))
  foreach ($d in $dirs) { $f = Join-Path $d "$Scenario.yaml"; if (Test-Path $f) { return $f } }
  throw "no scenario $Scenario in $($dirs -join ', ')"
}
function Get-PveCpBranch([switch]$Bsd) {
  # FreeBSD rounds use cpBranchBsd (the FreeBSD scripts are on their own branch) when it is set.
  if ($Bsd -and (Get-PveCfg).cpBranchBsd) { return (Get-PveCfg).cpBranchBsd }
  if ($env:BFL_CPBRANCH) { $env:BFL_CPBRANCH } else { (Get-PveCfg).cpBranch }
}
$script:PveBsdIds = @{}
function Test-PveIdBsd([int]$Id) { # is this VM FreeBSD (ostype other)? cached per id
  if (-not $script:PveBsdIds.ContainsKey($Id)) { $script:PveBsdIds[$Id] = ((Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/config").ostype -eq 'other') }
  $script:PveBsdIds[$Id]
}
function Get-PveHttpCmd([int]$Id, [string]$Url, [string]$Post) {
  # Shell command printing an engine URL: wget on Linux; on FreeBSD fetch for GET and python3 for POST (fetch cannot post).
  if (Test-PveIdBsd $Id) {
    if ($Post) { return "/usr/local/bin/python3 -c 'import sys,urllib.request as u; sys.stdout.write(u.urlopen(sys.argv[1], sys.argv[2].encode()).read().decode())' '$Url' '$Post'" }
    return "fetch -qo - '$Url'"
  }
  if ($Post) { "wget -qO- --post-data '$Post' '$Url'" } else { "wget -qO- '$Url'" }
}
function Get-PveHttpCodeCmd([int]$Id, [string]$Url, [string]$Post) {
  # Shell command POSTing to an engine URL and printing only the final HTTP status (redirects followed; 0 = no answer).
  if (Test-PveIdBsd $Id) {
    return "/usr/local/bin/python3 -c 'import sys,urllib.request as u,urllib.error as E
try: u.urlopen(sys.argv[1], sys.argv[2].encode()); print(200)
except E.HTTPError as e: print(e.code)
except Exception: print(0)' '$Url' '$Post'"
  }
  "wget -S -qO /dev/null --post-data '$Post' '$Url' 2>&1 | awk '/^  HTTP\//{c=`$2} END{print c+0}'"
}
function Get-PveB64Decode([int]$Id) { if (Test-PveIdBsd $Id) { "/usr/local/bin/python3 -c 'import sys,base64; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'" } else { 'base64 -d' } }
function Send-PveLinuxToolkit([int]$Id) { # -> short commit of the copied branch, or $null when rounds use GitHub main
  $br = Get-PveCpBranch -Bsd:(Test-PveIdBsd $Id)
  if (-not $br) { return $null }
  $commit = (git -C $CpRepo rev-parse --short=7 $br).Trim()
  if ($LASTEXITCODE) { throw "cpBranch '$br' is not a branch of $CpRepo" }
  $tmp = [IO.Path]::GetTempFileName()
  try {
    bash -c "git -C '$CpRepo' archive --prefix=$CpDirL/ '$br' | gzip -9 > '$tmp'"
    $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($tmp))
  } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
  if (Test-PveIdBsd $Id) { Send-PveBsdToolkitCd $Id $br $commit; return "$br@$commit" }
  Invoke-PveGuestSh $Id "rm -f /home/$TplUser/.cptk.b64.*" 30 | Out-Null
  $n = 0
  for ($i = 0; $i -lt $b64.Length; $i += 40000) {   # the file-write API takes about 60 KB per call
    Write-PveGuestFile $Id ("/home/$TplUser/.cptk.b64.{0:d3}" -f $n) $b64.Substring($i, [Math]::Min(40000, $b64.Length - $i)); $n++
  }
  Invoke-PveGuestSh $Id "chmod 644 /home/$TplUser/.cptk.b64.*" 30 | Out-Null
  "$br@$commit"
}
# FreeBSD's qemu-ga hangs (until a reboot) on an agent message of about 4 KB or more, so a file write must stay well
# under that: small files are written in pieces and joined in the guest, and the toolkit comes on a CD instead.
$BsdChunk = 1200
$LinuxChunk = 40000   # Proxmox takes at most 61440 characters per file write; paste 2 carries the whole config.conf as base64
$BflVolLog = Join-Path $PSScriptRoot 'bfl-volumes.ndjson'   # every bfl- volume this side uploads (never committed)
function Write-PveLinuxGuestFile([int]$Id, [string]$Path, [string]$Text) {
  $size = if (Test-PveIdBsd $Id) { $BsdChunk } else { $LinuxChunk }
  if ($Text.Length -le $size) { Write-PveGuestFile $Id $Path $Text; return }
  Invoke-PveGuestSh $Id "rm -f '$Path'.bfpart*" 30 | Out-Null   # pieces of a write that broke off would be joined in too
  $n = 0
  for ($i = 0; $i -lt $Text.Length; $i += $size) { Write-PveGuestFile $Id ("$Path.bfpart{0:d3}" -f $n) $Text.Substring($i, [Math]::Min($size, $Text.Length - $i)); $n++ }
  Invoke-PveGuestSh $Id "cat '$Path'.bfpart* > '$Path' && rm -f '$Path'.bfpart*" 30 | Out-Null
}
function Send-PveBsdToolkitCd([int]$Id, [string]$Br, [string]$Commit) {
  # bfl-cptk-<commit>.iso (label CPTK) with cptk.tgz, put in the VM's CD drive (ide2, present since the round's boot).
  # The round's commands copy it to ~/.cptk.tgz with sudo. Kept on colby-storage for re-use; recorded in $BflVolLog.
  $iso = Join-Path $IsoDir "bfl-cptk-$Commit.iso"
  if (-not (Test-Path $iso)) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) "bfl-cptk-$Commit"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $dir | Out-Null
    bash -c "git -C '$CpRepo' archive --prefix=$CpDirL/ '$Br' | gzip -9 > '$dir/cptk.tgz'"
    New-IsoFromFolder $dir "$iso.part" 'CPTK'; Remove-Item $dir -Recurse -Force; Move-Item "$iso.part" $iso
  }
  $st = (Get-PveCfg).isoStorage; $vol = "${st}:iso/bfl-cptk-$Commit.iso"
  $had = Invoke-Pve GET "$(Get-PveNodePath)/storage/$st/content?content=iso" | Where-Object volid -eq $vol
  $vol = Send-PveFile $iso $st iso
  if (-not $had) { @{ ts = (Get-Date).ToString('o'); vol = $vol; why = 'FreeBSD toolkit CD' } | ConvertTo-Json -Compress | Add-Content $BflVolLog }
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$Id/config" @{ ide2 = "$vol,media=cdrom" } | Out-Null
  Start-Sleep 5
  # The exit status is the copy's, not umount's: a failed copy must fail here, not as a missing toolkit later.
  # Right after a build the copy sometimes hangs in the guest; the same command run again works, so try three times.
  $sh = "mkdir -p /mnt/cptk; umount -f /mnt/cptk 2>/dev/null; { mount_cd9660 /dev/cd0 /mnt/cptk && cp /mnt/cptk/cptk.tgz /home/$TplUser/.cptk.tgz && chown ${TplUser}:${TplUser} /home/$TplUser/.cptk.tgz; }; rc=`$?; umount /mnt/cptk 2>/dev/null; exit `$rc"
  for ($i = 1; ; $i++) {
    try { Invoke-PveGuestSh $Id $sh 60 | Out-Null; break }
    catch { if ($i -ge 3 -or "$_" -notmatch 'still running after') { throw }; "  toolkit upload: try $i hung, trying again" | Out-Host; Start-Sleep 15 }
  }
}
$LinuxOs  = [ordered]@{
  # os key = template key in pve.json; iso = vendor file in $OsIsoDir (also on colby-storage as bfl-os-<iso>)
  ubuntu2404 = @{ iso = 'ubuntu-24.04.5.1-desktop-amd64.iso'; method = 'autoinstall'; target = 'ubuntu', '24.04' }
  ubuntu2204 = @{ iso = 'ubuntu-22.04.5-desktop-amd64.iso'; method = 'ubiquity'; target = 'ubuntu', '22.04' }
  debian12   = @{ iso = 'debian-12.15.0-amd64-netinst.iso'; method = 'debian'; target = 'debian', '12' }
  mint213    = @{ iso = 'linuxmint-21.3-cinnamon-64bit.iso'; method = 'ubiquity'; target = 'mint', '21' }
  mint22     = @{ iso = 'linuxmint-22.3-cinnamon-64bit.iso'; method = 'ubiquity'; target = 'mint', '22' }
  # FreeBSD: bsdinstall scripted install (UFS), Xfce + LightDM on the first boot. Proxmox ostype 'other' (counted as a
  # Linux slot by the cap hookscript). bash lives in /usr/local/bin there.
  freebsd15  = @{ iso = 'FreeBSD-15.2-RELEASE-amd64-disc1.iso'; method = 'bsdinstall'; target = 'freebsd', '15'; ostype = 'other' }
}
function Test-PveBsdOs([string]$Os) { $LinuxOs[$Os].method -eq 'bsdinstall' }
$GuestShellL = @{}   # vmid -> bash path in the guest (FreeBSD: /usr/local/bin/bash)
function Get-PveGuestShell([int]$Id) {
  if (-not $GuestShellL.ContainsKey($Id)) {
    $os = try { (Invoke-Pve GET "$(Get-PveNodePath)/qemu/$Id/config").ostype } catch { 'l26' }
    $GuestShellL[$Id] = if ($os -eq 'other') { '/usr/local/bin/bash' } else { '/bin/bash' }
  }
  $GuestShellL[$Id]
}
$LinuxDiskGB = 25

# ---------- guest agent, Linux side ----------
$BsdMaxCommand = 1000   # characters; quoting and the request around them come on top
function Invoke-PveGuestSh([int]$Id, [string]$Script, [int]$TimeoutSec = 300) {
  # bash inside the guest as root. Returns stdout; throws if it exits non-zero. Same retry rules as Invoke-PveGuest.
  # FreeBSD: the agent's port is a terminal at 9600 baud that takes one line of about 1900 bytes, and a request is one line. A
  # longer one kills the agent until the next reboot. So a long command goes over as a file, in pieces, and only its call is sent.
  if ($Script.Length -gt $BsdMaxCommand -and (Test-PveIdBsd $Id)) {
    $f = "/tmp/.bf-$([guid]::NewGuid().ToString('n').Substring(0, 10))"; Write-PveLinuxGuestFile $Id $f $Script
    $Script = "$(Get-PveGuestShell $Id) $f; r=`$?; rm -f $f; exit `$r"
  }
  $tag = New-PveGuestTag; $Script = "echo '$tag'`n$Script"   # Wait-PveGuestAnswer: an old answer under the same process number is dropped
  for ($i = 1; ; $i++) {
    try { $r = Invoke-Pve POST "$(Get-PveNodePath)/qemu/$Id/agent/exec" @{ command = @((Get-PveGuestShell $Id), '-c', $Script) }; break }
    catch { if ($i -ge 4 -or "$_" -notmatch 'got timeout|guest agent is not running') { throw }; Start-Sleep 20 }
  }
  $script:PveMs = 125
  $s = Wait-PveGuestAnswer $Id $r.pid $tag (Get-Date).AddSeconds($TimeoutSec) { Start-Sleep -Milliseconds $script:PveMs; $script:PveMs = [math]::Min(1000, $script:PveMs * 2) }
  if (-not $s.exited) { throw "guest command still running after $TimeoutSec s" }
  if ($s.exitcode) { throw "guest command exited $($s.exitcode): $($s.'err-data') $($s.'out-data')" }
  "$($s.'out-data')".TrimEnd()
}

# ---------- templates: unattended desktop installs from the vendor ISOs ----------
function Get-PveLinuxOs([string]$Scenario) {
  # Template key for a scenario, from its target: {os: ubuntu, versions: ["24.04"]}.
  $y = Get-Content (Get-PveScenarioFile $Scenario) -Raw
  # The same YAML in other spellings counts too: quoted keys and values, or the two keys on lines of their own.
  if ($y -notmatch '(?m)^["'']?target["'']?:\s*\{?\s*["'']?os["'']?:\s*["'']?(\w+)["'']?\s*,?\s*["'']?versions["'']?:\s*(?:\[|-)\s*["'']?([\d.]+)') { throw "$Scenario has no Linux target" }
  $os = $Matches[1]; $ver = $Matches[2]
  foreach ($k in $LinuxOs.Keys) { $t = $LinuxOs[$k].target; if ($t[0] -eq $os -and ($ver -eq $t[1] -or $ver.StartsWith("$($t[1])."))) { return $k } }
  throw "no Linux template for $os $ver"
}

function Edit-PveBootCfg([string]$Text, [string]$Method) {
  # Kernel lines of the install CD's grub.cfg: boot straight into the unattended install.
  $add = @{ autoinstall = 'autoinstall noprompt'; ubiquity = 'automatic-ubiquity noprompt file=/cdrom/preseed/bf.seed'
            debian = 'auto=true priority=critical locale=en_US.UTF-8 keymap=us preseed/file=/cdrom/preseed.cfg' }[$Method]
  $lines = foreach ($l in $Text -split "`n") {
    if ($l -match '^\s*linux(efi)?\s') {
      $l = $l -replace '\s(file=/cdrom/preseed/\S+|maybe-ubiquity|only-ubiquity)', ''
      if ($l -match '\s---?(\s|$)') { $l -replace '\s(---?)(\s|$)', " $add `$1`$2" } else { "$l $add" }
    } elseif ($l -match '^\s*set\s+timeout=') { $l -replace 'timeout=\S+', 'timeout=3' }
    else { $l }
  }
  $out = $lines -join "`n"
  if ($out -notmatch '(?m)^\s*set\s+timeout=') { $out = "set timeout=3`n" + $out }   # Debian's menu waits forever otherwise
  $out
}

function New-PveLinuxInstallIso([string]$Os, [string]$Out) {
  # The vendor ISO plus the answer file, /bf (first-boot setup + launcher) and an unattended grub.cfg (UEFI boot).
  # It holds the student password hash: Complete-PveLinuxTemplate deletes it from colby-storage.
  $o = $LinuxOs[$Os]; $src = Join-Path $OsIsoDir $o.iso
  if (-not (Test-Path "$src.ok")) { throw "$src is missing or not verified (fetch it first)" }
  $hash = (Get-PveStudentPassword | & openssl passwd -6 -stdin).Trim(); if ($LASTEXITCODE -or $hash -notmatch '^\$6\$') { throw 'openssl passwd failed' }
  $w = Join-Path ([IO.Path]::GetTempPath()) "bfl-inst-$Os"; Remove-Item $w -Recurse -Force -ErrorAction SilentlyContinue
  if ($o.method -eq 'bsdinstall') {
    # bsdinstall runs /etc/installerconfig from the install media by itself (rc.local); the loader needs no edit.
    New-Item -ItemType Directory $w | Out-Null
    (Get-Content (Join-Path $PveDir 'freebsd/installerconfig') -Raw).Replace('{{HOST}}', "tpll-$Os").Replace('{{HASH}}', $hash) | Set-Content "$w/installerconfig" -NoNewline
    Remove-Item "$Out.part" -Force -ErrorAction SilentlyContinue
    # FreeBSD's El Torito images are not files in the ISO tree, so the image cannot be rebuilt (replay); instead the
    # file is appended as a new session to a copy, and the boot images stay where they are (keep).
    Copy-Item $src "$Out.part"
    $x = & xorriso -dev "$Out.part" -map "$w/installerconfig" /etc/installerconfig -boot_image any keep -commit 2>&1
    if ($LASTEXITCODE) { throw "xorriso remaster of $($o.iso) failed: $($x | Select-Object -Last 5 | Out-String)" }
    Move-Item "$Out.part" $Out -Force; Remove-Item $w -Recurse -Force; return
  }
  New-Item -ItemType Directory "$w/bf" | Out-Null
  foreach ($f in 'firstboot.sh', 'bf-firstboot.service', 'bf-launch', 'bf-launch.service') { Copy-Item (Join-Path $LinDir $f) "$w/bf/" }
  $fill = { param($t) $t.Replace('{{HOST}}', "tpll-$Os").Replace('{{HASH}}', $hash) }
  $map = @('-map', "$w/bf", '/bf')
  switch ($o.method) {
    'autoinstall' { (& $fill (Get-Content (Join-Path $LinDir 'autoinstall.yaml') -Raw)) | Set-Content "$w/autoinstall.yaml" -NoNewline; $map += '-map', "$w/autoinstall.yaml", '/autoinstall.yaml' }
    'debian'      { (& $fill (Get-Content (Join-Path $LinDir 'debian.preseed') -Raw)) | Set-Content "$w/preseed.cfg" -NoNewline; $map += '-map', "$w/preseed.cfg", '/preseed.cfg' }
    'ubiquity' {
      # Keep the ISO's own seed (Mint sets its defaults there), then ours.
      $orig = & xorriso -indev $src -find /preseed -name '*.seed' 2>$null | Where-Object { $_ -match "'(/preseed/[^']+\.seed)'" } | ForEach-Object { $Matches[1] } | Where-Object { $_ -match 'linuxmint\.seed$|/ubuntu\.seed$' } | Select-Object -First 1
      $base = if ($orig) { & xorriso -osirrox on -indev $src -extract $orig "$w/orig.seed" 2>$null | Out-Null; & chmod u+w "$w/orig.seed"; Get-Content "$w/orig.seed" -Raw } else { '' }
      ($base + "`n" + (& $fill (Get-Content (Join-Path $LinDir 'ubiquity.seed') -Raw))) | Set-Content "$w/bf.seed" -NoNewline
      $map += '-map', "$w/bf.seed", '/preseed/bf.seed'
    }
  }
  & xorriso -osirrox on -indev $src -extract /boot/grub/grub.cfg "$w/grub.cfg" 2>$null | Out-Null
  if (-not (Test-Path "$w/grub.cfg")) { throw "$($o.iso) has no /boot/grub/grub.cfg" }
  & chmod u+w "$w/grub.cfg"   # extracted read-only, like everything on an ISO
  (Edit-PveBootCfg (Get-Content "$w/grub.cfg" -Raw) $o.method) | Set-Content "$w/grub.cfg" -NoNewline
  $map += '-map', "$w/grub.cfg", '/boot/grub/grub.cfg'
  Remove-Item "$Out.part" -Force -ErrorAction SilentlyContinue
  $x = & xorriso -indev $src -outdev "$Out.part" @map -boot_image any replay 2>&1
  if ($LASTEXITCODE) { throw "xorriso remaster of $($o.iso) failed: $($x | Select-Object -Last 5 | Out-String)" }
  Move-Item "$Out.part" $Out -Force
  Remove-Item $w -Recurse -Force
}

function New-PveLinuxTemplate([ValidateScript({ $LinuxOs.Contains($_) })][string]$Os) {
  # Remaster + upload the install CD, create tplL-<os> in colby-linux (ostype l26, UEFI, 4 cores / 6 GB, 25 GB disk) and
  # boot it. The installer reboots into the new system, bf-firstboot sets it up and powers off: then Complete-PveLinuxTemplate.
  $c = Get-PveCfg
  $iso = Join-Path $IsoDir "bfl-tplinst-$Os.iso"
  New-PveLinuxInstallIso $Os $iso
  try { $inst = Send-PveFile $iso $c.isoStorage iso -Replace } finally { Remove-Item $iso -Force }   # holds the password hash; -Replace: a left-over CD from an earlier attempt is stale
  $id = [int](Invoke-Pve GET '/cluster/nextid')
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu" @{
      vmid = $id; name = "tplL-$Os"; pool = $c.pool; ostype = $(if ($LinuxOs[$Os].ostype) { $LinuxOs[$Os].ostype } else { 'l26' }); machine = 'q35'; bios = 'ovmf'; cpu = 'x86-64-v2-AES'
      cores = $c.cores; memory = $c.memoryMB; balloon = 0; scsihw = 'virtio-scsi-single'
      efidisk0 = "$($c.storage):1,efitype=4m,pre-enrolled-keys=0,format=qcow2"; scsi0 = "$($c.storage):$LinuxDiskGB,format=qcow2,discard=on,ssd=1"
      ide2 = "$inst,media=cdrom"; net0 = $c.net; vga = 'std'; agent = '1'; boot = 'order=scsi0;ide2' })
  $f = Join-Path $PveDir 'pve.json'; $j = Get-Content $f -Raw | ConvertFrom-Json -AsHashtable
  if (-not $j.newTemplates) { $j.newTemplates = @{} }; $j.newTemplates[$Os] = $id; $j | ConvertTo-Json | Set-Content $f; $script:PveCfg = $null
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  "tplL-$Os = VM $id installing from $inst. It powers off when the first-boot setup is done: Complete-PveLinuxTemplate $Os"
}

$TemplateProbeL = @'
u=$(getent passwd student | cut -d: -f1); g=$(id -nG student 2>/dev/null)
printf '{"user":"%s","sudo":%s,"launch":%s,"agent":"%s","practice":%s,"firstboot":"%s","os":"%s","dm":"%s","autologin":%s,"others":"%s"}\n' \
  "$u" "$(echo " $g " | grep -q ' sudo ' && echo true || echo false)" \
  "$(systemctl is-enabled bf-launch.service >/dev/null 2>&1 && test -x /usr/local/sbin/bf-launch && echo true || echo false)" \
  "$(systemctl is-active qemu-guest-agent)" "$(test -e /etc/bluefire-practice-vm && echo true || echo false)" \
  "$(grep -ao 'BF-FIRSTBOOT-DONE\|BF-FIRSTBOOT-FAILED.*' /var/log/bf-firstboot.log 2>/dev/null | grep -v '^+' | tail -n1 | tr -d '"\\')" "$(. /etc/os-release; echo "$ID $VERSION_ID")" \
  "$(basename "$(cat /etc/X11/default-display-manager 2>/dev/null)")" \
  "$(grep -rqs '^autologin-user=student\|^AutomaticLogin=student' /etc/lightdm /etc/gdm3 && echo true || echo false)" \
  "$(awk -F: '$3>=1000 && $3<60000 && $1!="student"{printf "%s ",$1}' /etc/passwd)"
'@

$TemplateProbeB = @'
g=$(id -Gn student 2>/dev/null)
printf '{"user":"%s","sudo":%s,"launch":%s,"agent":"%s","practice":%s,"firstboot":"%s","os":"%s","dm":"%s","autologin":%s,"others":"%s"}\n' \
  "$(pw usershow student 2>/dev/null | cut -d: -f1)" \
  "$(echo " $g " | grep -q ' wheel ' && test -f /usr/local/etc/sudoers.d/wheel && echo true || echo false)" \
  "$(test -x /usr/local/etc/rc.d/bf_launch && test "$(sysrc -n bf_launch_enable)" = YES && echo true || echo false)" \
  "$(service qemu-guest-agent status >/dev/null 2>&1 && echo active || echo inactive)" "$(test -e /etc/bluefire-practice-vm && echo true || echo false)" \
  "$(grep -ao 'BF-FIRSTBOOT-DONE\|BF-FIRSTBOOT-FAILED.*' /var/log/bf-firstboot.log 2>/dev/null | grep -v '^+' | tail -n1 | tr -d '"\\')" "freebsd $(freebsd-version -u)" \
  "$(test "$(sysrc -n lightdm_enable 2>/dev/null)" = YES && echo lightdm)" \
  "$(grep -qs '^autologin-user=student' /usr/local/etc/lightdm/lightdm.conf && echo true || echo false)" \
  "$(awk -F: '$3>=1000 && $3<60000 && $1!="student"{printf "%s ",$1}' /etc/passwd)"
'@

function Complete-PveLinuxTemplate([ValidateScript({ $LinuxOs.Contains($_) })][string]$Os, [int]$WaitMinutes = 120) {
  # Wait for the install + first boot to power the VM off, boot it once to check it through the guest agent, then make
  # it generic (fresh machine-id per clone: DHCP leases key on it), drop the install CD, convert it to the template.
  $c = Get-PveCfg; $id = $c.newTemplates[$Os]; if (-not $id) { throw "no tplL-$Os being installed (New-PveLinuxTemplate $Os)" }
  $bsd = Test-PveBsdOs $Os; $probe = if ($bsd) { $TemplateProbeB } else { $TemplateProbeL }
  # Re-run after a stop part-way: a guest that already reports the first boot done needs no more waiting.
  $ready = (Get-PveStatus $id) -eq 'running' -and (Test-PveAgent $id) -and $(try { (Invoke-PveGuestSh $id $probe 60 | ConvertFrom-Json).firstboot -eq 'BF-FIRSTBOOT-DONE' } catch { $false })
  if (-not $ready -and -not (Wait-PveStopped $id $WaitMinutes)) { throw "tplL-$Os (VM $id) still running after $WaitMinutes min: look at its console" }
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ ide2 = 'none,media=cdrom'; boot = 'order=scsi0' } | Out-Null
  if (-not $ready) { Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start") }
  for ($boot = 1; ; $boot++) {
    # An installer that powered off instead of rebooting leaves the first-boot setup for this boot: it powers off again.
    if (-not (Wait-PveAgent $id 30)) { throw "tplL-$Os (VM $id): no guest agent: first-boot setup failed? (console, /var/log/bf-firstboot.log)" }
    $p = Invoke-PveGuestSh $id $probe 60 | ConvertFrom-Json
    if ($p.firstboot -eq 'BF-FIRSTBOOT-DONE' -or $boot -ge 2) { break }
    if (-not (Wait-PveStopped $id 60)) { throw "tplL-$Os (VM $id): first-boot setup still running after 60 min" }
    Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  }
  $bad = @()
  if ($p.user -ne 'student') { $bad += 'no student account' }; if (-not $p.sudo) { $bad += 'student is not an administrator (sudo/wheel)' }
  if (-not $p.launch) { $bad += 'bf-launch not installed' }; if ($p.practice) { $bad += '/etc/bluefire-practice-vm exists' }
  if ($p.firstboot -ne 'BF-FIRSTBOOT-DONE') { $bad += "first boot did not finish: $($p.firstboot)" }; if (-not $p.autologin) { $bad += 'no autologin' }
  if ($p.others.Trim()) { $bad += "extra accounts: $($p.others)" }
  if ($bad) { throw "tplL-$Os (VM $id, left running): $($bad -join '; ')" }
  if ($bsd) {
    # Generic per clone: hostid and host keys are made again on the next boot when missing; no DHCP lease kept.
    Invoke-PveGuestSh $id @'
rm -f /var/log/bf-firstboot.log /root/.bash_history /home/student/.bash_history /root/.sh_history /home/student/.sh_history
rm -f /etc/hostid /etc/ssh/ssh_host_* /var/db/dhclient.leases.* /var/log/qemu-ga.log
(sleep 2; shutdown -p now) >/dev/null 2>&1 &
'@ 60 | Out-Null
  } else {
  Invoke-PveGuestSh $id @'
rm -f /var/log/bf-firstboot.log /root/.bash_history /home/student/.bash_history
truncate -s0 /etc/machine-id; rm -f /var/lib/dbus/machine-id; ln -s /etc/machine-id /var/lib/dbus/machine-id
journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-time=1s >/dev/null 2>&1
(sleep 2; systemctl -i --no-block poweroff) >/dev/null 2>&1 &
'@ 60 | Out-Null
  }
  if (-not (Wait-PveStopped $id 5)) { Stop-PveVm $id }
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/template")
  # By name, not from ide2: a re-run after a stop part-way finds the CD already detached.
  $instVol = "$($c.isoStorage):iso/bfl-tplinst-$Os.iso"
  if (Invoke-Pve GET "$(Get-PveNodePath)/storage/$($c.isoStorage)/content?content=iso" | Where-Object volid -eq $instVol) { Remove-PveLinuxVolumes $instVol }
  $f = Join-Path $PveDir 'pve.json'; $j = Get-Content $f -Raw | ConvertFrom-Json -AsHashtable
  $j.templates[$Os] = $id; $j.newTemplates.Remove($Os); $j | ConvertTo-Json | Set-Content $f; $script:PveCfg = $null
  "tplL-$Os (VM $id, $($p.os), $($p.dm)) is now the $Os template (pve.json)"
}

# ---------- practice VMs ----------
function Get-PveLinuxToolsIso([switch]$Bsd) {
  # bfl-ptools-<hash>.iso (label BFTOOLS): dist/linux binaries + run.sh. Rebuilt and re-uploaded only when they change.
  # -Bsd: bfl-ptools-bsd-<hash>.iso with dist/freebsd binaries + run-freebsd.sh (the FreeBSD template's bf_launch runs it).
  $plat = if ($Bsd) { 'freebsd' } else { 'linux' }
  $runSrc = if ($Bsd) { Join-Path $PveDir 'freebsd/run-freebsd.sh' } else { Join-Path $LinDir 'run.sh' }
  $bins = (Join-Path $RepoDir "dist/$plat/bluefire"), (Join-Path $RepoDir "dist/$plat/bluefire-engine")
  foreach ($b in $bins) { if (-not (Test-Path $b)) { throw "$b missing: make $plat" } }
  $run = Get-Content $runSrc -Raw
  # Scenarios with packages: {deb_cache: ./debs} (relative to /root/bf/scenario.yaml) install offline from debs/.
  # FreeBSD scenarios use {pkg_cache: ./pkgs} instead, and run-freebsd.sh copies pkgs/ from the CD.
  $cache = if ($Bsd) { 'pkgs' } else { 'debs' }
  $debs = @(Get-ChildItem (Join-Path $RepoDir $cache) -File -ErrorAction SilentlyContinue | Sort-Object Name)
  $h = (@($bins | ForEach-Object { (Get-FileHash $_).Hash }) + @($debs | ForEach-Object { "$($_.Name):$($_.Length)" }) + $run) -join ''
  $h = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($h)))).Hash.Substring(0, 8).ToLower()
  $iso = Join-Path $IsoDir $(if ($Bsd) { "bfl-ptools-bsd-$h.iso" } else { "bfl-ptools-$h.iso" })
  if (-not (Test-Path $iso)) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) "bfl-ptools-cd-$plat-$PID"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $dir | Out-Null
    Copy-Item $bins $dir; Copy-Item $runSrc $dir; Set-Content "$dir/bftools.txt" "Bluefire tools CD ($plat)"
    & chmod 0755 "$dir/bluefire" "$dir/bluefire-engine" (Join-Path $dir (Split-Path $runSrc -Leaf))
    if ($debs) { New-Item -ItemType Directory "$dir/$cache" | Out-Null; Copy-Item $debs.FullName "$dir/$cache" }
    New-IsoFromFolder $dir "$iso.part$PID" 'BFTOOLS'; Remove-Item $dir -Recurse -Force
    Move-Item -Force "$iso.part$PID" $iso   # only a complete ISO gets the final name (parallel builders may race to it)
  }
  Send-PveFile $iso (Get-PveCfg).isoStorage iso
}

function New-PveLinuxScenarioIso([string]$Scenario, [int]$Seed, [string]$Name) {
  # bfl-scen-<name>.iso (label BFSCEN): scenario with you = student, meta.env, pass.txt.
  # The answer key stays on the image until Save-PveLinuxAnswerKey runs after the score. Returns @{ vol; pass }.
  $yaml = Set-PveScenarioTimeLimit (Set-PveScenarioStudent (Get-Content (Get-PveScenarioFile $Scenario) -Raw))
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "bfl-scen-$Name"; Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $tmp | Out-Null
  $scn = Join-Path $tmp 'scenario.yaml'; Set-Content $scn $yaml -NoNewline
  & $BfExe validate $scn | Out-Null; if ($LASTEXITCODE) { throw "$Scenario does not validate" }
  $pass = [guid]::NewGuid().ToString('N')
  Set-Content "$tmp/meta.env" "SEED=$Seed`nBF_HOSTNAME=$($Name.ToLower() -replace '[^a-z0-9-]', '')`n" -NoNewline
  Set-Content "$tmp/pass.txt" $pass -NoNewline
  $iso = Join-Path $IsoDir "bfl-scen-$Name.iso"; New-IsoFromFolder $tmp $iso 'BFSCEN'; Remove-Item $tmp -Recurse -Force
  try { $vol = Send-PveFile $iso (Get-PveCfg).isoStorage iso -Replace } finally { Remove-Item $iso }
  @{ vol = $vol; pass = $pass }
}

$BuildProbeL = @'
L=/var/log/bf-build.log
fail=$(grep -a 'BF-FAILED' $L 2>/dev/null | tail -n1 | tr -d '"\\')
last=$(grep -av '^\s*$' $L 2>/dev/null | grep -avE '__CHECKLINE__' | tail -n1 | tr -d '"\\' | cut -c1-200)
printf '{"host":"%s","launch":%s,"running":%s,"failed":"%s","last":"%s","bluefire":%s,"engine":"%s","readme":%s,"fq":%s}\n' \
  "$(hostname)" "$(test -e /etc/systemd/system/bf-launch.service && echo true || echo false)" \
  "$(systemctl is-active -q bf-launch.service && echo true || echo false)" "$fail" "$last" \
  "$(test -d /opt/bluefire && echo true || echo false)" "$(systemctl is-active bluefire-engine 2>/dev/null)" \
  "$(ls /home/*/Desktop/README.html 2>/dev/null | wc -l)" "$(ls /home/*/Desktop/Forensics\ Question*.txt 2>/dev/null | wc -l)"
'@

$BuildProbeB = @'
L=/var/log/bf-build.log
fail=$(grep -a 'BF-FAILED' $L 2>/dev/null | tail -n1 | tr -d '"\\')
last=$(grep -av '^[[:space:]]*$' $L 2>/dev/null | grep -avE '__CHECKLINE__' | tail -n1 | tr -d '"\\' | cut -c1-200)
printf '{"host":"%s","launch":%s,"running":%s,"failed":"%s","last":"%s","bluefire":%s,"engine":"%s","readme":%s,"fq":%s}\n' \
  "$(hostname)" "$(test -x /usr/local/etc/rc.d/bf_launch && echo true || echo false)" \
  "$(pgrep -qf '[r]un-freebsd.sh' && echo true || echo false)" "$fail" "$last" \
  "$(test -d /opt/bluefire && echo true || echo false)" "$(service bluefire_engine status >/dev/null 2>&1 && echo active || echo inactive)" \
  "$(ls /home/*/Desktop/README.html 2>/dev/null | wc -l | tr -d ' ')" "$(ls /home/*/Desktop/Forensics\ Question*.txt 2>/dev/null | wc -l | tr -d ' ')"
'@

function New-PveLinuxPracticeVm {
  param([Parameter(Mandatory)][string]$Scenario, [int]$Seed = (Get-Random -Minimum 1 -Maximum 99999), [string]$Name, [int]$TimeoutMinutes = 60, [switch]$AllowPublic)
  Assert-PveBlindScenario $Scenario -AllowPublic:$AllowPublic
  Get-PveScenarioFile $Scenario | Out-Null
  $os = Get-PveLinuxOs $Scenario; $tpl = (Get-PveCfg).templates[$os]; if (-not $tpl) { throw "no $os template yet (New-PveLinuxTemplate $os)" }
  if (-not $Name) { $Name = "bfl-$($Scenario -replace '-(hard|medium|easy)$', '')-s$Seed" }
  if (Test-Path (Join-Path $PveVmDir "$Name.json")) { throw "$Name already exists (Remove-PveVm $Name)" }
  $bsd = Test-PveBsdOs $os
  $tools = Get-PveLinuxToolsIso -Bsd:$bsd
  $scen = New-PveLinuxScenarioIso $Scenario $Seed $Name
  for ($i = 0; ; $i++) {   # nextid can race with a parallel build: retry
    $id = [int](Invoke-Pve GET '/cluster/nextid')
    $c = Get-PveCfg; $body = @{ newid = $id; name = $Name; pool = $c.pool; full = [int][bool]$c.fullClone }
    if ($c.fullClone) { $body.storage = $c.storage; $body.format = 'qcow2' }
    try { Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$tpl/clone" $body) 30; break }
    catch {
      if ($i -ge 5 -or "$_" -notmatch 'already exists|lock') {
        # A clone POST that timed out may still have made the VM: keep its state (failed) so Remove-PveVm deletes it and
        # its CD. Otherwise delete the CD now: it holds the debug passphrase.
        if (Test-PveCloneMade $id $Name) { Save-PveVm @{ name = $Name; vmid = $id; os = $os; linux = $true; bsd = $bsd; scenario = $Scenario; seed = $Seed; coachDebugPassphrase = $scen.pass; scenVol = $scen.vol; status = 'failed'; error = "clone did not finish: $_ (Remove-PveVm $Name)"; created = (Get-Date).ToString('o') } }
        else { Remove-PveLinuxVolumes $scen.vol }
        throw
      }
      Start-Sleep (Get-Random -Minimum 2 -Maximum 8)
    }
  }
  # State first: if anything below fails, Remove-PveVm can still find and delete this VM.
  $v = @{ name = $Name; vmid = $id; os = $os; linux = $true; bsd = $bsd; scenario = $Scenario; seed = $Seed; coachDebugPassphrase = $scen.pass; scenVol = $scen.vol; key = "coach-keys/$Name.key.html"; status = 'building'; created = (Get-Date).ToString('o') }
  Save-PveVm $v
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ ide2 = "$tools,media=cdrom"; ide3 = "$($scen.vol),media=cdrom"; memory = (Get-PveCfg).memoryMB; cores = (Get-PveCfg).cores; boot = 'order=scsi0' } | Out-Null
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  "$Name (VM $id, seed $Seed) building..."
  Complete-PveLinuxPracticeVm $Name $TimeoutMinutes
}

$BuildProbeL = $BuildProbeL.Replace('__CHECKLINE__', $PveCheckLineSh); $BuildProbeB = $BuildProbeB.Replace('__CHECKLINE__', $PveCheckLineSh)   # no check ids in "last"

function Complete-PveLinuxPracticeVm([string]$Name, [int]$TimeoutMinutes = 60) {
  # Accept the build only when the guest shows it: bf-launch gone (run.sh removes it on success), /opt/bluefire, the engine
  # running, README.html and the Forensics Question files. Then shut down, drop the CDs, delete the scenario CD, snapshot.
  $v = Get-PveVm $Name; $id = $v.vmid; $t0 = Get-Date; $end = $t0.AddMinutes($TimeoutMinutes); $kick = [datetime]::MinValue
  if (-not (Test-PveVmOurs $id $Name)) { throw "$Name : VM $id no longer exists" }
  $wantFq = (Get-Content (Get-PveScenarioFile $v.scenario) -Raw) -match 'type:\s*forensics\.'
  while ($true) {
    if ((Get-Date) -gt $end) { $v.status = 'timeout'; Save-PveVm $v; return "$Name : no finished build after $TimeoutMinutes min (Watch-PveLinuxVm $Name)$(Save-PveBuildLog $v)" }
    $p = try { Invoke-PveGuestSh $id $(if ($v.bsd) { $BuildProbeB } else { $BuildProbeL }) 60 | ConvertFrom-Json } catch { $null }   # null: booting
    if ($p.failed) { $v.status = 'failed'; $v.error = $p.failed; Save-PveVm $v; return "$Name FAILED: $($p.failed)  (VM left running; Watch-PveLinuxVm $Name)$(Save-PveBuildLog $v)" }
    if ($p -and -not $p.launch) {
      if ($p.bluefire -and $p.readme -and (-not $wantFq -or $p.fq)) { break }
      $v.status = 'failed'; $v.error = "bf-launch is gone but the build is incomplete: $($p | ConvertTo-Json -Compress)"; Save-PveVm $v
      return "$Name FAILED: $($v.error)$(Save-PveBuildLog $v)"
    }
    # bf-launch.service normally starts at boot; start it again when nothing runs (as the Windows side nudges bf-launch).
    if ($p -and -not $p.running -and ((Get-Date) - $kick).TotalMinutes -gt 4 -and ((Get-Date) - $t0).TotalMinutes -gt 3) {
      $kick = Get-Date; try { Invoke-PveGuestSh $id $(if ($v.bsd) { 'service bf_launch onestart' } else { 'systemctl start --no-block bf-launch.service' }) 30 | Out-Null } catch { }
    }
    Start-Sleep 10
  }
  "$Name built in $([int]((Get-Date) - $t0).TotalMinutes) min ($($p.fq) forensics questions, engine $($p.engine)); shutting down..."
  Stop-PveVm $id
  if ((Get-PveStatus $id) -ne 'stopped') { throw "$Name did not shut down" }
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ delete = 'ide2,ide3' } | Out-Null
  Remove-PveVolume $v.scenVol
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/snapshot" @{ snapname = 'practice' })
  $v.status = 'ready'; $v.buildMinutes = [int]((Get-Date) - [datetime]$v.created).TotalMinutes; Save-PveVm $v
  "DONE: $Name ready (snapshot 'practice'). Key: $($v.key)"
}

function Resume-PveLinuxPracticeVms([string[]]$Names, [int]$TimeoutMinutes = 60) {
  # Pick builds back up (e.g. after this shell died), one job each.
  $me = Join-Path $PveDir 'pvel.ps1'
  $jobs = foreach ($n in $Names) { Start-Job -Name $n { . $using:me; $RepoDir = $using:RepoDir; $BfExe = $using:BfExe; Complete-PveLinuxPracticeVm $using:n $using:TimeoutMinutes } }
  $jobs | Receive-Job -Wait -AutoRemoveJob -ErrorAction Continue   # one failed build must not hide the others' results
}

function New-PveLinuxPracticeVms([string[]]$Scenarios, [int]$TimeoutMinutes = 60, [switch]$AllowPublic) {
  Assert-PveBlindScenario $Scenarios -AllowPublic:$AllowPublic   # the whole batch, before the first upload
  # Several at once, one job each, as many at a time as the pool has room for (Start-PveJobQueue: the cluster's hookscript
  # stops the newest VM over the cap); the rest start as earlier ones finish.
  $me = Join-Path $PveDir 'pvel.ps1'
  # Upload each tools CD the batch needs once, before the jobs race for it (Linux and/or FreeBSD).
  $Scenarios | ForEach-Object { Test-PveBsdOs (Get-PveLinuxOs $_) } | Sort-Object -Unique | ForEach-Object { Get-PveLinuxToolsIso -Bsd:$_ | Out-Null }
  Start-PveJobQueue $Scenarios { $s = $args[0]; Start-Job -Name $s { . $using:me; $RepoDir = $using:RepoDir; $BfExe = $using:BfExe; New-PveLinuxPracticeVm $using:s -TimeoutMinutes $using:TimeoutMinutes -AllowPublic:$using:AllowPublic } }
}

function Watch-PveLinuxVm([string]$Name, [int]$Lines = 15) {
  $id = (Get-PveVm $Name).vmid
  "$Name (VM $id): $(Get-PveStatus $id)"
  # The build log names every check ($PveCheckLineSh): those lines stay off the host's screen, for blind play.
  try { Invoke-PveGuestSh $id "if [ -e /var/log/bf-build.log ]; then grep -avE '$PveCheckLineSh' /var/log/bf-build.log | tail -n $Lines; else echo '(no build log)'; fi" 60 } catch { '(guest agent not answering)' }
}

function Remove-PveLinuxVolumes([string[]]$Volumes) {
  # Delete only this side's ISOs (bfl-*); refuses anything else (bf-* belong to the Windows side).
  foreach ($vol in $Volumes) { if ($vol -notmatch '^[^:]+:iso/bfl-') { throw "refusing to delete $vol : not a bfl- volume" }; Remove-PveVolume $vol }
}

# ---------- a round (cp-linux-hardening, the way a competitor runs it: as the student, through sudo) ----------
function Get-PveBsdAliveCmd([string]$PidFile) {
  # True while the process in a daemon(8) pid file runs. Only what is built into sh: a practice image may have changed the
  # programs in it, and a wrong 'gone' here ends a job's wait while it still runs.
  "{ p=; read p <$PidFile; kill -0 `"`$p`"; } 2>/dev/null"
}
function Start-PveLinuxStudentJob([int]$Id, [string]$Tag, [string]$Script) {
  # Run $Script as the student in a detached systemd unit (bf-loop-<tag>), with `sudo -A` answered by a one-time askpass
  # helper (the student's own password, as a competitor would type it). Output in /run/bf-loop/<tag>.out, then .done.
  # The askpass helper must be executable, and Debian mounts /run noexec: it goes in the student's ~/.cache instead.
  # FreeBSD: no systemd; /var/run instead of /run, and the job runs under daemon(8) as the student. The PATH it gets can
  # be as short as /usr/bin:/bin, without sudo and python3 (/usr/local/bin). The missing folders go after it, so the
  # image's own PATH still comes first.
  $bsd = Test-PveIdBsd $Id
  $d = if ($bsd) { '/var/run/bf-loop' } else { '/run/bf-loop' }; $pw = Get-PveStudentPassword; $ask = "/home/$TplUser/.cache/bf-$Tag.ask"
  Invoke-PveGuestSh $Id "install -d -m 0700 -o $TplUser -g $TplUser $d /home/$TplUser/.cache; rm -f $d/$Tag.* $ask" 60 | Out-Null
  Write-PveLinuxGuestFile $Id "$ask" "#!/bin/sh`nprintf '%s\n' '$($pw.Replace("'", "'\''"))'`n"   # printf: dash's echo expands backslashes
  Write-PveLinuxGuestFile $Id "$d/$Tag.sh" @"
#!/usr/bin/env bash
rm -f "`$0"
echo $Tag >$d/step
export SUDO_ASKPASS=$ask HOME=/home/$TplUser USER=$TplUser LOGNAME=$TplUser$(if ($bsd) { ' PATH="$PATH:/sbin:/usr/sbin:/usr/local/sbin:/usr/local/bin"' })
cd ~
{
$Script
} >$d/$Tag.out 2>&1
echo `$? >$d/$Tag.rc
rm -f $ask
echo done >$d/$Tag.done
rm -f $d/step
"@
  if ($bsd) {
    Invoke-PveGuestSh $Id "$(Get-PveBsdAliveCmd "$d/$Tag.pid") && [ ! -e $d/$Tag.sh ] && exit 0; chown ${TplUser}:${TplUser} $d/$Tag.sh $ask; chmod 0700 $d/$Tag.sh $ask; daemon -f -u $TplUser -p $d/$Tag.pid /usr/local/bin/bash $d/$Tag.sh" 60 | Out-Null
  } else {
    # Already running and our script already gone (it deletes itself first): a start the agent timed out on did begin,
    # and the retry must not fail on it. An older job of the same tag still running (its new script is still there)
    # falls through, and systemd-run fails loudly instead of this run collecting the old job's output.
    # Nobody touches the keyboard here, and Debian's desktop then suspends the machine in the middle of a long job. Held off
    # until the next boot; best effort, a guest without it still plays.
    Invoke-PveGuestSh $Id "systemctl is-active -q bf-loop-awake || systemd-run --quiet --collect --unit bf-loop-awake systemd-inhibit --what=sleep:idle --who=bf-loop --why=unattended-round --mode=block sleep infinity 2>/dev/null; true" 60 | Out-Null
    Invoke-PveGuestSh $Id "systemctl is-active -q bf-loop-$Tag && [ ! -e $d/$Tag.sh ] && exit 0; chown ${TplUser}: $d/$Tag.sh $ask; chmod 0700 $d/$Tag.sh $ask; systemctl reset-failed bf-loop-$Tag 2>/dev/null; systemd-run --quiet --unit bf-loop-$Tag --uid=$TplUser --gid=$TplUser /bin/bash $d/$Tag.sh" 60 | Out-Null
  }
}

$PveJobRc = @{}   # tag -> exit status of the last student job with that tag ('' = it did not finish)
function Wait-PveLinuxStudentJob([int]$Id, [string]$Tag, [int]$Minutes, [switch]$Soft) {
  # -Soft: $Minutes is what is left of the round. Running out is the round ending, not an error: collect what is there.
  # The job's exit status ends up in $PveJobRc[$Tag].
  $bsd = Test-PveIdBsd $Id
  $d = if ($bsd) { '/var/run/bf-loop' } else { '/run/bf-loop' }; $end = (Get-Date).AddMinutes($Minutes); $gone = 0
  $alive = if ($bsd) { Get-PveBsdAliveCmd "$d/$Tag.pid" } else { "systemctl is-active -q bf-loop-$Tag" }
  while ($true) {
    $s = $(try { Invoke-PveGuestSh $Id "if [ -e $d/$Tag.done ]; then echo True; elif $alive; then echo False; else echo gone; fi" 60 } catch { 'busy' })
    if ($s -eq 'True') { break }
    if ($s -eq 'gone') { if (++$gone -ge 2) { Write-Warning "$Tag : the job ended without finishing; collecting what it left"; break } } else { $gone = 0 }
    if ((Get-Date) -gt $end) {
      if ($Soft) { Write-Warning "$Tag : the round's time ran out while it was still running; collecting what it wrote"; break }
      throw "$Tag still running after $Minutes min"
    }
    Start-Sleep $(if (((Get-Date) - $end.AddMinutes(-$Minutes)).TotalSeconds -lt 60) { 3 } else { 10 })   # short jobs end quickly
  }
  $PveJobRc[$Tag] = "$(try { Invoke-PveGuestSh $Id "cat $d/$Tag.rc 2>/dev/null; true" 60 } catch { '' })".Trim()
  Invoke-PveGuestSh $Id "cat $d/$Tag.out 2>/dev/null; rm -f $d/$Tag.* $d/step" 120
}

function Get-PveToolkitIdCmd([int]$Id, [string]$Stage) {
  # Shell (run in ~ as the student, cp-linux unpacked): writes 'commit <sha>' and every file's sha256 to the job folder,
  # then drops the archive. Always succeeds: this is bookkeeping, not part of the round.
  $d = if (Test-PveIdBsd $Id) { '/var/run/bf-loop' } else { '/run/bf-loop' }
  "{ { c=`$(gzip -dc .cptk.tgz 2>/dev/null | head -c 4096 | LC_ALL=C grep -ao 'comment=[0-9a-f]*' | head -n1); echo `"commit `${c#comment=}`"; s=sha256sum; command -v sha256sum >/dev/null || s='sha256 -r'; (cd cp-linux && find . -type f -print0 | xargs -0 `$s); } > $d/toolkit-$Stage.txt 2>/dev/null; rm -f .cptk.tgz; true; }"
}
function Read-PveLinuxToolkitManifest([int]$Id, [string]$Stage) {
  $d = if (Test-PveIdBsd $Id) { '/var/run/bf-loop' } else { '/run/bf-loop' }
  Invoke-PveGuestSh $Id "cat $d/toolkit-$Stage.txt" 60
}

$ForensicsSectionsL = 'questions', 'users', 'logins', 'ports', 'proc', 'history', 'trash', 'os'

function Get-PveLinuxTimings([string]$Log) {
  # [t] lines like CP-Run's: seconds per module, from the first and last time-stamped line under each module's header.
  $t = [ordered]@{}; $cur = $null
  foreach ($l in $Log -split "`r?`n") {
    if ($l -match '^== (\d+-[\w-]+\.sh)\s+mode=') { $cur = $Matches[1]; continue }
    if ($cur -and $l -match '^(\d\d:\d\d:\d\d) ') { $ts = [TimeSpan]::Parse($Matches[1]); if (-not $t.Contains($cur)) { $t[$cur] = @($ts, $ts) } else { $t[$cur][1] = $ts } }
  }
  foreach ($k in $t.Keys) { $s = ($t[$k][1] - $t[$k][0]).TotalSeconds; if ($s -lt 0) { $s += 86400 }; '[t] {0} {1}s' -f $k, [int]$s }
}

function Get-PveLinuxReport([int]$Id) { Invoke-PveGuestSh $Id (Get-PveHttpCmd $Id http://127.0.0.1:8640/api/report) 60 | ConvertFrom-Json }

function Get-PveLinuxEngineState([int]$Id) {   # like Get-PveEngineState
  $svc = if (Test-PveIdBsd $Id) { 'if service bluefire_engine onestatus >/dev/null 2>&1; then echo active; else echo inactive; fi' } else { 'systemctl is-active bluefire-engine.service || true' }
  $o = Invoke-PveGuestSh $Id "[ -f /opt/bluefire/bluefire-engine ] && echo file || echo nofile; $svc" 60
  $f, $s = "$o" -split '\s+' | Where-Object { $_ }
  if ($f -notin 'file', 'nofile' -or -not $s) { return }
  [pscustomobject]@{ service = @($s)[0]; file = $f -eq 'file' }
}

function Start-PveLinuxRound([string]$Name) {
  # Revert to 'practice', boot, press Start round once the engine is ready, then paste 1 as the student: download the
  # scripts (the hardening README's own command) and run the audit. Leaves readme.txt, audit.txt and the Forensics
  # Question files in a new rounds/ folder: write config.conf from them, then Invoke-PveLinuxRun.
  $v = Get-PveVm $Name; $id = $v.vmid
  if ($v.status -notin 'ready', 'played') { throw "$Name is $($v.status), not ready" }
  Set-PvePhase $Name 'reverting to practice and booting'
  if (-not (Test-PveVmOurs $id $Name)) { throw "$Name : VM $id no longer exists" }
  Stop-PveVm $id -Hard
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/snapshot/practice/rollback")
  Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ memory = (Get-PveCfg).memoryMB; cores = (Get-PveCfg).cores } | Out-Null
  # FreeBSD: an empty CD drive from boot, so the toolkit CD can be put in while it runs (a new drive is not hot-plugged).
  if (Test-PveIdBsd $id) { Invoke-Pve PUT "$(Get-PveNodePath)/qemu/$id/config" @{ ide2 = 'none,media=cdrom' } | Out-Null }
  Wait-PveTask (Invoke-Pve POST "$(Get-PveNodePath)/qemu/$id/status/start")
  if (-not (Wait-PveAgent $id 15)) { throw "$Name : guest agent never came up" }
  Set-PvePhase $Name 'waiting for the engine''s first scoring pass'
  $end = (Get-Date).AddMinutes(20)
  while ($true) {
    $r = try { Invoke-PveGuestSh $id (Get-PveHttpCmd $id http://127.0.0.1:8640/api/round) 30 | ConvertFrom-Json } catch { $null }
    if ($r.ready -or (Get-Date) -gt $end) { break }
    Start-Sleep 5
  }
  if (-not $r.ready) { throw "$Name : the engine was not ready after 20 min" }
  # The clock runs from here, as in a real round and as on Windows: the audit and writing config.conf count against
  # time_limit. A press the agent timed out on may still have reached the engine, so ask it before pressing again.
  for ($i = 0; $i -lt 6 -and $r.gated -and -not $r.started; $i++) {
    if ($i) { Start-Sleep 10 }
    try { Invoke-PveGuestSh $id "$(Get-PveHttpCmd $id http://127.0.0.1:8640/start 'team=') >/dev/null" 60 | Out-Null } catch { }
    $r2 = try { Invoke-PveGuestSh $id (Get-PveHttpCmd $id http://127.0.0.1:8640/api/round) 30 | ConvertFrom-Json } catch { $null }
    if ($r2) { $r = $r2 }
  }
  if ($r.gated -and -not $r.started) { throw "$Name : pressed Start round, but the engine says the round has not started" }
  $t0 = Get-Date
  # The engine's clock (time_limit, set from roundMinutes at build) bounds every step from here on.
  $dl = Get-PveRoundDeadline $(try { Get-PveLinuxReport $id } catch { $null }); $soft = $null -ne $dl
  $dir = Join-Path $Rounds ("$Name-{0:yyyyMMdd-HHmmss}" -f $t0); New-Item -ItemType Directory -Force $dir | Out-Null
  $html = Invoke-PveGuestSh $id "cat /home/$TplUser/Desktop/README.html" 60
  Set-Content "$dir/readme.html" $html
  Set-Content "$dir/readme.txt" ([Net.WebUtility]::HtmlDecode(($html -replace '(?s)<(script|style).*?</\1>', '' -replace '<(br|/p|/li|/h\d|/tr|/div)[^>]*>', "`n" -replace '<li[^>]*>', '  - ' -replace '<[^>]+>', '' -replace '(\r?\n\s*){3,}', "`n`n")).Trim())
  $fq = Invoke-PveGuestSh $id "cd /home/$TplUser/Desktop && for f in Forensics\ Question*.txt; do [ -e `"`$f`" ] && printf '===== %s\n' `"`$f`" && cat `"`$f`"; done; true" 60
  Set-Content "$dir/forensics-questions.txt" $fq
  Set-PvePhase $Name 'paste 1: download the scripts, forensics report, audit'
  # The Linux counterpart of Forensics-Report.ps1: the read-only forensics helpers' overview sections, one report file.
  $fr = ($ForensicsSectionsL | ForEach-Object { "echo; echo '########## forensics-helpers.sh $_'; sudo -A ./forensics-helpers.sh $_ 2>&1" }) -join '; '
  # FreeBSD: the toolkit's freebsd/ folder (its own config.conf); no forensics helpers there yet, so the report is
  # replaced by full-audit.sh below (read-only, saved as recon.txt).
  $bsd = Test-PveIdBsd $id; $sub = if ($bsd) { 'cp-linux/freebsd' } else { 'cp-linux' }
  if ($bsd) { $fr = "echo 'FreeBSD: no forensics-helpers.sh; see full-audit.sh (recon.txt)'" }
  # The answer script, look only: its candidates and evidence are what the player answers from (see answers.json below).
  $fr += "; echo; echo '########## forensics-answer.py (look only)'; [ ! -f forensics-answer.py ] || timeout 600 sudo -A python3 -I ./forensics-answer.py 2>&1 || true"
  $tk = Send-PveLinuxToolkit $id
  # The archive stays in ~/.cptk.tgz until Get-PveToolkitIdCmd has read the commit id in it.
  $get = if ($tk -and $bsd) { Set-Content "$dir/toolkit.txt" $tk; 'tar -xzf .cptk.tgz' }
         elseif ($tk) { Set-Content "$dir/toolkit.txt" $tk; "cat .cptk.b64.* | $(Get-PveB64Decode $id) > .cptk.tgz && tar -xzf .cptk.tgz && rm -f .cptk.b64.*" } else { "$(Get-PveHttpCmd $id $CpTarUrl) > .cptk.tgz && tar -xzf .cptk.tgz" }
  Start-PveLinuxStudentJob $id forensics "cd ~ && $get && rm -rf cp-linux && mv $CpDirL cp-linux && $(Get-PveToolkitIdCmd $id delivered) && cd $sub && cp config.conf.example config.conf && cd ~/cp-linux && { $fr; } > ~/Desktop/Forensics-Report-`$(date +%Y%m%d-%H%M%S).txt"
  Set-Content "$dir/forensics.out" (Wait-PveLinuxStudentJob $id forensics (Get-PveStepMinutes $dl 20) -Soft:$soft)
  Save-PveToolkitManifest $dir delivered { Read-PveLinuxToolkitManifest $id delivered }
  # Without the toolkit every later step would run against nothing and log a meaningless score.
  if ((Invoke-PveGuestSh $id "test -d /home/$TplUser/$sub && echo yes || echo no" 60) -ne 'yes') {
    throw "$Name : the toolkit was not downloaded or unpacked (exit $($PveJobRc['forensics'])): see $dir/forensics.out"
  }
  Set-Content "$dir/report.txt" (Invoke-PveGuestSh $id "f=`$(ls -t /home/$TplUser/Desktop/Forensics-Report-*.txt 2>/dev/null | head -n1); [ -n `"`$f`" ] && cat `"`$f`" || true" 60)
  # The audit (run-all.sh --audit) and recon (recon.sh --deep, or full-audit.sh on FreeBSD) are both read-only and write
  # their own log files (cp-log-*, cp-recon-* / cp-full-audit-*): run them side by side, then collect both.
  if (-not (Test-PveTimeUp $dl)) {
    Start-PveLinuxStudentJob $id audit "cd ~/$sub && sudo -A ./run-all.sh --audit"
    $deep = if ($bsd) { 'cd ~/cp-linux/freebsd && sudo -A ./full-audit.sh --no-net' } else { 'cd ~/cp-linux && if [ -x recon.sh ]; then sudo -A ./recon.sh --deep; else echo "no recon.sh in this toolkit"; fi' }
    $deep = "s=`$(date +%s); $deep; rc=`$?; echo `"deep audit took `$((`$(date +%s) - s)) s, exit `$rc`"; (exit `$rc)"
    Start-PveLinuxStudentJob $id recon $deep
    Set-Content "$dir/audit.out" (Wait-PveLinuxStudentJob $id audit (Get-PveStepMinutes $dl 90) -Soft:$soft)
    Set-Content "$dir/audit.txt" (Invoke-PveGuestSh $id 'f=$(ls -t /root/cp-log-*.txt 2>/dev/null | head -n1); [ -n "$f" ] && cat "$f" || true' 60)
    $rlog = if ($bsd) { 'cp-full-audit' } else { 'cp-recon' }; $rsh = if ($bsd) { 'cp-linux/freebsd/full-audit.sh' } else { 'cp-linux/recon.sh' }
    Invoke-PveDeepAudit $dir recon $dl -Started -StartIt { Start-PveLinuxStudentJob $id recon $deep } `
      -WaitIt { Wait-PveLinuxStudentJob $id recon (Get-PveStepMinutes $dl 120) -Soft:$soft } `
      -ReadText { Invoke-PveGuestSh $id "f=`$(ls -t /root/$rlog-*.txt 2>/dev/null | head -n1); [ -n `"`$f`" ] && cat `"`$f`" || true" 60 } `
      -ReadScript { Invoke-PveGuestSh $id "cat /home/$TplUser/$rsh 2>/dev/null || true" 60 }
  }
  $timeUp = Test-PveTimeUp $dl
  if (-not (Test-Path "$dir/audit-check.json")) { '{ "complete": false, "run": 0, "expected": 0, "why": "not run: the round time ran out first" }' | Set-Content "$dir/audit-check.json" }
  $line = Get-PveAuditLine (Get-PveAuditCheck $dir); if ($line -match 'INCOMPLETE|UNKNOWN') { Write-Warning "$Name : $line" } else { $line }
  @{ name = $Name; vmid = $id; scenario = $v.scenario; seed = $v.seed; os = $v.os; started = $t0.ToString('o'); auditSec = [int]((Get-Date) - $t0).TotalSeconds
     deadline = $(if ($dl) { $dl.ToString('o') }); timeUp = $timeUp } | ConvertTo-Json | Set-Content "$dir/round.json"
  $v = Get-PveVm $Name; $v.status = 'playing'; $v.round = $dir; $v.phaseAt = (Get-Date).ToString('o')
  $v.phase = if ($timeUp) { 'round time ran out during paste 1: Complete-PveLinuxRun records the score' } else { 'waiting for the config (README + audit ready)' }; Save-PveVm $v
  if ($timeUp) { "$Name : the round's time ran out during paste 1. Record the score with  Complete-PveLinuxRun $Name"; return }
  if ($dl) { "Time left: $(Get-PveStepMinutes $dl 0) min (the engine freezes the score at $($dl.ToString('HH:mm')))" }
  "README:    $dir/readme.txt"
  "Report:    $dir/report.txt"
  "Audit:     $dir/audit.txt"
  "Deep:      $dir/recon.txt   (the deep read-only audit; read its PRIORITISED FINDINGS before writing the config)"
  "Forensics: $dir/forensics-questions.txt   (evidence: report.txt, whose last part is the answer script's own try, audit.txt, recon.txt)"
  "Answers:   write $dir/answers.json, {`"1`": `"answer`", `"4`": [`"first`", `"second`"]}: what the player answers; paste 2 types it in"
  "Next: write config.conf from those (docs/config-from-readme-linux.md in cp-linux-hardening), then  Invoke-PveLinuxRun $Name <config.conf>"
}

function Invoke-PveLinuxRun([string]$Name, [string]$Config, [int]$SettleMinutes = 2, [string]$Note = '', [switch]$KeepOpen, [switch]$AcceptAnyway) {
  # -KeepOpen (hard images): the scripts' own score goes to alone.json and the round stays open for a hunt by hand; Complete-PveLinuxRun ends it.
  # Paste 2 as the student: write config.conf, then apply every module unattended (APPLY on stdin, CP_ASSUME_YES=1;
  # ENABLE_LOCKOUT/FORENSICS_DONE forced to yes, since no one is at a terminal). Then settle and collect.
  $v = Get-PveVm $Name; Assert-PveOpenRound $v; $id = $v.vmid; $dir = $v.round; $rj = Get-Content "$dir/round.json" -Raw | ConvertFrom-Json
  # Start-PveLinuxRound pressed Start. This only catches a round whose paste 1 ran with an older copy of this script.
  # One agent timeout must not skip the Start press: retry, and refuse to apply on an unstarted round.
  $round = $null
  for ($i = 0; $i -lt 6 -and -not $round; $i++) { $round = try { Invoke-PveGuestSh $id (Get-PveHttpCmd $id http://127.0.0.1:8640/api/round) 30 | ConvertFrom-Json } catch { Start-Sleep 10; $null } }
  if (-not $round) {
    Assert-PveEngine $v 'before paste 2' 0 $Note { Get-PveLinuxReport $id } { Get-PveLinuxEngineState $id }
    throw "$Name : the engine did not answer /api/round; the round was not started"
  }
  if ($round.gated -and -not $round.started) {
    Invoke-PveGuestSh $id "$(Get-PveHttpCmd $id http://127.0.0.1:8640/start 'team=') >/dev/null" 60 | Out-Null
    $round = Invoke-PveGuestSh $id (Get-PveHttpCmd $id http://127.0.0.1:8640/api/round) 30 | ConvertFrom-Json
    if (-not $round.started) { throw "$Name : pressed Start round, but the engine says the round has not started" }
  }
  $dl = Get-PveRoundDeadline $(try { Get-PveLinuxReport $id } catch { $null })
  if (-not $dl -and $rj.deadline) { $dl = [datetime]$rj.deadline }
  if ($dl) { $rj.deadline = ([datetime]$dl).ToString('o'); $rj.timeUp = [bool](Test-PveTimeUp $dl); $rj | ConvertTo-Json | Set-Content "$dir/round.json" }
  $cfg = (Get-Content $Config -Raw).TrimEnd() + "`n# unattended practice round`nENABLE_LOCKOUT=`"yes`"`nFORENSICS_DONE=`"yes`"`n"
  Set-Content "$dir/config.conf" $cfg -NoNewline
  if (Test-PveTimeUp $dl) { Write-Warning "$Name : the round's time is up; recording the score without running run-all.sh"; Complete-PveLinuxRun $Name 0 $SettleMinutes $Note; return }
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($cfg))
  # The player's forensics answers: rounds/<dir>/answers.json. They go in after the answer script's and before any fix.
  $ans = '{}'
  if (Test-Path "$dir/answers.json") {
    $ans = Get-Content "$dir/answers.json" -Raw
    if (-not (Test-Json $ans -ErrorAction SilentlyContinue) -or $ans.TrimStart()[0] -ne '{') { throw "$Name : $dir/answers.json is not a JSON object like {`"1`": `"answer`"}; nothing was run" }
  } else { Write-Warning "$Name : no $dir/answers.json: only the answer script answers the forensics questions" }
  $fq64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ans)); $fill = "/home/$TplUser/.cache/fq-fill.py"
  Write-PveLinuxGuestFile $id $fill ((Get-Content (Join-Path $PveDir 'linux/fq-fill.py') -Raw) -replace "`r", '')
  # The answers must be ACCEPTED before any fix: a fix made before its question is answered costs a penalty. Type them
  # in now, let the engine score once and count what the competitor's report lists; fewer than all stops here (no fix
  # has run), unless -AcceptAnyway (the player looked again and gave up on the rest).
  if ($ans -ne '{}') {
    $acc = Test-PveLinuxForensicsAccepted $id $dir $fill $fq64
    $rj | Add-Member -Force -NotePropertyName fqAccepted -NotePropertyValue $acc.accepted; $rj | Add-Member -Force -NotePropertyName fqTotal -NotePropertyValue $acc.total
    $rj | ConvertTo-Json | Set-Content "$dir/round.json"
    "$Name : forensics $($acc.accepted) of $($acc.total) accepted before the fixes$(if ($acc.missing) { " (not accepted: $($acc.missing -join ', '))" })"
    if ($acc.missing -and -not $AcceptAnyway) { throw "$Name : not every forensics answer is accepted; no fix has run. Correct $dir/answers.json and run again, or pass -AcceptAnyway" }
  }
  $t1 = Get-Date
  Set-PvePhase $Name 'run-all.sh --apply (paste 2)'
  # With cpBranch set, paste 2 runs the branch as it is now (fixes made after paste 1 included); the copy from paste 1
  # is replaced. results.ndjson records this commit.
  $fresh = ''
  $tk = Send-PveLinuxToolkit $id
  $dec = Get-PveB64Decode $id; $sub = if (Test-PveIdBsd $id) { 'cp-linux/freebsd' } else { 'cp-linux' }
  $unpack = if (Test-PveIdBsd $id) { 'tar -xzf .cptk.tgz' } else { "cat .cptk.b64.* | $dec > .cptk.tgz && tar -xzf .cptk.tgz && rm -f .cptk.b64.*" }
  if ($tk) { Set-Content "$dir/toolkit.txt" $tk; $fresh = "cd ~ && $unpack && rm -rf cp-linux && mv $CpDirL cp-linux && " }
  Start-PveLinuxStudentJob $id run "${fresh}cd ~ && $(Get-PveToolkitIdCmd $id played) && cd ~/cp-linux && echo '$b64' | $dec > /home/$TplUser/$sub/config.conf && { [ ! -f forensics-answer.py ] || sudo -A python3 -I ./forensics-answer.py --apply; } && { sudo -A python3 -I $fill '$fq64' /home/$TplUser/Desktop; rm -f $fill; } && cd ~/$sub && printf 'APPLY\n' | sudo -A env CP_ASSUME_YES=1 ./run-all.sh --apply"
  Wait-PveLinuxStudentJob $id run (Get-PveStepMinutes $dl 75) -Soft:($null -ne $dl) | Set-Content "$dir/run.out"
  Save-PveToolkitManifest $dir played { Read-PveLinuxToolkitManifest $id played }
  Set-Content "$dir/run.rc" $PveJobRc['run']   # '' = run-all.sh did not finish (time ran out or the job died)
  if ($PveJobRc['run'] -ne '0') { Write-Warning "$Name : run-all.sh exit status '$($PveJobRc['run'])' (see $dir/run.out)" }
  $ko = if ($KeepOpen) { @{ KeepOpen = $true } } else { @{} }
  Complete-PveLinuxRun $Name ([int]((Get-Date) - $t1).TotalSeconds) $SettleMinutes $Note @ko
}

function Test-PveLinuxForensicsAccepted([int]$Id, [string]$Dir, [string]$Fill, [string]$Fq64) {
  # The answer script first, then the player's answers into the Forensics Question files (fq-fill.py), as paste 2 does; presses
  # "Score now" once and reads the report a competitor sees: the gained "Forensics Question N" titles are the accepted answers.
  # Changes nothing else. Who answered which one is known only now (paste 2 finds them typed): fq-by.txt keeps the first time.
  $total = @(Select-String -LiteralPath "$Dir/forensics-questions.txt" -Pattern '^===== Forensics Question (\d+)' -AllMatches | % { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique).Count
  Start-PveLinuxStudentJob $Id fqcheck "cd ~/cp-linux 2>/dev/null; { [ ! -f forensics-answer.py ] || sudo -A python3 -I ./forensics-answer.py --apply >/dev/null 2>&1; }; sudo -A python3 -I $Fill '$Fq64' /home/$TplUser/Desktop"
  $by = @(Wait-PveLinuxStudentJob $Id fqcheck 10 | % { "$_" -split "`n" } | % { $_.Trim() } | ? { $_ -match '^\[fq\] \d+ (script|same|player|changed|blank)$' })
  if ($by -and -not (Test-Path "$Dir/fq-by.txt")) { Set-Content "$Dir/fq-by.txt" $by }
  try { Invoke-PveGuestSh $Id "$(Get-PveHttpCmd $Id http://127.0.0.1:8640/score 'x=1') >/dev/null" 600 | Out-Null } catch { }
  $rep = Get-PveLinuxReport $Id
  $ok = @($rep.gained | % { if ("$($_.title)" -match '^Forensics Question (\d+)\b') { [int]$Matches[1] } } | Sort-Object -Unique)
  $all = @(Select-String -LiteralPath "$Dir/forensics-questions.txt" -Pattern '^===== Forensics Question (\d+)' | % { [int]$_.Matches[0].Groups[1].Value } | Sort-Object -Unique)
  [pscustomobject]@{ accepted = $ok.Count; total = $total; missing = @($all | ? { $_ -notin $ok }) }
}
function Get-PveLinuxAnsweredBy([string]$RunOut) {   # who answered the forensics questions, from fq-fill.py's lines: counts only
  $o = [ordered]@{ script = 0; same = 0; player = 0; changed = 0; blank = 0 }; $n = 0
  if (Test-Path $RunOut) { foreach ($m in Select-String -LiteralPath $RunOut -Pattern '^\[fq\] \d+ (script|same|player|changed|blank)\s*$') { $o[$m.Matches[0].Groups[1].Value]++; $n++ } }
  if ($n) { $o }
}
function Complete-PveLinuxRun([string]$Name, [int]$RunSec = 0, [int]$SettleMinutes = 2, [string]$Note = '', [switch]$KeepOpen) {
  # Wait until the score is max or has stood still for $SettleMinutes over at least two scoring passes, collect the run
  # log + coach debug view, append results.ndjson. Each wait presses the engine's own "Score now" (POST /score, a
  # competitor's button), so the passes come from that, not from the 60 s interval. Fixes that only take effect minutes
  # after run-all.sh ends (a service that restarts late) need a longer -SettleMinutes.
  $v = Get-PveVm $Name; Assert-PveOpenRound $v -Again; $id = $v.vmid; $dir = $v.round; $rj = Get-Content "$dir/round.json" -Raw | ConvertFrom-Json
  if (-not $RunSec -and (Test-Path "$dir/run.out")) { $RunSec = [int]((Get-Item "$dir/run.out").LastWriteTime - (Get-Item "$dir/config.conf").LastWriteTime).TotalSeconds }
  Assert-PveEngine $v 'after paste 2' $RunSec $Note { Get-PveLinuxReport $id } { Get-PveLinuxEngineState $id }
  Set-PvePhase $Name "settling: waiting until the score hits max or stays put $SettleMinutes min"
  $last = $null; $since = Get-Date; $same = 0; $hardEnd = (Get-Date).AddMinutes(30); $rep = $null; $watch = @{ gone = 0 }
  if ($rj.deadline -and ([datetime]$rj.deadline).AddMinutes(5) -lt $hardEnd) { $hardEnd = ([datetime]$rj.deadline).AddMinutes(5) }   # the score is final at the deadline
  $kick = "$(Get-PveHttpCmd $id http://127.0.0.1:8640/score 'x=1') >/dev/null"
  while ($true) {
    try { Invoke-PveGuestSh $id $kick 600 | Out-Null } catch { }   # one synchronous scoring pass
    $r2 = try { Get-PveLinuxReport $id } catch { $null }   # a failed read keeps the last good report
    if (-not $r2) { if (Add-PveEngineMiss $watch { Get-PveLinuxEngineState $id }) { Stop-PveVoidRound $v 'while the score settled' $RunSec $Note $watch.state } }
    else {
      $rep = $r2; $watch.gone = 0
      $sig = "$($rep.points)/$($rep.penalties)"; if ($sig -ne $last) { $last = $sig; $since = Get-Date; $same = 0 } else { $same++ }
      if (($rep.points -ge $rep.max -and $rep.penalties -eq 0) -or $rep.time_up) { break }
      if ($same -ge 2 -and ((Get-Date) - $since).TotalMinutes -ge $SettleMinutes) { break }
    }
    if ((Get-Date) -gt $hardEnd) { break }
    Start-Sleep 20
  }
  if (-not $rep) { throw "$Name : no score report from the engine while settling; run Complete-PveLinuxRun $Name again" }
  if ($KeepOpen -and (Save-PveAloneScore $dir $rep)) {
    Set-PvePhase $Name 'hunting live, the round stays open'
    "$Name : scripts alone $($rep.points + $rep.penalties)/$($rep.max). The round is still open$(if ($rj.deadline) { " until $(([datetime]$rj.deadline).ToString('HH:mm'))" }). Hunt with what a player sees, then end it with  Complete-PveLinuxRun $Name"; return
  }
  # time_up read after the end is true for every ended round: take it from the settled report or the deadline itself.
  $timeUp = [bool]$rep.time_up -or (Test-PveTimeUp $rj.deadline)
  # End the round before anything shows the misses: one last pass, then the score is final, so the row records it and
  # nothing seen below can change it. /debug's pass is frozen after this: it returns at once.
  # An image built before the review page existed answers 404: it keeps the settled report and has no key to save.
  Set-PvePhase $Name 'ending the round (one last scoring pass), then collecting'
  try { $code = "$(Invoke-PveGuestSh $id (Get-PveHttpCodeCmd $id 'http://127.0.0.1:8640/review' 'confirm=end') 900)".Trim(); $r2 = Get-PveLinuxReport $id }
  catch {
    $why = $_.Exception.Message.Trim()
    Assert-PveEngine $v 'when the round was ended' $RunSec $Note { Get-PveLinuxReport $id } { Get-PveLinuxEngineState $id }
    throw "$Name : could not end the round ($why); nothing was collected. Run Complete-PveLinuxRun $Name again"
  }
  $noReview = $code -eq '404'
  if ($noReview) { Write-Warning "$Name : this image has no review page (built before it existed): the round stays open, and there is no answer key" }
  elseif (-not $r2.ended) { throw "$Name : the engine did not end the round (HTTP $code); nothing was collected. Run Complete-PveLinuxRun $Name again" }
  else { $rep = $r2 }
  $rep | ConvertTo-Json -Depth 6 | Set-Content "$dir/score.json"
  $log = Invoke-PveGuestSh $id 'f=$(ls -t /root/cp-log-*.txt 2>/dev/null | head -n1); [ -n "$f" ] && cat "$f" || true' 120
  $held = Test-PveHeldOut $v.scenario   # a held-out scenario: totals only, its misses are never fetched
  $dbg = if ($held) { '' } else { Invoke-PveGuestSh $id (Get-PveHttpCmd $id http://127.0.0.1:8640/debug "pass=$($v.coachDebugPassphrase)") 600 }   # frozen now: returns at once
  if (-not $held -and $dbg -notmatch '<tr>') { Write-Warning "$Name : /debug gave no check table (wrong passphrase in vms/$Name.json?): misses not recorded" }
  $errors = @("$log" -split "`r?`n" | Where-Object { $_ -match '\[ERROR\]' })
  Set-Content "$dir/cp-log.txt" $log; Set-Content "$dir/cp-errors.txt" ($errors -join "`n"); if (-not $held) { Set-Content "$dir/debug.html" $dbg }
  $misses = @(Get-PveMisses $dbg)
  $timings = @(Get-PveLinuxTimings $log)
  # toolkit.txt = '<branch>@<commit>' of a copied branch. Otherwise the commit in the archive GitHub sent; asking GitHub
  # now would name today's main, not the one this round downloaded (toolkitCommit is $null in the row when it comes to that).
  $tkr = Get-PveToolkitRecord $dir
  $commit = if (Test-Path "$dir/toolkit.txt") { (Get-Content "$dir/toolkit.txt" -Raw).Trim() } elseif ($tkr.toolkitCommit) { $tkr.toolkitCommit.Substring(0, 7) } else { try { (Invoke-RestMethod 'https://api.github.com/repos/IRIT-able/cp-linux-hardening/commits/main' -TimeoutSec 15).sha.Substring(0, 7) } catch { '' } }
  $row = [ordered]@{
    ts = (Get-Date).ToString('o'); name = $Name; scenario = $v.scenario; seed = $v.seed; os = $v.os
    score = $rep.points + $rep.penalties; points = $rep.points; penalties = $rep.penalties; max = $rep.max; found = $rep.found; scored = $rep.scored
    pct = if ($rep.max) { [math]::Round(100 * ($rep.points + $rep.penalties) / $rep.max, 1) } else { 0 }
    roundSec = $rep.elapsed; auditSec = $rj.auditSec; runSec = $RunSec; totalSec = [int]((Get-Date) - [datetime]$rj.started).TotalSeconds
    timeLimit = $rep.time_limit; timeUp = $timeUp
    timings = $timings; errors = $errors.Count; misses = $misses; scriptsCommit = $commit; note = $Note; dir = $dir
    runExit = $(if (Test-Path "$dir/run.rc") { (Get-Content "$dir/run.rc" -Raw).Trim() } else { $null })
  }
  $fqBy = Get-PveLinuxAnsweredBy $(if (Test-Path "$dir/fq-by.txt") { "$dir/fq-by.txt" } else { "$dir/run.out" }); if ($fqBy) { $row.answeredBy = $fqBy }
  Add-PveAloneScore $row $dir
  Add-PveRoundFields $row $dbg $(if (Test-Path "$dir/toolkit.txt") { "branch $($commit -replace '@[^@]*$')" } else { $CpTarUrl })
  $row | ConvertTo-Json -Compress -Depth 6 | Add-Content $Results
  $v = Get-PveVm $Name; $v.status = 'played'; $v.phase = ''; Save-PveVm $v
  "$Name : $($row.score)/$($row.max) ($($row.pct)%)  round $([int]($rep.elapsed / 60)) min, run $([int]($RunSec / 60)) min"
  "Recorded as: $(Get-PveRoundLabel $row)"; Get-PveCoverageLine $row
  if ($misses) { 'MISSES:'; $misses | ForEach-Object { "  $_" } }
  if (-not $noReview -and -not $held) { Save-PveLinuxAnswerKey $Name }   # the round is already ended: this fetches the key
}

function Save-PveLinuxAnswerKey([string]$Name) {
  # Ends the round on the image (the score freezes), then saves /review/key. Nothing here runs at build time.
  $v = Get-PveVm $Name; $id = $v.vmid
  Invoke-PveGuestSh $id (Get-PveHttpCmd $id 'http://127.0.0.1:8640/review' 'confirm=end') 600 | Out-Null   # one last full scoring pass
  $html = Invoke-PveGuestSh $id (Get-PveHttpCmd $id 'http://127.0.0.1:8640/review/key' '') 180
  if ($html -notmatch '(?i)<html') { throw "no answer key from /review/key for $Name. The round may still be open, or this image was built with --no-review." }
  $dir = Join-Path $RepoDir 'coach-keys'
  New-Item -ItemType Directory -Force $dir | Out-Null
  $out = Join-Path $dir "$Name.key.html"
  Set-Content -Encoding utf8 $out $html
  "Answer key: $out"
}
