#!/bin/bash
# Tools CD entry point on a Linux practice clone (the Linux run.ps1). Started at boot by the template's bf-launch.service
# (root) when this CD (label BFTOOLS) is attached. Reads the scenario CD (label BFSCEN), builds, removes every trace and
# leaves the VM running: the Proxmox host checks the build through the guest agent, then shuts it down.
# On any failure it leaves the VM running and "BF-FAILED: <why>" in /var/log/bf-build.log.
LOG=/var/log/bf-build.log
exec >>"$LOG" 2>&1
echo "== bf-build $(date -Is)"
TOOLS=$(cd "$(dirname "$0")" && pwd)
S=/run/bfscen
fail() { echo "BF-FAILED: $*"; mkdir -p /var/lib/bluefire; echo '{"stage":"failed"}' >/var/lib/bluefire/status.json; exit 1; }   # status.json: see lab/proxmox/STATUS.md

dev=$(blkid -t LABEL=BFSCEN -o device 2>/dev/null | head -1)
[ -n "$dev" ] || fail 'no scenario CD (label BFSCEN) attached'
mkdir -p $S; mountpoint -q $S || mount -o ro "$dev" $S || fail "cannot mount the scenario CD $dev"
# meta.env: SEED, BF_HOSTNAME (written by New-PveLinuxScenarioIso); pass.txt: the coach debug passphrase.
. $S/meta.env || fail 'no meta.env on the scenario CD'

# The clone's own name (no reboot needed on Linux).
if [ "$(hostname)" != "$BF_HOSTNAME" ]; then
  old=$(hostname); hostnamectl set-hostname "$BF_HOSTNAME"
  sed -i "s/^127\.0\.1\.1\s.*/127.0.1.1\t$BF_HOSTNAME/" /etc/hosts
  grep -q '^127\.0\.1\.1' /etc/hosts || printf '127.0.1.1\t%s\n' "$BF_HOSTNAME" >> /etc/hosts
  echo "renamed $old -> $BF_HOSTNAME"
fi

# apt's daily timers and unattended-upgrades take the dpkg lock at boot and break the build's package installs.
# Stopped for this boot only (still enabled: the next boot is the competitor's, with the distro's defaults).
systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service packagekit.service 2>/dev/null
systemctl mask --runtime packagekit.service 2>/dev/null
for i in $(seq 120); do fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1 || break; sleep 5; done
# Debian/Ubuntu: a desktop install from CD can leave the CD as an apt source; it is gone in the practice VM.
sed -i 's|^deb cdrom:|# deb cdrom:|' /etc/apt/sources.list 2>/dev/null

# The template's package lists age: once the mirror drops the versions they name, every install in the build fails (404).
# Refresh them first. Not fatal: a build that installs nothing, or only from the tools CD's debs, works offline.
lists=stale
for i in 1 2 3; do
  timeout 300 apt-get -q -o Acquire::Retries=4 -o DPkg::Lock::Timeout=120 -o APT::Update::Error-Mode=any update && { lists=fresh; break; }
  sleep 10
done
[ "$lists" = fresh ] && echo 'package lists refreshed' || echo 'WARNING: package lists not refreshed; installs may fail with 404'

touch /etc/bluefire-practice-vm
rm -rf /root/bf; mkdir -p /root/bf
cp "$TOOLS/bluefire" "$TOOLS/bluefire-engine" /root/bf/ && chmod 0755 /root/bf/bluefire /root/bf/bluefire-engine || fail 'cannot copy the bluefire binaries'
cp $S/scenario.yaml /root/bf/
# Scenarios use packages: {deb_cache: ./debs} (relative to /root/bf/scenario.yaml); /root/bf is deleted after the build.
[ -d "$TOOLS/debs" ] && cp -r "$TOOLS/debs" /root/bf/
install -m 0600 $S/pass.txt /dev/shm/bfpass
cd /root/bf
./bluefire build scenario.yaml --seed "$SEED" --apply --debug-pass-file /dev/shm/bfpass
rc=$?
cd /
rm -rf /root/bf /dev/shm/bfpass
[ $rc -eq 0 ] || fail "bluefire build exited with $rc (it reverted itself; see above)"

# Clean up: the launcher (its absence is what tells the host the build finished), the CDs' mounts, this log.
# Not shell histories or the journal: bluefire build already clears those at its end and then plants forensics
# evidence again (another account's .bash_history, a message tagged in the journal); clearing them here erased it.
systemctl disable bf-launch.service
rm -f /etc/systemd/system/bf-launch.service /usr/local/sbin/bf-launch
systemctl daemon-reload
umount $S 2>/dev/null
echo 'BF-BUILD-DONE'
rm -f "$LOG"
exit 0
