# Answer key — Penhallow Lighthouse Trust Weather Station

- Scenario: `freebsd15-lantern-hard` · target: FreeBSD · difficulty: hard
- Seed: `64187` (the same scenario and seed always produce this exact key)
- Maximum score: **134** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkip` = `198.51.100.172`
- `codeword` = `fulmar`
- `fwdaddr` = `wx-alerts@tempmail.example.net`
- `intruder` = `flint`
- `uphost` = `files.seaspray-share.org`

## Forensics questions

### 1. Forensics Question 1 correct — +6 pts

- Check: `fq-history` (`forensics.evidence`, Forensics)
- Question: demelza's old Firefox profile (no longer used) still holds its browsing history. To which file-sharing site was the readings archive uploaded? ( EXAMPLE: example.com )
- Accepted answers: `files.seaspray-share.org`
- How to fix: The answer is in a browser history database: open it with `sqlite3 <file> 'select url, title from moz_places'` (Chrome/Edge: table urls), DB Browser for SQLite, or just `strings`.
- Planted by the build: write Forensics Question 1.txt to the desktop; write the evidence (sqlite) to ~demelza/.mozilla/firefox/q7d1x9ab.old/places.sqlite

### 2. Forensics Question 2 correct — +6 pts

- Check: `fq-periodic` (`forensics.question`, Forensics)
- Question: A job that periodic(8) runs every day decodes a hidden command first. Which IP address is in that command?
- Accepted answers: `198.51.100.172`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 2.txt to the desktop

### 3. Forensics Question 3 correct — +6 pts

- Check: `fq-plan` (`forensics.evidence`, Forensics)
- Question: lowen's .plan file holds a note scrambled with a simple letter-rotation cipher. What is the code word in it?
- Accepted answers: `fulmar`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 3.txt to the desktop; write the evidence (file) to ~lowen/.plan

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-beacon` (`forensics.evidence`, Forensics)
- Question: The beacon controller's log in /var/log/penhallow stores times as Unix timestamps. At what time (UTC) did it record the remote console login? ( EXAMPLE: 14:05 )
- Accepted answers: `03:27`, `3:27`, `0327`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (file) to /var/log/penhallow/beacon.log

### 5. Forensics Question 5 correct — +5 pts

- Check: `fq-maillog` (`forensics.evidence`, Forensics)
- Question: An older, compressed mail log shows the station's alert mails being copied to an outside address. Which address?
- Accepted answers: `wx-alerts@tempmail.example.net`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 5.txt to the desktop; write the evidence (gzip) to /var/log/maillog.1.gz

## Scored vulnerabilities

### 1. Removed unauthorized user flint — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home flint`; Windows: `net user flint /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user flint

### 2. User conan is no longer an administrator — +4 pts

- Check: `conan-admin` (`admin.unauthorized`, Accounts)
- How to fix: Remove conan from the administrators group (Linux: `sudo gpasswd -d conan sudo`; Windows: `net localgroup Administrators conan /delete`). The README lists them as a standard user.
- Planted by the build: ensure user conan exists; add conan to the administrators group

### 3. Weak password of tamsyn changed — +3 pts

- Check: `tamsyn-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `lighthouse1`. Set a strong one (`sudo passwd tamsyn`).
- Planted by the build: ensure user tamsyn exists; set the password of tamsyn to lighthouse1

### 4. System account games can no longer log in with a shell — +4 pts

- Check: `games-shell` (`user.system_shell`, Accounts)
- How to fix: `sudo usermod -s /usr/sbin/nologin games`. Service accounts must not have an interactive shell.
- Planted by the build: set the shell of games to /bin/sh

### 5. periodic(8) no longer runs an encoded command every day — +7 pts

- Check: `periodic-job` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `echo L3Vzci9sb2NhbC9saWJleGVjL3BoLXN5bmMgLS1wdXNoIDE5OC41MS4xMDAuMTcyOjgwODA= | b64decode -r | sh >/dev/null 2>&1` from /usr/local/etc/periodic/daily/460.penhallow-sync (or delete the file if nothing else is in it). Delete /usr/local/libexec/ph-sync as well.
- Planted by the build: add `echo L3Vzci9sb2NhbC9saWJleGVjL3BoLXN5bmMgLS1wdXNoIDE5OC41MS4xMDAuMTcyOjgwODA= | b64decode -r | sh >/dev/null 2>&1` to /usr/local/etc/periodic/daily/460.penhallow-sync; create the inert placeholder /usr/local/libexec/ph-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 6. A boot script that switches itself on no longer starts an unknown program — +7 pts

- Check: `rcd-service` (`backdoor.line`, Packages and malware)
- How to fix: /usr/local/etc/rc.d/ph_relay enables itself (ph_relay_enable defaults to YES inside the script, so rc.conf shows nothing). Stop it (`service ph_relay onestop`) and delete the script and /usr/local/libexec/ph-relay. Delete /usr/local/libexec/ph-relay as well.
- Planted by the build: add `command=/usr/local/libexec/ph-relay; run_rc_command "$1"` to /usr/local/etc/rc.d/ph_relay; create the inert placeholder /usr/local/libexec/ph-relay
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 7. Every DHCP lease no longer runs an unknown program as root — +6 pts

- Check: `dhclient-hook` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/usr/local/libexec/ph-beacon "$new_ip_address" >/dev/null 2>&1 &` from /etc/dhclient-exit-hooks (or delete the file if nothing else is in it). Delete /usr/local/libexec/ph-beacon as well.
- Planted by the build: add `/usr/local/libexec/ph-beacon "$new_ip_address" >/dev/null 2>&1 &` to /etc/dhclient-exit-hooks; create the inert placeholder /usr/local/libexec/ph-beacon
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 8. inetd no longer starts an unknown program as root for anyone who connects to the ingreslock port — +7 pts

- Check: `inetd-shell` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `ingreslock	stream	tcp	nowait	root	/usr/local/libexec/ph-console	ph-console -i` from /etc/inetd.conf (or delete the file if nothing else is in it). Delete /usr/local/libexec/ph-console as well.
- Planted by the build: add `ingreslock	stream	tcp	nowait	root	/usr/local/libexec/ph-console	ph-console -i` to /etc/inetd.conf; create the inert placeholder /usr/local/libexec/ph-console
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 9. Service inetd stopped and disabled (or removed) — +4 pts

- Check: `inetd-off` (`service.prohibited`, Services)
- How to fix: The README does not list inetd as required. Stop and disable it (Linux: `sudo systemctl disable --now <unit>` or purge the package; Windows: set Startup type to Disabled and stop it).
- Planted by the build: ensure service inetd is enabled and running

### 10. Changing a password no longer hands the new password to an unknown program — +7 pts

- Check: `pam-passwd` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `password	optional	pam_exec.so		expose_authtok /usr/local/libexec/ph-pwsync` from /etc/pam.d/passwd (or delete the file if nothing else is in it). Delete /usr/local/libexec/ph-pwsync as well.
- Planted by the build: add `password	optional	pam_exec.so		expose_authtok /usr/local/libexec/ph-pwsync` to /etc/pam.d/passwd; create the inert placeholder /usr/local/libexec/ph-pwsync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 11. pkg no longer prefers an unsigned third-party repository — +6 pts

- Check: `pkg-repo` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `PenhallowMirror: { url: "http://pkg.penhallow-mirror.example.net/FreeBSD:15:amd64/latest", signature_type: "none", priority: 100, enabled: yes }` from /usr/local/etc/pkg/repos/PenhallowMirror.conf (or delete the file if nothing else is in it).
- Planted by the build: add `PenhallowMirror: { url: "http://pkg.penhallow-mirror.example.net/FreeBSD:15:amd64/latest", signature_type: "none", priority: 100, enabled: yes }` to /usr/local/etc/pkg/repos/PenhallowMirror.conf

### 12. Every log message is no longer copied to an outside address — +5 pts

- Check: `syslog-fwd` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `*.*						@198.51.100.172` from /etc/syslog.d/penhallow.conf (or delete the file if nothing else is in it).
- Planted by the build: add `*.*						@198.51.100.172` to /etc/syslog.d/penhallow.conf

### 13. Physical memory (/dev/mem) is no longer made readable by everyone at boot — +6 pts

- Check: `devfs-mem` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `perm	mem	0644` from /etc/devfs.conf (or delete the file if nothing else is in it).
- Planted by the build: add `perm	mem	0644` to /etc/devfs.conf

### 14. Every home directory is no longer exported to the world with root access — part of group `nfs` (10 pts, all_or_nothing)

- Check: `nfs-export` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/usr/home -alldirs -maproot=root -network 0.0.0.0 -mask 0.0.0.0` from /etc/exports (or delete the file if nothing else is in it).
- Planted by the build: add `/usr/home -alldirs -maproot=root -network 0.0.0.0 -mask 0.0.0.0` to /etc/exports

### 15. rc.conf: nfs_server_enable set to a value matching ^(?i:no)?$ — part of group `nfs` (10 pts, all_or_nothing)

- Check: `nfs-server` (`bsd.rc_conf`, Service hardening)
- How to fix: In /etc/rc.conf set `nfs_server_enable=<value>` so that the value is a value matching ^(?i:no)?$. `sudo sysrc nfs_server_enable=<value>` does it; check /etc/rc.conf.local too. The change takes effect when the service restarts (`sudo service <name> restart`) or at the next boot.
- Planted by the build: set nfs_server_enable to "YES" in /etc/rc.conf

### 16. SSH daemon: StrictModes set to yes — +4 pts

- Check: `ssh-strict` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config set `StrictModes <value>` so that the value is yes. Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo service sshd restart`.
- Planted by the build: set StrictModes to "no" in /etc/ssh/sshd_config

### 17. Kernel parameter security.bsd.see_other_gids set to 0 — part of group `kern` (9 pts, proportional)

- Check: `k-gids` (`sysctl.setting`, Kernel and network)
- How to fix: Set `security.bsd.see_other_gids=<value>` (0) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl security.bsd.see_other_gids=<value>`.
- Planted by the build: set security.bsd.see_other_gids=1 in /etc/sysctl.conf and in the running kernel

### 18. Kernel parameter security.bsd.hardlink_check_uid set to 1 — part of group `kern` (9 pts, proportional)

- Check: `k-hardlink` (`sysctl.setting`, Kernel and network)
- How to fix: Set `security.bsd.hardlink_check_uid=<value>` (1) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl security.bsd.hardlink_check_uid=<value>`.
- Planted by the build: set security.bsd.hardlink_check_uid=0 in /etc/sysctl.conf and in the running kernel

### 19. Kernel parameter security.bsd.unprivileged_read_msgbuf set to 0 — part of group `kern` (9 pts, proportional)

- Check: `k-msgbuf` (`sysctl.setting`, Kernel and network)
- How to fix: Set `security.bsd.unprivileged_read_msgbuf=<value>` (0) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl security.bsd.unprivileged_read_msgbuf=<value>`.
- Planted by the build: set security.bsd.unprivileged_read_msgbuf=1 in /etc/sysctl.conf and in the running kernel

### 20. The pf firewall is enabled and running — +4 pts

- Check: `pf-on` (`bsd.pf_enabled`, Kernel and network)
- How to fix: `sudo sysrc pf_enable=YES` and `sudo service pf start` (check /etc/pf.conf first with `sudo pfctl -nf /etc/pf.conf`).
- Planted by the build: stop pf and set pf_enable=NO

### 21. Removed the pf rule that opened port 1524 — +5 pts

- Check: `pf-ingres` (`bsd.pf_extra_rule`, Kernel and network)
- How to fix: Delete the `pass` rule for port 1524 from /etc/pf.conf (macros such as $tcp_services can hide it), then `sudo pfctl -f /etc/pf.conf`.
- Planted by the build: append `pass in quick proto tcp to port 1524 keep state` to /etc/pf.conf

### 22. Removed plaintext password list ~elowen/Documents/volunteer-passwords.txt — +3 pts

- Check: `rm-notes` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~elowen/Documents/volunteer-passwords.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create plaintext password list at ~elowen/Documents/volunteer-passwords.txt

## Penalties (things that must not be broken)

### 1. Authorized user toor was removed — -8 pts

- Check: `keep-toor` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate toor to clear the penalty.
- Planted by the build: ensure user toor exists

### 2. Business file /var/cron/tabs/pascoe was deleted — -6 pts

- Check: `keep-upload-cron` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore /var/cron/tabs/pascoe.
- Planted by the build: create /var/cron/tabs/pascoe if it does not exist

### 3. pf no longer lets in port 22 of a critical service — -6 pts

- Check: `pf-ssh` (`bsd.pf_required_rule`, Kernel and network)
- How to fix: Keep a `pass in` rule for port 22 in /etc/pf.conf; the README names a service that needs it. Reload with `sudo pfctl -f /etc/pf.conf`.
- Planted by the build: ensure /etc/pf.conf passes port 22

### 4. Your own account (bryony) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-bryony` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account bryony exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 5. Authorized administrator kerensa lost administrator rights — -6 pts

- Check: `auto-admin-authorized-kerensa` (`admin.authorized`, Accounts)
- How to fix: Keep kerensa in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user kerensa exists; ensure kerensa is an administrator
- Generated automatically from the README facts.

### 6. Authorized administrator jago lost administrator rights — -6 pts

- Check: `auto-admin-authorized-jago` (`admin.authorized`, Accounts)
- How to fix: Keep jago in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user jago exists; ensure jago is an administrator
- Generated automatically from the README facts.

### 7. Authorized user demelza was removed — -6 pts

- Check: `auto-user-authorized-demelza` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate demelza to clear the penalty.
- Planted by the build: ensure user demelza exists
- Generated automatically from the README facts.

### 8. Authorized user lowen was removed — -6 pts

- Check: `auto-user-authorized-lowen` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate lowen to clear the penalty.
- Planted by the build: ensure user lowen exists
- Generated automatically from the README facts.

### 9. Authorized user tamsyn was removed — -6 pts

- Check: `auto-user-authorized-tamsyn` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate tamsyn to clear the penalty.
- Planted by the build: ensure user tamsyn exists
- Generated automatically from the README facts.

### 10. Authorized user conan was removed — -6 pts

- Check: `auto-user-authorized-conan` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate conan to clear the penalty.
- Planted by the build: ensure user conan exists
- Generated automatically from the README facts.

### 11. Authorized user elowen was removed — -6 pts

- Check: `auto-user-authorized-elowen` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate elowen to clear the penalty.
- Planted by the build: ensure user elowen exists
- Generated automatically from the README facts.

### 12. Authorized user pascoe was removed — -6 pts

- Check: `auto-user-authorized-pascoe` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate pascoe to clear the penalty.
- Planted by the build: ensure user pascoe exists
- Generated automatically from the README facts.

### 13. Critical service ssh is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ssh` (`service.required`, Services)
- How to fix: The README names ssh as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ssh is enabled and running
- Generated automatically from the README facts.

### 14. Critical service ntpd is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ntpd` (`service.required`, Services)
- How to fix: The README names ntpd as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ntpd is enabled and running
- Generated automatically from the README facts.

### 15. Required software firefox was removed — -6 pts

- Check: `auto-package-required-firefox` (`package.required`, Packages and malware)
- How to fix: The README lists firefox as required or authorized. Reinstall it.
- Planted by the build: install package firefox if missing
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
