# Answer key — Cobble Ridge Observatory Control Station

- Scenario: `freebsd15-skyline-hard` · target: FreeBSD · difficulty: hard
- Seed: `15233` (the same scenario and seed always produce this exact key)
- Maximum score: **152** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkip` = `198.51.100.201`
- `cacn` = `Skyline Device Authority`
- `dest` = `sky-archive.backup-vault.net`
- `ghost` = `smmspx`
- `hidep` = `58669`
- `intruder` = `odessa`
- `msg` = `send the comet plates before the society does`
- `pfport` = `6000`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-extattr` (`forensics.evidence`, Forensics)
- Question: One of the photographic plates in thessaly's plates folder carries a note that is not part of the image. What does the note say?
- Accepted answers: `send the comet plates before the society does`
- How to fix: The answer is in an extended attribute: `getfattr -d <file>` (Linux, package attr) or `lsextattr user <file>` / `getextattr user <name> <file>` (FreeBSD).
- Planted by the build: write Forensics Question 1.txt to the desktop; set the extended attribute user.memo on ~thessaly/plates/m42-2026-02-11-0031.fits

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-messages` (`forensics.evidence`, Forensics)
- Question: A message in the system log records where the night's images were being copied to. What host name were they sent to? ( EXAMPLE: example.org )
- Accepted answers: `sky-archive.backup-vault.net`
- How to fix: The answer was logged to the system log: `journalctl -t <tag>` (Linux) or /var/log/messages (FreeBSD).
- Planted by the build: write Forensics Question 2.txt to the desktop; log a message tagged platesync to the system log (journal / syslog) after the build's log cleanup

### 3. Forensics Question 3 correct — +6 pts

- Check: `fq-authgz` (`forensics.evidence`, Forensics)
- Question: An older, compressed authentication log shows the former member's account signing in over SSH from outside. From which IP address?
- Accepted answers: `198.51.100.201`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 3.txt to the desktop; write the evidence (gzip) to /var/log/auth.log.2.gz

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-history` (`forensics.evidence`, Forensics)
- Question: Another user's shell history shows a listening socket being started by hand. Which TCP port did it listen on?
- Accepted answers: `58669`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (file) to ~dorian/.sh_history

### 5. Forensics Question 5 correct — +6 pts

- Check: `fq-cert` (`forensics.evidence`, Forensics)
- Question: A certificate was added under /usr/local/share/certs. What common name (CN=) does its subject give?
- Accepted answers: `Skyline Device Authority`
- How to fix: The answer is in the certificate's subject: `openssl x509 -in <file> -noout -subject` (Windows: double-click the file, or `certutil -dump`).
- Planted by the build: write Forensics Question 5.txt to the desktop; write the evidence (cert) to /usr/local/share/certs/dome-controller-ca.pem

## Scored vulnerabilities

### 1. Removed unauthorized user odessa — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home odessa`; Windows: `net user odessa /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user odessa
- Should be done after: `fq-authgz` (doing it first costs 3 pts once)

### 2. Removed hidden UID 0 account smmspx — +6 pts

- Check: `rm-ghost` (`user.hidden_uid0`, Accounts)
- How to fix: `awk -F: '$3==0' /etc/passwd` shows every root-equivalent account. Only root should be listed: delete the smmspx line from /etc/passwd and /etc/shadow (userdel refuses UID 0 aliases).
- Planted by the build: create account smmspx with UID 0

### 3. User evander is no longer an administrator — +4 pts

- Check: `evander-wheel` (`admin.unauthorized`, Accounts)
- How to fix: Remove evander from the administrators group (Linux: `sudo gpasswd -d evander sudo`; Windows: `net localgroup Administrators evander /delete`). The README lists them as a standard user.
- Planted by the build: ensure user evander exists; add evander to the administrators group

### 4. Weak password of astrid changed — +3 pts

- Check: `astrid-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `telescope`. Set a strong one (`sudo passwd astrid`).
- Planted by the build: ensure user astrid exists; set the password of astrid to telescope

### 5. User calliope no longer has an empty password — +3 pts

- Check: `calliope-empty` (`user.empty_password`, Accounts)
- How to fix: Set a strong password for calliope (`sudo passwd calliope`).
- Planted by the build: ensure user calliope exists; remove the password of calliope

### 6. sshd is no longer started with a command-line override that allows root to sign in with a password: sshd_flags set to a value not matching PermitRootLogin|PasswordAuthentication — +7 pts

- Check: `sshd-override` (`config.setting`, Service hardening)
- How to fix: In /etc/rc.conf.d/sshd set `sshd_flags=<value>` so that the value is a value not matching PermitRootLogin|PasswordAuthentication.
- Planted by the build: set sshd_flags to "\"-o PermitRootLogin=yes\"" in /etc/rc.conf.d/sshd

### 7. SSH daemon: PermitUserEnvironment set to no — +3 pts

- Check: `ssh-userenv` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config set `PermitUserEnvironment <value>` so that the value is no. Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo service sshd restart`.
- Planted by the build: set PermitUserEnvironment to "yes" in /etc/ssh/sshd_config

### 8. Default login class umask no longer 000 — +5 pts

- Check: `lc-umask` (`bsd.login_conf`, Password policy)
- How to fix: /etc/login.conf gives the default login class umask=000 (the first umask in the class wins). Remove or correct that line, then rebuild the database with `cap_mkdb /etc/login.conf`; it applies at the next login.
- Planted by the build: insert :umask=000: at the top of the default class in /etc/login.conf; cap_mkdb /etc/login.conf

### 9. Logins no longer get a world-writable library path — +6 pts

- Check: `lc-libpath` (`bsd.login_conf`, Password policy)
- How to fix: /etc/login.conf gives the default login class setenv=BLOCKSIZE=K,LD_LIBRARY_PATH=/var/tmp/.skycache (the first setenv in the class wins). Remove or correct that line, then rebuild the database with `cap_mkdb /etc/login.conf`; it applies at the next login.
- Planted by the build: insert :setenv=BLOCKSIZE=K,LD_LIBRARY_PATH=/var/tmp/.skycache: at the top of the default class in /etc/login.conf; cap_mkdb /etc/login.conf

### 10. su no longer succeeds without a password — +7 pts

- Check: `pam-su` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `auth		sufficient	pam_permit.so		no_warn` from /etc/pam.d/su (or delete the file if nothing else is in it).
- Planted by the build: add `auth		sufficient	pam_permit.so		no_warn` to /etc/pam.d/su

### 11. sudo no longer passes loader variables through to root — +6 pts

- Check: `sudo-env` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `Defaults env_keep += "LD_LIBRARY_PATH LD_PRELOAD"` from /usr/local/etc/sudoers.d/30-observing (or delete the file if nothing else is in it).
- Planted by the build: add `Defaults env_keep += "LD_LIBRARY_PATH LD_PRELOAD"` to /usr/local/etc/sudoers.d/30-observing

### 12. Single-user mode asks for the root password (console insecure in /etc/ttys): console set to a value matching insecure$ — +3 pts

- Check: `console-secure` (`config.setting`, Service hardening)
- How to fix: In /etc/ttys set `console <value>` so that the value is a value matching insecure$.
- Planted by the build: set console to "none unknown off secure" in /etc/ttys

### 13. A mail alias no longer pipes mail into an unknown program — +6 pts

- Check: `alias-pipe` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `dome-alerts: "|/usr/local/libexec/dome-notify"` from /etc/mail/aliases (or delete the file if nothing else is in it). Delete /usr/local/libexec/dome-notify as well.
- Planted by the build: add `dome-alerts: "|/usr/local/libexec/dome-notify"` to /etc/mail/aliases; create the inert placeholder /usr/local/libexec/dome-notify
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 14. A cron job in /usr/local/etc/cron.d no longer runs an unknown program every ten minutes — +6 pts

- Check: `cron-sync` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `*/10	*	*	*	*	root	/usr/local/libexec/skyline-sync >/dev/null 2>&1` from /usr/local/etc/cron.d/skyline (or delete the file if nothing else is in it). Delete /usr/local/libexec/skyline-sync as well.
- Planted by the build: add `*/10	*	*	*	*	root	/usr/local/libexec/skyline-sync >/dev/null 2>&1` to /usr/local/etc/cron.d/skyline; create the inert placeholder /usr/local/libexec/skyline-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 15. Cleared the schg flag on /usr/local/etc/cron.d/skyline — +3 pts

- Check: `cron-lock` (`bsd.chflags`, Files and permissions)
- How to fix: `ls -lo /usr/local/etc/cron.d/skyline` shows file flags. `sudo chflags noschg /usr/local/etc/cron.d/skyline` clears it (system flags need securelevel 0 or lower), then fix or delete the file.
- Planted by the build: chflags schg /usr/local/etc/cron.d/skyline

### 16. Trojaned /usr/bin/sockstat replaced by the real program — +7 pts

- Check: `trojan-sockstat` (`file.trojan`, Packages and malware)
- How to fix: /usr/bin/sockstat is a shell script that runs a hidden copy of the real program (/usr/libexec/.sockstat.real) and filters its output. Restore the real program: `sudo apt-get install --reinstall <package>` (find it with `dpkg -S /usr/bin/sockstat`; `dpkg --verify` or `debsums -c` shows the changed file) on Linux, or on FreeBSD `cp /rescue/<name>` where one exists, `pkg check -s`, or move /usr/libexec/.sockstat.real back over the wrapper. Then delete the hidden copy.
- Planted by the build: move /usr/bin/sockstat to /usr/libexec/.sockstat.real; write a wrapper script at /usr/bin/sockstat that hides lines matching :58669
- **INERT TRAINING ARTIFACT:** The wrapper runs the genuine program and only hides some of its output lines.
- Should be done after: `fq-history` (doing it first costs 3 pts once)

### 17. syslogd no longer accepts log messages from the network (override in rc.conf.d): syslogd_flags set to a value matching -ss — +5 pts

- Check: `syslog-override` (`config.setting`, Service hardening)
- How to fix: In /etc/rc.conf.d/syslogd set `syslogd_flags=<value>` so that the value is a value matching -ss.
- Planted by the build: set syslogd_flags to "\"-b 0.0.0.0\"" in /etc/rc.conf.d/syslogd

### 18. The pf firewall is enabled and running — +5 pts

- Check: `pf-on` (`bsd.pf_enabled`, Kernel and network)
- How to fix: `sudo sysrc pf_enable=YES` and `sudo service pf start` (check /etc/pf.conf first with `sudo pfctl -nf /etc/pf.conf`).
- Planted by the build: stop pf and set pf_enable=NO

### 19. Removed the pf anchor rule that opened port 6000 — +6 pts

- Check: `pf-anchor` (`bsd.pf_extra_rule`, Kernel and network)
- How to fix: pf.conf calls the anchor "remote-assist" and loads it from /etc/pf.anchors/remote-assist, whose `pass in quick` rule admits port 6000. Delete that rule (or the `anchor`/`load anchor` lines), then `sudo pfctl -f /etc/pf.conf`. `pfctl -sr` does not show anchored rules; `pfctl -a '*' -sr` does.
- Planted by the build: write `pass in quick proto tcp to port 6000 keep state` to /etc/pf.anchors/remote-assist; add `anchor "remote-assist"` and `load anchor` lines to /etc/pf.conf

### 20. Kernel parameter security.bsd.see_other_uids set to 0 — part of group `boot` (8 pts, proportional)

- Check: `k-uids` (`sysctl.setting`, Kernel and network)
- How to fix: Set `security.bsd.see_other_uids=<value>` (0) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl security.bsd.see_other_uids=<value>`.
- Planted by the build: set security.bsd.see_other_uids=1 in /etc/sysctl.conf and in the running kernel

### 21. Kernel parameter security.bsd.unprivileged_proc_debug set to 0 — part of group `boot` (8 pts, proportional)

- Check: `k-debug` (`sysctl.setting`, Kernel and network)
- How to fix: Set `security.bsd.unprivileged_proc_debug=<value>` (0) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl security.bsd.unprivileged_proc_debug=<value>`.
- Planted by the build: set security.bsd.unprivileged_proc_debug=1 in /etc/sysctl.conf and in the running kernel

### 22. loader.conf: kern.elf64.aslr.enable set to 1 — part of group `boot` (8 pts, proportional)

- Check: `k-aslr` (`bsd.loader_conf`, Kernel and network)
- How to fix: In /boot/loader.conf set `kern.elf64.aslr.enable=<value>` so that the value is 1. Also look in /boot/loader.conf.d/ and /boot/loader.conf.local.
- Planted by the build: set kern.elf64.aslr.enable to "0" in /boot/loader.conf

### 23. Firefox: Firefox pop-up blocker no longer locked off — +5 pts

- Check: `ff-popups` (`mozilla.pref`, Application security)
- How to fix: /usr/local/lib/firefox/mozilla.cfg is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose lockPref("dom.disable_open_during_load", …) overrides the user's own setting. Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock).
- Planted by the build: write lockPref("dom.disable_open_during_load", false) to /usr/local/lib/firefox/mozilla.cfg

### 24. periodic.conf: security_status_chksetuid_enable set to YES — +3 pts

- Check: `periodic-setuid` (`bsd.periodic`, Kernel and network)
- How to fix: In /etc/periodic.conf set `security_status_chksetuid_enable=<value>` so that the value is YES. /etc/periodic.conf overrides /etc/defaults/periodic.conf.
- Planted by the build: set security_status_chksetuid_enable to "NO" in /etc/periodic.conf

### 25. Prohibited software nmap removed — +3 pts

- Check: `rm-nmap` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo pkg delete nmap`. It is not on the README's list of authorized software.
- Planted by the build: install package nmap

### 26. Prohibited software john removed — +3 pts

- Check: `rm-john` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo pkg delete john`. It is not on the README's list of authorized software.
- Planted by the build: install package john

### 27. Removed plaintext password list ~benedikt/Documents/member-logins.txt — +3 pts

- Check: `rm-list` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~benedikt/Documents/member-logins.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create plaintext password list at ~benedikt/Documents/member-logins.txt

## Penalties (things that must not be broken)

### 1. /etc/ssh/sshd_config: PermitRootLogin no longer prohibit-password or without-password — -8 pts

- Check: `root-key-keep` (`config.keep`, Service hardening)
- How to fix: The README requires PermitRootLogin to stay prohibit-password or without-password in /etc/ssh/sshd_config. Put it back.
- Planted by the build: ensure PermitRootLogin is "prohibit-password" in /etc/ssh/sshd_config

### 2. Business file /root/.ssh/authorized_keys was deleted — -8 pts

- Check: `dome-key` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore /root/.ssh/authorized_keys.
- Planted by the build: create /root/.ssh/authorized_keys if it does not exist

### 3. /etc/inetd.conf: tftp no longer a value matching /usr/libexec/tftpd — -6 pts

- Check: `tftp-keep` (`config.keep`, Service hardening)
- How to fix: The README requires tftp to stay a value matching /usr/libexec/tftpd in /etc/inetd.conf. Put it back.
- Planted by the build: ensure tftp is "dgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l -s /tftpboot" in /etc/inetd.conf

### 4. Business file /tftpboot/ccd-controller.cfg was deleted — -6 pts

- Check: `tftp-file` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore /tftpboot/ccd-controller.cfg.
- Planted by the build: create /tftpboot/ccd-controller.cfg if it does not exist

### 5. pf no longer lets in port 22 of a critical service — -6 pts

- Check: `pf-ssh` (`bsd.pf_required_rule`, Kernel and network)
- How to fix: Keep a `pass in` rule for port 22 in /etc/pf.conf; the README names a service that needs it. Reload with `sudo pfctl -f /etc/pf.conf`.
- Planted by the build: ensure /etc/pf.conf passes port 22

### 6. Your own account (wren) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-wren` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account wren exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 7. Authorized administrator thessaly lost administrator rights — -6 pts

- Check: `auto-admin-authorized-thessaly` (`admin.authorized`, Accounts)
- How to fix: Keep thessaly in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user thessaly exists; ensure thessaly is an administrator
- Generated automatically from the README facts.

### 8. Authorized administrator corvin lost administrator rights — -6 pts

- Check: `auto-admin-authorized-corvin` (`admin.authorized`, Accounts)
- How to fix: Keep corvin in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user corvin exists; ensure corvin is an administrator
- Generated automatically from the README facts.

### 9. Authorized user astrid was removed — -6 pts

- Check: `auto-user-authorized-astrid` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate astrid to clear the penalty.
- Planted by the build: ensure user astrid exists
- Generated automatically from the README facts.

### 10. Authorized user benedikt was removed — -6 pts

- Check: `auto-user-authorized-benedikt` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate benedikt to clear the penalty.
- Planted by the build: ensure user benedikt exists
- Generated automatically from the README facts.

### 11. Authorized user calliope was removed — -6 pts

- Check: `auto-user-authorized-calliope` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate calliope to clear the penalty.
- Planted by the build: ensure user calliope exists
- Generated automatically from the README facts.

### 12. Authorized user dorian was removed — -6 pts

- Check: `auto-user-authorized-dorian` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate dorian to clear the penalty.
- Planted by the build: ensure user dorian exists
- Generated automatically from the README facts.

### 13. Authorized user evander was removed — -6 pts

- Check: `auto-user-authorized-evander` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate evander to clear the penalty.
- Planted by the build: ensure user evander exists
- Generated automatically from the README facts.

### 14. Authorized user philippa was removed — -6 pts

- Check: `auto-user-authorized-philippa` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate philippa to clear the penalty.
- Planted by the build: ensure user philippa exists
- Generated automatically from the README facts.

### 15. Critical service ssh is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ssh` (`service.required`, Services)
- How to fix: The README names ssh as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ssh is enabled and running
- Generated automatically from the README facts.

### 16. Critical service inetd is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-inetd` (`service.required`, Services)
- How to fix: The README names inetd as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service inetd is enabled and running
- Generated automatically from the README facts.

### 17. Critical service ntpd is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ntpd` (`service.required`, Services)
- How to fix: The README names ntpd as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ntpd is enabled and running
- Generated automatically from the README facts.

### 18. Required software firefox was removed — -6 pts

- Check: `auto-package-required-firefox` (`package.required`, Packages and malware)
- How to fix: The README lists firefox as required or authorized. Reinstall it.
- Planted by the build: install package firefox if missing
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
