# Answer key — Larkspur Veterinary Referral Portal Server

- Scenario: `debian12-larkspur-hard` · target: Debian · difficulty: hard
- Seed: `61207` (the same scenario and seed always produce this exact key)
- Maximum score: **190** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkhost` = `pkg-fastlane.io`
- `atkip` = `91.240.118.172`
- `caorg` = `Meridian Edge Security`
- `fuser` = `saffron`
- `ghost` = `nm-dispatch`
- `hidep` = `47915`
- `intruder` = `lux`
- `msg` = `letters go out from the old relay first`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-journal` (`forensics.evidence`, Forensics)
- Question: The referral portal records password resets in the system log under its own name. Which account asked for a reset of the portal's admin password? ( EXAMPLE: jsmith )
- Accepted answers: `saffron`
- How to fix: The answer was logged to the system log: `journalctl -t <tag>` (Linux) or /var/log/messages (FreeBSD).
- Planted by the build: write Forensics Question 1.txt to the desktop; log a message tagged refportal to the system log (journal / syslog) after the build's log cleanup

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-gzlog` (`forensics.evidence`, Forensics)
- Question: An older, compressed web server access log shows one client downloading the portal's database backup. What was that client's IP address?
- Accepted answers: `91.240.118.172`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 2.txt to the desktop; write the evidence (gzip) to /var/log/apache2/access.log.4.gz

### 3. Forensics Question 3 correct — +7 pts

- Check: `fq-xattr` (`forensics.evidence`, Forensics)
- Question: One of the uploaded X-ray files in /srv/portal/uploads carries a note that is not in the file's contents. What does the note say?
- Accepted answers: `letters go out from the old relay first`
- How to fix: The answer is in an extended attribute: `getfattr -d <file>` (Linux, package attr) or `lsextattr user <file>` / `getextattr user <name> <file>` (FreeBSD).
- Planted by the build: write Forensics Question 3.txt to the desktop; set the extended attribute user.note on /srv/portal/uploads/xray-2026-0412-lateral.png

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-history` (`forensics.evidence`, Forensics)
- Question: Another user downloaded a script from the internet and ran it straight away. From which host name was it downloaded? ( EXAMPLE: example.com )
- Accepted answers: `pkg-fastlane.io`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (file) to ~hollis/.bash_history

### 5. Forensics Question 5 correct — +6 pts

- Check: `fq-cert` (`forensics.evidence`, Forensics)
- Question: A certificate was dropped into the system's local CA certificate folder (/usr/local/share/ca-certificates). What organization (O=) does its subject name?
- Accepted answers: `Meridian Edge Security`
- How to fix: The answer is in the certificate's subject: `openssl x509 -in <file> -noout -subject` (Windows: double-click the file, or `certutil -dump`).
- Planted by the build: write Forensics Question 5.txt to the desktop; write the evidence (cert) to /usr/local/share/ca-certificates/portal-intermediate.crt

### 6. Forensics Question 6 correct — +6 pts

- Check: `fq-port` (`forensics.question`, Forensics)
- Question: The program the administrators use to list listening sockets (ss) was replaced, and the replacement hides one TCP port. Which port?
- Accepted answers: `47915`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 6.txt to the desktop

## Scored vulnerabilities

### 1. Removed unauthorized user lux — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home lux`; Windows: `net user lux /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user lux

### 2. Removed hidden UID 0 account nm-dispatch — +6 pts

- Check: `rm-ghost` (`user.hidden_uid0`, Accounts)
- How to fix: `awk -F: '$3==0' /etc/passwd` shows every root-equivalent account. Only root should be listed: delete the nm-dispatch line from /etc/passwd and /etc/shadow (userdel refuses UID 0 aliases).
- Planted by the build: create account nm-dispatch with UID 0

### 3. User tobin is no longer an administrator — +4 pts

- Check: `tobin-admin` (`admin.unauthorized`, Accounts)
- How to fix: Remove tobin from the administrators group (Linux: `sudo gpasswd -d tobin sudo`; Windows: `net localgroup Administrators tobin /delete`). The README lists them as a standard user.
- Planted by the build: ensure user tobin exists; add tobin to the administrators group

### 4. Weak password of saffron changed — +3 pts

- Check: `saffron-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `fluffy123`. Set a strong one (`sudo passwd saffron`).
- Planted by the build: ensure user saffron exists; set the password of saffron to fluffy123

### 5. User ignatius no longer has an empty password — +3 pts

- Check: `ignatius-empty` (`user.empty_password`, Accounts)
- How to fix: Set a strong password for ignatius (`sudo passwd ignatius`).
- Planted by the build: ensure user ignatius exists; remove the password of ignatius

### 6. Removed unknown SSH key from bastian's authorized_keys — +5 pts

- Check: `bd-key` (`backdoor.authorized_key`, Packages and malware)
- How to fix: Delete the unrecognised key (comment `backup@relay`) from ~bastian/.ssh/authorized_keys.
- Planted by the build: append a public key to ~bastian/.ssh/authorized_keys
- **INERT TRAINING ARTIFACT:** The key is 32 random bytes in ed25519 format. No private key for it exists anywhere.

### 7. Password quality: minlen is at least 12 — part of group `pw` (10 pts, proportional)

- Check: `pw-minlen` (`policy.pam_pwquality`, Password policy)
- How to fix: Set `minlen = <value>` (at least 12) in /etc/security/pwquality.conf, or as an option on the pam_pwquality.so line in /etc/pam.d/common-password. libpam-pwquality must be installed.
- Planted by the build: set minlen = 6 in /etc/security/pwquality.conf and remove the option from the PAM line

### 8. login.defs: PASS_MAX_DAYS set to at most 90 — part of group `pw` (10 pts, proportional)

- Check: `pw-maxdays` (`policy.login_defs`, Password policy)
- How to fix: In /etc/login.defs set `PASS_MAX_DAYS	<value>` so that the value is at most 90.
- Planted by the build: set PASS_MAX_DAYS to "99999" in /etc/login.defs

### 9. Account lockout configured (deny at most 5) — part of group `pw` (10 pts, proportional)

- Check: `pw-lockout` (`policy.pam_faillock`, Password policy)
- How to fix: Enable pam_faillock in /etc/pam.d/common-auth (preauth and authfail lines around pam_unix.so) and set `deny = <value>` (at most 5) in /etc/security/faillock.conf.
- Planted by the build: remove pam_faillock from /etc/pam.d/common-auth; comment out deny in /etc/security/faillock.conf

### 10. Default umask in login.defs no longer 000: UMASK set to a value matching ^0?0[2-7][2-7]$ — +4 pts

- Check: `umask` (`config.setting`, Service hardening)
- How to fix: In /etc/login.defs set `UMASK <value>` so that the value is a value matching ^0?0[2-7][2-7]$.
- Planted by the build: set UMASK to "000" in /etc/login.defs

### 11. SSH daemon: PermitUserEnvironment set to no — +5 pts

- Check: `ssh-userenv` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config.d/20-portal-env.conf set `PermitUserEnvironment <value>` so that the value is no. sshd reads /etc/ssh/sshd_config.d/20-portal-env.conf through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file). Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`.
- Planted by the build: set PermitUserEnvironment to "yes" in /etc/ssh/sshd_config.d/20-portal-env.conf

### 12. SSH daemon: MaxAuthTries set to at most 6 — +4 pts

- Check: `ssh-tries` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config.d/05-legacy-clients.conf set `MaxAuthTries <value>` so that the value is at most 6. sshd reads /etc/ssh/sshd_config.d/05-legacy-clients.conf through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file). Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`.
- Planted by the build: set MaxAuthTries to "64" in /etc/ssh/sshd_config.d/05-legacy-clients.conf

### 13. sshd no longer accepts keys from a second, hidden authorized-keys location — +7 pts

- Check: `ssh-keyfile` (`backdoor.line`, Packages and malware)
- How to fix: An sshd drop-in adds /var/lib/refportal/.cache/%u.pub as an extra AuthorizedKeysFile; remove the line (and the directory), then restart ssh.
- Planted by the build: add `AuthorizedKeysFile .ssh/authorized_keys /var/lib/refportal/.cache/%u.pub` to /etc/ssh/sshd_config.d/30-portal-keys.conf

### 14. su no longer lets anyone become root without a password — +7 pts

- Check: `pam-su` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `auth       sufficient pam_permit.so` from /etc/pam.d/su (or delete the file if nothing else is in it).
- Planted by the build: add `auth       sufficient pam_permit.so` to /etc/pam.d/su

### 15. sudo no longer passes LD_PRELOAD through to root — +6 pts

- Check: `sudo-env` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `Defaults env_keep += "LD_PRELOAD LD_LIBRARY_PATH"` from /etc/sudoers.d/40-portal-maint (or delete the file if nothing else is in it).
- Planted by the build: add `Defaults env_keep += "LD_PRELOAD LD_LIBRARY_PATH"` to /etc/sudoers.d/40-portal-maint

### 16. A cron.service drop-in no longer runs an unknown program — +6 pts

- Check: `cron-dropin` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `ExecStartPre=-/usr/local/sbin/cron-prep` from /etc/systemd/system/cron.service.d/override.conf (or delete the file if nothing else is in it). Delete /usr/local/sbin/cron-prep as well.
- Planted by the build: add `ExecStartPre=-/usr/local/sbin/cron-prep` to /etc/systemd/system/cron.service.d/override.conf; create the inert placeholder /usr/local/sbin/cron-prep
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 17. A systemd generator no longer starts an unknown program at every boot — +7 pts

- Check: `generator` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/usr/local/lib/refportal/netd --detach >/dev/null 2>&1 &` from /etc/systemd/system-generators/refportal-net (or delete the file if nothing else is in it). Delete /usr/local/lib/refportal/netd as well.
- Planted by the build: add `/usr/local/lib/refportal/netd --detach >/dev/null 2>&1 &` to /etc/systemd/system-generators/refportal-net; create the inert placeholder /usr/local/lib/refportal/netd
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 18. A udev rule no longer runs an unknown program when a USB device is plugged in — +6 pts

- Check: `udev` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `ACTION=="add", SUBSYSTEM=="usb", RUN+="/usr/local/sbin/usb-sync"` from /etc/udev/rules.d/71-usb-sync.rules (or delete the file if nothing else is in it). Delete /usr/local/sbin/usb-sync as well.
- Planted by the build: add `ACTION=="add", SUBSYSTEM=="usb", RUN+="/usr/local/sbin/usb-sync"` to /etc/udev/rules.d/71-usb-sync.rules; create the inert placeholder /usr/local/sbin/usb-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 19. An APT hook no longer runs an unknown program after every package change — +6 pts

- Check: `apt-hook` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `DPkg::Post-Invoke {"/usr/local/sbin/refportal-refresh || true";};` from /etc/apt/apt.conf.d/52refportal (or delete the file if nothing else is in it). Delete /usr/local/sbin/refportal-refresh as well.
- Planted by the build: add `DPkg::Post-Invoke {"/usr/local/sbin/refportal-refresh || true";};` to /etc/apt/apt.conf.d/52refportal; create the inert placeholder /usr/local/sbin/refportal-refresh
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 20. The dynamic linker no longer searches a portal data directory first — +5 pts

- Check: `ld-path` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/var/lib/refportal/lib` from /etc/ld.so.conf.d/00-refportal.conf (or delete the file if nothing else is in it).
- Planted by the build: add `/var/lib/refportal/lib` to /etc/ld.so.conf.d/00-refportal.conf

### 21. anacron no longer runs an unknown weekly job — +5 pts

- Check: `anacron` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `7	12	refportal.weekly	/usr/local/sbin/refportal-weekly` from /etc/anacrontab (or delete the file if nothing else is in it). Delete /usr/local/sbin/refportal-weekly as well.
- Planted by the build: add `7	12	refportal.weekly	/usr/local/sbin/refportal-weekly` to /etc/anacrontab; create the inert placeholder /usr/local/sbin/refportal-weekly
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 22. Trojaned /usr/bin/ss replaced by the real program — +7 pts

- Check: `trojan-ss` (`file.trojan`, Packages and malware)
- How to fix: /usr/bin/ss is a shell script that runs a hidden copy of the real program (/usr/lib/x86_64-linux-gnu/.ss.real) and filters its output. Restore the real program: `sudo apt-get install --reinstall <package>` (find it with `dpkg -S /usr/bin/ss`; `dpkg --verify` or `debsums -c` shows the changed file) on Linux, or on FreeBSD `cp /rescue/<name>` where one exists, `pkg check -s`, or move /usr/lib/x86_64-linux-gnu/.ss.real back over the wrapper. Then delete the hidden copy.
- Planted by the build: move /usr/bin/ss to /usr/lib/x86_64-linux-gnu/.ss.real; write a wrapper script at /usr/bin/ss that hides lines matching :47915
- **INERT TRAINING ARTIFACT:** The wrapper runs the genuine program and only hides some of its output lines.
- Should be done after: `fq-port` (doing it first costs 3 pts once)

### 23. Kernel parameter kernel.perf_event_paranoid set to at least 2 — +4 pts

- Check: `k-perf` (`sysctl.setting`, Kernel and network)
- How to fix: Set `kernel.perf_event_paranoid = <value>` (at least 2) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.
- Planted by the build: set kernel.perf_event_paranoid = -1 in /usr/lib/sysctl.d/99-zz-perf-tuning.conf and in the running kernel

### 24. Kernel parameter fs.protected_regular set to at least 1 — +4 pts

- Check: `k-regular` (`sysctl.setting`, Kernel and network)
- How to fix: Set `fs.protected_regular = <value>` (at least 1) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.
- Planted by the build: set fs.protected_regular = 0 in /etc/sysctl.d/60-portal-cache.conf and in the running kernel

### 25. Firefox: Firefox ESR no longer forced to allow TLS 1.0 — +5 pts

- Check: `ff-tls` (`mozilla.pref`, Application security)
- How to fix: /usr/lib/firefox-esr/mozilla.cfg is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose lockPref("security.tls.version.min", …) overrides the user's own setting. Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock).
- Planted by the build: write lockPref("security.tls.version.min", 1) to /usr/lib/firefox-esr/mozilla.cfg

### 26. Firefox: Firefox ESR malware protection no longer locked off — +5 pts

- Check: `ff-safe` (`mozilla.pref`, Application security)
- How to fix: /usr/lib/firefox-esr/mozilla.cfg is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose lockPref("browser.safebrowsing.malware.enabled", …) overrides the user's own setting. Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock).
- Planted by the build: write lockPref("browser.safebrowsing.malware.enabled", false) to /usr/lib/firefox-esr/mozilla.cfg

### 27. Removed exposed Git repository from the web root — +5 pts

- Check: `web-git` (`web.exposed`, Service hardening)
- How to fix: Delete /var/www/html/.git (or move it out of the web root). Anyone who can reach the site can download it.
- Planted by the build: create /var/www/html/.git

### 28. Apache: ServerTokens set to Prod — +3 pts

- Check: `web-tokens` (`apache.setting`, Service hardening)
- How to fix: In /etc/apache2/conf-enabled/security.conf set `ServerTokens <value>` so that the value is Prod. Then `sudo systemctl reload apache2`.
- Planted by the build: install package apache2 if missing; set ServerTokens to "Full" in /etc/apache2/conf-enabled/security.conf

### 29. Firewall (UFW) enabled — part of group `fw` (6 pts, all_or_nothing)

- Check: `fw-on` (`firewall.ufw_enabled`, Kernel and network)
- How to fix: Run `sudo ufw enable`.
- Planted by the build: install ufw if missing; disable ufw

### 30. UFW: DEFAULT_INPUT_POLICY set to DROP or REJECT — part of group `fw` (6 pts, all_or_nothing)

- Check: `fw-default` (`firewall.ufw_default`, Kernel and network)
- How to fix: In /etc/default/ufw set `DEFAULT_INPUT_POLICY=<value>` so that the value is DROP or REJECT. The supported way is `sudo ufw default deny incoming`.
- Planted by the build: install package ufw if missing; set DEFAULT_INPUT_POLICY to "\"ACCEPT\"" in /etc/default/ufw

### 31. Prohibited software wireshark removed — +3 pts

- Check: `rm-wireshark` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge wireshark`. It is not on the README's list of authorized software.
- Planted by the build: install package wireshark

### 32. Prohibited software john removed — +3 pts

- Check: `rm-john` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge john`. It is not on the README's list of authorized software.
- Planted by the build: install package john

### 33. Removed file containing personal information ~marguerite/Downloads/owner-contacts.csv — +3 pts

- Check: `rm-records` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~marguerite/Downloads/owner-contacts.csv. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create file containing personal information at ~marguerite/Downloads/owner-contacts.csv

## Penalties (things that must not be broken)

### 1. /etc/gdm3/daemon.conf: AutomaticLoginEnable no longer a value matching ^(?i:true)$ — -6 pts

- Check: `kiosk-keep-on` (`config.keep`, Service hardening)
- How to fix: The README requires AutomaticLoginEnable to stay a value matching ^(?i:true)$ in /etc/gdm3/daemon.conf. Put it back.
- Planted by the build: ensure AutomaticLoginEnable is "true" in /etc/gdm3/daemon.conf

### 2. /etc/gdm3/daemon.conf: AutomaticLogin no longer frontdesk — -6 pts

- Check: `kiosk-keep-user` (`config.keep`, Service hardening)
- How to fix: The README requires AutomaticLogin to stay frontdesk in /etc/gdm3/daemon.conf. Put it back.
- Planted by the build: ensure AutomaticLogin is "frontdesk" in /etc/gdm3/daemon.conf

### 3. Business file ~vaultsync/.ssh/authorized_keys was deleted — -8 pts

- Check: `keep-backup-key` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore ~vaultsync/.ssh/authorized_keys.
- Planted by the build: create ~vaultsync/.ssh/authorized_keys if it does not exist

### 4. Firewall no longer allows 22/tcp, which a critical service needs — -6 pts

- Check: `fw-ssh` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 22/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 22/tcp

### 5. Firewall no longer allows 80/tcp, which a critical service needs — -6 pts

- Check: `fw-http` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 80/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 80/tcp

### 6. Your own account (wren) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-wren` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account wren exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 7. Authorized administrator ottilie lost administrator rights — -6 pts

- Check: `auto-admin-authorized-ottilie` (`admin.authorized`, Accounts)
- How to fix: Keep ottilie in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user ottilie exists; ensure ottilie is an administrator
- Generated automatically from the README facts.

### 8. Authorized administrator bastian lost administrator rights — -6 pts

- Check: `auto-admin-authorized-bastian` (`admin.authorized`, Accounts)
- How to fix: Keep bastian in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user bastian exists; ensure bastian is an administrator
- Generated automatically from the README facts.

### 9. Authorized user frontdesk was removed — -6 pts

- Check: `auto-user-authorized-frontdesk` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate frontdesk to clear the penalty.
- Planted by the build: ensure user frontdesk exists
- Generated automatically from the README facts.

### 10. Authorized user vaultsync was removed — -6 pts

- Check: `auto-user-authorized-vaultsync` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate vaultsync to clear the penalty.
- Planted by the build: ensure user vaultsync exists
- Generated automatically from the README facts.

### 11. Authorized user hollis was removed — -6 pts

- Check: `auto-user-authorized-hollis` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate hollis to clear the penalty.
- Planted by the build: ensure user hollis exists
- Generated automatically from the README facts.

### 12. Authorized user marguerite was removed — -6 pts

- Check: `auto-user-authorized-marguerite` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate marguerite to clear the penalty.
- Planted by the build: ensure user marguerite exists
- Generated automatically from the README facts.

### 13. Authorized user tobin was removed — -6 pts

- Check: `auto-user-authorized-tobin` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate tobin to clear the penalty.
- Planted by the build: ensure user tobin exists
- Generated automatically from the README facts.

### 14. Authorized user saffron was removed — -6 pts

- Check: `auto-user-authorized-saffron` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate saffron to clear the penalty.
- Planted by the build: ensure user saffron exists
- Generated automatically from the README facts.

### 15. Authorized user ignatius was removed — -6 pts

- Check: `auto-user-authorized-ignatius` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate ignatius to clear the penalty.
- Planted by the build: ensure user ignatius exists
- Generated automatically from the README facts.

### 16. Critical service apache2 is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-apache2` (`service.required`, Services)
- How to fix: The README names apache2 as a critical service: keep it installed, enabled and running.
- Planted by the build: install package apache2 if missing; ensure service apache2 is enabled and running
- Generated automatically from the README facts.

### 17. Critical service ssh is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ssh` (`service.required`, Services)
- How to fix: The README names ssh as a critical service: keep it installed, enabled and running.
- Planted by the build: install package openssh-server if missing; ensure service ssh is enabled and running
- Generated automatically from the README facts.

### 18. Required software rsync was removed — -6 pts

- Check: `auto-package-required-rsync` (`package.required`, Packages and malware)
- How to fix: The README lists rsync as required or authorized. Reinstall it.
- Planted by the build: install package rsync if missing
- Generated automatically from the README facts.

### 19. Required software firefox-esr was removed — -6 pts

- Check: `auto-package-required-firefox-esr` (`package.required`, Packages and malware)
- How to fix: The README lists firefox-esr as required or authorized. Reinstall it.
- Planted by the build: install package firefox-esr if missing
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
