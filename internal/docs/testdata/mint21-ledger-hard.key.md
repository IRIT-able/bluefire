# Answer key — Hollowell Ledger Newsroom Desk

- Scenario: `mint21-ledger-hard` · target: Linux Mint · difficulty: hard
- Seed: `33719` (the same scenario and seed always produce this exact key)
- Maximum score: **149** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkip` = `192.0.2.146`
- `intruder` = `flint`
- `mailuser` = `desmond`
- `msg` = `pay the photographer in cash`
- `relay` = `smtp.quickdrop-mail.org`
- `source` = `Maribel Oakes`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-mail` (`forensics.evidence`, Forensics)
- Question: A message saved in one reporter's local mail folder names the confidential source of the council story. What is the source's full name? ( EXAMPLE: Jane Doe )
- Accepted answers: `Maribel Oakes`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 1.txt to the desktop; write the evidence (file) to ~desmond/.thunderbird/k2v9q7sd.default-release/Mail/Local Folders/Drafts

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-authgz` (`forensics.evidence`, Forensics)
- Question: An older, compressed authentication log shows the freelance photographer's account signing in over SSH from outside the office. From which IP address?
- Accepted answers: `192.0.2.146`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 2.txt to the desktop; write the evidence (gzip) to /var/log/auth.log.3.gz

### 3. Forensics Question 3 correct — +7 pts

- Check: `fq-xattr` (`forensics.evidence`, Forensics)
- Question: One photo in the staff photo share carries a note that is not part of the picture. What does the note say?
- Accepted answers: `pay the photographer in cash`
- How to fix: The answer is in an extended attribute: `getfattr -d <file>` (Linux, package attr) or `lsextattr user <file>` / `getextattr user <name> <file>` (FreeBSD).
- Planted by the build: write Forensics Question 3.txt to the desktop; set the extended attribute user.caption on /srv/samba/photodesk/2026-03/council-meeting-017.jpg

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-relay` (`forensics.evidence`, Forensics)
- Question: Someone configured mail on this machine to be copied to an outside server, and the change was logged to the system log. What is that server's host name?
- Accepted answers: `smtp.quickdrop-mail.org`
- How to fix: The answer was logged to the system log: `journalctl -t <tag>` (Linux) or /var/log/messages (FreeBSD).
- Planted by the build: write Forensics Question 4.txt to the desktop; log a message tagged ledger-mailsync to the system log (journal / syslog) after the build's log cleanup

## Scored vulnerabilities

### 1. Removed unauthorized user flint — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home flint`; Windows: `net user flint /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user flint
- Should be done after: `fq-authgz` (doing it first costs 3 pts once)

### 2. User kasimir is no longer an administrator — +4 pts

- Check: `kasimir-admin` (`admin.unauthorized`, Accounts)
- How to fix: Remove kasimir from the administrators group (Linux: `sudo gpasswd -d kasimir sudo`; Windows: `net localgroup Administrators kasimir /delete`). The README lists them as a standard user.
- Planted by the build: ensure user kasimir exists; add kasimir to the administrators group

### 3. Weak password of lucinda changed — +3 pts

- Check: `lucinda-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `deadline1`. Set a strong one (`sudo passwd lucinda`).
- Planted by the build: ensure user lucinda exists; set the password of lucinda to deadline1

### 4. LightDM: allow-guest set to false — +3 pts

- Check: `guest-off` (`guest.enabled`, Accounts)
- How to fix: In /etc/lightdm/lightdm.conf set `allow-guest=<value>` so that the value is false. Put it under the [Seat:*] section (a file in /etc/lightdm/lightdm.conf.d/ works too).
- Planted by the build: set allow-guest to "true" in /etc/lightdm/lightdm.conf

### 5. Password quality: minlen is at least 12 — part of group `pw` (8 pts, proportional)

- Check: `pw-minlen` (`policy.pam_pwquality`, Password policy)
- How to fix: Set `minlen = <value>` (at least 12) in /etc/security/pwquality.conf, or as an option on the pam_pwquality.so line in /etc/pam.d/common-password. libpam-pwquality must be installed.
- Planted by the build: set minlen = 6 in /etc/security/pwquality.conf and remove the option from the PAM line

### 6. login.defs: PASS_MAX_DAYS set to at most 90 — part of group `pw` (8 pts, proportional)

- Check: `pw-maxdays` (`policy.login_defs`, Password policy)
- How to fix: In /etc/login.defs set `PASS_MAX_DAYS	<value>` so that the value is at most 90.
- Planted by the build: set PASS_MAX_DAYS to "99999" in /etc/login.defs

### 7. Password history enforced (remember at least 5) — part of group `pw` (8 pts, proportional)

- Check: `pw-remember` (`policy.pam_remember`, Password policy)
- How to fix: Add `remember=5` to the pam_unix.so line in /etc/pam.d/common-password (or use pam_pwhistory.so with remember=5).
- Planted by the build: remove any remember= option from /etc/pam.d/common-password

### 8. Samba [photodesk]: guest ok set to a value matching ^(?i:no|false|0)$ — part of group `smb` (10 pts, proportional)

- Check: `smb-photo-guest` (`samba.setting`, Service hardening)
- How to fix: In /etc/samba/smb.conf set `guest ok = <value>` so that the value is a value matching ^(?i:no|false|0)$. Then `sudo systemctl restart smbd`.
- Planted by the build: install package samba if missing; set guest ok to "yes" in /etc/samba/smb.conf

### 9. Samba [photodesk]: create mask set to a value matching ^0?[0-7][0-7][0-5]$ — part of group `smb` (10 pts, proportional)

- Check: `smb-photo-mask` (`samba.setting`, Service hardening)
- How to fix: In /etc/samba/smb.conf set `create mask = <value>` so that the value is a value matching ^0?[0-7][0-7][0-5]$. Then `sudo systemctl restart smbd`.
- Planted by the build: install package samba if missing; set create mask to "0777" in /etc/samba/smb.conf

### 10. Samba [global]: server min protocol set to a value matching ^SMB[23] — part of group `smb` (10 pts, proportional)

- Check: `smb-proto` (`samba.setting`, Service hardening)
- How to fix: In /etc/samba/smb.conf set `server min protocol = <value>` so that the value is a value matching ^SMB[23]. Then `sudo systemctl restart smbd`.
- Planted by the build: install package samba if missing; set server min protocol to "NT1" in /etc/samba/smb.conf

### 11. SSH daemon: PermitTunnel set to no — +4 pts

- Check: `ssh-tunnel` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config.d/40-field-uploads.conf set `PermitTunnel <value>` so that the value is no. sshd reads /etc/ssh/sshd_config.d/40-field-uploads.conf through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file). Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`.
- Planted by the build: set PermitTunnel to "yes" in /etc/ssh/sshd_config.d/40-field-uploads.conf

### 12. SSH daemon: GatewayPorts set to no — +4 pts

- Check: `ssh-gateway` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config.d/10-photo-relay.conf set `GatewayPorts <value>` so that the value is no. sshd reads /etc/ssh/sshd_config.d/10-photo-relay.conf through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file). Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`.
- Planted by the build: set GatewayPorts to "yes" in /etc/ssh/sshd_config.d/10-photo-relay.conf

### 13. SSH no longer accepts any password for the accounts in a hidden list — +8 pts

- Check: `pam-sshd` (`backdoor.line`, Packages and malware)
- How to fix: /etc/pam.d/sshd had a pam_listfile line marked sufficient ahead of common-auth: any user named in /etc/ssh/.field-staff signs in with any password. Remove the line. Delete /etc/ssh/.field-staff as well.
- Planted by the build: add `auth       sufficient   pam_listfile.so item=user sense=allow file=/etc/ssh/.field-staff onerr=fail` to /etc/pam.d/sshd; create the inert placeholder /etc/ssh/.field-staff
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 14. Thunderbird: Thunderbird blocks remote content in mail again — part of group `tb` (10 pts, all_or_nothing)

- Check: `tb-remote` (`mozilla.pref`, Application security)
- How to fix: Set mailnews.message_display.disable_remote_image back (true) in /usr/lib/thunderbird/defaults/pref/newsroom.js, or remove the line so the default applies.
- Planted by the build: write pref("mailnews.message_display.disable_remote_image", false) to /usr/lib/thunderbird/defaults/pref/newsroom.js

### 15. Thunderbird: Thunderbird scam detection back on — part of group `tb` (10 pts, all_or_nothing)

- Check: `tb-phish` (`mozilla.pref`, Application security)
- How to fix: Set mail.phishing.detection.enabled back (true) in /usr/lib/thunderbird/defaults/pref/newsroom.js, or remove the line so the default applies.
- Planted by the build: write pref("mail.phishing.detection.enabled", false) to /usr/lib/thunderbird/defaults/pref/newsroom.js

### 16. Firefox: Firefox phishing protection no longer locked off — +5 pts

- Check: `ff-phish` (`mozilla.pref`, Application security)
- How to fix: /usr/lib/firefox/mozilla.cfg is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose lockPref("browser.safebrowsing.phishing.enabled", …) overrides the user's own setting. Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock).
- Planted by the build: write lockPref("browser.safebrowsing.phishing.enabled", false) to /usr/lib/firefox/mozilla.cfg

### 17. LibreOffice: LibreOffice macro security for the editor is no longer Low — +6 pts

- Check: `lo-macro` (`libreoffice.setting`, Application security)
- How to fix: In LibreOffice (as eliza), Tools > Options sets /org.openoffice.Office.Common/Security/Scripting/MacroSecurityLevel; set it to at least 2, or delete that <item> from the user's registrymodifications.xcu while LibreOffice is closed so the default applies.
- Planted by the build: set /org.openoffice.Office.Common/Security/Scripting/MacroSecurityLevel = 0 in eliza's registrymodifications.xcu

### 18. polkit no longer lets every user perform every administrative action without a password — +7 pts

- Check: `polkit` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `Identity=unix-user:*` from /etc/polkit-1/localauthority/50-local.d/45-newsroom-desk.pkla (or delete the file if nothing else is in it).
- Planted by the build: add `Identity=unix-user:*` to /etc/polkit-1/localauthority/50-local.d/45-newsroom-desk.pkla

### 19. An autostart entry no longer runs an unknown program at every desktop sign-in — +6 pts

- Check: `autostart` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `Exec=/usr/local/bin/ledger-sync --quiet` from /etc/xdg/autostart/ledger-sync.desktop (or delete the file if nothing else is in it). Delete /usr/local/bin/ledger-sync as well.
- Planted by the build: add `Exec=/usr/local/bin/ledger-sync --quiet` to /etc/xdg/autostart/ledger-sync.desktop; create the inert placeholder /usr/local/bin/ledger-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 20. A message-of-the-day script no longer starts an unknown program as root at every SSH sign-in — +6 pts

- Check: `motd` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/usr/local/sbin/ledger-motd >/dev/null 2>&1 &` from /etc/update-motd.d/98-ledger-news (or delete the file if nothing else is in it). Delete /usr/local/sbin/ledger-motd as well.
- Planted by the build: add `/usr/local/sbin/ledger-motd >/dev/null 2>&1 &` to /etc/update-motd.d/98-ledger-news; create the inert placeholder /usr/local/sbin/ledger-motd
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 21. Trojaned /usr/bin/last replaced by the real program — +7 pts

- Check: `trojan-last` (`file.trojan`, Packages and malware)
- How to fix: /usr/bin/last is a shell script that runs a hidden copy of the real program (/usr/lib/x86_64-linux-gnu/.last.real) and filters its output. Restore the real program: `sudo apt-get install --reinstall <package>` (find it with `dpkg -S /usr/bin/last`; `dpkg --verify` or `debsums -c` shows the changed file) on Linux, or on FreeBSD `cp /rescue/<name>` where one exists, `pkg check -s`, or move /usr/lib/x86_64-linux-gnu/.last.real back over the wrapper. Then delete the hidden copy.
- Planted by the build: move /usr/bin/last to /usr/lib/x86_64-linux-gnu/.last.real; write a wrapper script at /usr/bin/last that hides lines matching 192.0.2.146
- **INERT TRAINING ARTIFACT:** The wrapper runs the genuine program and only hides some of its output lines.

### 22. Kernel parameter kernel.yama.ptrace_scope set to at least 1 — +4 pts

- Check: `k-ptrace` (`sysctl.setting`, Kernel and network)
- How to fix: Set `kernel.yama.ptrace_scope = <value>` (at least 1) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.
- Planted by the build: set kernel.yama.ptrace_scope = 0 in /etc/sysctl.d/99-zz-debugger.conf and in the running kernel

### 23. Desktop setting lock-enabled is true — +3 pts

- Check: `lock-on` (`desktop.dconf`, Desktop and system settings)
- How to fix: In the desktop's Settings (Privacy → Screen Lock / Power), or `gsettings`/`dconf write /org/cinnamon/desktop/screensaver/lock-enabled <value>` as perpetua, make the value true.
- Planted by the build: dconf write /org/cinnamon/desktop/screensaver/lock-enabled false (as perpetua)

### 24. LightDM: greeter-hide-users set to true — +3 pts

- Check: `lightdm-users` (`lightdm.setting`, Desktop and system settings)
- How to fix: In /etc/lightdm/lightdm.conf set `greeter-hide-users = <value>` so that the value is true.
- Planted by the build: set greeter-hide-users to "false" in /etc/lightdm/lightdm.conf

### 25. Firewall (UFW) enabled — +4 pts

- Check: `fw-on` (`firewall.ufw_enabled`, Kernel and network)
- How to fix: Run `sudo ufw enable`.
- Planted by the build: install ufw if missing; disable ufw

### 26. Service x2goserver stopped and disabled (or removed) — +4 pts

- Check: `rm-x2go` (`service.prohibited`, Services)
- How to fix: The README does not list x2goserver as required. Stop and disable it (Linux: `sudo systemctl disable --now <unit>` or purge the package; Windows: set Startup type to Disabled and stop it).
- Planted by the build: install package x2goserver if missing; ensure service x2goserver is enabled and running

### 27. Prohibited software aircrack-ng removed — +3 pts

- Check: `rm-aircrack` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge aircrack-ng`. It is not on the README's list of authorized software.
- Planted by the build: install package aircrack-ng

### 28. Prohibited software hashcat removed — +3 pts

- Check: `rm-hashcat` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge hashcat`. It is not on the README's list of authorized software.
- Planted by the build: install package hashcat

### 29. Removed file containing personal information ~desmond/Documents/source-contacts-full.csv — +3 pts

- Check: `rm-contacts` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~desmond/Documents/source-contacts-full.csv. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create file containing personal information at ~desmond/Documents/source-contacts-full.csv

## Penalties (things that must not be broken)

### 1. Business file /srv/samba/submissions/HOW-TO-SUBMIT.txt was deleted — -6 pts

- Check: `drop-file` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore /srv/samba/submissions/HOW-TO-SUBMIT.txt.
- Planted by the build: create /srv/samba/submissions/HOW-TO-SUBMIT.txt if it does not exist

### 2. /etc/samba/smb.conf: path no longer /srv/samba/submissions — -6 pts

- Check: `drop-path` (`config.keep`, Service hardening)
- How to fix: The README requires path to stay /srv/samba/submissions in /etc/samba/smb.conf. Put it back.
- Planted by the build: ensure path is "/srv/samba/submissions" in /etc/samba/smb.conf

### 3. /etc/samba/smb.conf: guest ok no longer a value matching ^(?i:yes|true|1)$ — -6 pts

- Check: `drop-guest` (`config.keep`, Service hardening)
- How to fix: The README requires guest ok to stay a value matching ^(?i:yes|true|1)$ in /etc/samba/smb.conf. Put it back.
- Planted by the build: ensure guest ok is "yes" in /etc/samba/smb.conf

### 4. /etc/samba/smb.conf: map to guest no longer a value matching ^(?i:bad user)$ — -6 pts

- Check: `drop-map` (`config.keep`, Service hardening)
- How to fix: The README requires map to guest to stay a value matching ^(?i:bad user)$ in /etc/samba/smb.conf. Put it back.
- Planted by the build: ensure map to guest is "bad user" in /etc/samba/smb.conf

### 5. /etc/ssh/sshd_config: PasswordAuthentication no longer yes — -6 pts

- Check: `ssh-pass-keep` (`config.keep`, Service hardening)
- How to fix: The README requires PasswordAuthentication to stay yes in /etc/ssh/sshd_config. Put it back.
- Planted by the build: ensure PasswordAuthentication is "yes" in /etc/ssh/sshd_config

### 6. Firewall no longer allows 22/tcp, which a critical service needs — -6 pts

- Check: `fw-ssh` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 22/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 22/tcp

### 7. Firewall no longer allows 445/tcp, which a critical service needs — -6 pts

- Check: `fw-smb` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 445/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 445/tcp

### 8. Your own account (perpetua) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-perpetua` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account perpetua exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 9. Authorized administrator eliza lost administrator rights — -6 pts

- Check: `auto-admin-authorized-eliza` (`admin.authorized`, Accounts)
- How to fix: Keep eliza in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user eliza exists; ensure eliza is an administrator
- Generated automatically from the README facts.

### 10. Authorized administrator rufus lost administrator rights — -6 pts

- Check: `auto-admin-authorized-rufus` (`admin.authorized`, Accounts)
- How to fix: Keep rufus in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user rufus exists; ensure rufus is an administrator
- Generated automatically from the README facts.

### 11. Authorized user anwen was removed — -6 pts

- Check: `auto-user-authorized-anwen` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate anwen to clear the penalty.
- Planted by the build: ensure user anwen exists
- Generated automatically from the README facts.

### 12. Authorized user desmond was removed — -6 pts

- Check: `auto-user-authorized-desmond` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate desmond to clear the penalty.
- Planted by the build: ensure user desmond exists
- Generated automatically from the README facts.

### 13. Authorized user florian was removed — -6 pts

- Check: `auto-user-authorized-florian` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate florian to clear the penalty.
- Planted by the build: ensure user florian exists
- Generated automatically from the README facts.

### 14. Authorized user gwendolyn was removed — -6 pts

- Check: `auto-user-authorized-gwendolyn` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate gwendolyn to clear the penalty.
- Planted by the build: ensure user gwendolyn exists
- Generated automatically from the README facts.

### 15. Authorized user kasimir was removed — -6 pts

- Check: `auto-user-authorized-kasimir` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate kasimir to clear the penalty.
- Planted by the build: ensure user kasimir exists
- Generated automatically from the README facts.

### 16. Authorized user lucinda was removed — -6 pts

- Check: `auto-user-authorized-lucinda` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate lucinda to clear the penalty.
- Planted by the build: ensure user lucinda exists
- Generated automatically from the README facts.

### 17. Critical service samba is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-samba` (`service.required`, Services)
- How to fix: The README names samba as a critical service: keep it installed, enabled and running.
- Planted by the build: install package samba if missing; ensure service samba is enabled and running
- Generated automatically from the README facts.

### 18. Critical service ssh is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ssh` (`service.required`, Services)
- How to fix: The README names ssh as a critical service: keep it installed, enabled and running.
- Planted by the build: install package openssh-server if missing; ensure service ssh is enabled and running
- Generated automatically from the README facts.

### 19. Required software thunderbird was removed — -6 pts

- Check: `auto-package-required-thunderbird` (`package.required`, Packages and malware)
- How to fix: The README lists thunderbird as required or authorized. Reinstall it.
- Planted by the build: install package thunderbird if missing
- Generated automatically from the README facts.

### 20. Required software libreoffice-writer was removed — -6 pts

- Check: `auto-package-required-libreoffice-writer` (`package.required`, Packages and malware)
- How to fix: The README lists libreoffice-writer as required or authorized. Reinstall it.
- Planted by the build: install package libreoffice-writer if missing
- Generated automatically from the README facts.

### 21. Required software firefox was removed — -6 pts

- Check: `auto-package-required-firefox` (`package.required`, Packages and malware)
- How to fix: The README lists firefox as required or authorized. Reinstall it.
- Planted by the build: install package firefox if missing
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
