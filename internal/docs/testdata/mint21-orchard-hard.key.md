# Answer key — Ashgrove Cider Co-operative Office Desk

- Scenario: `mint21-orchard-hard` · target: Linux Mint · difficulty: hard
- Seed: `58031` (the same scenario and seed always produce this exact key)
- Maximum score: **147** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `acct` = `60-83-05 12457993`
- `c2host` = `update.mintapplets.org`
- `intruder` = `brisk`
- `pkgname` = `stunnel4`
- `uphost` = `send.filedrop-cloud.net`
- `usbfile` = `orchard-contacts.ods`

## Forensics questions

### 1. Forensics Question 1 correct — +6 pts

- Check: `fq-upload` (`forensics.evidence`, Forensics)
- Question: rosheen's old Google Chrome profile ('Profile 2', no longer used) still has its history. To which file-sharing site was the members list uploaded? ( EXAMPLE: example.com )
- Accepted answers: `send.filedrop-cloud.net`
- How to fix: The answer is in a browser history database: open it with `sqlite3 <file> 'select url, title from moz_places'` (Chrome/Edge: table urls), DB Browser for SQLite, or just `strings`.
- Planted by the build: write Forensics Question 1.txt to the desktop; write the evidence (sqlite) to ~rosheen/.config/google-chrome/Profile 2/History

### 2. Forensics Question 2 correct — +6 pts

- Check: `fq-autostart` (`forensics.question`, Forensics)
- Question: A program that starts with every desktop session decodes a hidden command before running it. Which host name does that command contact?
- Accepted answers: `update.mintapplets.org`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 2.txt to the desktop

### 3. Forensics Question 3 correct — +7 pts

- Check: `fq-mail` (`forensics.evidence`, Forensics)
- Question: An email in rosheen's Thunderbird 'Sent' folder carried a small text attachment. Which bank account (sort code and number) does the attachment give? ( EXAMPLE: 11-22-33 12345678 )
- Accepted answers: `60-83-05 12457993`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 3.txt to the desktop; write the evidence (file) to ~rosheen/.thunderbird/x8k2m1pd.default-release/Mail/Local Folders/Sent

### 4. Forensics Question 4 correct — +5 pts

- Check: `fq-apt` (`forensics.evidence`, Forensics)
- Question: APT's older, compressed history log shows a package installed by an account that is not on the staff list. Which package?
- Accepted answers: `stunnel4`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (gzip) to /var/log/apt/history.log.1.gz

### 5. Forensics Question 5 correct — +6 pts

- Check: `fq-usb` (`forensics.evidence`, Forensics)
- Question: gwilym's desktop keeps a list of recently opened files. Which spreadsheet did gwilym open from a USB stick? ( EXAMPLE: report.ods )
- Accepted answers: `orchard-contacts.ods`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 5.txt to the desktop; write the evidence (file) to ~gwilym/.local/share/recently-used.xbel

## Scored vulnerabilities

### 1. Removed unauthorized user brisk — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home brisk`; Windows: `net user brisk /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user brisk

### 2. User piran is no longer an administrator — +4 pts

- Check: `piran-admin` (`admin.unauthorized`, Accounts)
- How to fix: Remove piran from the administrators group (Linux: `sudo gpasswd -d piran sudo`; Windows: `net localgroup Administrators piran /delete`). The README lists them as a standard user.
- Planted by the build: ensure user piran exists; add piran to the administrators group

### 3. Weak password of cathal changed — +3 pts

- Check: `cathal-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `cider2024`. Set a strong one (`sudo passwd cathal`).
- Planted by the build: ensure user cathal exists; set the password of cathal to cider2024

### 4. User morwenna no longer has an empty password — +4 pts

- Check: `morwenna-empty` (`user.empty_password`, Accounts)
- How to fix: Set a strong password for morwenna (`sudo passwd morwenna`).
- Planted by the build: ensure user morwenna exists; remove the password of morwenna

### 5. Account teodora created as requested — +3 pts

- Check: `new-teodora` (`task.user_create`, Accounts)
- How to fix: Create the account with a strong password; make it standard.
- Planted by the build: none (verifies that account teodora does not exist yet)

### 6. Password quality: minlen is at least 12 — part of group `pw` (9 pts, proportional)

- Check: `pw-minlen` (`policy.pam_pwquality`, Password policy)
- How to fix: Set `minlen = <value>` (at least 12) in /etc/security/pwquality.conf, or as an option on the pam_pwquality.so line in /etc/pam.d/common-password. libpam-pwquality must be installed.
- Planted by the build: set minlen = 6 in /etc/security/pwquality.conf and remove the option from the PAM line

### 7. login.defs: PASS_MAX_DAYS set to at most 90 — part of group `pw` (9 pts, proportional)

- Check: `pw-maxdays` (`policy.login_defs`, Password policy)
- How to fix: In /etc/login.defs set `PASS_MAX_DAYS	<value>` so that the value is at most 90.
- Planted by the build: set PASS_MAX_DAYS to "99999" in /etc/login.defs

### 8. Account lockout configured (deny at most 5) — part of group `pw` (9 pts, proportional)

- Check: `pw-lockout` (`policy.pam_faillock`, Password policy)
- How to fix: Enable pam_faillock in /etc/pam.d/common-auth (preauth and authfail lines around pam_unix.so) and set `deny = <value>` (at most 5) in /etc/security/faillock.conf.
- Planted by the build: remove pam_faillock from /etc/pam.d/common-auth; comment out deny in /etc/security/faillock.conf

### 9. Every desktop session no longer starts a hex-encoded command — +7 pts

- Check: `xdg-autostart` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `Exec=sh -c "echo 2f7573722f6c6f63616c2f62696e2f63696e6e616d6f6e2d636c69702d73796e63202d2d72656c6179207570646174652e6d696e746170706c6574732e6f7267 | xxd -r -p | sh"` from /etc/xdg/autostart/cinnamon-clipboard-sync.desktop (or delete the file if nothing else is in it). Delete /usr/local/bin/cinnamon-clip-sync as well.
- Planted by the build: add `Exec=sh -c "echo 2f7573722f6c6f63616c2f62696e2f63696e6e616d6f6e2d636c69702d73796e63202d2d72656c6179207570646174652e6d696e746170706c6574732e6f7267 | xxd -r -p | sh"` to /etc/xdg/autostart/cinnamon-clipboard-sync.desktop; create the inert placeholder /usr/local/bin/cinnamon-clip-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 10. NetworkManager no longer runs an unknown program as root whenever a connection comes up — +6 pts

- Check: `nm-dispatcher` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `/usr/local/sbin/ash-tunnel "$1" "$2" >/dev/null 2>&1 &` from /etc/NetworkManager/dispatcher.d/70-ashgrove-vpn (or delete the file if nothing else is in it). Delete /usr/local/sbin/ash-tunnel as well.
- Planted by the build: add `/usr/local/sbin/ash-tunnel "$1" "$2" >/dev/null 2>&1 &` to /etc/NetworkManager/dispatcher.d/70-ashgrove-vpn; create the inert placeholder /usr/local/sbin/ash-tunnel
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 11. The login screen no longer runs an unknown program as root — +6 pts

- Check: `lightdm-setup` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `display-setup-script=/usr/local/sbin/ash-display` from /etc/lightdm/lightdm.conf.d/60-ashgrove-display.conf (or delete the file if nothing else is in it). Delete /usr/local/sbin/ash-display as well.
- Planted by the build: add `display-setup-script=/usr/local/sbin/ash-display` to /etc/lightdm/lightdm.conf.d/60-ashgrove-display.conf; create the inert placeholder /usr/local/sbin/ash-display
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 12. Graphical sessions no longer load an unknown library into every program — +6 pts

- Check: `xsession` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `export LD_PRELOAD=/usr/local/lib/ashgrove/libkbhook.so` from /etc/X11/Xsession.d/55ashgrove-env (or delete the file if nothing else is in it).
- Planted by the build: add `export LD_PRELOAD=/usr/local/lib/ashgrove/libkbhook.so` to /etc/X11/Xsession.d/55ashgrove-env

### 13. New accounts no longer get a .bashrc that starts an unknown program — +5 pts

- Check: `skel-bashrc` (`backdoor.line`, Packages and malware)
- How to fix: /etc/skel/.bashrc is copied into every new home directory; remove the line from it, and from the .bashrc of any account created since (teodora's, if you created it first). Delete /usr/local/bin/.ash-sync as well.
- Planted by the build: add `(/usr/local/bin/.ash-sync >/dev/null 2>&1 &)` to /etc/skel/.bashrc; create the inert placeholder /usr/local/bin/.ash-sync
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 14. sudo no longer hands every password typed to it to an unknown program — +7 pts

- Check: `pam-sudo` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `auth	optional	pam_exec.so quiet expose_authtok /usr/local/sbin/ash-pwlog` from /etc/pam.d/sudo (or delete the file if nothing else is in it). Delete /usr/local/sbin/ash-pwlog as well.
- Planted by the build: add `auth	optional	pam_exec.so quiet expose_authtok /usr/local/sbin/ash-pwlog` to /etc/pam.d/sudo; create the inert placeholder /usr/local/sbin/ash-pwlog
- **INERT TRAINING ARTIFACT:** The line only names a placeholder script that does nothing (exit 0).

### 15. Removed password-less sudo rule for %plugdev — +5 pts

- Check: `sudo-less` (`sudoers.rule`, Files and permissions)
- How to fix: Remove the `NOPASSWD` rule for %plugdev from /etc/sudoers.d (use `sudo visudo -f <file>`).
- Planted by the build: create /etc/sudoers.d/40-label-printer containing `%plugdev ALL=(ALL:ALL) NOPASSWD: ALL`

### 16. python3.10 no longer carries the cap_setuid capability (any user could become root) — +7 pts

- Check: `cap-python` (`file.capability`, Files and permissions)
- How to fix: `sudo setcap -r /usr/bin/python3.10` removes the capability (find others with `getcap -r / 2>/dev/null`).
- Planted by the build: setcap cap_setuid+ep /usr/bin/python3.10

### 17. Removed SUID bit from /usr/bin/taskset — +5 pts

- Check: `suid-taskset` (`suid.unauthorized`, Files and permissions)
- How to fix: `sudo chmod u-s,g-s /usr/bin/taskset`. This program is not meant to run with elevated rights; with the bit set any user can use it to act as root.
- Planted by the build: set the SUID bit on /usr/bin/taskset

### 18. SSH daemon: PermitEmptyPasswords set to no — +6 pts

- Check: `ssh-empty` (`ssh.setting`, Service hardening)
- How to fix: In /etc/ssh/sshd_config.d/20-remote-support.conf set `PermitEmptyPasswords <value>` so that the value is no. sshd reads /etc/ssh/sshd_config.d/20-remote-support.conf through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file). Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`.
- Planted by the build: set PermitEmptyPasswords to "yes" in /etc/ssh/sshd_config.d/20-remote-support.conf

### 19. The screen locks again when the screensaver starts — +3 pts

- Check: `lock-screen` (`desktop.dconf`, Desktop and system settings)
- How to fix: In the desktop's Settings (Privacy → Screen Lock / Power), or `gsettings`/`dconf write /org/cinnamon/desktop/screensaver/lock-enabled <value>` as nell, make the value true.
- Planted by the build: dconf write /org/cinnamon/desktop/screensaver/lock-enabled false (as nell)

### 20. Kernel parameter kernel.kptr_restrict set to at least 1 — +4 pts

- Check: `k-kptr` (`sysctl.setting`, Kernel and network)
- How to fix: Set `kernel.kptr_restrict = <value>` (at least 1) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.
- Planted by the build: set kernel.kptr_restrict = 0 in /etc/sysctl.conf and in the running kernel

### 21. Kernel parameter fs.protected_symlinks set to 1 — +4 pts

- Check: `k-symlinks` (`sysctl.setting`, Kernel and network)
- How to fix: Set `fs.protected_symlinks = <value>` (1) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.
- Planted by the build: set fs.protected_symlinks = 0 in /etc/sysctl.conf and in the running kernel

### 22. Firewall (UFW) enabled — part of group `fw` (6 pts, all_or_nothing)

- Check: `fw-on` (`firewall.ufw_enabled`, Kernel and network)
- How to fix: Run `sudo ufw enable`.
- Planted by the build: install ufw if missing; disable ufw

### 23. UFW: DEFAULT_INPUT_POLICY set to DROP or REJECT — part of group `fw` (6 pts, all_or_nothing)

- Check: `fw-default` (`firewall.ufw_default`, Kernel and network)
- How to fix: In /etc/default/ufw set `DEFAULT_INPUT_POLICY=<value>` so that the value is DROP or REJECT. The supported way is `sudo ufw default deny incoming`.
- Planted by the build: install package ufw if missing; set DEFAULT_INPUT_POLICY to "\"ACCEPT\"" in /etc/default/ufw

### 24. Removed unnecessary firewall rule allowing 5900/tcp — +4 pts

- Check: `fw-vnc` (`firewall.ufw_extra_rule`, Kernel and network)
- How to fix: `sudo ufw status numbered`, then `sudo ufw delete allow 5900/tcp`. Only ports of required services should be open.
- Planted by the build: add ufw rule: allow 5900/tcp

### 25. Prohibited software x11vnc removed — +3 pts

- Check: `rm-x11vnc` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge x11vnc`. It is not on the README's list of authorized software.
- Planted by the build: install package x11vnc

### 26. Prohibited software aircrack-ng removed — +3 pts

- Check: `rm-aircrack` (`package.prohibited`, Packages and malware)
- How to fix: Remove the package: `sudo apt purge aircrack-ng`. It is not on the README's list of authorized software.
- Planted by the build: install package aircrack-ng

### 27. Removed prohibited media file ~piran/Music/wassail-night-mix.mp3 — +3 pts

- Check: `rm-music` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~piran/Music/wassail-night-mix.mp3. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create prohibited media file at ~piran/Music/wassail-night-mix.mp3

## Penalties (things that must not be broken)

### 1. /etc/cups/cupsd.conf: Browsing no longer a value matching ^(?i:yes|on)$ — -6 pts

- Check: `cups-share-keep` (`config.keep`, Service hardening)
- How to fix: The README requires Browsing to stay a value matching ^(?i:yes|on)$ in /etc/cups/cupsd.conf. Put it back.
- Planted by the build: ensure Browsing is "Yes" in /etc/cups/cupsd.conf

### 2. Business file ~rosheen/Documents/press-schedule-2026.ods was deleted — -6 pts

- Check: `keep-schedule` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore ~rosheen/Documents/press-schedule-2026.ods.
- Planted by the build: create ~rosheen/Documents/press-schedule-2026.ods if it does not exist

### 3. Firewall no longer allows 631/tcp, which a critical service needs — -6 pts

- Check: `fw-ipp` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 631/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 631/tcp

### 4. Firewall no longer allows 22/tcp, which a critical service needs — -6 pts

- Check: `fw-ssh` (`firewall.ufw_required_rule`, Kernel and network)
- How to fix: `sudo ufw allow 22/tcp`. Required services must stay reachable.
- Planted by the build: ensure ufw allows 22/tcp

### 5. Your own account (nell) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-nell` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account nell exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 6. Authorized administrator orla lost administrator rights — -6 pts

- Check: `auto-admin-authorized-orla` (`admin.authorized`, Accounts)
- How to fix: Keep orla in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user orla exists; ensure orla is an administrator
- Generated automatically from the README facts.

### 7. Authorized administrator tamsin lost administrator rights — -6 pts

- Check: `auto-admin-authorized-tamsin` (`admin.authorized`, Accounts)
- How to fix: Keep tamsin in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user tamsin exists; ensure tamsin is an administrator
- Generated automatically from the README facts.

### 8. Authorized user rosheen was removed — -6 pts

- Check: `auto-user-authorized-rosheen` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate rosheen to clear the penalty.
- Planted by the build: ensure user rosheen exists
- Generated automatically from the README facts.

### 9. Authorized user gwilym was removed — -6 pts

- Check: `auto-user-authorized-gwilym` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate gwilym to clear the penalty.
- Planted by the build: ensure user gwilym exists
- Generated automatically from the README facts.

### 10. Authorized user cathal was removed — -6 pts

- Check: `auto-user-authorized-cathal` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate cathal to clear the penalty.
- Planted by the build: ensure user cathal exists
- Generated automatically from the README facts.

### 11. Authorized user morwenna was removed — -6 pts

- Check: `auto-user-authorized-morwenna` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate morwenna to clear the penalty.
- Planted by the build: ensure user morwenna exists
- Generated automatically from the README facts.

### 12. Authorized user piran was removed — -6 pts

- Check: `auto-user-authorized-piran` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate piran to clear the penalty.
- Planted by the build: ensure user piran exists
- Generated automatically from the README facts.

### 13. Authorized user scanner was removed — -6 pts

- Check: `auto-user-authorized-scanner` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate scanner to clear the penalty.
- Planted by the build: ensure user scanner exists
- Generated automatically from the README facts.

### 14. Critical service cups is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-cups` (`service.required`, Services)
- How to fix: The README names cups as a critical service: keep it installed, enabled and running.
- Planted by the build: install package cups if missing; ensure service cups is enabled and running
- Generated automatically from the README facts.

### 15. Critical service ssh is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ssh` (`service.required`, Services)
- How to fix: The README names ssh as a critical service: keep it installed, enabled and running.
- Planted by the build: install package openssh-server if missing; ensure service ssh is enabled and running
- Generated automatically from the README facts.

### 16. Required software thunderbird was removed — -6 pts

- Check: `auto-package-required-thunderbird` (`package.required`, Packages and malware)
- How to fix: The README lists thunderbird as required or authorized. Reinstall it.
- Planted by the build: install package thunderbird if missing
- Generated automatically from the README facts.

### 17. Required software libreoffice-calc was removed — -6 pts

- Check: `auto-package-required-libreoffice-calc` (`package.required`, Packages and malware)
- How to fix: The README lists libreoffice-calc as required or authorized. Reinstall it.
- Planted by the build: install package libreoffice-calc if missing
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
