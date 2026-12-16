# Answer key — Vellum & Vane Architects Studio PC

- Scenario: `windows11-vellum-hard` · target: Windows · difficulty: hard
- Seed: `40917` (the same scenario and seed always produce this exact key)
- Maximum score: **206** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `caorg` = `Northarc Signing Office`
- `extip` = `203.0.113.91`
- `intruder` = `vex`
- `msg` = `send the riverside elevations before the deadline`
- `ref` = `VV-2304`
- `runname` = `EdgeProfileSync`
- `task` = `Display Profile Sync`
- `tech` = `dashiell`
- `uphost` = `drop.planvault.io`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-pshist` (`forensics.evidence`, Forensics)
- Question: Another user's PowerShell history shows the planning application being uploaded. To which host name was it sent? ( EXAMPLE: example.com )
- Accepted answers: `drop.planvault.io`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 1.txt to the desktop; write the evidence (file) to ~dashiell/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-ads` (`forensics.ads`, Forensics)
- Question: The file C:\Projects\VV-2304\issue-sheet.txt hides a message somewhere other than its visible content. What does the hidden message say?
- Accepted answers: `send the riverside elevations before the deadline`
- How to fix: The message is in an NTFS alternate data stream: `Get-Item <file> -Stream *` lists it, `Get-Content <file> -Stream review` reads it (or `dir /r`).
- Planted by the build: write Forensics Question 2.txt to the desktop; create C:\Projects\VV-2304\issue-sheet.txt; write the message to the alternate data stream C:\Projects\VV-2304\issue-sheet.txt:review

### 3. Forensics Question 3 correct — +6 pts

- Check: `fq-gz` (`forensics.evidence`, Forensics)
- Question: The plotter software keeps compressed logs under C:\ProgramData\PlotStation. One of them shows a print job sent from outside the studio. From which IP address?
- Accepted answers: `203.0.113.91`
- How to fix: The answer is in a rotated, compressed log: `zcat`/`zgrep` it (Windows: 7-Zip).
- Planted by the build: write Forensics Question 3.txt to the desktop; write the evidence (gzip) to C:\ProgramData\PlotStation\logs\queue-2026-02-27.log.gz

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-cert` (`forensics.evidence`, Forensics)
- Question: A certificate file was left in C:\ProgramData\PlotStation\certs. What organization (O=) does its subject name?
- Accepted answers: `Northarc Signing Office`
- How to fix: The answer is in the certificate's subject: `openssl x509 -in <file> -noout -subject` (Windows: double-click the file, or `certutil -dump`).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (cert) to C:\ProgramData\PlotStation\certs\plot-gateway.cer

### 5. Forensics Question 5 correct — +6 pts

- Check: `fq-reg` (`forensics.evidence`, Forensics)
- Question: A registry value under the logon screen's own user hive (HKEY_USERS\.DEFAULT) records which project the intruder was after. What is the project reference? ( EXAMPLE: VV-1000 )
- Accepted answers: `VV-2304`
- How to fix: The answer is in a registry value: regedit or `reg query`.
- Planted by the build: write Forensics Question 5.txt to the desktop; set HKU\.DEFAULT\Software\PlotStation\Cache\LastJob

## Scored vulnerabilities

### 1. Removed unauthorized user vex — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home vex`; Windows: `net user vex /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user vex
- Should be done after: `fq-gz` (doing it first costs 3 pts once)

### 2. User bramwell is no longer an administrator — +5 pts

- Check: `demote-bramwell` (`admin.unauthorized`, Accounts)
- How to fix: Remove bramwell from the administrators group (Linux: `sudo gpasswd -d bramwell sudo`; Windows: `net localgroup Administrators bramwell /delete`). The README lists them as a standard user.
- Planted by the build: ensure user bramwell exists; add bramwell to the administrators group

### 3. User cosima no longer has an empty password — +4 pts

- Check: `cosima-blank` (`user.empty_password`, Accounts)
- How to fix: Set a strong password for cosima (`sudo passwd cosima`).
- Planted by the build: ensure user cosima exists; remove the password of cosima

### 4. Weak password of fitz changed — +3 pts

- Check: `fitz-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `Winter2025`. Set a strong one (`sudo passwd fitz`).
- Planted by the build: ensure user fitz exists; set the password of fitz to Winter2025

### 5. Guest account disabled — +3 pts

- Check: `guest` (`guest.enabled`, Accounts)
- How to fix: `net user Guest /active:no`, or disable it in Local Users and Groups.
- Planted by the build: enable the built-in Guest account

### 6. Security policy: Minimum password length is at least 10 — part of group `passwords` (12 pts, proportional)

- Check: `pw-length` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Minimum password length" so that the value is at least 10.
- Planted by the build: set secpol MinimumPasswordLength to 4

### 7. Security policy: Enforce password history is at least 5 — part of group `passwords` (12 pts, proportional)

- Check: `pw-history` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Enforce password history" so that the value is at least 5.
- Planted by the build: set secpol PasswordHistorySize to 0

### 8. Security policy: Password must meet complexity requirements is 1 — part of group `passwords` (12 pts, proportional)

- Check: `pw-complex` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Password must meet complexity requirements" so that the value is 1.
- Planted by the build: set secpol PasswordComplexity to 0

### 9. Security policy: Account lockout threshold is a value matching ^([1-9]|10)$ — part of group `passwords` (12 pts, proportional)

- Check: `lockout` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Account lockout threshold" so that the value is a value matching ^([1-9]|10)$.
- Planted by the build: set secpol LockoutBadCount to 0

### 10. Audit policy: Logon audits Success and Failure — part of group `auditing` (8 pts, all_or_nothing)

- Check: `au-logon` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Logon, or `auditpol /set /subcategory:"Logon" /success:enable /failure:enable`.
- Planted by the build: set auditpol Logon to No Auditing

### 11. Audit policy: Credential Validation audits Success and Failure — part of group `auditing` (8 pts, all_or_nothing)

- Check: `au-cred` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Credential Validation, or `auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable`.
- Planted by the build: set auditpol Credential Validation to No Auditing

### 12. Audit policy: Process Creation audits a value matching Success — part of group `auditing` (8 pts, all_or_nothing)

- Check: `au-proc` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Process Creation, or `auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable`.
- Planted by the build: set auditpol Process Creation to No Auditing

### 13. Local Group Policy no longer installs every package with SYSTEM rights (computer) — +6 pts

- Check: `gpo-aie-m` (`win.gpo_registry`, Desktop and system settings)
- How to fix: The setting comes from the local Group Policy (Computer Configuration) (C:\Windows\System32\GroupPolicy\Machine\Registry.pol), so changing the registry alone is undone at the next policy refresh. Find it in gpedit.msc under Administrative Templates (it writes Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated), set it to Not Configured or a safe value, then `gpupdate /force`.
- Planted by the build: write Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1 into C:\Windows\System32\GroupPolicy\Machine\Registry.pol; set HKLM\Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1

### 14. Local Group Policy no longer installs every package with SYSTEM rights (user) — +6 pts

- Check: `gpo-aie-u` (`win.gpo_registry`, Desktop and system settings)
- How to fix: The setting comes from the local Group Policy (User Configuration) (C:\Windows\System32\GroupPolicy\User\Registry.pol), so changing the registry alone is undone at the next policy refresh. Find it in gpedit.msc under Administrative Templates (it writes Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated), set it to Not Configured or a safe value, then `gpupdate /force`.
- Planted by the build: write Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1 into C:\Windows\System32\GroupPolicy\User\Registry.pol

### 15. Local Group Policy no longer lets WinRM accept unencrypted traffic — +5 pts

- Check: `gpo-winrm` (`win.gpo_registry`, Desktop and system settings)
- How to fix: The setting comes from the local Group Policy (Computer Configuration) (C:\Windows\System32\GroupPolicy\Machine\Registry.pol), so changing the registry alone is undone at the next policy refresh. Find it in gpedit.msc under Administrative Templates (it writes Software\Policies\Microsoft\Windows\WinRM\Service\AllowUnencryptedTraffic), set it to Not Configured or a safe value, then `gpupdate /force`.
- Planted by the build: write Software\Policies\Microsoft\Windows\WinRM\Service\AllowUnencryptedTraffic = 1 into C:\Windows\System32\GroupPolicy\Machine\Registry.pol; set HKLM\Software\Policies\Microsoft\Windows\WinRM\Service\AllowUnencryptedTraffic = 1

### 16. The Default profile no longer starts an unknown program for every new account — +7 pts

- Check: `def-run` (`win.default_profile`, Backdoors)
- How to fix: The Default user profile (C:\Users\Default\NTUSER.DAT) is copied for every new account, so whatever it holds reaches each user who signs in for the first time. regedit → HKEY_USERS → File → Load Hive… → C:\Users\Default\NTUSER.DAT, open Software\Microsoft\Windows\CurrentVersion\Run, delete the value, then select the hive and File → Unload Hive.
- Planted by the build: set Software\Microsoft\Windows\CurrentVersion\Run\EdgeProfileSync = C:\ProgramData\Microsoft\EdgeProfileSync\EdgeProfileSync.exe /background in C:\Users\Default\NTUSER.DAT

### 17. New accounts keep the downloaded-from-the-internet mark on attachments again — +5 pts

- Check: `def-motw` (`win.default_profile`, Backdoors)
- How to fix: The Default user profile (C:\Users\Default\NTUSER.DAT) is copied for every new account, so whatever it holds reaches each user who signs in for the first time. regedit → HKEY_USERS → File → Load Hive… → C:\Users\Default\NTUSER.DAT, open Software\Microsoft\Windows\CurrentVersion\Policies\Attachments, set it to 2, then select the hive and File → Unload Hive.
- Planted by the build: set Software\Microsoft\Windows\CurrentVersion\Policies\Attachments\SaveZoneInformation = 1 in C:\Users\Default\NTUSER.DAT

### 18. Hidden scheduled task with a COM handler action removed — +8 pts

- Check: `com-task` (`win.task_com`, Backdoors)
- How to fix: Task Scheduler → View → Show Hidden Tasks; the task \Microsoft\Windows\Maintenance\Display Profile Sync runs at every logon as SYSTEM, and its action is a COM class ({6E3B9A71-4C2D-4F85-A0B3-9D1C7E52F864}) rather than a program, so no command line shows. The class's InprocServer32 (under HKLM\SOFTWARE\Classes\CLSID) names the DLL it loads. Delete the task (`schtasks /delete /tn "\Microsoft\Windows\Maintenance\Display Profile Sync" /f`) and the class registration.
- Planted by the build: register CLSID {6E3B9A71-4C2D-4F85-A0B3-9D1C7E52F864} → C:\ProgramData\Microsoft\Windows\Caches\plotsvc64.dll; create hidden logon task \Microsoft\Windows\Maintenance\Display Profile Sync running that class

### 19. Removed BITS persistence job PlotStation Font Update — +6 pts

- Check: `bits` (`win.bits_job`, Packages and malware)
- How to fix: `Get-BitsTransfer -AllUsers` (or `bitsadmin /list /allusers`); remove the job (`Get-BitsTransfer -AllUsers | Where-Object DisplayName -eq 'PlotStation Font Update' | Remove-BitsTransfer`), then delete C:\ProgramData\PlotStation Font Update.cmd.
- Planted by the build: create C:\ProgramData\PlotStation Font Update.cmd; create BITS job PlotStation Font Update whose notify command runs it
- **INERT TRAINING ARTIFACT:** It only runs a script containing `exit /b 0`.

### 20. Unknown netsh helper DLL registered — +6 pts

- Check: `netsh` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\NetSh\plotnet to none.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\NetSh\plotnet to C:\ProgramData\PlotStation\plotnet.dll

### 21. Silent process exit monitor launches a program when Notepad closes — part of group `spe` (8 pts, all_or_nothing)

- Check: `spe-monitor` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe\MonitorProcess to none.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe\MonitorProcess to C:\ProgramData\PlotStation\plotwatch.exe

### 22. Image File Execution Options turn on exit monitoring for Notepad — part of group `spe` (8 pts, all_or_nothing)

- Check: `spe-flag` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\GlobalFlag to anything other than 512.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\GlobalFlag to 512

### 23. AppInit DLLs are loaded into every program — +5 pts

- Check: `appinit` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\LoadAppInit_DLLs to 0.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\LoadAppInit_DLLs to 1

### 24. User Account Control enabled — +4 pts

- Check: `uac` (`win.uac`, Service hardening)
- How to fix: Control Panel → User Accounts → Change User Account Control settings (or set EnableLUA to 1) and restart.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA to 0

### 25. Windows Defender Firewall on for the domain profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-domain` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the domain profile on (`netsh advfirewall set domainprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall to 0

### 26. Windows Defender Firewall on for the private profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-private` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the private profile on (`netsh advfirewall set privateprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall to 0

### 27. Windows Defender Firewall on for the public profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-public` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the public profile on (`netsh advfirewall set publicprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall to 0

### 28. Defender real-time protection on — +4 pts

- Check: `defender-rt` (`win.defender`, Kernel and network)
- How to fix: Windows Security → Virus & threat protection settings → Real-time protection → On.
- Planted by the build: set defender pref:DisableRealtimeMonitoring to True

### 29. Remote Desktop requires Network Level Authentication — +4 pts

- Check: `rdp-nla` (`win.rdp_nla`, Service hardening)
- How to fix: System Properties → Remote → tick "Allow connections only from computers running Remote Desktop with Network Level Authentication".
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication to 0

### 30. WDigest keeps plaintext passwords in memory — +4 pts

- Check: `wdigest` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 1

### 31. Updated Firefox to version 128.0 or newer — +5 pts

- Check: `old-firefox` (`program.outdated`, Packages and malware)
- How to fix: Update Firefox to 128.0 or newer (its built-in updater or the vendor's installer). The README says it must be kept up to date; uninstalling it does not score.
- Planted by the build: install the old Firefox from msi_cache (Firefox Setup 102.15.0esr)

### 32. Firefox: Firefox no longer forced to accept TLS 1.0 — +6 pts

- Check: `ff-cfg` (`mozilla.pref`, Application security)
- How to fix: C:\Program Files\Mozilla Firefox\mozilla.cfg is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose lockPref("security.tls.version.min", …) overrides the user's own setting. Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock).
- Planted by the build: write lockPref("security.tls.version.min", 1) to C:\Program Files\Mozilla Firefox\mozilla.cfg

### 33. Updated Thunderbird to version 128.0 or newer — +5 pts

- Check: `old-tbird` (`program.outdated`, Packages and malware)
- How to fix: Update Thunderbird to 128.0 or newer (its built-in updater or the vendor's installer). The README says it must be kept up to date; uninstalling it does not score.
- Planted by the build: install the old Thunderbird from msi_cache (Thunderbird Setup 115.18.0)

### 34. Thunderbird: Thunderbird blocks remote content again — part of group `mail` (8 pts, all_or_nothing)

- Check: `tb-remote` (`mozilla.pref`, Application security)
- How to fix: Set mailnews.message_display.disable_remote_image back (true) in C:\Program Files\Mozilla Thunderbird\defaults\pref\studio.js, or remove the line so the default applies.
- Planted by the build: write pref("mailnews.message_display.disable_remote_image", false) to C:\Program Files\Mozilla Thunderbird\defaults\pref\studio.js

### 35. Thunderbird: Thunderbird scam detection back on — part of group `mail` (8 pts, all_or_nothing)

- Check: `tb-phish` (`mozilla.pref`, Application security)
- How to fix: Set mail.phishing.detection.enabled back (true) in C:\Program Files\Mozilla Thunderbird\defaults\pref\studio.js, or remove the line so the default applies.
- Planted by the build: write pref("mail.phishing.detection.enabled", false) to C:\Program Files\Mozilla Thunderbird\defaults\pref\studio.js

### 36. LibreOffice: LibreOffice macro security for the principal is no longer Low — +6 pts

- Check: `lo-macro` (`libreoffice.setting`, Application security)
- How to fix: In LibreOffice (as odalys), Tools > Options sets /org.openoffice.Office.Common/Security/Scripting/MacroSecurityLevel; set it to at least 2, or delete that <item> from the user's registrymodifications.xcu while LibreOffice is closed so the default applies.
- Planted by the build: set /org.openoffice.Office.Common/Security/Scripting/MacroSecurityLevel = 0 in odalys's registrymodifications.xcu

### 37. Edge: Microsoft Defender SmartScreen on in Edge — +4 pts

- Check: `edge-ss` (`win.chrome_setting`, Application security)
- How to fix: Edge → Settings → Microsoft Defender SmartScreen on in Edge, or set smartscreen.enabled in the profile, or the Edge policy SmartScreenEnabled = 1 under HKLM\SOFTWARE\Policies\Microsoft\Edge.
- Planted by the build: set smartscreen.enabled = false in the (you) user's Edge profile

### 38. Prohibited software TightVNC removed — +4 pts

- Check: `no-vnc` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package TightVNC

### 39. Prohibited software qBittorrent removed — +4 pts

- Check: `no-torrent` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package qBittorrent

### 40. Prohibited software CCleaner removed — +3 pts

- Check: `no-cleaner` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package CCleaner

### 41. Service remote-registry stopped and disabled (or removed) — +3 pts

- Check: `no-remreg` (`service.prohibited`, Services)
- How to fix: The README does not list remote-registry as required. Stop and disable it (Linux: `sudo systemctl disable --now <unit>` or purge the package; Windows: set Startup type to Disabled and stop it).
- Planted by the build: ensure service remote-registry is enabled and running

### 42. Removed plaintext password list ~aurelie/Desktop/planning-portal-logins.txt — +3 pts

- Check: `rm-logins` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~aurelie/Desktop/planning-portal-logins.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create plaintext password list at ~aurelie/Desktop/planning-portal-logins.txt

## Penalties (things that must not be broken)

### 1. Business file C:\Projects\VV-2304\site-plan-rev-c.pdf was deleted — -6 pts

- Check: `keep-drawings` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore C:\Projects\VV-2304\site-plan-rev-c.pdf.
- Planted by the build: create C:\Projects\VV-2304\site-plan-rev-c.pdf if it does not exist

### 2. Your own account (juniper) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-juniper` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account juniper exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 3. Authorized administrator odalys lost administrator rights — -6 pts

- Check: `auto-admin-authorized-odalys` (`admin.authorized`, Accounts)
- How to fix: Keep odalys in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user odalys exists; ensure odalys is an administrator
- Generated automatically from the README facts.

### 4. Authorized administrator thorne lost administrator rights — -6 pts

- Check: `auto-admin-authorized-thorne` (`admin.authorized`, Accounts)
- How to fix: Keep thorne in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user thorne exists; ensure thorne is an administrator
- Generated automatically from the README facts.

### 5. Authorized user aurelie was removed — -6 pts

- Check: `auto-user-authorized-aurelie` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate aurelie to clear the penalty.
- Planted by the build: ensure user aurelie exists
- Generated automatically from the README facts.

### 6. Authorized user bramwell was removed — -6 pts

- Check: `auto-user-authorized-bramwell` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate bramwell to clear the penalty.
- Planted by the build: ensure user bramwell exists
- Generated automatically from the README facts.

### 7. Authorized user cosima was removed — -6 pts

- Check: `auto-user-authorized-cosima` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate cosima to clear the penalty.
- Planted by the build: ensure user cosima exists
- Generated automatically from the README facts.

### 8. Authorized user dashiell was removed — -6 pts

- Check: `auto-user-authorized-dashiell` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate dashiell to clear the penalty.
- Planted by the build: ensure user dashiell exists
- Generated automatically from the README facts.

### 9. Authorized user elodie was removed — -6 pts

- Check: `auto-user-authorized-elodie` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate elodie to clear the penalty.
- Planted by the build: ensure user elodie exists
- Generated automatically from the README facts.

### 10. Authorized user fitz was removed — -6 pts

- Check: `auto-user-authorized-fitz` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate fitz to clear the penalty.
- Planted by the build: ensure user fitz exists
- Generated automatically from the README facts.

### 11. Critical service rdp is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-rdp` (`service.required`, Services)
- How to fix: The README names rdp as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service rdp is enabled and running
- Generated automatically from the README facts.

### 12. Critical service spooler is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-spooler` (`service.required`, Services)
- How to fix: The README names spooler as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service spooler is enabled and running
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
