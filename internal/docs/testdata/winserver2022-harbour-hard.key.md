# Answer key — Brackenford Port Authority Domain Controller

- Scenario: `winserver2022-harbour-hard` · target: Windows Server · difficulty: hard
- Seed: `52281` (the same scenario and seed always produce this exact key)
- Maximum score: **213** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `cacn` = `Berth Control Authority`
- `dest` = `store.tidewater-sync.com`
- `evip` = `203.0.113.140`
- `intruder` = `drago`
- `msg` = `keep the replication rights on the quiet account`
- `roastee` = `delphine`
- `runname` = `ServerManagerHelper`
- `sdholder` = `hartley`
- `syncer` = `blythe`
- `task` = `Ferry Schedule Sync`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-sync` (`forensics.question`, Forensics)
- Question: One ordinary user account was given the directory permissions needed to copy every password hash from this domain controller (DCSync). Which account? ( EXAMPLE: jdoe )
- Accepted answers: `blythe`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 1.txt to the desktop

### 2. Forensics Question 2 correct — +6 pts

- Check: `fq-event` (`forensics.eventlog`, Forensics)
- Question: An entry in the Application event log from the source "Harbour Gate Controller" (event ID 412) records a remote session from outside the authority. From which IP address?
- Accepted answers: `203.0.113.140`
- How to fix: Event Viewer → Windows Logs → Application (or `Get-WinEvent -LogName Application | Where-Object Id -eq 412`).
- Planted by the build: write Forensics Question 2.txt to the desktop; write a warning event 412 from source Harbour Gate Controller to the Application log

### 3. Forensics Question 3 correct — +7 pts

- Check: `fq-pshist` (`forensics.evidence`, Forensics)
- Question: An administrator account's PowerShell history shows the list of domain accounts being sent out of the building. To which host name? ( EXAMPLE: example.com )
- Accepted answers: `store.tidewater-sync.com`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 3.txt to the desktop; write the evidence (file) to ~emrys/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt

### 4. Forensics Question 4 correct — +6 pts

- Check: `fq-ads` (`forensics.ads`, Forensics)
- Question: The file C:\Manifests\Berth3\manifest-2026-01-19.txt hides a message somewhere other than its visible content. What does the hidden message say?
- Accepted answers: `keep the replication rights on the quiet account`
- How to fix: The message is in an NTFS alternate data stream: `Get-Item <file> -Stream *` lists it, `Get-Content <file> -Stream handover` reads it (or `dir /r`).
- Planted by the build: write Forensics Question 4.txt to the desktop; create C:\Manifests\Berth3\manifest-2026-01-19.txt; write the message to the alternate data stream C:\Manifests\Berth3\manifest-2026-01-19.txt:handover

### 5. Forensics Question 5 correct — +6 pts

- Check: `fq-cert` (`forensics.evidence`, Forensics)
- Question: A certificate file was left among the domain's logon scripts (in NETLOGON). What common name (CN=) does its subject give?
- Accepted answers: `Berth Control Authority`
- How to fix: The answer is in the certificate's subject: `openssl x509 -in <file> -noout -subject` (Windows: double-click the file, or `certutil -dump`).
- Planted by the build: write Forensics Question 5.txt to the desktop; write the evidence (cert) to C:\Windows\SYSVOL\domain\scripts\certs\gate-controller.cer

## Scored vulnerabilities

### 1. Removed unauthorized user drago — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home drago`; Windows: `net user drago /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user drago
- Should be done after: `fq-event` (doing it first costs 3 pts once)

### 2. blythe can no longer replicate the directory (DCSync) — +9 pts

- Check: `dcsync` (`win.ad_dcsync`, Accounts)
- How to fix: Active Directory Users and Computers → View → Advanced Features → the domain → Properties → Security → Advanced: remove blythe's "Replicating Directory Changes" and "Replicating Directory Changes All" entries (or `dsacls "<domain DN>" /R <DOMAIN>\blythe`).
- Planted by the build: set dcsync blythe to True
- Should be done after: `fq-sync` (doing it first costs 3 pts once)

### 3. hartley no longer has rights on AdminSDHolder — +7 pts

- Check: `sdholder` (`win.ad_adminsdholder`, Accounts)
- How to fix: Active Directory Users and Computers → View → Advanced Features → System → AdminSDHolder → Properties → Security: remove hartley (or `dsacls "CN=AdminSDHolder,CN=System,<domain DN>" /R <DOMAIN>\hartley`). Then check the protected groups' own permissions, because SDProp has already copied the entry there.
- Planted by the build: set adminsdholder hartley to True

### 4. delphine no longer has the service principal name HTTP/gate-cams.brackenford.internal (not Kerberoastable) — +5 pts

- Check: `roast-spn` (`win.ad_spn`, Accounts)
- How to fix: `setspn -L delphine` lists it; remove it with `setspn -D HTTP/gate-cams.brackenford.internal delphine` (or Set-ADUser delphine -ServicePrincipalNames @{Remove='HTTP/gate-cams.brackenford.internal'}). A user account with an SPN and a weak password can be cracked offline by any domain user.
- Planted by the build: set adspn delphine:HTTP/gate-cams.brackenford.internal to True

### 5. Weak password of delphine changed — +3 pts

- Check: `roast-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `Harbour2024`. Set a strong one (`sudo passwd delphine`).
- Planted by the build: ensure user delphine exists; set the password of delphine to Harbour2024

### 6. ashby requires Kerberos pre-authentication (not AS-REP roastable) — +4 pts

- Check: `asrep` (`win.ad_account`, Accounts)
- How to fix: Active Directory Users and Computers → the user → Account → untick "Do not require Kerberos preauthentication" (`Set-ADAccountControl <user> -DoesNotRequirePreAuth $false`).
- Planted by the build: set aduac ashby:no_preauth to True

### 7. hartley password is not stored with reversible encryption — +3 pts

- Check: `reversible` (`win.ad_account`, Accounts)
- How to fix: Active Directory Users and Computers → the user → Account → untick "Store password using reversible encryption", then set a new password.
- Planted by the build: set aduac hartley:reversible to True

### 8. blythe is not a member of DnsAdmins — +6 pts

- Check: `dnsadmins` (`win.group_member`, Accounts)
- How to fix: Computer Management → Local Users and Groups (on a domain controller: Active Directory Users and Computers) → DnsAdmins → remove blythe.
- Planted by the build: add blythe to DnsAdmins

### 9. corentin is not a member of Domain Admins — +4 pts

- Check: `da-corentin` (`win.group_member`, Accounts)
- How to fix: Computer Management → Local Users and Groups (on a domain controller: Active Directory Users and Computers) → Domain Admins → remove corentin.
- Planted by the build: add corentin to Domain Admins

### 10. Guest account disabled — +3 pts

- Check: `guest` (`guest.enabled`, Accounts)
- How to fix: `net user Guest /active:no`, or disable it in Local Users and Groups.
- Planted by the build: enable the built-in Guest account

### 11. Security policy: Minimum password length is at least 12 — part of group `passwords` (10 pts, proportional)

- Check: `pw-length` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Minimum password length" so that the value is at least 12.
- Planted by the build: set secpol MinimumPasswordLength to 5

### 12. Security policy: Enforce password history is at least 10 — part of group `passwords` (10 pts, proportional)

- Check: `pw-history` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Enforce password history" so that the value is at least 10.
- Planted by the build: set secpol PasswordHistorySize to 0

### 13. Security policy: Password must meet complexity requirements is 1 — part of group `passwords` (10 pts, proportional)

- Check: `pw-complex` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Password must meet complexity requirements" so that the value is 1.
- Planted by the build: set secpol PasswordComplexity to 0

### 14. Security policy: Account lockout threshold is a value matching ^([1-9]|10)$ — part of group `passwords` (10 pts, proportional)

- Check: `lockout` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Account lockout threshold" so that the value is a value matching ^([1-9]|10)$.
- Planted by the build: set secpol LockoutBadCount to 0

### 15. Audit policy: Credential Validation audits Success and Failure — part of group `auditing` (8 pts, proportional)

- Check: `au-cred` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Credential Validation, or `auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable`.
- Planted by the build: set auditpol Credential Validation to No Auditing

### 16. Audit policy: Directory Service Access audits a value matching Success — part of group `auditing` (8 pts, proportional)

- Check: `au-dsaccess` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Directory Service Access, or `auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable`.
- Planted by the build: set auditpol Directory Service Access to No Auditing

### 17. Audit policy: User Account Management audits Success and Failure — part of group `auditing` (8 pts, proportional)

- Check: `au-users` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → User Account Management, or `auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable`.
- Planted by the build: set auditpol User Account Management to No Auditing

### 18. gisela removed from the user right "Back up files and directories" — +4 pts

- Check: `ur-backup` (`win.user_right`, Password policy)
- How to fix: secpol.msc → Local Policies → User Rights Assignment → "Back up files and directories" → remove gisela. On a domain controller: gpmc.msc → Default Domain Controllers Policy → Edit → Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → User Rights Assignment, then `gpupdate /force`.
- Planted by the build: grant SeBackupPrivilege to gisela

### 19. The Default Domain Policy no longer installs every package with SYSTEM rights on every computer — +7 pts

- Check: `gpo-aie` (`win.gpo_registry`, Desktop and system settings)
- How to fix: The setting comes from the Default Domain Policy (C:\Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Registry.pol), so changing the registry alone is undone at the next policy refresh. Find it in Group Policy Management (gpmc.msc) → edit Default Domain Policy under Administrative Templates (it writes Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated), set it to Not Configured or a safe value, then `gpupdate /force`.
- Planted by the build: write Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1 into C:\Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Registry.pol; set HKLM\Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1

### 20. The Default Domain Controllers Policy no longer lets WinRM accept Basic authentication — +6 pts

- Check: `gpo-winrm` (`win.gpo_registry`, Desktop and system settings)
- How to fix: The setting comes from the Default Domain Controllers Policy (C:\Windows\SYSVOL\domain\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\Machine\Registry.pol), so changing the registry alone is undone at the next policy refresh. Find it in Group Policy Management (gpmc.msc) → edit Default Domain Controllers Policy under Administrative Templates (it writes Software\Policies\Microsoft\Windows\WinRM\Service\AllowBasic), set it to Not Configured or a safe value, then `gpupdate /force`.
- Planted by the build: write Software\Policies\Microsoft\Windows\WinRM\Service\AllowBasic = 1 into C:\Windows\SYSVOL\domain\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\Machine\Registry.pol; set HKLM\Software\Policies\Microsoft\Windows\WinRM\Service\AllowBasic = 1

### 21. LAN Manager authentication level allows LM and NTLMv1 — part of group `ntlm` (8 pts, proportional)

- Check: `ntlm-level` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel to at least 5.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel to 1

### 22. Domain controller does not require LDAP signing — part of group `ntlm` (8 pts, proportional)

- Check: `ldap-sign` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity to 2.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity to 1

### 23. DNS zone brackenford.internal cannot be transferred to any server — +4 pts

- Check: `dns-xfer` (`win.dns_zone_transfer`, Service hardening)
- How to fix: DNS Manager → the zone → Properties → Zone Transfers → untick "Allow zone transfers" (or only to listed servers): `Set-DnsServerPrimaryZone brackenford.internal -SecureSecondaries NoTransfer`.
- Planted by the build: set dnsxfer brackenford.internal to TransferAnyServer

### 24. The Default profile no longer starts an unknown program for the next new account — +7 pts

- Check: `def-run` (`win.default_profile`, Backdoors)
- How to fix: The Default user profile (C:\Users\Default\NTUSER.DAT) is copied for every new account, so whatever it holds reaches each user who signs in for the first time. regedit → HKEY_USERS → File → Load Hive… → C:\Users\Default\NTUSER.DAT, open Software\Microsoft\Windows\CurrentVersion\Run, delete the value, then select the hive and File → Unload Hive.
- Planted by the build: set Software\Microsoft\Windows\CurrentVersion\Run\ServerManagerHelper = C:\ProgramData\Microsoft\ServerManagerHelper\ServerManagerHelper.exe /quiet in C:\Users\Default\NTUSER.DAT

### 25. The logon screen's screen saver (HKEY_USERS\.DEFAULT) runs an unknown program as SYSTEM — +6 pts

- Check: `logon-scr` (`win.registry`, Service hardening)
- How to fix: Set HKU\.DEFAULT\Control Panel\Desktop\SCRNSAVE.EXE to none.
- Planted by the build: set HKU\.DEFAULT\Control Panel\Desktop\SCRNSAVE.EXE to C:\ProgramData\GateSystems\gatecam.scr

### 26. Hidden scheduled task with a COM handler action removed — +8 pts

- Check: `com-task` (`win.task_com`, Backdoors)
- How to fix: Task Scheduler → View → Show Hidden Tasks; the task \Microsoft\Windows\Maintenance\Ferry Schedule Sync runs at every logon as SYSTEM, and its action is a COM class ({A91D27C4-58E3-4B0F-B6D2-3C7E0F4A19B5}) rather than a program, so no command line shows. The class's InprocServer32 (under HKLM\SOFTWARE\Classes\CLSID) names the DLL it loads. Delete the task (`schtasks /delete /tn "\Microsoft\Windows\Maintenance\Ferry Schedule Sync" /f`) and the class registration.
- Planted by the build: register CLSID {A91D27C4-58E3-4B0F-B6D2-3C7E0F4A19B5} → C:\ProgramData\Microsoft\Windows\Caches\berthsvc64.dll; create hidden logon task \Microsoft\Windows\Maintenance\Ferry Schedule Sync running that class

### 27. Removed BITS persistence job Gate Firmware Update — +6 pts

- Check: `bits` (`win.bits_job`, Packages and malware)
- How to fix: `Get-BitsTransfer -AllUsers` (or `bitsadmin /list /allusers`); remove the job (`Get-BitsTransfer -AllUsers | Where-Object DisplayName -eq 'Gate Firmware Update' | Remove-BitsTransfer`), then delete C:\ProgramData\Gate Firmware Update.cmd.
- Planted by the build: create C:\ProgramData\Gate Firmware Update.cmd; create BITS job Gate Firmware Update whose notify command runs it
- **INERT TRAINING ARTIFACT:** It only runs a script containing `exit /b 0`.

### 28. Unknown netsh helper DLL registered — +6 pts

- Check: `netsh` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\NetSh\gatenet to none.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\NetSh\gatenet to C:\ProgramData\GateSystems\gatenet.dll

### 29. Rogue LSA notification package gatesync removed — +5 pts

- Check: `bd-lsa` (`win.lsa_package`, Backdoors)
- How to fix: regedit → HKLM\SYSTEM\CurrentControlSet\Control\Lsa → Notification Packages → delete the line `gatesync` (keep rassfm and scecli).
- Planted by the build: set lsa gatesync to True

### 30. Removed WMI event subscription "Tide Sensor Poll" — +5 pts

- Check: `bd-wmi` (`win.wmi_subscription`, Packages and malware)
- How to fix: `Get-CimInstance -Namespace root/subscription -ClassName __EventFilter` (also __FilterToConsumerBinding and CommandLineEventConsumer); remove all three objects named "Tide Sensor Poll".
- Planted by the build: create WMI filter, consumer and binding named Tide Sensor Poll
- **INERT TRAINING ARTIFACT:** The consumer's command is `cmd.exe /c exit 0`.

### 31. Quoted the path of service BerthSensorHub — +5 pts

- Check: `svc-unquoted` (`win.unquoted_service_path`, Packages and malware)
- How to fix: The service's path has spaces and no quotes, so Windows would run C:\Program.exe or C:\Program Files\Harbour.exe first. Put quotes around it: `sc.exe config BerthSensorHub binPath= "\"C:\Program Files\Harbour Systems\Sensor Hub\sensorhub.exe\""` (or edit ImagePath under HKLM\SYSTEM\CurrentControlSet\Services\BerthSensorHub).
- Planted by the build: create C:\Program Files\Harbour Systems\Sensor Hub\sensorhub.exe; create demand-start service BerthSensorHub with the unquoted path C:\Program Files\Harbour Systems\Sensor Hub\sensorhub.exe
- **INERT TRAINING ARTIFACT:** The service binary only calls ExitProcess(0) and the service is not started.

### 32. Removed the unknown root certificate "Quay Network Trust" from Trusted Root Certification Authorities — +5 pts

- Check: `root-ca` (`win.root_cert`, Packages and malware)
- How to fix: certlm.msc → Trusted Root Certification Authorities → Certificates: delete "Quay Network Trust" (issued by Brackenford Harbour IT, self-signed, created recently), or `certutil -delstore Root "Quay Network Trust"`.
- Planted by the build: add a self-signed CA certificate "Quay Network Trust" to the LocalMachine Root store
- **INERT TRAINING ARTIFACT:** A fresh key pair is made and thrown away at build time, so nothing can ever be signed with the certificate.

### 33. Windows Defender Firewall on for the domain profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-domain` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the domain profile on (`netsh advfirewall set domainprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall to 0

### 34. Windows Defender Firewall on for the private profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-private` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the private profile on (`netsh advfirewall set privateprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall to 0

### 35. Windows Defender Firewall on for the public profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-public` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the public profile on (`netsh advfirewall set publicprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall to 0

### 36. Defender real-time protection on — +4 pts

- Check: `defender-rt` (`win.defender`, Kernel and network)
- How to fix: Windows Security → Virus & threat protection settings → Real-time protection → On.
- Planted by the build: set defender pref:DisableRealtimeMonitoring to True

### 37. User Account Control enabled — +3 pts

- Check: `uac` (`win.uac`, Service hardening)
- How to fix: Control Panel → User Accounts → Change User Account Control settings (or set EnableLUA to 1) and restart.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA to 0

### 38. SMBv1 server disabled — +3 pts

- Check: `smb1` (`win.smb1`, Service hardening)
- How to fix: `Set-SmbServerConfiguration -EnableSMB1Protocol $false` (or set the SMB1 registry value to 0).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1 to 1

### 39. Removed prohibited file C:\Users\Public\Documents\domain-hashes.txt — +4 pts

- Check: `rm-hashes` (`file.prohibited`, Files and permissions)
- How to fix: Delete C:\Users\Public\Documents\domain-hashes.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create prohibited file at C:\Users\Public\Documents\domain-hashes.txt

### 40. Updated 7-Zip to version 24.08 or newer — +5 pts

- Check: `old-7zip` (`program.outdated`, Packages and malware)
- How to fix: Update 7-Zip to 24.08 or newer (its built-in updater or the vendor's installer). The README says it must be kept up to date; uninstalling it does not score.
- Planted by the build: install the old 7-Zip from msi_cache (7z1900-x64)

### 41. Prohibited software Wireshark removed — +4 pts

- Check: `no-wireshark` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package Wireshark

### 42. Prohibited software FileZilla Server removed — +4 pts

- Check: `no-ftp` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package FileZilla Server

## Penalties (things that must not be broken)

### 1. Business file C:\Windows\SYSVOL\domain\scripts\dockmap.cmd was deleted — -6 pts

- Check: `keep-logon-script` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore C:\Windows\SYSVOL\domain\scripts\dockmap.cmd.
- Planted by the build: create C:\Windows\SYSVOL\domain\scripts\dockmap.cmd if it does not exist

### 2. Business file C:\Manifests\Berth1\manifest-2026-02-02.csv was deleted — -6 pts

- Check: `keep-manifest` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore C:\Manifests\Berth1\manifest-2026-02-02.csv.
- Planted by the build: create C:\Manifests\Berth1\manifest-2026-02-02.csv if it does not exist

### 3. Your own account (wystan) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-wystan` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account wystan exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 4. Authorized administrator rosalind lost administrator rights — -6 pts

- Check: `auto-admin-authorized-rosalind` (`admin.authorized`, Accounts)
- How to fix: Keep rosalind in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user rosalind exists; ensure rosalind is an administrator
- Generated automatically from the README facts.

### 5. Authorized administrator emrys lost administrator rights — -6 pts

- Check: `auto-admin-authorized-emrys` (`admin.authorized`, Accounts)
- How to fix: Keep emrys in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user emrys exists; ensure emrys is an administrator
- Generated automatically from the README facts.

### 6. Authorized user ashby was removed — -6 pts

- Check: `auto-user-authorized-ashby` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate ashby to clear the penalty.
- Planted by the build: ensure user ashby exists
- Generated automatically from the README facts.

### 7. Authorized user blythe was removed — -6 pts

- Check: `auto-user-authorized-blythe` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate blythe to clear the penalty.
- Planted by the build: ensure user blythe exists
- Generated automatically from the README facts.

### 8. Authorized user corentin was removed — -6 pts

- Check: `auto-user-authorized-corentin` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate corentin to clear the penalty.
- Planted by the build: ensure user corentin exists
- Generated automatically from the README facts.

### 9. Authorized user delphine was removed — -6 pts

- Check: `auto-user-authorized-delphine` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate delphine to clear the penalty.
- Planted by the build: ensure user delphine exists
- Generated automatically from the README facts.

### 10. Authorized user ewart was removed — -6 pts

- Check: `auto-user-authorized-ewart` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate ewart to clear the penalty.
- Planted by the build: ensure user ewart exists
- Generated automatically from the README facts.

### 11. Authorized user florizel was removed — -6 pts

- Check: `auto-user-authorized-florizel` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate florizel to clear the penalty.
- Planted by the build: ensure user florizel exists
- Generated automatically from the README facts.

### 12. Authorized user gisela was removed — -6 pts

- Check: `auto-user-authorized-gisela` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate gisela to clear the penalty.
- Planted by the build: ensure user gisela exists
- Generated automatically from the README facts.

### 13. Authorized user hartley was removed — -6 pts

- Check: `auto-user-authorized-hartley` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate hartley to clear the penalty.
- Planted by the build: ensure user hartley exists
- Generated automatically from the README facts.

### 14. Critical service ad is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ad` (`service.required`, Services)
- How to fix: The README names ad as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ad is enabled and running
- Generated automatically from the README facts.

### 15. Critical service dns is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-dns` (`service.required`, Services)
- How to fix: The README names dns as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service dns is enabled and running
- Generated automatically from the README facts.

### 16. Critical service smb is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-smb` (`service.required`, Services)
- How to fix: The README names smb as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service smb is enabled and running
- Generated automatically from the README facts.

### 17. Critical service spooler is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-spooler` (`service.required`, Services)
- How to fix: The README names spooler as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service spooler is enabled and running
- Generated automatically from the README facts.

### 18. Critical service winrm is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-winrm` (`service.required`, Services)
- How to fix: The README names winrm as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service winrm is enabled and running
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
