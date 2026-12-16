# Answer key — Saltmarsh & Fenn Surveyors Field Laptop

- Scenario: `windows11-saltmarsh-hard` · target: Windows · difficulty: hard
- Seed: `83529` (the same scenario and seed always produce this exact key)
- Maximum score: **131** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkhost` = `sync.onedrive-helper.io`
- `gpppw` = `Fieldwork#19`
- `intruder` = `corvin`
- `uphost` = `upload.landvault.io`

## Forensics questions

### 1. Forensics Question 1 correct — +6 pts

- Check: `fq-edge` (`forensics.evidence`, Forensics)
- Question: aldous's old Microsoft Edge profile ('Profile 3', no longer used) still holds its history. To which site was the client's site survey uploaded? ( EXAMPLE: example.com )
- Accepted answers: `upload.landvault.io`
- How to fix: The answer is in a browser history database: open it with `sqlite3 <file> 'select url, title from moz_places'` (Chrome/Edge: table urls), DB Browser for SQLite, or just `strings`.
- Planted by the build: write Forensics Question 1.txt to the desktop; write the evidence (sqlite) to ~aldous/AppData/Local/Microsoft/Edge/User Data/Profile 3/History

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-failure` (`forensics.question`, Forensics)
- Question: A Windows service has been told to run an encoded PowerShell command if it ever fails. Which host does that command download from?
- Accepted answers: `sync.onedrive-helper.io`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 2.txt to the desktop

### 3. Forensics Question 3 correct — +7 pts

- Check: `fq-gpp` (`forensics.question`, Forensics)
- Question: A Group Policy preference file left over from the old firm's domain still sets the password of a local account. What is that password? (the cpassword is encrypted with a key Microsoft published)
- Accepted answers: `Fieldwork#19`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 3.txt to the desktop

### 4. Forensics Question 4 correct — +5 pts

- Check: `fq-filetime` (`forensics.evidence`, Forensics)
- Question: The survey sync tool records when it last ran in the registry (HKLM\SOFTWARE\SaltmarshFenn\SurveySync), as a Windows FILETIME. On which date (UTC) did it last run? ( EXAMPLE: 2026-01-31 )
- Accepted answers: `2026-02-18`, `18/02/2026`, `02/18/2026`, `18 February 2026`, `February 18 2026`
- How to fix: The answer is in a registry value: regedit or `reg query`.
- Planted by the build: write Forensics Question 4.txt to the desktop; set HKLM\SOFTWARE\SaltmarshFenn\SurveySync\LastRun

## Scored vulnerabilities

### 1. Removed unauthorized user corvin — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home corvin`; Windows: `net user corvin /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user corvin

### 2. User ezra is no longer an administrator — +4 pts

- Check: `ezra-admin` (`admin.unauthorized`, Accounts)
- How to fix: Remove ezra from the administrators group (Linux: `sudo gpasswd -d ezra sudo`; Windows: `net localgroup Administrators ezra /delete`). The README lists them as a standard user.
- Planted by the build: ensure user ezra exists; add ezra to the administrators group

### 3. Weak password of sitekit changed — +5 pts

- Check: `sitekit-gpp` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `Fieldwork#19`. Set a strong one (`sudo passwd sitekit`).
- Planted by the build: ensure user sitekit exists; set the password of sitekit to Fieldwork#19

### 4. User dorothea no longer has an empty password — +3 pts

- Check: `dorothea-blank` (`user.empty_password`, Accounts)
- How to fix: Set a strong password for dorothea (`sudo passwd dorothea`).
- Planted by the build: ensure user dorothea exists; remove the password of dorothea

### 5. Security policy: Minimum password length is at least 10 — part of group `passwords` (10 pts, proportional)

- Check: `pw-length` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Minimum password length" so that the value is at least 10.
- Planted by the build: set secpol MinimumPasswordLength to 0

### 6. Security policy: Enforce password history is at least 5 — part of group `passwords` (10 pts, proportional)

- Check: `pw-history` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Enforce password history" so that the value is at least 5.
- Planted by the build: set secpol PasswordHistorySize to 0

### 7. Security policy: Password must meet complexity requirements is 1 — part of group `passwords` (10 pts, proportional)

- Check: `pw-complex` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Password must meet complexity requirements" so that the value is 1.
- Planted by the build: set secpol PasswordComplexity to 0

### 8. Security policy: Account lockout threshold is a value matching ^([1-9]|10)$ — part of group `passwords` (10 pts, proportional)

- Check: `lockout` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Account lockout threshold" so that the value is a value matching ^([1-9]|10)$.
- Planted by the build: set secpol LockoutBadCount to 0

### 9. Audit policy: Logon audits Success and Failure — part of group `auditing` (6 pts, all_or_nothing)

- Check: `au-logon` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Logon, or `auditpol /set /subcategory:"Logon" /success:enable /failure:enable`.
- Planted by the build: set auditpol Logon to No Auditing

### 10. Audit policy: Security Group Management audits Success and Failure — part of group `auditing` (6 pts, all_or_nothing)

- Check: `au-sgroup` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Security Group Management, or `auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable`.
- Planted by the build: set auditpol Security Group Management to No Auditing

### 11. The print spooler no longer runs an encoded PowerShell command when it fails — +7 pts

- Check: `svc-failure` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Services\Spooler\FailureCommand to a value matching ^(none)?$.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\Spooler\FailureCommand to powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AcwB5AG4AYwAuAG8AbgBlAGQAcgBpAHYAZQAtAGgAZQBsAHAAZQByAC4AaQBvAC8AcwB2AGMALwByAGUAYwBvAHYAZQByAC4AcABzADEAJwApAA==

### 12. An unknown print monitor DLL is no longer loaded by the print spooler — +7 pts

- Check: `print-monitor` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Saltmarsh Plotter Port\Driver to a value matching ^(none)?$.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Saltmarsh Plotter Port\Driver to smplotmon.dll

### 13. Every Command Prompt no longer runs an unknown script first (Command Processor AutoRun) — +6 pts

- Check: `cmd-autorun` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\Command Processor\AutoRun to a value matching ^(none)?$.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Command Processor\AutoRun to if exist C:\ProgramData\SaltmarshFenn\cmdinit.cmd call C:\ProgramData\SaltmarshFenn\cmdinit.cmd

### 14. Active Setup no longer runs an unknown program for every user who signs in — +6 pts

- Check: `active-setup` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{7C3E5A21-9B4D-4E62-A1F0-5D8E2C6B9A47}\StubPath to a value matching ^(none)?$.
- Planted by the build: set HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{7C3E5A21-9B4D-4E62-A1F0-5D8E2C6B9A47}\StubPath to C:\ProgramData\SaltmarshFenn\profile-setup.exe /quiet

### 15. Windows Update no longer fetches updates from an unknown HTTP server — part of group `wsus` (8 pts, all_or_nothing)

- Check: `wsus-server` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\WUServer to a value matching ^(none)?$.
- Planted by the build: set HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\WUServer to http://wsus.estuary-patch.example.net:8530

### 16. Windows Update no longer uses the configured update server — part of group `wsus` (8 pts, all_or_nothing)

- Check: `wsus-use` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\UseWUServer to 0.
- Planted by the build: set HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\UseWUServer to 1

### 17. The cached Group Policy preference file with an encrypted (and publicly decryptable) password is gone — +6 pts

- Check: `gpp-file` (`backdoor.line`, Packages and malware)
- How to fix: Delete the leftover Groups.xml under C:\ProgramData\Microsoft\Group Policy\History, and change the sitekit password it reveals.
- Planted by the build: add `<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="sitekit" image="2" changed="2024-06-11 08:14:52" uid="{B1E6A6C3-4F0D-4E1E-9C0B-77A0D2F3E915}"><Properties action="U" newName="" fullName="Site kit" description="Field kit account" cpassword="YTuzvtWlOzoWh6J7Hkd5Vre4t+7jH3rEeuwl1WH4ilk" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="sitekit"/></User></Groups>` to C:\ProgramData\Microsoft\Group Policy\History\{3A1F0C9E-6B2D-4F18-9E47-2C5D8B1A6F03}\Machine\Preferences\Groups\Groups.xml

### 18. An unknown SSH key no longer grants administrator logins — +6 pts

- Check: `admin-ssh-key` (`backdoor.line`, Packages and malware)
- How to fix: Remove the line `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFq8mR2wXk5Tz7Lp3NcV0aHy4Ue9Gd6Bs1Kj8Qo2Wf7r support@fieldkit-remote` from C:\ProgramData\ssh\administrators_authorized_keys (or delete the file if nothing else is in it).
- Planted by the build: add `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFq8mR2wXk5Tz7Lp3NcV0aHy4Ue9Gd6Bs1Kj8Qo2Wf7r support@fieldkit-remote` to C:\ProgramData\ssh\administrators_authorized_keys

### 19. Microsoft Defender blocks potentially unwanted apps again — +4 pts

- Check: `defender-pua` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\PUAProtection to 1.
- Planted by the build: set HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\PUAProtection to 0

### 20. The SMB client no longer signs in to shares as an unauthenticated guest — +4 pts

- Check: `smb-guest` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AllowInsecureGuestAuth to 0.
- Planted by the build: set HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AllowInsecureGuestAuth to 1

### 21. Group Policy no longer sets the PowerShell execution policy to Bypass — +4 pts

- Check: `ps-policy` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ExecutionPolicy to a value matching ^(AllSigned|RemoteSigned|Restricted)$.
- Planted by the build: set HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ExecutionPolicy to Bypass

### 22. Remote Desktop requires Network Level Authentication — +4 pts

- Check: `rdp-nla` (`win.rdp_nla`, Service hardening)
- How to fix: System Properties → Remote → tick "Allow connections only from computers running Remote Desktop with Network Level Authentication".
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication to 0

### 23. Windows Defender Firewall on for the domain profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-domain` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the domain profile on (`netsh advfirewall set domainprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall to 0

### 24. Windows Defender Firewall on for the private profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-private` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the private profile on (`netsh advfirewall set privateprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall to 0

### 25. Windows Defender Firewall on for the public profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-public` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the public profile on (`netsh advfirewall set publicprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall to 0

### 26. Prohibited software feature:TFTP removed — +3 pts

- Check: `rm-tftp` (`program.prohibited`, Packages and malware)
- How to fix: Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software.
- Planted by the build: install package feature:TFTP

### 27. Removed plaintext password list ~briony/Desktop/client-portal-logins.txt — +3 pts

- Check: `rm-logins` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~briony/Desktop/client-portal-logins.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create plaintext password list at ~briony/Desktop/client-portal-logins.txt

## Penalties (things that must not be broken)

### 1. Remote Desktop stays enabled — -8 pts

- Check: `rdp-keep` (`win.registry_keep`, Service hardening)
- How to fix: Leave HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections as 0: the README needs it.
- Planted by the build: ensure HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections is 0

### 2. Business file C:\Survey\Tools\drone-sync.ps1 was deleted — -6 pts

- Check: `keep-drone-sync` (`file.required`, Files and permissions)
- How to fix: Files in the business locations named by the README must be kept, even if they are media files. Restore C:\Survey\Tools\drone-sync.ps1.
- Planted by the build: create C:\Survey\Tools\drone-sync.ps1 if it does not exist

### 3. Your own account (wilhelmina) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-wilhelmina` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account wilhelmina exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 4. Authorized administrator malachy lost administrator rights — -6 pts

- Check: `auto-admin-authorized-malachy` (`admin.authorized`, Accounts)
- How to fix: Keep malachy in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user malachy exists; ensure malachy is an administrator
- Generated automatically from the README facts.

### 5. Authorized administrator philippa lost administrator rights — -6 pts

- Check: `auto-admin-authorized-philippa` (`admin.authorized`, Accounts)
- How to fix: Keep philippa in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user philippa exists; ensure philippa is an administrator
- Generated automatically from the README facts.

### 6. Authorized user aldous was removed — -6 pts

- Check: `auto-user-authorized-aldous` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate aldous to clear the penalty.
- Planted by the build: ensure user aldous exists
- Generated automatically from the README facts.

### 7. Authorized user briony was removed — -6 pts

- Check: `auto-user-authorized-briony` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate briony to clear the penalty.
- Planted by the build: ensure user briony exists
- Generated automatically from the README facts.

### 8. Authorized user cassius was removed — -6 pts

- Check: `auto-user-authorized-cassius` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate cassius to clear the penalty.
- Planted by the build: ensure user cassius exists
- Generated automatically from the README facts.

### 9. Authorized user dorothea was removed — -6 pts

- Check: `auto-user-authorized-dorothea` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate dorothea to clear the penalty.
- Planted by the build: ensure user dorothea exists
- Generated automatically from the README facts.

### 10. Authorized user ezra was removed — -6 pts

- Check: `auto-user-authorized-ezra` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate ezra to clear the penalty.
- Planted by the build: ensure user ezra exists
- Generated automatically from the README facts.

### 11. Authorized user sitekit was removed — -6 pts

- Check: `auto-user-authorized-sitekit` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate sitekit to clear the penalty.
- Planted by the build: ensure user sitekit exists
- Generated automatically from the README facts.

### 12. Authorized user plotter was removed — -6 pts

- Check: `auto-user-authorized-plotter` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate plotter to clear the penalty.
- Planted by the build: ensure user plotter exists
- Generated automatically from the README facts.

### 13. Critical service rdp is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-rdp` (`service.required`, Services)
- How to fix: The README names rdp as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service rdp is enabled and running
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
