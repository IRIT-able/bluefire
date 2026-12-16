# Answer key — Moorland Water Trust Domain Controller

- Scenario: `winserver2022-moorland-hard` · target: Windows Server · difficulty: hard
- Seed: `91664` (the same scenario and seed always produce this exact key)
- Maximum score: **131** points

> Keep this file off the image. Anything marked INERT is a harmless stand-in planted for training and is removed by `bluefire revert`.

## Values chosen by the seed

- `atkhost` = `sysvol.backup-relay.io`
- `deleguser` = `dafydd`
- `descpw` = `Kestrel2026`
- `descuser` = `eluned`
- `gpppw` = `Reservoir2024!`
- `intruder` = `rook`

## Forensics questions

### 1. Forensics Question 1 correct — +7 pts

- Check: `fq-gppsched` (`forensics.question`, Forensics)
- Question: A Group Policy preference in SYSVOL creates a scheduled task on every machine in the domain, with an encoded PowerShell command. Which host does the command download from?
- Accepted answers: `sysvol.backup-relay.io`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 1.txt to the desktop

### 2. Forensics Question 2 correct — +7 pts

- Check: `fq-cpassword` (`forensics.question`, Forensics)
- Question: Another Group Policy preference in SYSVOL sets a password (the cpassword attribute, encrypted with a key Microsoft published). What is the password?
- Accepted answers: `Reservoir2024!`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 2.txt to the desktop

### 3. Forensics Question 3 correct — +6 pts

- Check: `fq-desc` (`forensics.question`, Forensics)
- Question: One domain user's password is written in plain text in their Active Directory account details. Which user? ( EXAMPLE: jsmith )
- Accepted answers: `eluned`
- How to fix: Work out the answer from the system and type it after `ANSWER:` in the file on the desktop.
- Planted by the build: write Forensics Question 3.txt to the desktop

### 4. Forensics Question 4 correct — +5 pts

- Check: `fq-lastlogon` (`forensics.evidence`, Forensics)
- Question: The IT company's last directory export (C:\Trust\IT\ad-export-2026-01.csv) gives lastLogonTimestamp as raw Windows FILETIME values. On which date (UTC) did the account svc_mapper last log on? ( EXAMPLE: 2026-01-31 )
- Accepted answers: `2026-01-29`, `29/01/2026`, `01/29/2026`, `29 January 2026`, `January 29 2026`
- How to fix: The answer is in the planted file (shell histories are hidden dot files: `ls -a`, `cat ~user/.bash_history`; PowerShell keeps its history in AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine).
- Planted by the build: write Forensics Question 4.txt to the desktop; write the evidence (file) to C:\Trust\IT\ad-export-2026-01.csv

## Scored vulnerabilities

### 1. Removed unauthorized user rook — +4 pts

- Check: `rm-intruder` (`user.unauthorized`, Accounts)
- How to fix: Delete the account (Linux: `sudo deluser --remove-home rook`; Windows: `net user rook /delete`). It is not on the README's list of authorized users.
- Planted by the build: create user rook

### 2. carys is not a member of Account Operators — +6 pts

- Check: `carys-acctops` (`win.group_member`, Accounts)
- How to fix: Computer Management → Local Users and Groups (on a domain controller: Active Directory Users and Computers) → Account Operators → remove carys.
- Planted by the build: add carys to Account Operators

### 3. Weak password of svc_mapper changed — +5 pts

- Check: `mapper-gpp` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `Reservoir2024!`. Set a strong one (`sudo passwd svc_mapper`).
- Planted by the build: ensure user svc_mapper exists; set the password of svc_mapper to Reservoir2024!

### 4. Weak password of eluned changed — +4 pts

- Check: `desc-weak` (`user.weak_password`, Accounts)
- How to fix: The account uses the password `Kestrel2026`. Set a strong one (`sudo passwd eluned`).
- Planted by the build: ensure user eluned exists; set the password of eluned to Kestrel2026

### 5. A user's password is no longer written in their AD description — +5 pts

- Check: `desc-password` (`win.ad_attribute`, Accounts)
- How to fix: Active Directory Users and Computers → the user → General → Description: remove the password (and change it, since anyone in the domain could read it).
- Planted by the build: set description of eluned to Field station laptop. Temp password Kestrel2026 until IT resets it

### 6. An ordinary user may no longer delegate to LDAP and file sharing on the domain controller — part of group `delegation` (10 pts, all_or_nothing)

- Check: `deleg-targets` (`win.ad_attribute`, Accounts)
- How to fix: Active Directory Users and Computers → the user → Delegation → "Do not trust this user for delegation" (or `Set-ADUser <user> -Clear msDS-AllowedToDelegateTo`). Delegation to LDAP on a domain controller lets the account act as any user there, DCSync included.
- Planted by the build: set msDS-AllowedToDelegateTo of dafydd to ldap/moorland-dc.moorland.internal;cifs/moorland-dc.moorland.internal

### 7. dafydd may no longer use any authentication protocol for constrained delegation — part of group `delegation` (10 pts, all_or_nothing)

- Check: `deleg-t2a` (`win.ad_account`, Accounts)
- How to fix: Active Directory Users and Computers → the user → Delegation → "Use Kerberos only" or "Do not trust this user for delegation" (`Set-ADAccountControl <user> -TrustedToAuthForDelegation $false`; also clear msDS-AllowedToDelegateTo). With protocol transition the account can get a ticket as any user, administrators included, to the services it may delegate to.
- Planted by the build: set aduac dafydd:protocol_transition to True

### 8. anwen must have a password — +4 pts

- Check: `notreqd` (`win.ad_account`, Accounts)
- How to fix: `Set-ADUser <user> -PasswordNotRequired $false` (the flag lets the account have an empty password).
- Planted by the build: set aduac anwen:not_required to True

### 9. Ordinary users can no longer add computers to the domain (ms-DS-MachineAccountQuota is 0) — +4 pts

- Check: `maq` (`win.ad_attribute`, Accounts)
- How to fix: `Set-ADDomain -Identity moorland.internal -Replace @{'ms-DS-MachineAccountQuota'='0'}` (ADSI Edit → the domain object works too). With the default of 10, any user can create computer accounts, a step in several privilege-escalation attacks.
- Planted by the build: set ms-DS-MachineAccountQuota of domain to 10

### 10. Security policy: Minimum password length is at least 10 — part of group `passwords` (10 pts, proportional)

- Check: `pw-length` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Minimum password length" so that the value is at least 10.
- Planted by the build: set secpol MinimumPasswordLength to 4

### 11. Security policy: Enforce password history is at least 5 — part of group `passwords` (10 pts, proportional)

- Check: `pw-history` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Enforce password history" so that the value is at least 5.
- Planted by the build: set secpol PasswordHistorySize to 0

### 12. Security policy: Account lockout threshold is a value matching ^([1-9]|10)$ — part of group `passwords` (10 pts, proportional)

- Check: `lockout` (`win.secpol`, Password policy)
- How to fix: secpol.msc → Account Policies → set "Account lockout threshold" so that the value is a value matching ^([1-9]|10)$.
- Planted by the build: set secpol LockoutBadCount to 0

### 13. Audit policy: Directory Service Changes audits Success and Failure — part of group `auditing` (6 pts, proportional)

- Check: `au-dsaccess` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Directory Service Changes, or `auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable`.
- Planted by the build: set auditpol Directory Service Changes to No Auditing

### 14. Audit policy: Kerberos Service Ticket Operations audits Success and Failure — part of group `auditing` (6 pts, proportional)

- Check: `au-kerb` (`win.audit`, Password policy)
- How to fix: secpol.msc → Advanced Audit Policy Configuration → Kerberos Service Ticket Operations, or `auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable`.
- Planted by the build: set auditpol Kerberos Service Ticket Operations to No Auditing

### 15. The Default Domain Policy no longer pushes a SYSTEM task with an encoded command to every machine — +7 pts

- Check: `gpp-task` (`backdoor.line`, Packages and malware)
- How to fix: Group Policy Management → Default Domain Policy → Computer Configuration → Preferences → Control Panel Settings → Scheduled Tasks: delete "Moorland Telemetry Sync" (or delete ScheduledTasks.xml under the policy's MACHINE\Preferences in SYSVOL).
- Planted by the build: add `<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}"><ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}" name="Moorland Telemetry Sync" image="0" changed="2026-01-29 02:21:40" uid="{5E2B7A90-3C14-4D6E-8F21-A9B04C7D3E58}"><Properties action="C" name="Moorland Telemetry Sync" runAs="NT AUTHORITY\System" logonType="S4U"><Task version="1.3"><Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBzAHkAcwB2AG8AbAAuAGIAYQBjAGsAdQBwAC0AcgBlAGwAYQB5AC4AaQBvAC8AdAAvAHMAeQBuAGMALgBwAHMAMQAnACkA</Arguments></Exec></Actions></Task></Properties></ImmediateTaskV2></ScheduledTasks>` to C:\Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\ScheduledTasks\ScheduledTasks.xml

### 16. SYSVOL no longer holds a Group Policy preference with a decryptable password — +6 pts

- Check: `gpp-groups` (`backdoor.line`, Packages and malware)
- How to fix: Delete the Groups.xml preference (Group Policy Management → Default Domain Policy → Preferences → Local Users and Groups), then change svc_mapper's password, which every domain user could read.
- Planted by the build: add `<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="svc_mapper" image="2" changed="2025-11-03 10:02:17" uid="{8C0E4F27-1B9D-4A63-B5E2-6D7F3A0C9B14}"><Properties action="U" newName="" fullName="Drive mapper" description="Maps the trust shares" cpassword="hy3ynPFbW3EpsHKlo3y1PcTf1K2YM+dsOPZ7GmDeGeI" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="svc_mapper"/></User></Groups>` to C:\Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Preferences\Groups\Groups.xml

### 17. The Windows Time service no longer has an unknown time provider DLL registered — +6 pts

- Check: `time-provider` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\MoorlandSync\DllName to a value matching ^(none)?$.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\MoorlandSync\DllName to C:\Windows\System32\mwtsync.dll

### 18. The Directory Services Restore Mode administrator can no longer sign in over the network — +6 pts

- Check: `dsrm-logon` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DsrmAdminLogonBehavior to a value matching ^[01]$.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DsrmAdminLogonBehavior to 2

### 19. LDAP channel binding is enforced — +4 pts

- Check: `ldap-cb` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding to at least 1.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding to 0

### 20. The DNS server's global query block list (wpad, isatap) is on again — +5 pts

- Check: `dns-blocklist` (`win.registry`, Service hardening)
- How to fix: Set HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters\EnableGlobalQueryBlockList to 1.
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters\EnableGlobalQueryBlockList to 0

### 21. Removed open file share Deploy$ — +5 pts

- Check: `hidden-share` (`win.share`, Packages and malware)
- How to fix: `net share Deploy$ /delete` (or Computer Management → Shared Folders).
- Planted by the build: share C:\Deploy as Deploy$ with Everyone: Full

### 22. Windows Defender Firewall on for the domain profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-domain` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the domain profile on (`netsh advfirewall set domainprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall to 0

### 23. Windows Defender Firewall on for the private profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-private` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the private profile on (`netsh advfirewall set privateprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall to 0

### 24. Windows Defender Firewall on for the public profile — part of group `firewall` (6 pts, proportional)

- Check: `fw-public` (`win.firewall_profile`, Kernel and network)
- How to fix: Windows Security → Firewall & network protection → turn the public profile on (`netsh advfirewall set publicprofile state on`).
- Planted by the build: set HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall to 0

### 25. Removed file containing personal information ~carys/Documents/bank-mandates-plain.txt — +3 pts

- Check: `rm-export` (`file.prohibited`, Files and permissions)
- How to fix: Delete ~carys/Documents/bank-mandates-plain.txt. Non-work media and files that expose passwords or personal data are not allowed on company machines.
- Planted by the build: create file containing personal information at ~carys/Documents/bank-mandates-plain.txt

## Penalties (things that must not be broken)

### 1. Remote Desktop stays enabled — -8 pts

- Check: `rdp-keep` (`win.registry_keep`, Service hardening)
- How to fix: Leave HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections as 0: the README needs it.
- Planted by the build: ensure HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections is 0

### 2. Your own account (ffion) was locked, demoted or removed — -6 pts

- Check: `auto-user-you-ffion` (`user.you`, Accounts)
- How to fix: Do not lock, disable, delete or demote the account you are logged in as.
- Planted by the build: ensure account ffion exists and is an administrator (an existing password is left alone)
- Generated automatically from the README facts.

### 3. Authorized administrator gethin lost administrator rights — -6 pts

- Check: `auto-admin-authorized-gethin` (`admin.authorized`, Accounts)
- How to fix: Keep gethin in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user gethin exists; ensure gethin is an administrator
- Generated automatically from the README facts.

### 4. Authorized administrator rhiannon lost administrator rights — -6 pts

- Check: `auto-admin-authorized-rhiannon` (`admin.authorized`, Accounts)
- How to fix: Keep rhiannon in the administrators group; the README lists them as an administrator.
- Planted by the build: ensure user rhiannon exists; ensure rhiannon is an administrator
- Generated automatically from the README facts.

### 5. Authorized user anwen was removed — -6 pts

- Check: `auto-user-authorized-anwen` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate anwen to clear the penalty.
- Planted by the build: ensure user anwen exists
- Generated automatically from the README facts.

### 6. Authorized user bedwyr was removed — -6 pts

- Check: `auto-user-authorized-bedwyr` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate bedwyr to clear the penalty.
- Planted by the build: ensure user bedwyr exists
- Generated automatically from the README facts.

### 7. Authorized user carys was removed — -6 pts

- Check: `auto-user-authorized-carys` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate carys to clear the penalty.
- Planted by the build: ensure user carys exists
- Generated automatically from the README facts.

### 8. Authorized user dafydd was removed — -6 pts

- Check: `auto-user-authorized-dafydd` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate dafydd to clear the penalty.
- Planted by the build: ensure user dafydd exists
- Generated automatically from the README facts.

### 9. Authorized user eluned was removed — -6 pts

- Check: `auto-user-authorized-eluned` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate eluned to clear the penalty.
- Planted by the build: ensure user eluned exists
- Generated automatically from the README facts.

### 10. Authorized user iolo was removed — -6 pts

- Check: `auto-user-authorized-iolo` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate iolo to clear the penalty.
- Planted by the build: ensure user iolo exists
- Generated automatically from the README facts.

### 11. Authorized user mabon was removed — -6 pts

- Check: `auto-user-authorized-mabon` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate mabon to clear the penalty.
- Planted by the build: ensure user mabon exists
- Generated automatically from the README facts.

### 12. Authorized user svc_mapper was removed — -6 pts

- Check: `auto-user-authorized-svc_mapper` (`user.authorized`, Accounts)
- How to fix: Do not delete accounts that the README lists as authorized. Recreate svc_mapper to clear the penalty.
- Planted by the build: ensure user svc_mapper exists
- Generated automatically from the README facts.

### 13. Critical service ad is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-ad` (`service.required`, Services)
- How to fix: The README names ad as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service ad is enabled and running
- Generated automatically from the README facts.

### 14. Critical service dns is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-dns` (`service.required`, Services)
- How to fix: The README names dns as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service dns is enabled and running
- Generated automatically from the README facts.

### 15. Critical service smb is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-smb` (`service.required`, Services)
- How to fix: The README names smb as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service smb is enabled and running
- Generated automatically from the README facts.

### 16. Critical service rdp is stopped, disabled or removed — -6 pts

- Check: `auto-service-required-rdp` (`service.required`, Services)
- How to fix: The README names rdp as a critical service: keep it installed, enabled and running.
- Planted by the build: ensure service rdp is enabled and running
- Generated automatically from the README facts.

## Engine

- Stopping the scoring engine costs 8 pts each time it is detected.
