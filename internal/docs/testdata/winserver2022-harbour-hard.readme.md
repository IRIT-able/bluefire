# Brackenford Port Authority Domain Controller — README

**Brackenford Port Authority · Windows Server 2022 practice image**

## Before you start

- There are 5 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as wystan. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

Brackenford Port Authority runs the harbour, the ferry terminal and three cargo berths. This Windows Server 2022 machine is the authority's only domain controller: every sign-in at the dock offices, the office DNS and the shared folders depend on it. It is also the print server for the dock offices' manifest printers, and the authority's monitoring system checks it over Windows Remote Management (WinRM) every five minutes. Active Directory, DNS, file sharing, printing and WinRM must all keep working. The dock terminals run the logon script dockmap.cmd from NETLOGON when staff sign in; it must not be removed.

The harbour master's office received a demand for payment, together with a list of every account in the domain and their password hashes. A systems contractor, who left in January, still knew an administrator password, and the investigation suggests they made sure they could take the domain back at any time: through directory permissions, the domain's own policies, and things that will be handed to the next administrator account that is created. Find what was changed, answer the questions on the desktop, and secure the domain controller without breaking sign-ins, DNS, the shares, the printers or monitoring.

7-Zip is approved on this server and must be kept up to date. Packet capture tools, FTP servers, remote-control software and torrent clients are not allowed.

The Active Directory domain is brackenford.internal. User accounts are domain accounts: manage them in Active Directory Users and Computers. This server is the organization's domain controller: Active Directory, Kerberos sign-in and the domain's DNS must keep working. This machine answers DNS queries for the office and must keep doing so. Departments rely on the file shares hosted here; file and printer sharing must keep working. The spooler service is part of daily operations and must keep running. The winrm service is part of daily operations and must keep running. Everything under C:\Manifests is business data, including any audio and video files, and must not be deleted.

Company policy is to use Windows Defender Firewall as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- wystan (you)
- rosalind — password: `Bollard#Kestrel38`
- emrys — password: `Capstan!Heron52`

## Authorized users

- ashby
- blythe
- corentin
- delphine
- ewart
- florizel
- gisela
- hartley

---
Bluefire practice image. Not affiliated with any competition.
