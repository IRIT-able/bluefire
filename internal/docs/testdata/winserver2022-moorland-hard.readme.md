# Moorland Water Trust Domain Controller — README

**Moorland Water Trust · Windows Server 2022 practice image**

## Before you start

- There are 4 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as ffion. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

The Moorland Water Trust restores peat bogs and monitors the streams that feed the reservoirs on the moor. This Windows Server 2022 machine is the trust's only domain controller: it runs Active Directory and DNS for the office and the field stations, and holds the shared folders. All of that must keep working. Ffion, the trust's IT volunteer, administers it with Remote Desktop from the field station: Remote Desktop must stay enabled.

The trust used to pay an IT company to look after the domain; the contract ended in January and the company's accounts should have gone with it. In February the trust's bank rejected a payment change that someone had requested from the finance manager's mailbox. Find out what happened, answer the questions on the desktop and secure the domain controller without interrupting Active Directory, DNS, file sharing or Remote Desktop.

The Active Directory domain is moorland.internal. User accounts are domain accounts: manage them in Active Directory Users and Computers. This server is the organization's domain controller: Active Directory, Kerberos sign-in and the domain's DNS must keep working. This machine answers DNS queries for the office and must keep doing so. Departments rely on the file shares hosted here; file and printer sharing must keep working. Staff connect to this machine with Remote Desktop, which must remain available. Everything under C:\Trust is business data, including any audio and video files, and must not be deleted. Ffion administers the domain controller with Remote Desktop from the field station, so Remote Desktop must stay enabled.

Company policy is to use Windows Defender Firewall as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- ffion (you)
- gethin — password: `Sphagnum#Curlew47`
- rhiannon — password: `Moorland!Weir62`

## Authorized users

- anwen
- bedwyr
- carys
- dafydd
- eluned
- iolo
- mabon
- svc_mapper

---
Bluefire practice image. Not affiliated with any competition.
