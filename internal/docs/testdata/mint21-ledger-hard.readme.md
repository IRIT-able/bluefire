# Hollowell Ledger Newsroom Desk — README

**The Hollowell Ledger · Linux Mint 21.3 practice image**

## Before you start

- There are 4 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as perpetua. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

The Hollowell Ledger is a weekly community newspaper with four reporters, two photographers and an editor. This Linux Mint machine is the newsroom desk: the editor reads tips and press releases in Thunderbird, lays out copy in LibreOffice, and the whole team shares photos through Samba.

Samba must keep running. The "photodesk" share is for staff only. The "submissions" share is the paper's public drop box: readers in the lobby leave tips and photos there without an account, so it has to keep accepting guests, and Samba must keep mapping unknown users to the guest account for that to work. Photographers in the field upload over SSH with their passwords (they have no keys), so SSH must stay up and password sign-in must keep working.

Last month a source's name appeared in a rival paper before the Ledger had published the story. The editor believes someone was reading the newsroom's mail and files. A freelance photographer, who had been given an account for one assignment, should no longer be able to sign in. Find out what happened, answer the questions on the desktop, and lock the machine down without breaking Samba, SSH, Thunderbird or LibreOffice.

Firefox, Thunderbird and LibreOffice are the paper's tools and must stay installed. Remote-desktop servers, password crackers and wireless attack tools are not allowed.

Departments share documents through Samba file shares hosted here; file sharing must keep working. Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. Everything under /srv/samba/photodesk is business data, including any audio and video files, and must not be deleted. Everything under /srv/samba/submissions is business data, including any audio and video files, and must not be deleted. Employees need thunderbird, libreoffice-writer, and firefox to do their jobs; this software must stay installed.

Company policy is to use UFW (Uncomplicated Firewall) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- perpetua (you)
- eliza — password: `Headline#Copper82`
- rufus — password: `Byline!Granite57`

## Authorized users

- anwen
- desmond
- florian
- gwendolyn
- kasimir
- lucinda

---
Bluefire practice image. Not affiliated with any competition.
