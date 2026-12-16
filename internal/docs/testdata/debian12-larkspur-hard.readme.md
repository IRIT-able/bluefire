# Larkspur Veterinary Referral Portal Server — README

**Larkspur Veterinary Referral Centre · Debian 12 practice image**

## Before you start

- There are 6 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as wren. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

Larkspur Veterinary Referral Centre takes in the difficult cases that local vets cannot treat: scans, surgery, oncology. This Debian 12 machine in the back office runs the referral portal (Apache) where partner vets upload X-rays and book appointments, and the vets on call reach it with SSH from home. The portal and SSH must keep working all day.

The same machine drives the reception screen. The front desk account, frontdesk, signs in automatically when the machine starts so the appointment board comes up after a power cut; reception staff do not know its password, and that automatic sign-in must stay. Every night the off-site backup server signs in to the account vaultsync with its SSH key to copy the portal's data: do not remove or replace that key, or the backups stop.

Two weeks ago a partner vet reported that a referral letter they had uploaded was emailed to them from an address they did not recognise. The portal was looked after by a contractor until last month; the clinic no longer works with them and their access should be gone. Find out what was done, answer the questions on the desktop, and secure the server without interrupting the portal, SSH, the reception screen or the backups.

Staff use Firefox ESR on this machine to reach the laboratory and insurer websites. Packet capture tools, password crackers and games have no place here.

The company's public website is served by Apache from this machine and must stay online. Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. Employees need rsync and firefox-esr to do their jobs; this software must stay installed.

Company policy is to use UFW (Uncomplicated Firewall) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- wren (you)
- ottilie — password: `Canine*Harbor47`
- bastian — password: `Femur!Lantern29`

## Authorized users

- frontdesk
- vaultsync
- hollis
- marguerite
- tobin
- saffron
- ignatius

---
Bluefire practice image. Not affiliated with any competition.
