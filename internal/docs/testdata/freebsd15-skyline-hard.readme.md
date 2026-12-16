# Cobble Ridge Observatory Control Station — README

**Cobble Ridge Astronomical Society · FreeBSD 15.2 practice image**

## Before you start

- There are 5 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as wren. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

The Cobble Ridge Astronomical Society runs a small public observatory on a hill outside town. This FreeBSD machine in the control room drives the night's work: volunteers sign in over SSH to queue observations, the camera controllers on the telescope fetch their start-up files over TFTP (served by inetd from /tftpboot), and ntpd keeps the clock exact so the images can be matched with other observatories. SSH, inetd and ntpd must all keep running.

The motorised dome has a small controller that signs in as root with its own SSH key to park the dome when the weather turns. Root must keep being able to sign in with that key (and only with a key), and the key in root's authorized_keys must not be removed, or the dome stays open in the rain.

A volunteer noticed that the night's images had been copied somewhere before the society published them, and that the machine "felt slow" on clear nights. A former member who used to help with the website still had an account. Work out what was changed, answer the questions on the desktop, and secure the station without stopping SSH, TFTP, ntpd or the dome controller.

Volunteers use Firefox on the station to check weather radar. Network scanners, password crackers and remote-desktop servers are not allowed.

Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. The inetd service is part of daily operations and must keep running. The ntpd service is part of daily operations and must keep running. Everything under /tftpboot is business data, including any audio and video files, and must not be deleted. Everything under /home/thessaly/plates is business data, including any audio and video files, and must not be deleted. Employees need firefox to do their jobs; this software must stay installed.

Company policy is to use pf (the OpenBSD packet filter) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- wren (you)
- thessaly — password: `Nebula^Copper63`
- corvin — password: `Meridian!Flint48`

## Authorized users

- astrid
- benedikt
- calliope
- dorian
- evander
- philippa

---
Bluefire practice image. Not affiliated with any competition.
