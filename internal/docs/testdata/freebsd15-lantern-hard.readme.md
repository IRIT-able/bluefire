# Penhallow Lighthouse Trust Weather Station — README

**Penhallow Lighthouse Trust · FreeBSD 15.2 practice image**

## Before you start

- There are 5 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as bryony. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

The Penhallow Lighthouse Trust looks after a decommissioned lighthouse and runs a small weather and time station in the old engine room. This FreeBSD 15.2 machine collects readings from the weather mast and serves the time (ntpd) to the tide gauges and the visitor centre: ntpd must keep running. The volunteers administer it over SSH, which must keep working.

Every ten minutes pascoe's crontab uploads the latest readings to the Met Office volunteer network; that crontab must stay. The station used to share the readings archive over NFS, but that has been replaced by the upload, and nothing on the station needs NFS or inetd any more. The account toor is part of FreeBSD and the trust's emergency procedure relies on it: do not delete it.

During the winter storms the station was left alone for six weeks. When the volunteers came back, the visitor centre clocks were wrong and the readings on the trust's website had stopped updating. Find out what happened, answer the questions on the desktop, and secure the station without interrupting the time service or SSH.

Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. The ntpd service is part of daily operations and must keep running. Employees need firefox to do their jobs; this software must stay installed.

Company policy is to use pf (the OpenBSD packet filter) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- bryony (you)
- kerensa — password: `Gannet#Beacon64`
- jago — password: `Fresnel!Tide29`

## Authorized users

- demelza
- lowen
- tamsyn
- conan
- elowen
- pascoe

---
Bluefire practice image. Not affiliated with any competition.
