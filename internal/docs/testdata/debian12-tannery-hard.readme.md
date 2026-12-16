# Hartwell Leatherworks Web Shop Server — README

**Hartwell Leatherworks · Debian 12 practice image**

## Before you start

- There are 6 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as maren. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

Hartwell Leatherworks makes belts, bags and saddlery in a converted tannery and sells most of it online. This Debian 12 machine runs the web shop: nginx serves the site and MariaDB holds the orders. Wholesale customers download the printed catalogue from the public FTP site (vsftpd), anonymously and without a password: that anonymous download must keep working, but nobody outside should be able to put files there. The catalogue files in /srv/ftp/catalogue must stay.

Staff and the web developer reach the server with SSH on port 2222 (not 22): the shop's firewall at the edge forwards only that port, so SSH must stay on 2222. The account sysbackup belongs to the off-site backup service and must be kept, odd as its name looks. Ivo, the administrator, uses nmap to check the shop's network every week; leave it installed.

The shop's last web developer left on bad terms in February. Since then a customer has reported card charges they did not make, and the bank has asked Hartwell to check the server. Answer the questions on the desktop, remove whatever was left behind and secure the machine without taking the shop, the FTP catalogue or SSH offline.

The company's public website is served by nginx from this machine and must stay online. The order database (MySQL/MariaDB) lives on this machine and must stay available to the application. Partners still exchange files with us over FTP; the FTP server (vsftpd) must remain operational. Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. Everything under /srv/ftp/catalogue is business data, including any audio and video files, and must not be deleted. SSH listens on port 2222, the only port the edge firewall forwards; it must stay there. Wholesale customers download the catalogue anonymously, so anonymous FTP login must stay on. Employees need nmap to do their jobs; this software must stay installed. Management has also asked for the following: Create a group called "dispatch" and add bertil and fenwick to it.

Company policy is to use UFW (Uncomplicated Firewall) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- maren (you)
- ivo — password: `Saddle#Brass61`
- sunniva — password: `Bridle!Tan37`

## Authorized users

- odile
- bertil
- cosmo
- delia
- fenwick
- gaspard
- sysbackup

---
Bluefire practice image. Not affiliated with any competition.
