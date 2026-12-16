# Ashgrove Cider Co-operative Office Desk — README

**Ashgrove Cider Co-operative · Linux Mint 21.3 practice image**

## Before you start

- There are 5 Forensics Question files on your desktop. Answer them first: securing the system can destroy the evidence you need.
- Read this entire README before you change anything. Requirements are stated in the text as well as in the lists.
- Do not stop, remove or interfere with the Bluefire scoring engine. Interference is recorded and may cost points.
- You are logged in as nell. Do not change that account's password, lock it, or remove its administrator rights.
- Only the people listed below may have accounts, and only the listed administrators may have administrator rights.
- All accounts other than your own should have strong passwords. Authorized administrators must be able to keep working.
- Company policy forbids non-work media files, games, and hacking or password-cracking tools unless this README says otherwise.
- Keep the operating system and applications the company depends on working. Breaking a required service costs points.

## Scenario

Ashgrove Cider Co-operative presses apples for forty orchards and sells the cider under one label. This Linux Mint 21.3 PC sits in the co-operative's office: staff answer member emails in Thunderbird, keep the member lists in LibreOffice, and print bottle labels on the label printer attached to it. The printer is shared with the other office PCs through CUPS: printer sharing must stay on and the firewall must keep letting the other PCs print. The volunteer who looks after the office computers connects with SSH for remote support; SSH must keep working.

The account scanner is used by the office copier to save scanned delivery notes and must be kept. A new member services assistant, Teodora, starts on Monday: create an account for her (teodora), as a standard user.

Last month several members received an email from the co-operative's address asking them to update their bank details for the harvest payment. Nobody in the office sent it. Find out what happened, answer the questions on the desktop and secure the PC without breaking printing or remote support.

The front-office printers are shared from this machine through CUPS, which must keep running. Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable. The label printer is shared with the other office PCs, so CUPS printer sharing (Browsing) must stay on. Employees need thunderbird and libreoffice-calc to do their jobs; this software must stay installed. Management has also asked for the following: A new employee has joined: create a standard account named "teodora" with a strong password.

Company policy is to use UFW (Uncomplicated Firewall) as the host firewall on this machine. Do not replace it with a different firewall.

## Authorized administrators

- nell (you)
- orla — password: `Pomace#Russet48`
- tamsin — password: `Bramley!Cask73`

## Authorized users

- rosheen
- gwilym
- cathal
- morwenna
- piran
- scanner

---
Bluefire practice image. Not affiliated with any competition.
