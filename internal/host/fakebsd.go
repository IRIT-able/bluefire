package host

// NewFakeFreeBSD returns a fake FreeBSD 15 machine with an Xfce desktop, pf
// and sudo/doas, holding the accounts the check fixtures assume (kestrel is
// "you", orla is an admin; both are in wheel).
func NewFakeFreeBSD() *Fake {
	f := newFake("freebsd", Distro{ID: "freebsd", Version: "15.0"})
	f.users = []User{
		{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/sh", Hash: "*"},
		{Name: "toor", UID: 0, GID: 0, Home: "/root", Shell: "", Hash: "*", Disabled: true, Comment: "Bourne-again Superuser"},
		{Name: "daemon", UID: 1, GID: 1, Home: "/root", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "operator", UID: 2, GID: 5, Home: "/", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "games", UID: 7, GID: 13, Home: "/", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "sshd", UID: 22, GID: 22, Home: "/var/empty", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "www", UID: 80, GID: 80, Home: "/nonexistent", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
	}
	f.groups = []Group{{Name: "wheel", GID: 0, Members: []string{"root"}}, {Name: "daemon", GID: 1}, {Name: "operator", GID: 5, Members: []string{"root"}},
		{Name: "games", GID: 13}, {Name: "staff", GID: 20}, {Name: "sshd", GID: 22}, {Name: "www", GID: 80}, {Name: "video", GID: 44}}
	for _, d := range []string{"/root", "/etc", "/etc/defaults", "/etc/rc.d", "/etc/cron.d", "/etc/ssh", "/etc/pam.d", "/home", "/tmp", "/var/tmp",
		"/var/cron/tabs", "/var/log", "/boot", "/boot/defaults", "/boot/loader.conf.d", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/usr/local/etc", "/usr/local/etc/rc.d", "/usr/local/etc/sudoers.d", "/usr/local/etc/cron.d", "/srv", "/etc/rc.conf.d", "/etc/mail", "/usr/local/libexec", "/var/db", "/usr/libexec", "/usr/local/lib", "/usr/local/lib/firefox", "/usr/local/share/certs"} {
		f.MkdirAll(d, 0o755)
	}
	for _, u := range []string{"kestrel", "orla", "tobias", "mina"} {
		f.UserAdd(UserSpec{Name: u, UID: -1, Shell: "/bin/sh"})
		f.SetPassword(u, "Start#"+u+"1", "fakesalt")
	}
	f.GroupAddMember("wheel", "kestrel")
	f.GroupAddMember("wheel", "orla")
	files := map[string]string{
		"/etc/ssh/sshd_config":        "#\t$OpenBSD: sshd_config,v 1.104 2021/07/02 05:11:21 dtucker Exp $\n\n#Port 22\n#PermitRootLogin no\n#MaxAuthTries 6\n#PasswordAuthentication no\n#PermitEmptyPasswords no\n#UsePAM yes\n#X11Forwarding no\n\n# override default of no subsystems\nSubsystem\tsftp\t/usr/libexec/sftp-server\n",
		"/etc/master.passwd":          "root:*:0:0::0:0:Charlie &:/root:/bin/sh\n",
		"/etc/passwd":                 "root:*:0:0:Charlie &:/root:/bin/sh\n",
		"/etc/group":                  "wheel:*:0:root\n",
		"/etc/login.conf":             "default:\\\n\t:passwd_format=sha512:\\\n\t:umask=022:\n",
		"/etc/defaults/rc.conf":       "# rc.conf defaults (excerpt)\nsshd_enable=\"NO\"\nsshd_flags=\"\"\npf_enable=\"NO\"\npf_rules=\"/etc/pf.conf\"\npflog_enable=\"NO\"\nsyslogd_enable=\"YES\"\nsyslogd_flags=\"-s\"\nsendmail_enable=\"NO\"\nsendmail_submit_enable=\"YES\"\ninetd_enable=\"NO\"\nclear_tmp_enable=\"NO\"\nicmp_drop_redirect=\"NO\"\nkld_list=\"\"\nmoused_enable=\"NO\"\nntpd_enable=\"NO\"\n",
		"/etc/rc.conf":                "hostname=\"bf-practice\"\nifconfig_vtnet0=\"DHCP\"\nsshd_enable=\"YES\"\nmoused_nondefault_enable=\"NO\"\ndumpdev=\"AUTO\"\npf_enable=\"YES\"\ndbus_enable=\"YES\"\nlightdm_enable=\"YES\"\n",
		"/etc/pf.conf":                "# pf.conf for a single-homed workstation\next_if = \"vtnet0\"\ntcp_services = \"{ ssh }\"\nset skip on lo0\nblock in all\npass out all keep state\npass in on $ext_if proto tcp to port $tcp_services keep state\n",
		"/etc/sysctl.conf":            "# $FreeBSD$\n#\n#  This file is read when going to multi-user and its contents piped thru\n#  ``sysctl'' to adjust kernel values.\n#security.bsd.see_other_uids=0\n",
		"/boot/defaults/loader.conf":  "# loader.conf defaults (excerpt)\nautoboot_delay=\"10\"\nbeastie_disable=\"NO\"\nkern.securelevel=\"-1\"\n",
		"/boot/loader.conf":           "autoboot_delay=\"3\"\nsecurity.bsd.allow_destructive_dtrace=\"0\"\n",
		"/etc/defaults/periodic.conf": "# periodic.conf defaults (excerpt)\ndaily_status_security_enable=\"YES\"\nsecurity_status_chksetuid_enable=\"YES\"\nsecurity_status_neggrpperm_enable=\"YES\"\nsecurity_status_loginfail_enable=\"YES\"\nsecurity_status_pfdenied_enable=\"YES\"\nsecurity_status_kernelmsg_enable=\"YES\"\n",
		"/etc/crontab":                "SHELL=/bin/sh\nPATH=/etc:/bin:/sbin:/usr/bin:/usr/sbin\n#minute\thour\tmday\tmonth\twday\twho\tcommand\n*/5\t*\t*\t*\t*\troot\t/usr/libexec/atrun\n1\t3\t*\t*\t*\troot\tperiodic daily\n",
		"/usr/local/etc/sudoers":      "Defaults env_reset\nDefaults!/usr/local/sbin/visudo env_keep += \"SUDO_EDITOR EDITOR VISUAL\"\nroot ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n@includedir /usr/local/etc/sudoers.d\n",
		"/usr/local/etc/doas.conf":    "permit persist :wheel\n",
		"/etc/profile":                "# System-wide .profile file for sh(1).\nBLOCKSIZE=K;\texport BLOCKSIZE\n",
		"/etc/hosts":                  "::1\t\tlocalhost localhost.my.domain\n127.0.0.1\tlocalhost localhost.my.domain\n",
		"/etc/motd.template":          "FreeBSD 15.0-RELEASE\n",
		"/usr/bin/true":               "\x7fELF-true",
		"/bin/sh":                     "\x7fELF-sh",
		"/usr/bin/find":               "\x7fELF-find",
		"/usr/local/bin/bash":         "\x7fELF-bash",
		"/usr/bin/sockstat":           "\x7fELF-sockstat",
		"/etc/pam.d/su":               "auth\t\tsufficient\tpam_rootok.so\t\tno_warn\nauth\t\tsufficient\tpam_self.so\t\tno_warn\nauth\t\trequisite\tpam_group.so\t\tno_warn group=wheel root_only fail_safe ruser\nauth\t\tinclude\t\tsystem\naccount\t\tinclude\t\tsystem\nsession\t\trequired\tpam_permit.so\n",
		"/etc/mail/aliases":           "# Basic system aliases\nMAILER-DAEMON: postmaster\npostmaster: root\n",
		"/etc/ttys":                   "console\tnone\t\t\t\tunknown\toff secure\nttyv0\t\"/usr/libexec/getty Pc\"\t\txterm\ton  secure\n",
		"/etc/devfs.conf":             "# Commonly used by many ports\n#link\tcd0\tcdrom\n# Allow a user in the wheel group to query the smb0 device\n#perm\tsmb0\t0660\n",
		"/etc/pam.d/passwd":           "#\n# passwd(1) does not use the auth, account or session services.\n\n# password\n#password\trequisite\tpam_passwdqc.so\t\tenforce=users\npassword\trequired\tpam_unix.so\t\tno_warn try_first_pass nullok\n",
		"/etc/inetd.conf":             "#ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -l\n#tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l -s /tftpboot\n",
	}
	for p, c := range files {
		f.WriteFile(p, []byte(c), 0o644)
	}
	f.Chmod("/etc/master.passwd", 0o600)
	f.Chmod("/usr/local/etc/sudoers", 0o440)
	f.Chmod("/usr/local/etc/doas.conf", 0o600)
	for _, p := range []string{"/usr/bin/true", "/bin/sh", "/usr/bin/find", "/usr/local/bin/bash", "/usr/bin/sockstat"} {
		f.Chmod(p, 0o755)
	}
	f.Chmod("/var/cron/tabs", 0o700)
	for _, p := range []string{"pkg", "sudo", "doas", "bash", "xfce", "lightdm", "firefox"} {
		f.pkgs[p] = "1.0"
	}
	for n, st := range map[string]string{"sshd": Auto, "cron": Auto, "syslogd": Auto, "pf": Auto, "lightdm": Auto, "dbus": Auto} {
		f.AddService(n, st, true)
	}
	f.AddService("inetd", Disabled, false)
	f.AddService("sendmail", Disabled, false)
	f.AddService("ntpd", Disabled, false)
	f.Catalog = map[string]FakePkg{
		"vsftpd":         {Services: []string{"vsftpd"}, Files: map[string]string{"/usr/local/etc/vsftpd.conf": "listen=YES\nanonymous_enable=NO\nlocal_enable=YES\n"}},
		"net-snmp":       {Services: []string{"snmpd"}},
		"apache24":       {Services: []string{"apache24"}, Files: map[string]string{"/usr/local/etc/apache24/httpd.conf": "ServerTokens Full\nServerSignature On\n"}},
		"nginx":          {Services: []string{"nginx"}},
		"samba419":       {Services: []string{"samba_server"}},
		"mysql80-server": {Services: []string{"mysql-server"}},
		"cups":           {Services: []string{"cupsd"}},
		"avahi-app":      {Services: []string{"avahi-daemon"}},
		"postfix":        {Services: []string{"postfix"}},
		"tightvnc":       {},
	}
	f.policy["sysctl\x00security.bsd.see_other_uids"] = "1"
	f.policy["sysctl\x00security.bsd.see_other_gids"] = "1"
	f.policy["sysctl\x00net.inet.tcp.blackhole"] = "0"
	f.policy["sysctl\x00net.inet.udp.blackhole"] = "0"
	f.policy["sysctl\x00net.inet.ip.forwarding"] = "0"
	f.policy["sysctl\x00kern.securelevel"] = "-1"
	f.policy["kld\x00pf"] = "1"
	ok := func(*Fake, []string) (string, int) { return "", 0 }
	for _, c := range []string{"logger", "cap_mkdb", "newaliases"} {
		f.Cmds[c] = ok
	}
	return f
}
