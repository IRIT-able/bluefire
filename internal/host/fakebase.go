package host

import (
	"fmt"
	"strings"
)

// NewFakeLinux returns a fake Debian-family machine that matches the accounts
// the check fixtures assume (kestrel is "you", orla is an admin).
func NewFakeLinux(distro, version string) *Fake {
	f := newFake("linux", Distro{ID: distro, Version: version})
	f.users = []User{
		{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash", Hash: "!"},
		{Name: "daemon", UID: 1, GID: 1, Home: "/usr/sbin", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "www-data", UID: 33, GID: 33, Home: "/var/www", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
		{Name: "games", UID: 5, GID: 60, Home: "/usr/games", Shell: "/usr/sbin/nologin", Hash: "*", Disabled: true},
	}
	f.groups = []Group{{Name: "root", GID: 0}, {Name: "sudo", GID: 27}, {Name: "adm", GID: 4}, {Name: "www-data", GID: 33}}
	for _, d := range []string{"/root", "/etc", "/home", "/tmp", "/srv", "/var/www/html", "/usr/bin", "/etc/sysctl.d", "/etc/ssh/sshd_config.d", "/etc/cron.d", "/etc/sudoers.d", "/var/spool/cron/crontabs", "/etc/systemd/system", "/etc/apt/apt.conf.d", "/etc/apt/sources.list.d", "/etc/pam.d", "/etc/security", "/etc/lightdm", "/usr/lib/x86_64-linux-gnu/security", "/usr/lib/sysctl.d", "/etc/udev/rules.d", "/etc/ld.so.conf.d", "/etc/profile.d", "/usr/local/sbin", "/usr/local/bin",
		"/usr/lib/firefox", "/usr/lib/firefox-esr", "/usr/lib/thunderbird", "/etc/polkit-1/localauthority/50-local.d", "/etc/xdg/autostart", "/etc/update-motd.d", "/usr/local/share/ca-certificates"} {
		f.MkdirAll(d, 0o755)
	}
	for _, u := range []string{"kestrel", "orla", "tobias", "mina"} {
		f.UserAdd(UserSpec{Name: u, UID: -1})
		f.SetPassword(u, "Start#"+u+"1", "fakesalt")
	}
	f.GroupAddMember("sudo", "kestrel")
	f.GroupAddMember("sudo", "orla")
	files := map[string]string{
		"/etc/ssh/sshd_config":                "Include /etc/ssh/sshd_config.d/*.conf\n#PermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
		"/etc/login.defs":                     "MAIL_DIR\t/var/mail\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUMASK\t022\nENCRYPT_METHOD SHA512\n",
		"/etc/sysctl.conf":                    "# /etc/sysctl.conf - Configuration file for setting system variables\n#net.ipv4.ip_forward=1\n",
		"/etc/ufw/ufw.conf":                   "# Set to yes to start on boot.\nENABLED=yes\nLOGLEVEL=low\n",
		"/etc/default/ufw":                    "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"DROP\"\n",
		"/etc/ufw/user.rules":                 "*filter\n### RULES ###\n\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n\n### END RULES ###\nCOMMIT\n",
		"/etc/pam.d/common-password":          "password\trequisite\t\t\tpam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so\n",
		"/etc/pam.d/common-auth":              "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n",
		"/etc/security/pwquality.conf":        "# minlen = 8\n# dcredit = 0\n",
		"/etc/security/faillock.conf":         "# deny = 3\n# unlock_time = 600\n",
		"/etc/sudoers":                        "Defaults\tenv_reset\nDefaults\tmail_badpass\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
		"/etc/passwd":                         "root:x:0:0:root:/root:/bin/bash\n",
		"/etc/shadow":                         "root:!:19000:0:99999:7:::\n",
		"/etc/group":                          "root:x:0:\n",
		"/etc/crontab":                        "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n",
		"/etc/timezone":                       "America/Chicago\n",
		"/etc/apt/sources.list":               "deb http://archive.ubuntu.com/ubuntu jammy main restricted universe\ndeb http://security.ubuntu.com/ubuntu jammy-security main restricted universe\n",
		"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
		"/etc/lightdm/lightdm.conf":           "[Seat:*]\nautologin-user=kestrel\nallow-guest=false\n",
		"/etc/X11/default-display-manager":    "/usr/sbin/lightdm\n",
		"/etc/bash.bashrc":                    "# System-wide .bashrc\n[ -z \"$PS1\" ] && return\n",
		"/etc/profile":                        "# /etc/profile\n",
		"/etc/rc.local":                       "#!/bin/sh -e\nexit 0\n",
		"/etc/ld.so.preload":                  "",
		"/etc/hosts":                          "127.0.0.1 localhost\n",
		"/boot/grub/grub.cfg":                 "set timeout=5\n",
		"/usr/bin/true":                       "\x7fELF-true",
		"/bin/sh":                             "\x7fELF-sh",
		"/usr/bin/find":                       "\x7fELF-find",
		"/etc/pam.d/common-session":           "session\t[default=1]\t\t\tpam_permit.so\nsession\trequired\tpam_unix.so\n",
		"/etc/pam.d/su":                       "auth       sufficient pam_rootok.so\n@include common-auth\n@include common-account\n@include common-session\n",
		"/etc/pam.d/sshd":                     "@include common-auth\naccount    required     pam_nologin.so\n@include common-account\n@include common-session\n",
		"/etc/anacrontab":                     "SHELL=/bin/sh\n1\t5\tcron.daily\trun-parts --report /etc/cron.daily\n",
		"/usr/bin/ss":                         "\x7fELF-ss",
		"/usr/bin/last":                       "\x7fELF-last",
		"/usr/bin/perl":                       "\x7fELF-perl",
		"/usr/bin/flock":                      "\x7fELF-flock",
		"/usr/bin/python3.10":                 "\x7fELF-python3.10",
		"/usr/bin/taskset":                    "\x7fELF-taskset",
		"/etc/pam.d/sudo":                     "#%PAM-1.0\nsession    required   pam_limits.so\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n",
		"/etc/nsswitch.conf":                  "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts:          files dns\n",
		"/usr/bin/tar":                        "\x7fELF-tar",
	}
	for p, c := range files {
		f.WriteFile(p, []byte(c), 0o644)
	}
	f.Chmod("/etc/shadow", 0o640)
	f.Chown("/etc/shadow", "root", "shadow")
	f.Chmod("/etc/sudoers", 0o440)
	f.Chmod("/etc/ufw/user.rules", 0o640)
	f.Chmod("/boot/grub/grub.cfg", 0o600)
	f.Chmod("/usr/bin/true", 0o755)
	f.Chmod("/bin/sh", 0o755)
	f.Chmod("/usr/bin/find", 0o755)
	f.Chmod("/etc/rc.local", 0o755)
	f.Chmod("/usr/bin/ss", 0o755)
	f.Chmod("/usr/bin/last", 0o755)
	for _, d := range []string{"/etc/cron.d", "/var/spool/cron/crontabs"} {
		f.Chmod(d, 0o755)
	}
	for _, p := range []string{"openssh-server", "ufw", "sudo", "cron", "apt", "libpam-pwquality"} {
		f.pkgs[p] = "1.0"
	}
	f.AddService("ssh", Auto, true)
	f.AddService("cron", Auto, true)
	f.Catalog = map[string]FakePkg{
		"openssh-server":       {Services: []string{"ssh"}},
		"vsftpd":               {Services: []string{"vsftpd"}, Files: map[string]string{"/etc/vsftpd.conf": "listen=NO\nlisten_ipv6=YES\nanonymous_enable=NO\nlocal_enable=YES\n#write_enable=YES\nssl_enable=NO\n"}},
		"apache2":              {Services: []string{"apache2"}, Files: map[string]string{"/etc/apache2/conf-enabled/security.conf": "ServerTokens OS\nServerSignature On\nTraceEnable Off\n", "/etc/apache2/apache2.conf": "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None\n\tRequire all granted\n</Directory>\n"}},
		"nginx":                {Services: []string{"nginx"}, Files: map[string]string{"/etc/nginx/nginx.conf": "http {\n\tsendfile on;\n\t# server_tokens off;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n"}},
		"samba":                {Services: []string{"smbd"}, Files: map[string]string{"/etc/samba/smb.conf": "[global]\n   workgroup = WORKGROUP\n   map to guest = bad user\n\n[printers]\n   path = /var/tmp\n   guest ok = no\n"}},
		"default-mysql-server": {Services: []string{"mysql"}, Files: map[string]string{"/etc/mysql/mysql.conf.d/mysqld.cnf": "[mysqld]\nuser = mysql\nbind-address = 127.0.0.1\n"}},
		"mariadb-server":       {Services: []string{"mariadb"}, Files: map[string]string{"/etc/mysql/mariadb.conf.d/50-server.cnf": "[mysqld]\nbind-address = 127.0.0.1\n"}},
		"snmpd":                {Services: []string{"snmpd"}},
		"openbsd-inetd":        {Services: []string{"inetd"}},
		"nfs-kernel-server":    {Services: []string{"nfs-server"}},
		"cups":                 {Services: []string{"cups"}},
		"avahi-daemon":         {Services: []string{"avahi-daemon"}},
		"x2goserver":           {Services: []string{"x2goserver"}},
		"bind9":                {Services: []string{"named"}},
		"ufw":                  {Files: map[string]string{"/etc/ufw/ufw.conf": "ENABLED=no\n"}},
	}
	f.Cmds["ufw"] = fakeUFW
	f.Cmds["mysql"] = fakeMySQL
	f.Cmds["apt-get"] = func(f *Fake, a []string) (string, int) {
		// only "install [-y …] pkg=version" is understood
		for _, x := range a {
			if n, v, ok := strings.Cut(x, "="); ok && len(a) > 0 && a[0] == "install" {
				f.pkgs[n] = v
				return "", 0
			}
		}
		return "", 1
	}
	f.Cmds["apt-mark"] = func(*Fake, []string) (string, int) { return "", 0 }
	f.Cmds["logger"] = func(*Fake, []string) (string, int) { return "", 0 }
	f.Cmds["setcap"] = func(f *Fake, a []string) (string, int) {
		if len(a) != 2 || !Exists(f, a[1]) {
			return "usage or missing file", 1
		}
		if a[0] == "-r" {
			a[0] = ""
		}
		f.PolicySet("fcap", a[1], a[0])
		return "", 0
	}
	f.Cmds["getcap"] = func(f *Fake, a []string) (string, int) {
		if len(a) != 1 || !Exists(f, a[0]) {
			return "", 1
		}
		if v, err := f.PolicyGet("fcap", a[0]); err == nil {
			return a[0] + " " + strings.Replace(v, "+", "=", 1) + "\n", 0
		}
		return "", 0
	}
	f.pkgs["lightdm"] = "1.0"
	f.policy["sysctl\x00net.ipv4.tcp_syncookies"] = "1"
	f.policy["sysctl\x00net.ipv4.ip_forward"] = "0"
	f.policy["sysctl\x00kernel.randomize_va_space"] = "2"
	return f
}

func fakeUFW(f *Fake, args []string) (string, int) {
	set := func(path, key, val string) {
		var out []string
		done := false
		for _, l := range strings.Split(ReadString(f, path), "\n") {
			if strings.HasPrefix(l, key+"=") {
				l, done = key+"="+val, true
			}
			out = append(out, l)
		}
		if !done {
			out = append(out, key+"="+val)
		}
		fi, _ := f.Stat(path)
		f.WriteFile(path, []byte(strings.Join(out, "\n")), fi.Mode)
	}
	a := strings.Join(args, " ")
	switch {
	case a == "enable" || a == "--force enable":
		set("/etc/ufw/ufw.conf", "ENABLED", "yes")
	case a == "disable":
		set("/etc/ufw/ufw.conf", "ENABLED", "no")
	case strings.HasPrefix(a, "default "):
		pol := map[string]string{"deny": "DROP", "reject": "REJECT", "allow": "ACCEPT"}[args[1]]
		dir := "INPUT"
		if len(args) > 2 && args[2] == "outgoing" {
			dir = "OUTPUT"
		}
		set("/etc/default/ufw", "DEFAULT_"+dir+"_POLICY", `"`+pol+`"`)
	case len(args) >= 2 && (args[0] == "allow" || (args[0] == "delete" && args[1] == "allow")):
		spec := args[len(args)-1]
		port, proto, _ := strings.Cut(spec, "/")
		cur := ReadString(f, "/etc/ufw/user.rules")
		rule := "### tuple ### allow " + proto + " " + port + " 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p " + proto + " --dport " + port + " -j ACCEPT\n\n"
		if args[0] == "allow" {
			if !strings.Contains(cur, rule) {
				cur = strings.Replace(cur, "### END RULES ###", rule+"### END RULES ###", 1)
			}
		} else {
			cur = strings.Replace(cur, rule, "", 1)
		}
		f.WriteFile("/etc/ufw/user.rules", []byte(cur), 0o640)
	case a == "reload":
	default:
		return "fake ufw: unsupported: " + a, 1
	}
	return "ok", 0
}

// fakeMySQL understands just the statements the mysql.account check issues.
func fakeMySQL(f *Fake, args []string) (string, int) {
	if _, ok := f.svcs["mysql"]; !ok {
		if _, ok := f.svcs["mariadb"]; !ok {
			return "ERROR 2002: Can't connect to local server", 1
		}
	}
	q := args[len(args)-1]
	acct := func() string {
		a := strings.Index(q, "'")
		b := strings.Index(q[a:], " ")
		if b < 0 {
			return q[a:]
		}
		return q[a : a+b]
	}
	switch {
	case strings.HasPrefix(q, "CREATE USER"):
		pw := "x"
		if strings.HasSuffix(q, "IDENTIFIED BY ''") {
			pw = ""
		}
		f.policy["mysql\x00"+acct()] = pw
	case strings.HasPrefix(q, "DROP USER"):
		delete(f.policy, "mysql\x00"+strings.TrimPrefix(acct(), "IF EXISTS "))
		if i := strings.LastIndex(q, " "); i > 0 {
			delete(f.policy, "mysql\x00"+q[i+1:])
		}
	case strings.HasPrefix(q, "SELECT COUNT"):
		n := 0
		for k, pw := range f.policy {
			if !strings.HasPrefix(k, "mysql\x00") {
				continue
			}
			a := strings.TrimPrefix(k, "mysql\x00")
			switch {
			case strings.Contains(q, "Host NOT IN"):
				if strings.HasPrefix(a, "'root'@") && a != "'root'@'localhost'" && a != "'root'@'127.0.0.1'" {
					n++
				}
			case strings.Contains(q, "authentication_string=''"):
				if a == "'root'@'127.0.0.1'" && pw == "" {
					n++
				}
			case strings.Contains(q, "User=''"):
				if strings.HasPrefix(a, "''@") {
					n++
				}
			}
		}
		return fmt.Sprint(n), 0
	}
	return "", 0
}
