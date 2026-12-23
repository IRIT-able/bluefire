package checks

import (
	"strings"

	"bluefire/internal/host"
)

// svcDef maps a friendly service name from a scenario to units and a package.
type svcDef struct {
	units []string // candidates; the first that exists is used
	pkg   string   // one or more packages, space separated; the first is the one that defines "installed"
}

var linuxServices = map[string]svcDef{
	"ssh":        {[]string{"ssh", "sshd"}, "openssh-server"},
	"apache2":    {[]string{"apache2"}, "apache2"},
	"nginx":      {[]string{"nginx"}, "nginx"},
	"vsftpd":     {[]string{"vsftpd"}, "vsftpd"},
	"proftpd":    {[]string{"proftpd"}, "proftpd-basic"},
	"pure-ftpd":  {[]string{"pure-ftpd"}, "pure-ftpd"},
	"samba":      {[]string{"smbd"}, "samba"},
	"mysql":      {[]string{"mysql", "mariadb"}, "default-mysql-server"},
	"mariadb":    {[]string{"mariadb"}, "mariadb-server"},
	"postgresql": {[]string{"postgresql"}, "postgresql"},
	"x2goserver": {[]string{"x2goserver"}, "x2goserver"},
	"telnet":     {[]string{"inetd", "openbsd-inetd", "inetutils-inetd"}, "telnetd openbsd-inetd"},
	"rsh":        {[]string{"inetd", "openbsd-inetd", "inetutils-inetd"}, "rsh-server openbsd-inetd"},
	"nfs":        {[]string{"nfs-server", "nfs-kernel-server"}, "nfs-kernel-server"},
	"snmp":       {[]string{"snmpd"}, "snmpd"},
	"cups":       {[]string{"cups"}, "cups"},
	"avahi":      {[]string{"avahi-daemon"}, "avahi-daemon"},
	"bind9":      {[]string{"named", "bind9"}, "bind9"},
	"postfix":    {[]string{"postfix"}, "postfix"},
	"dovecot":    {[]string{"dovecot"}, "dovecot-core"},
	"rpcbind":    {[]string{"rpcbind"}, "rpcbind"},
	"squid":      {[]string{"squid"}, "squid"},
	"tftp":       {[]string{"tftpd-hpa"}, "tftpd-hpa"},
	"cron":       {[]string{"cron"}, "cron"},
}

// freebsdServices: rc.d script names; base-system daemons have no package.
var freebsdServices = map[string]svcDef{
	"ssh":        {[]string{"sshd"}, ""},
	"apache2":    {[]string{"apache24"}, "apache24"},
	"nginx":      {[]string{"nginx"}, "nginx"},
	"vsftpd":     {[]string{"vsftpd"}, "vsftpd"},
	"proftpd":    {[]string{"proftpd"}, "proftpd"},
	"pure-ftpd":  {[]string{"pure-ftpd"}, "pure-ftpd"},
	"samba":      {[]string{"samba_server"}, "samba419"},
	"mysql":      {[]string{"mysql-server"}, "mysql80-server"},
	"mariadb":    {[]string{"mysql-server"}, "mariadb106-server"},
	"postgresql": {[]string{"postgresql"}, "postgresql16-server"},
	"inetd":      {[]string{"inetd"}, ""},
	"nfs":        {[]string{"nfsd"}, ""},
	"snmp":       {[]string{"snmpd", "bsnmpd"}, "net-snmp"},
	"cups":       {[]string{"cupsd"}, "cups"},
	"avahi":      {[]string{"avahi-daemon"}, "avahi-app"},
	"bind9":      {[]string{"named"}, "bind918"},
	"postfix":    {[]string{"postfix"}, "postfix"},
	"sendmail":   {[]string{"sendmail"}, ""},
	"dovecot":    {[]string{"dovecot"}, "dovecot"},
	"rpcbind":    {[]string{"rpcbind"}, ""},
	"squid":      {[]string{"squid"}, "squid"},
	"cron":       {[]string{"cron"}, ""},
	"ntpd":       {[]string{"ntpd"}, ""},
	"pf":         {[]string{"pf"}, ""},
	"syslogd":    {[]string{"syslogd"}, ""},
	"lightdm":    {[]string{"lightdm"}, "lightdm"},
	"vnc":        {[]string{"vncserver"}, "tightvnc"},
}

var windowsServices = map[string]svcDef{
	"rdp":             {[]string{"TermService"}, ""},
	"iis":             {[]string{"W3SVC"}, ""},
	"ftp":             {[]string{"FTPSVC"}, ""},
	"smb":             {[]string{"LanmanServer"}, ""},
	"telnet":          {[]string{"TlntSvr"}, ""},
	"remote-registry": {[]string{"RemoteRegistry"}, ""},
	"snmp":            {[]string{"SNMP"}, ""},
	"spooler":         {[]string{"Spooler"}, ""},
	"winrm":           {[]string{"WinRM"}, ""},
	"dns":             {[]string{"DNS"}, ""},
	"ad":              {[]string{"NTDS"}, ""},
	"kerberos":        {[]string{"Kdc"}, ""},
	"netlogon":        {[]string{"Netlogon"}, ""},
	"ssh":             {[]string{"sshd"}, ""},
	"upnp":            {[]string{"upnphost"}, ""},
	"ssdp":            {[]string{"SSDPSRV"}, ""},
	"windows-update":  {[]string{"wuauserv"}, ""},
	"event-log":       {[]string{"EventLog"}, ""},
	"defender":        {[]string{"WinDefend"}, ""},
	"firewall":        {[]string{"mpssvc"}, ""},
}

var svcAliases = map[string]string{
	"sshd": "ssh", "openssh": "ssh", "apache": "apache2", "httpd": "apache2", "ftp-linux": "vsftpd",
	"smbd": "samba", "smb-linux": "samba", "x2go": "x2goserver", "telnetd": "telnet", "snmpd": "snmp",
	"avahi-daemon": "avahi", "named": "bind9", "dns-linux": "bind9", "nfs-server": "nfs", "w3svc": "iis",
	"termservice": "rdp", "remoteregistry": "remote-registry", "print-spooler": "spooler",
}

// canonSvc normalizes a friendly service name ("sshd" → "ssh").
func canonSvc(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if a, ok := svcAliases[n]; ok {
		return a
	}
	return n
}

// lookupSvc resolves a friendly or literal service name for an OS.
func lookupSvc(os, name, pkgOverride string) svcDef {
	n := canonSvc(name)
	table := linuxServices
	if os == "freebsd" {
		table = freebsdServices
	}
	if os == "windows" {
		table = windowsServices
		if n == "ftp" || n == "smb" || n == "dns" {
			// keep
		}
	} else if n == "ftp" {
		n = "vsftpd"
	}
	d, ok := table[n]
	if !ok {
		d = svcDef{units: []string{strings.TrimSpace(name)}}
		if os != "windows" {
			d.pkg = strings.TrimSpace(name)
		}
	}
	if pkgOverride != "" {
		d.pkg = pkgOverride
	}
	return d
}

// findSvc returns the first candidate unit that exists on the host.
func findSvc(h host.Host, d svcDef) (string, host.Service) {
	u, s, _ := readSvc(h, d)
	return u, s
}

// readSvc is findSvc for a check: err is set when no unit was found but one could not be read, so the service
// may well exist.
func readSvc(h host.Host, d svcDef) (string, host.Service, error) {
	var failed error
	for _, u := range d.units {
		s, err := h.Service(u)
		if err == nil && s.Exists {
			return u, s, nil
		}
		if err != nil {
			failed = err
		}
	}
	return d.units[0], host.Service{}, failed
}

// pkgName maps a friendly package name to the distro's package.
func pkgName(distro, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if distro == "freebsd" { // ports keep upstream names
		if n == "john the ripper" {
			return "john"
		}
		return n
	}
	switch n {
	case "firefox":
		if distro == "debian" {
			return "firefox-esr"
		}
	case "chromium":
		if distro == "ubuntu" {
			return "chromium-browser"
		}
	case "netcat":
		return "netcat-traditional"
	case "john the ripper":
		return "john"
	}
	return n
}
