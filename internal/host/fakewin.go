package host

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"strings"
)

// NewFakeWindows returns a fake Windows 10/11 or Server machine.
func NewFakeWindows(server bool) *Fake {
	f := newFake("windows", Distro{ID: "windows", Version: "10.0.19045", Server: server})
	f.users = []User{
		{Name: "Administrator", UID: 500, Disabled: true, Home: `C:\Users\Administrator`},
		{Name: "Guest", UID: 501, Disabled: true},
		{Name: "DefaultAccount", UID: 503, Disabled: true},
	}
	f.groups = []Group{{Name: "Administrators", GID: 544, Members: []string{"Administrator"}}, {Name: "Users", GID: 545}, {Name: "Guests", GID: 546, Members: []string{"Guest"}}, {Name: "Remote Desktop Users", GID: 555}, {Name: "Backup Operators", GID: 551}}
	for _, d := range []string{`C:\Windows\System32`, `C:\Users\Public`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`, `C:\inetpub\wwwroot`, `C:\Program Files`, `C:\Windows\System32\Tasks`,
		`C:\Users\Default`, `C:\Program Files\Mozilla Firefox`, `C:\Program Files\Mozilla Thunderbird`} {
		f.MkdirAll(d, 0o755)
	}
	f.WriteFile(`C:\Users\Default\NTUSER.DAT`, []byte("regf"), 0o644)
	for _, u := range []string{"kestrel", "orla", "tobias", "mina"} {
		f.UserAdd(UserSpec{Name: u, UID: -1})
		f.SetPassword(u, "Start#"+u+"1", "")
		f.GroupAddMember("Users", u)
	}
	f.GroupAddMember("Administrators", "kestrel")
	f.GroupAddMember("Administrators", "orla")
	for n, st := range map[string]string{"TermService": Manual, "RemoteRegistry": Disabled, "LanmanServer": Auto, "Spooler": Auto, "WinDefend": Auto, "mpssvc": Auto, "wuauserv": Manual, "EventLog": Auto, "W3SVC": Auto, "FTPSVC": Auto, "SNMP": Auto, "TlntSvr": Disabled, "upnphost": Manual, "SSDPSRV": Manual, "WinRM": Manual} {
		f.AddService(n, st, st == Auto)
	}
	for k, v := range map[string]string{"MinimumPasswordAge": "0", "MaximumPasswordAge": "42", "MinimumPasswordLength": "0", "PasswordComplexity": "0",
		"PasswordHistorySize": "0", "LockoutBadCount": "0", "ResetLockoutCount": "30", "LockoutDuration": "30", "ClearTextPassword": "0"} {
		f.PolicySet("secpol", k, v)
	}
	for _, k := range []string{"Logon", "Logoff", "Account Lockout", "User Account Management", "Security Group Management", "Audit Policy Change", "Process Creation", "Credential Validation", "Sensitive Privilege Use"} {
		f.PolicySet("auditpol", k, "No Auditing")
	}
	f.PolicySet("defender", "pref:DisableRealtimeMonitoring", "False")
	f.PolicySet("defender", "pref:MAPSReporting", "2")
	f.PolicySet("defender", "status:IsTamperProtected", "False")
	f.PolicySet("iis", "directoryBrowse", "false")
	f.PolicySet("iis", "ftpAnonymous", "false")
	f.pkgs["mozilla firefox"] = "1.0"
	ok := func(*Fake, []string) (string, int) { return "", 0 }
	for _, c := range []string{"msg.exe", "wevtutil.exe", "eventcreate.exe"} {
		f.Cmds[c] = ok
	}
	f.Cmds["sc.exe"] = fakeSC
	f.Cmds["reg.exe"] = fakeReg
	f.Cmds["certutil.exe"] = fakeCertutil
	return f
}

// fakeSC understands `sc.exe create <name> binPath= .. start= .. [DisplayName= ..]`, `sc.exe delete <name>` and sdset/sdshow.
func fakeSC(f *Fake, a []string) (string, int) {
	if len(a) < 2 {
		return "", 0
	}
	k := f.skey(a[1])
	switch strings.ToLower(a[0]) {
	case "create":
		if _, ok := f.svcs[k]; ok {
			return "[SC] CreateService FAILED 1073: The specified service already exists.", 1073
		}
		st := Manual
		for i := 2; i+1 < len(a); i++ {
			if strings.EqualFold(a[i], "start=") {
				switch a[i+1] {
				case "auto":
					st = Auto
				case "disabled":
					st = Disabled
				}
			}
		}
		f.svcs[k] = &Service{Exists: true, Startup: st}
	case "delete":
		if _, ok := f.svcs[k]; !ok {
			return "[SC] OpenService FAILED 1060", 1060
		}
		delete(f.svcs, k)
		f.RegDel(`HKLM\SYSTEM\CurrentControlSet\Services\`+a[1]+`\Security`, "")
	case "sdset": // the DACL is kept where a real service keeps its descriptor
		if _, ok := f.svcs[k]; !ok || len(a) < 3 {
			return "[SC] OpenService FAILED 1060", 1060
		}
		f.RegSet(`HKLM\SYSTEM\CurrentControlSet\Services\`+a[1]+`\Security`, "Security", "REG_SZ", a[2])
	case "sdshow":
		if _, ok := f.svcs[k]; !ok {
			return "[SC] OpenService FAILED 1060", 1060
		}
		if v, ok, _ := f.RegGet(`HKLM\SYSTEM\CurrentControlSet\Services\`+a[1]+`\Security`, "Security"); ok {
			return "\r\n" + v + "\r\n", 0
		}
		return "\r\nD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)\r\n", 0
	}
	return "", 0
}

// fakeReg answers `reg.exe query <key>`: success if the key holds any value.
func fakeReg(f *Fake, a []string) (string, int) {
	if len(a) >= 2 && strings.EqualFold(a[0], "query") {
		p := strings.ToLower(a[1])
		for k := range f.reg {
			if kk := k[:strings.Index(k, "\x00")]; kk == p || strings.HasPrefix(kk, p+`\`) {
				return "", 0
			}
		}
		return "", 1
	}
	return "", 0
}

const fakeRootStore = `HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\`

// fakeCertutil understands `certutil [-f] -addstore Root <file.cer>` and
// `certutil -delstore Root <thumbprint or common name>`, keeping the store
// where Windows does: one registry key per thumbprint.
func fakeCertutil(f *Fake, a []string) (string, int) {
	if len(a) > 0 && a[0] == "-f" {
		a = a[1:]
	}
	if len(a) < 3 || !strings.EqualFold(a[1], "Root") {
		return "usage", 1
	}
	switch strings.ToLower(a[0]) {
	case "-addstore":
		b, err := f.ReadFile(a[2])
		if err != nil {
			return "file not found", 2
		}
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return "bad certificate", 1
		}
		sum := sha1.Sum(b)
		t := strings.ToUpper(hex.EncodeToString(sum[:]))
		f.RegSet(fakeRootStore+t, "Blob", "REG_BINARY", hex.EncodeToString(b))
		f.RegSet(fakeRootStore+t, "CN", "REG_SZ", c.Subject.CommonName)
		return "", 0
	case "-delstore":
		for k, v := range f.reg {
			key, name, _ := strings.Cut(k, "\x00")
			if !strings.HasPrefix(key, strings.ToLower(fakeRootStore)) {
				continue
			}
			t := key[len(fakeRootStore):]
			if strings.EqualFold(t, a[2]) || (name == "cn" && strings.EqualFold(v, a[2])) {
				f.RegDel(fakeRootStore+t, "")
				return "", 0
			}
		}
		return "not found", 1
	}
	return "usage", 1
}
