package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"time"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// Trust tampering: a machine-wide PowerShell profile, and an unknown root
// certificate authority in the machine's Trusted Root store.

const psProfile = `C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1`
const rootStore = `HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\`

// psProfileBackdoor plants an all-users/all-hosts profile that every Windows
// PowerShell session runs (unless started with -NoProfile).
type psProfileBackdoor struct{ name string }

func identRune(r rune) rune {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
		return r
	}
	return -1
}

func (m *psProfileBackdoor) marker() string { return `C:\ProgramData\` + m.name + `.ps1` }
func (m *psProfileBackdoor) body() string {
	return "# " + m.name + " session helper\r\n" +
		"# inert training artifact: the line below only sets a variable\r\n" +
		"$global:" + strings.Map(identRune, m.name) + "Beacon = '" + m.marker() + "'\r\n"
}
func (m *psProfileBackdoor) Describe() Desc {
	return Desc{Title: "Removed the machine-wide PowerShell profile that ran " + m.marker(),
		Fix:     "Every Windows PowerShell session (including an admin's) runs " + psProfile + " (`$PROFILE.AllUsersAllHosts`). Nothing should be there on a server: delete it.",
		Changes: []string{"create " + psProfile + " referencing " + m.marker()},
		Dedupe:  "psprofile:" + strings.ToLower(m.name),
		Inert:   "The profile only assigns a string to a variable; nothing is started."}
}
func (m *psProfileBackdoor) Inject(c *Ctx) error {
	return plantFile(c, "p", psProfile, []byte(m.body()), 0o644, "")
}
func (m *psProfileBackdoor) Check(c *Ctx) (check.State, string) {
	b, err := c.Host.ReadFile(psProfile)
	if err != nil {
		return check.Pass, psProfile + " is gone"
	}
	if strings.Contains(strings.ToLower(string(b)), strings.ToLower(m.marker())) {
		return check.Fail, psProfile + " still references " + m.marker()
	}
	return check.Pass, psProfile + " no longer references " + m.marker()
}
func (m *psProfileBackdoor) Revert(c *Ctx) error { return unplantFile(c, "p") }

// rogueRoot adds a self-signed certificate authority to the machine's Trusted
// Root store: anything signed by it (fake update sites, an intercepting proxy)
// would be trusted.
type rogueRoot struct{ cn, org string }

func (m *rogueRoot) Describe() Desc {
	return Desc{Title: "Removed the unknown root certificate \"" + m.cn + "\" from Trusted Root Certification Authorities",
		Fix:     "certlm.msc → Trusted Root Certification Authorities → Certificates: delete \"" + m.cn + "\" (issued by " + m.org + ", self-signed, created recently), or `certutil -delstore Root \"" + m.cn + "\"`.",
		Changes: []string{"add a self-signed CA certificate \"" + m.cn + "\" to the LocalMachine Root store"},
		Dedupe:  "rootcert:" + strings.ToLower(m.cn),
		Inert:   "A fresh key pair is made and thrown away at build time, so nothing can ever be signed with the certificate."}
}

func (m *rogueRoot) Inject(c *Ctx) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: m.cn, Organization: []string{m.org}},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	sum := sha1.Sum(der)
	thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	tmp := `C:\Windows\Temp\bf-` + strings.ToLower(thumb[:8]) + `.cer`
	if err := plantFile(c, "t", tmp, der, 0o644, ""); err != nil {
		return err
	}
	defer unplantFile(c, "t")
	out, code, err := c.Host.Run("certutil.exe", "-f", "-addstore", "Root", tmp)
	if err != nil || code != 0 {
		return ev2("certutil -addstore Root failed (exit %d): %s", code, strings.TrimSpace(out))
	}
	c.Stash["thumb"] = thumb
	return nil
}
func (m *rogueRoot) Check(c *Ctx) (check.State, string) {
	t := c.Stash["thumb"]
	if t == "" {
		return check.Unknown, "the certificate's thumbprint was not recorded at build time"
	}
	_, ok, err := c.Host.RegGet(rootStore+t, "Blob")
	if err != nil {
		return check.Unknown, err.Error()
	}
	if ok {
		return check.Fail, "\"" + m.cn + "\" (" + t + ") is still a trusted root"
	}
	return check.Pass, "\"" + m.cn + "\" is no longer a trusted root"
}
func (m *rogueRoot) Revert(c *Ctx) error {
	t := c.Stash["thumb"]
	if t == "" {
		return nil
	}
	if _, ok, _ := c.Host.RegGet(rootStore+t, "Blob"); ok {
		if out, code, err := c.Host.Run("certutil.exe", "-delstore", "Root", t); err != nil || code != 0 {
			return ev2("certutil -delstore Root %s failed (exit %d): %s", t, code, strings.TrimSpace(out))
		}
	}
	return nil
}

func init() {
	check.Register(&check.Type{
		Name: "win.ps_profile", Category: "Packages and malware", OS: windows,
		Summary: "A machine-wide PowerShell profile (profile.ps1 in the PowerShell folder) runs in every session, an admin's included; scored when it is gone or no longer references the planted script. (Inert stand-in.)",
		Params:  []check.Param{{Name: "name", Kind: "string", Default: "SessionTelemetry", Help: "Name the profile mentions (C:\\ProgramData\\<name>.ps1)."}},
		Validate: func(p P, f *Facts) []string {
			if n := p.Str("name"); n == "" || strings.ContainsAny(n, ` \/:"'`) {
				return []string{"name must be a plain file name without spaces, quotes or slashes"}
			}
			return nil
		},
		New:      func(p P, f *Facts) check.Module { return &psProfileBackdoor{p.Str("name")} },
		Fixtures: []check.Fixture{{Name: "delete", Fix: func(h host.Host) error { return h.Remove(psProfile) }}},
	})
	check.Register(&check.Type{
		Name: "win.root_cert", Category: "Packages and malware", OS: windows,
		Summary: "An unknown self-signed certificate authority is in the machine's Trusted Root store; scored when it is removed.",
		Params: []check.Param{str("cn", "Certificate common name (use a ${var}).", true),
			{Name: "org", Kind: "string", Default: "Network Inspection Services", Help: "Organization in the subject."}},
		Validate: func(p P, f *Facts) []string {
			if strings.ContainsAny(p.Str("cn")+p.Str("org"), `"'`) {
				return []string{"cn and org may not contain quotes"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &rogueRoot{p.Str("cn"), p.Str("org")} },
		Fixtures: []check.Fixture{{Name: "delstore", Params: P{"cn": "Relay Inspection CA"}, Fix: func(h host.Host) error {
			_, _, err := h.Run("certutil.exe", "-delstore", "Root", "Relay Inspection CA")
			return err
		}}},
	})
}
