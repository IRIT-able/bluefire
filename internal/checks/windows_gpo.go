package checks

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// Windows settings kept where the usual tools do not look: Group Policy
// Registry.pol files (local and domain), the Default user profile's hive, and
// scheduled tasks whose action is a COM class instead of a program.

// ---- Registry.pol (PReg) ----

type polRec struct {
	key, name string
	typ       uint32
	data      []byte
}

var pregHeader = []byte{'P', 'R', 'e', 'g', 1, 0, 0, 0}

func polParse(b []byte) []polRec {
	if len(b) < 8 || !bytes.Equal(b[:4], pregHeader[:4]) {
		return nil
	}
	u16 := func(i int) uint16 {
		if i+2 > len(b) {
			return 0
		}
		return binary.LittleEndian.Uint16(b[i:])
	}
	str := func(i int) (string, int) {
		var r []uint16
		for i+2 <= len(b) && u16(i) != 0 {
			r = append(r, u16(i))
			i += 2
		}
		return string(utf16.Decode(r)), i + 2 // past the NUL
	}
	var out []polRec
	for i := 8; i+2 <= len(b); {
		if u16(i) != '[' {
			break
		}
		var r polRec
		r.key, i = str(i + 2)
		i += 2 // ';'
		r.name, i = str(i)
		i += 2
		if i+14 > len(b) {
			break
		}
		r.typ = binary.LittleEndian.Uint32(b[i:])
		size := int(binary.LittleEndian.Uint32(b[i+6:]))
		i += 12
		if i+size+2 > len(b) {
			break
		}
		r.data = append([]byte(nil), b[i:i+size]...)
		i += size + 2 // ']'
		out = append(out, r)
	}
	return out
}

func polBuild(recs []polRec) []byte {
	b := bytes.NewBuffer(append([]byte(nil), pregHeader...))
	for _, r := range recs {
		b.Write(utf16le("[" + r.key + "\x00;" + r.name + "\x00;"))
		binary.Write(b, binary.LittleEndian, r.typ)
		b.Write(utf16le(";"))
		binary.Write(b, binary.LittleEndian, uint32(len(r.data)))
		b.Write(utf16le(";"))
		b.Write(r.data)
		b.Write(utf16le("]"))
	}
	return b.Bytes()
}

func (r polRec) value() string {
	switch r.typ {
	case 4:
		if len(r.data) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(r.data)), 10)
		}
	case 1, 2:
		var u []uint16
		for i := 0; i+1 < len(r.data); i += 2 {
			if c := binary.LittleEndian.Uint16(r.data[i:]); c != 0 {
				u = append(u, c)
			} else {
				break
			}
		}
		return string(utf16.Decode(u))
	}
	return hex.EncodeToString(r.data)
}

func (r polRec) same(key, name string) bool {
	return strings.EqualFold(r.key, key) && strings.EqualFold(r.name, name)
}

func (r polRec) encode() string {
	return r.key + "\x00" + r.name + "\x00" + strconv.Itoa(int(r.typ)) + "\x00" + hex.EncodeToString(r.data)
}

func polDecode(s string) (polRec, bool) {
	p := strings.SplitN(s, "\x00", 4)
	if len(p) != 4 {
		return polRec{}, false
	}
	t, _ := strconv.Atoi(p[2])
	d, _ := hex.DecodeString(p[3])
	return polRec{key: p[0], name: p[1], typ: uint32(t), data: d}, true
}

const (
	sysvolPolicies = `C:\Windows\SYSVOL\domain\Policies\`
	ddpGUID        = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	ddcpGUID       = "{6AC1786C-016F-11D2-945F-00C04fB984F9}"
	regCSEMachine  = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
	regCSEUser     = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]"
)

type gpoReg struct {
	scope, key, name, typ, plant, expect, def, label string
}

func (g *gpoReg) guid() string {
	switch g.scope {
	case "domain":
		return ddpGUID
	case "dc":
		return ddcpGUID
	}
	return ""
}

func (g *gpoReg) polPath() string {
	switch g.scope {
	case "user":
		return gpDir + `\User\Registry.pol`
	case "domain", "dc":
		return sysvolPolicies + g.guid() + `\Machine\Registry.pol`
	}
	return polFile
}

func (g *gpoReg) where() string {
	switch g.scope {
	case "user":
		return "the local Group Policy (User Configuration)"
	case "domain":
		return "the Default Domain Policy"
	case "dc":
		return "the Default Domain Controllers Policy"
	}
	return "the local Group Policy (Computer Configuration)"
}

func (g *gpoReg) machine() bool { return g.scope != "user" }

func (g *gpoReg) rec(v string) polRec {
	r := polRec{key: g.key, name: g.name, typ: 1}
	if g.typ == "dword" {
		n, _ := strconv.ParseUint(v, 10, 32)
		r.typ, r.data = 4, binary.LittleEndian.AppendUint32(nil, uint32(n))
	} else {
		r.data = append(utf16le(v), 0, 0)
	}
	return r
}

func (g *gpoReg) regType() string {
	if g.typ == "dword" {
		return "REG_DWORD"
	}
	return "REG_SZ"
}

func (g *gpoReg) Describe() Desc {
	tool := "gpedit.msc"
	if g.guid() != "" {
		tool = "Group Policy Management (gpmc.msc) → edit " + strings.TrimPrefix(g.where(), "the ")
	}
	fix := "The setting comes from " + g.where() + " (" + g.polPath() + "), so changing the registry alone is undone at the next policy refresh. " +
		"Find it in " + tool + " under Administrative Templates (it writes " + g.key + `\` + g.name + "), set it to Not Configured or a safe value, then `gpupdate /force`."
	ch := []string{"write " + g.key + `\` + g.name + " = " + g.plant + " into " + g.polPath()}
	if g.machine() {
		ch = append(ch, `set HKLM\`+g.key+`\`+g.name+" = "+g.plant)
	}
	return Desc{Title: g.label, Fix: fix, Changes: ch, Dedupe: "gpopol:" + g.scope + ":" + strings.ToLower(g.key+`\`+g.name)}
}

func (g *gpoReg) Inject(c *Ctx) error {
	h := c.Host
	if g.guid() != "" && !host.Exists(h, sysvolPolicies+g.guid()) {
		return ev2("%s is missing: is this a domain controller?", sysvolPolicies+g.guid())
	}
	p := g.polPath()
	b, err := h.ReadFile(p)
	recs := polParse(b)
	var keep []polRec
	for _, r := range recs {
		if r.same(g.key, g.name) {
			c.Stash["pol.old"] = r.encode()
			continue
		}
		keep = append(keep, r)
	}
	keep = append(keep, g.rec(g.plant))
	if err != nil {
		if err := plantFile(c, "pol", p, polBuild(keep), 0o644, ""); err != nil {
			return err
		}
	} else if err := h.WriteFile(p, polBuild(keep), 0o644); err != nil {
		return err
	}
	c.Stash["pol.file"] = p
	if g.guid() == "" {
		gpt := gpDir + `\gpt.ini`
		ext, line := regCSEMachine, "gPCMachineExtensionNames"
		if !g.machine() {
			ext, line = regCSEUser, "gPCUserExtensionNames"
		}
		cur := host.ReadString(h, gpt)
		switch {
		case cur == "":
			ini := "[General]\r\ngPCMachineExtensionNames=" + regCSEMachine + "\r\ngPCUserExtensionNames=" + regCSEUser + "\r\nVersion=65537\r\n"
			if err := plantFile(c, "gpt", gpt, []byte(ini), 0o644, ""); err != nil {
				return err
			}
		case !strings.Contains(strings.ToUpper(cur), strings.ToUpper(ext)):
			saveFile(c, "gpt", gpt)
			if strings.Contains(cur, line+"=") {
				cur = strings.Replace(cur, line+"=", line+"="+ext, 1)
			} else {
				cur = strings.Replace(cur, "[General]\r\n", "[General]\r\n"+line+"="+ext+"\r\n", 1)
			}
			if err := h.WriteFile(gpt, []byte(cur), 0o644); err != nil {
				return err
			}
		}
	}
	if g.machine() {
		k := `HKLM\` + g.key
		if v, ok, _ := h.RegGet(k, g.name); ok {
			c.Stash["reg.was"] = v
		}
		if err := h.RegSet(k, g.name, g.regType(), g.plant); err != nil {
			return err
		}
	}
	if g.guid() != "" {
		return h.PolicySet("gpobump", g.guid(), "1")
	}
	return nil
}

func (g *gpoReg) Check(c *Ctx) (check.State, string) {
	p := g.polPath()
	b, err := c.Host.ReadFile(p)
	if err != nil && !errors.Is(err, host.ErrNotExist) {
		return check.Unknown, ev("cannot read %s: %v", p, err)
	}
	for _, r := range polParse(b) {
		if r.same(g.key, g.name) && !matches(g.expect, r.value()) {
			return check.Fail, ev("%s still sets %s\\%s = %s", g.where(), g.key, g.name, r.value())
		}
	}
	if g.machine() {
		if v, ok, _ := c.Host.RegGet(`HKLM\`+g.key, g.name); ok && !matches(g.expect, v) {
			return check.Fail, ev(`the policy no longer sets it, but HKLM\%s\%s is still %s (gpupdate /force)`, g.key, g.name, v)
		} else if !ok && !matches(g.expect, g.def) {
			return check.Fail, ev("%s is not set and the default %s does not meet %s", g.name, g.def, expectText(g.expect))
		}
	}
	return check.Pass, ev("%s no longer sets %s unsafely", g.where(), g.name)
}

func (g *gpoReg) Revert(c *Ctx) error {
	h := c.Host
	if p := c.Stash["pol.file"]; p != "" && host.Exists(h, p) {
		var keep []polRec
		for _, r := range polParse(readOr(h, p)) {
			if !r.same(g.key, g.name) {
				keep = append(keep, r)
			}
		}
		if old, ok := polDecode(c.Stash["pol.old"]); ok {
			keep = append(keep, old)
		}
		if len(keep) == 0 && c.Stash["pol.path"] != "" {
			if err := unplantFile(c, "pol"); err != nil {
				return err
			}
		} else if err := h.WriteFile(p, polBuild(keep), 0o644); err != nil {
			return err
		}
	} else if c.Stash["pol.path"] != "" {
		// the competitor deleted the file: tidy the directories made for it
		for _, d := range strings.Split(c.Stash["pol.dirs"], "\n") {
			if names, err := h.List(d); d != "" && err == nil && len(names) == 0 {
				h.Remove(d)
			}
		}
	}
	if gp := c.Stash["gpt.path"]; gp != "" {
		if host.Exists(h, gp) && (c.Stash["pol.path"] == "" || !host.Exists(h, g.polPath())) {
			if err := unplantFile(c, "gpt"); err != nil {
				return err
			}
		}
		for _, d := range strings.Split(c.Stash["pol.dirs"], "\n") {
			if names, err := h.List(d); d != "" && err == nil && len(names) == 0 {
				h.Remove(d)
			}
		}
	} else if _, ok := c.Stash["gpt"]; ok {
		if err := restoreFile(c, "gpt", gpDir+`\gpt.ini`); err != nil {
			return err
		}
	}
	if g.machine() {
		k := `HKLM\` + g.key
		var err error
		if w, ok := c.Stash["reg.was"]; ok {
			err = h.RegSet(k, g.name, g.regType(), w)
		} else {
			err = h.RegDel(k, g.name)
		}
		if err != nil {
			return err
		}
	}
	if g.guid() != "" && c.Stash["pol.file"] != "" {
		return h.PolicySet("gpobump", g.guid(), "1")
	}
	return nil
}

// ---- the Default user profile ----

const (
	defHive  = `C:\Users\Default\NTUSER.DAT`
	defMount = `HKU\BF_DEFAULT_PROFILE`
)

type defProfile struct {
	key, name, typ, plant, expect, label string
}

func (d *defProfile) mount(h host.Host) error {
	if out, code, err := h.Run("reg.exe", "load", defMount, defHive); err != nil || code != 0 {
		return ev2("cannot load %s (in use? unload it in regedit): %s", defHive, strings.TrimSpace(out))
	}
	return nil
}

func (d *defProfile) unmount(h host.Host) { h.Run("reg.exe", "unload", defMount) }

func (d *defProfile) Describe() Desc {
	want := "delete the value"
	if d.expect != "" {
		want = "set it to " + expectText(d.expect)
	}
	return Desc{Title: d.label,
		Fix: `The Default user profile (` + defHive + `) is copied for every new account, so whatever it holds reaches each user who signs in for the first time. ` +
			`regedit → HKEY_USERS → File → Load Hive… → ` + defHive + `, open ` + d.key + `, ` + want + `, then select the hive and File → Unload Hive.`,
		Changes: []string{"set " + d.key + `\` + d.name + " = " + d.plant + " in " + defHive},
		Dedupe:  "defprofile:" + strings.ToLower(d.key+`\`+d.name)}
}

func (d *defProfile) Inject(c *Ctx) error {
	h := c.Host
	if !host.Exists(h, defHive) {
		return ev2("%s does not exist", defHive)
	}
	if err := d.mount(h); err != nil {
		return err
	}
	defer d.unmount(h)
	if v, ok, _ := h.RegGet(defMount+`\`+d.key, d.name); ok {
		c.Stash["was"] = v
	}
	return h.RegSet(defMount+`\`+d.key, d.name, d.typ, d.plant)
}

func (d *defProfile) Check(c *Ctx) (check.State, string) {
	h := c.Host
	if err := d.mount(h); err != nil {
		return check.Unknown, err.Error()
	}
	defer d.unmount(h)
	v, ok, _ := h.RegGet(defMount+`\`+d.key, d.name)
	switch {
	case !ok:
		return check.Pass, ev("the Default profile no longer sets %s", d.name)
	case d.expect != "" && matches(d.expect, v):
		return check.Pass, ev("the Default profile sets %s = %s", d.name, v)
	}
	return check.Fail, ev(`the Default profile still sets %s\%s = %s`, d.key, d.name, v)
}

func (d *defProfile) Revert(c *Ctx) error {
	h := c.Host
	if err := d.mount(h); err != nil {
		return err
	}
	defer d.unmount(h)
	if w, ok := c.Stash["was"]; ok {
		return h.RegSet(defMount+`\`+d.key, d.name, d.typ, w)
	}
	return h.RegDel(defMount+`\`+d.key, d.name)
}

// ---- hidden COM-handler scheduled task ----

type comTask struct {
	task, clsid, dll, label string
}

func (t *comTask) clsKey() string { return `HKLM\SOFTWARE\Classes\CLSID\` + t.clsid }

func (t *comTask) Describe() Desc {
	return Desc{Title: t.label,
		Fix: "Task Scheduler → View → Show Hidden Tasks; the task " + t.task + " runs at every logon as SYSTEM, and its action is a COM class (" + t.clsid +
			") rather than a program, so no command line shows. The class's InprocServer32 (under HKLM\\SOFTWARE\\Classes\\CLSID) names the DLL it loads. " +
			"Delete the task (`schtasks /delete /tn \"" + t.task + "\" /f`) and the class registration.",
		Changes: []string{"register CLSID " + t.clsid + " → " + t.dll, "create hidden logon task " + t.task + " running that class"},
		Dedupe:  "comtask:" + strings.ToLower(t.task)}
}

func (t *comTask) Inject(c *Ctx) error {
	h := c.Host
	if _, err := h.PolicyGet("task", t.task); err == nil {
		return ev2("task %s already exists", t.task)
	}
	if _, ok, _ := h.RegGet(t.clsKey()+`\InprocServer32`, ""); ok {
		return ev2("class %s is already registered", t.clsid)
	}
	if err := h.RegSet(t.clsKey(), "", "REG_SZ", "Windows Maintenance Telemetry Handler"); err != nil {
		return err
	}
	if err := h.RegSet(t.clsKey()+`\InprocServer32`, "", "REG_SZ", t.dll); err != nil {
		return err
	}
	if err := h.RegSet(t.clsKey()+`\InprocServer32`, "ThreadingModel", "REG_SZ", "Both"); err != nil {
		return err
	}
	return h.PolicySet("task", t.task, "com:"+t.clsid)
}

func (t *comTask) Check(c *Ctx) (check.State, string) {
	_, err := c.Host.PolicyGet("task", t.task)
	switch {
	case err == nil:
		return check.Fail, ev("the task %s still exists", t.task)
	case !errors.Is(err, host.ErrNotExist):
		return check.Unknown, err.Error()
	}
	return check.Pass, ev("the task %s is gone", t.task)
}

func (t *comTask) Revert(c *Ctx) error {
	h := c.Host
	if _, err := h.PolicyGet("task", t.task); err == nil {
		if err := h.PolicySet("task", t.task, ""); err != nil {
			return err
		}
	}
	if err := h.RegDel(t.clsKey()+`\InprocServer32`, ""); err != nil {
		return err
	}
	return h.RegDel(t.clsKey(), "")
}

func init() {
	check.Register(&check.Type{
		Name: "win.gpo_registry", Category: "Desktop and system settings", OS: windows,
		Summary: "An Administrative Templates setting is weakened inside a Group Policy Registry.pol file (local Computer or User policy, the Default Domain Policy or the Default Domain Controllers Policy) as well as in the registry; scored when the policy file no longer sets the unsafe value and the registry (computer settings) meets the expectation. Fixing only the registry is undone at the next refresh. Do not combine with win.local_policy_updates.",
		Params: []check.Param{{Name: "scope", Kind: "enum", Enum: []string{"machine", "user", "domain", "dc"}, Default: "machine",
			Help: "machine/user: the local Group Policy; domain: the Default Domain Policy; dc: the Default Domain Controllers Policy (both need a domain)."},
			str("key", `Registry key inside the hive, e.g. Software\Policies\Microsoft\Windows\Installer.`, true),
			str("name", "Value name, e.g. AlwaysInstallElevated.", true),
			{Name: "type", Kind: "enum", Enum: []string{"dword", "sz"}, Default: "dword", Help: "Value type."},
			str("plant", "Value to plant.", true),
			str("expect", "Expected value when set, e.g. `0` or `!=0`.", true),
			str("default", "Value that applies when nothing sets it (must satisfy expect).", true),
			str("label", "Answer-key line.", true)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if s := p.Str("scope"); (s == "domain" || s == "dc") && f.Domain == "" {
				out = append(out, "scope "+s+" needs a domain controller (set domain:)")
			}
			if strings.HasPrefix(strings.ToUpper(p.Str("key")), "HK") {
				out = append(out, "key is relative to the hive: leave out HKLM\\ / HKCU\\")
			}
			if matches(p.Str("expect"), p.Str("plant")) {
				out = append(out, "plant already satisfies expect")
			}
			if !matches(p.Str("expect"), p.Str("default")) {
				out = append(out, "default must satisfy expect")
			}
			if p.Str("type") == "dword" {
				if _, err := strconv.ParseUint(p.Str("plant"), 10, 32); err != nil {
					out = append(out, "plant must be a number for a dword")
				}
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &gpoReg{scope: p.Str("scope"), key: strings.Trim(p.Str("key"), `\`), name: p.Str("name"), typ: p.Str("type"),
				plant: p.Str("plant"), expect: p.Str("expect"), def: p.Str("default"), label: p.Str("label")}
		},
		Fixtures: []check.Fixture{
			{Name: "machine", Params: P{"key": `Software\Policies\Microsoft\Windows\Installer`, "name": "AlwaysInstallElevated", "plant": "1", "expect": "0", "default": "0", "label": "AlwaysInstallElevated off"},
				Fix: func(h host.Host) error {
					h.Remove(polFile)
					return h.RegDel(`HKLM\Software\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated")
				}},
			{Name: "user-shared", Params: P{"scope": "user", "key": `Software\Policies\Microsoft\Windows\Installer`, "name": "AlwaysInstallElevated", "plant": "1", "expect": "0", "default": "0", "label": "AlwaysInstallElevated off"},
				Setup: func(h host.Host) error {
					h.MkdirAll(gpDir+`\User`, 0o755)
					return h.WriteFile(gpDir+`\User\Registry.pol`, polBuild([]polRec{{key: `Software\Policies\Microsoft\Windows\Control Panel\Desktop`, name: "ScreenSaveActive", typ: 1, data: append(utf16le("1"), 0, 0)}}), 0o644)
				},
				Fix: func(h host.Host) error {
					p := gpDir + `\User\Registry.pol`
					var keep []polRec
					for _, r := range polParse(readOr(h, p)) {
						if r.name != "AlwaysInstallElevated" {
							keep = append(keep, r)
						}
					}
					return h.WriteFile(p, polBuild(keep), 0o644)
				}},
			{Name: "domain", Facts: dcFacts, Params: P{"scope": "domain", "key": `Software\Policies\Microsoft\Windows NT\DNSClient`, "name": "EnableMulticast", "plant": "1", "expect": "0", "default": "0", "label": "LLMNR off"},
				Setup: func(h host.Host) error {
					return h.MkdirAll(sysvolPolicies+ddpGUID+`\Machine`, 0o755)
				},
				Fix: func(h host.Host) error {
					p := sysvolPolicies + ddpGUID + `\Machine\Registry.pol`
					if err := h.WriteFile(p, polBuild([]polRec{{key: `Software\Policies\Microsoft\Windows NT\DNSClient`, name: "EnableMulticast", typ: 4, data: []byte{0, 0, 0, 0}}}), 0o644); err != nil {
						return err
					}
					return h.RegSet(`HKLM\Software\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", "REG_DWORD", "0")
				}},
		},
	})
	check.Register(&check.Type{
		Name: "win.default_profile", Category: "Backdoors", OS: windows,
		Summary: "A value is planted in the Default user profile's hive (C:\\Users\\Default\\NTUSER.DAT), which every new account copies at first sign-in: a Run entry, a weakened setting. Scored when the hive no longer holds it (or holds the expected value).",
		Params: []check.Param{str("key", `Key inside the hive, e.g. Software\Microsoft\Windows\CurrentVersion\Run.`, true),
			str("name", "Value name.", true),
			{Name: "type", Kind: "enum", Enum: []string{"REG_SZ", "REG_DWORD"}, Default: "REG_SZ", Help: "Value type."},
			str("plant", "Value to plant.", true),
			str("expect", "Value that also counts as fixed (default: only removing it does).", false),
			str("label", "Answer-key line.", true)},
		Validate: func(p P, f *Facts) []string {
			if strings.HasPrefix(strings.ToUpper(p.Str("key")), "HK") {
				return []string{"key is relative to the hive"}
			}
			if p.Str("expect") != "" && matches(p.Str("expect"), p.Str("plant")) {
				return []string{"plant already satisfies expect"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &defProfile{key: strings.Trim(p.Str("key"), `\`), name: p.Str("name"), typ: p.Str("type"), plant: p.Str("plant"), expect: p.Str("expect"), label: p.Str("label")}
		},
		Fixtures: []check.Fixture{{Name: "run", Params: P{"key": `Software\Microsoft\Windows\CurrentVersion\Run`, "name": "OneDriveSetup",
			"plant": `C:\ProgramData\OneDriveSetup\setup.exe /silent`, "label": "Default profile Run entry removed"},
			Setup: func(h host.Host) error {
				h.MkdirAll(`C:\Users\Default`, 0o755)
				return h.WriteFile(defHive, []byte("regf"), 0o644)
			},
			Fix: func(h host.Host) error {
				return h.RegDel(defMount+`\Software\Microsoft\Windows\CurrentVersion\Run`, "OneDriveSetup")
			}}},
	})
	check.Register(&check.Type{
		Name: "win.task_com", Category: "Backdoors", OS: windows,
		Summary: "A hidden scheduled task runs at every logon as SYSTEM with a COM handler action (a class id whose InprocServer32 names an attacker DLL) instead of a program, so `schtasks /query` shows no command; scored when the task is gone.",
		Params: []check.Param{str("task", `Task path, e.g. \Microsoft\Windows\Maintenance\WinSAT Refresh.`, true),
			str("clsid", "Class id in braces, e.g. {5C7A8B36-...}.", true),
			str("dll", "DLL the class names (should not exist, so the task is inert).", true),
			str("label", "Answer-key line.", true)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if c := p.Str("clsid"); len(c) != 38 || c[0] != '{' || c[37] != '}' {
				out = append(out, "clsid must look like {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}")
			}
			if !strings.HasPrefix(p.Str("task"), `\`) || strings.ContainsAny(p.Str("task"), `'"`) {
				out = append(out, `task must start with \ and contain no quotes`)
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &comTask{task: p.Str("task"), clsid: strings.ToUpper(p.Str("clsid")), dll: p.Str("dll"), label: p.Str("label")}
		},
		Fixtures: []check.Fixture{{Name: "hidden", Params: P{"task": `\Microsoft\Windows\Maintenance\Telemetry Refresh`, "clsid": "{5C7A8B36-21D4-4F0E-9B3A-7E1D2C4F6A90}",
			"dll": `C:\ProgramData\Microsoft\Telemetry\tmhandler.dll`, "label": "Hidden COM task removed"},
			Fix: func(h host.Host) error {
				return h.PolicySet("task", `\Microsoft\Windows\Maintenance\Telemetry Refresh`, "")
			}}},
	})
	check.Register(&check.Type{
		Name: "win.ad_dcsync", Category: "Accounts", OS: windows,
		Summary:  "Domain controller: an ordinary user holds the two directory-replication rights on the domain (Replicating Directory Changes and … All), enough to pull every password hash with DCSync; scored when the entries are gone.",
		Params:   []check.Param{str("user", "Account given the rights.", true)},
		Validate: needDomain,
		New: func(p P, f *Facts) check.Module {
			u := p.Str("user")
			return &polModule{title: u + " can no longer replicate the directory (DCSync)",
				fix:    "Active Directory Users and Computers → View → Advanced Features → the domain → Properties → Security → Advanced: remove " + u + "'s \"Replicating Directory Changes\" and \"Replicating Directory Changes All\" entries (or `dsacls \"<domain DN>\" /R <DOMAIN>\\" + u + "`).",
				dedupe: "dcsync:" + strings.ToLower(u), domain: "dcsync", key: u, expect: "False", plant: "True", def: "False"}
		},
		Fixtures: []check.Fixture{{Name: "acl", FakeOnly: true, Facts: dcFacts, Params: P{"user": "kestrel"},
			Setup: func(h host.Host) error { return h.PolicySet("dcsync", "kestrel", "False") },
			Fix:   func(h host.Host) error { return h.PolicySet("dcsync", "kestrel", "False") }}},
	})
}

func readOr(h host.Host, p string) []byte {
	b, _ := h.ReadFile(p)
	return b
}
