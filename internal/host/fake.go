package host

import (
	"fmt"
	"sort"
	"strings"
)

type fnode struct {
	data  []byte
	mode  uint32
	owner string
	group string
	dir   bool
}

// Fake is an in-memory Host. It models just enough of a machine for the
// lifecycle harness, golden tests and the UI preview.
type Fake struct {
	os       string
	distro   Distro
	files    map[string]*fnode
	users    []User
	groups   []Group
	svcs     map[string]*Service
	pkgs     map[string]string
	policy   map[string]string
	reg      map[string]string
	pass     map[string]string // windows plaintext passwords
	Catalog  map[string]FakePkg
	pkgDirs  map[string][]string
	unitMade map[string]bool
	Cmds     map[string]func(f *Fake, args []string) (string, int)
	Log      []string // mutating operations, for plan/debug
}

// FakePkg says what installing a package brings with it.
type FakePkg struct {
	Services []string
	Files    map[string]string
}

func (f *Fake) key(p string) string {
	if f.os == "windows" {
		p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func parent(k string) string {
	i := strings.LastIndex(k, "/")
	if i <= 0 {
		if i == 0 && k != "/" {
			return "/"
		}
		return ""
	}
	return k[:i]
}

func (f *Fake) OS() string     { return f.os }
func (f *Fake) Distro() Distro { return f.distro }

func (f *Fake) ReadFile(p string) ([]byte, error) {
	n, ok := f.files[f.key(p)]
	if !ok || n.dir {
		return nil, fmt.Errorf("%s: %w", p, ErrNotExist)
	}
	return append([]byte(nil), n.data...), nil
}

func (f *Fake) WriteFile(p string, data []byte, mode uint32) error {
	k := f.key(p)
	f.MkdirAll(parent(k), 0o755)
	if n, ok := f.files[k]; ok && !n.dir {
		n.data = append([]byte(nil), data...)
		n.mode = mode
		return nil
	}
	f.files[k] = &fnode{data: append([]byte(nil), data...), mode: mode, owner: "root", group: "root"}
	return nil
}

func (f *Fake) Remove(p string) error {
	delete(f.files, f.key(p))
	delete(f.policy, "flags\x00"+strings.ToLower(p)) // file flags go with the file
	delete(f.policy, "fcap\x00"+strings.ToLower(p))  // and so do file capabilities
	return nil
}

func (f *Fake) RemoveAll(p string) error {
	k := f.key(p)
	for x := range f.files {
		if x == k || strings.HasPrefix(x, k+"/") {
			delete(f.files, x)
		}
	}
	return nil
}

func (f *Fake) MkdirAll(p string, mode uint32) error {
	k := f.key(p)
	for k != "" && k != "/" {
		if _, ok := f.files[k]; !ok {
			f.files[k] = &fnode{dir: true, mode: mode, owner: "root", group: "root"}
		}
		k = parent(k)
	}
	return nil
}

func (f *Fake) Stat(p string) (FileInfo, error) {
	n, ok := f.files[f.key(p)]
	if !ok {
		return FileInfo{}, fmt.Errorf("%s: %w", p, ErrNotExist)
	}
	return FileInfo{Mode: n.mode, Owner: n.owner, Group: n.group, Size: int64(len(n.data)), IsDir: n.dir}, nil
}

func (f *Fake) Chmod(p string, mode uint32) error {
	n, ok := f.files[f.key(p)]
	if !ok {
		return fmt.Errorf("%s: %w", p, ErrNotExist)
	}
	n.mode = mode
	return nil
}

func (f *Fake) Chown(p, user, group string) error {
	n, ok := f.files[f.key(p)]
	if !ok {
		return fmt.Errorf("%s: %w", p, ErrNotExist)
	}
	if user != "" {
		n.owner = user
	}
	if group != "" {
		n.group = group
	}
	return nil
}

func (f *Fake) List(dir string) ([]string, error) {
	k := f.key(dir)
	if n, ok := f.files[k]; !ok || !n.dir {
		return nil, fmt.Errorf("%s: %w", dir, ErrNotExist)
	}
	var out []string
	for x := range f.files {
		if parent(x) == k && x != k {
			out = append(out, x[strings.LastIndex(x, "/")+1:])
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *Fake) Walk(root string, fn func(string, FileInfo) error) error {
	k := f.key(root)
	var ks []string
	for x := range f.files {
		if x == k || strings.HasPrefix(x, strings.TrimRight(k, "/")+"/") {
			ks = append(ks, x)
		}
	}
	sort.Strings(ks)
	for _, x := range ks {
		fi, _ := f.Stat(x)
		if err := fn(x, fi); err != nil {
			return err
		}
	}
	return nil
}

func (f *Fake) Users() ([]User, error) { return append([]User(nil), f.users...), nil }
func (f *Fake) Groups() ([]Group, error) {
	out := make([]Group, len(f.groups))
	for i, g := range f.groups {
		g.Members = append([]string(nil), g.Members...)
		out[i] = g
	}
	return out, nil
}

func (f *Fake) uidx(name string) int {
	for i, u := range f.users {
		if eqName(f, u.Name, name) {
			return i
		}
	}
	return -1
}
func (f *Fake) gidx(name string) int {
	for i, g := range f.groups {
		if eqName(f, g.Name, name) {
			return i
		}
	}
	return -1
}

func (f *Fake) UserAdd(s UserSpec) error {
	if f.uidx(s.Name) >= 0 {
		return fmt.Errorf("user %s exists", s.Name)
	}
	uid := s.UID
	if uid < 0 {
		uid = 1000
		if s.System {
			uid = 100
		}
		for used := true; used; {
			used = false
			for _, u := range f.users {
				if u.UID == uid {
					used = true
					uid++
				}
			}
		}
	} else if !s.DupUID {
		for _, u := range f.users {
			if u.UID == uid {
				return fmt.Errorf("uid %d in use", uid)
			}
		}
	}
	u := User{Name: s.Name, UID: uid, GID: uid, Comment: s.Comment, Home: s.Home, Shell: s.Shell, Hash: "!"}
	if f.os == "windows" {
		u.Hash = ""
		f.pass[strings.ToLower(s.Name)] = ""
		if u.Home == "" {
			u.Home = `C:\Users\` + s.Name
		}
	} else {
		if u.Home == "" {
			u.Home = "/home/" + s.Name
		}
		if u.Shell == "" {
			u.Shell = "/bin/bash"
			if s.System {
				u.Shell = "/usr/sbin/nologin"
			}
		}
		if s.UID != 0 && f.gidx(s.Name) < 0 {
			f.groups = append(f.groups, Group{Name: s.Name, GID: uid})
		} else if s.UID == 0 {
			u.GID = 0
		}
	}
	if !s.NoHome && !s.System {
		f.MkdirAll(u.Home, 0o750)
		f.Chown(u.Home, s.Name, s.Name)
	}
	f.users = append(f.users, u)
	return nil
}

func (f *Fake) UserDel(name string) error {
	i := f.uidx(name)
	if i < 0 {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if home := f.users[i].Home; home != "" && f.users[i].UID != 0 {
		f.RemoveAll(home)
	}
	f.users = append(f.users[:i], f.users[i+1:]...)
	for gi := range f.groups {
		f.groups[gi].Members = without(f.groups[gi].Members, name)
	}
	if f.os != "windows" {
		if gi := f.gidx(name); gi >= 0 && len(f.groups[gi].Members) == 0 {
			f.groups = append(f.groups[:gi], f.groups[gi+1:]...)
		}
	}
	delete(f.pass, strings.ToLower(name))
	return nil
}

func (f *Fake) UserMod(name string, c UserChange) error {
	i := f.uidx(name)
	if i < 0 {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if c.Shell != nil {
		f.users[i].Shell = *c.Shell
	}
	if c.Disabled != nil {
		f.users[i].Disabled = *c.Disabled
	}
	if c.MustChange != nil {
		f.users[i].MustChange = *c.MustChange
	}
	return nil
}

func (f *Fake) SetPassword(name, plain, salt string) error {
	i := f.uidx(name)
	if i < 0 {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if f.os == "windows" {
		f.pass[strings.ToLower(name)] = plain
		return nil
	}
	if plain == "" {
		f.users[i].Hash = ""
	} else {
		f.users[i].Hash = SHA512Crypt(plain, salt)
	}
	return nil
}

func (f *Fake) PasswordIs(name, plain string) (bool, error) {
	i := f.uidx(name)
	if i < 0 {
		return false, fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if f.os == "windows" {
		return f.pass[strings.ToLower(name)] == plain, nil
	}
	return CryptMatches(f.users[i].Hash, plain), nil
}

func (f *Fake) GroupAdd(name string) error {
	if f.gidx(name) >= 0 {
		return fmt.Errorf("group %s exists", name)
	}
	gid := 2000
	for _, g := range f.groups {
		if g.GID >= gid {
			gid = g.GID + 1
		}
	}
	f.groups = append(f.groups, Group{Name: name, GID: gid})
	return nil
}

func (f *Fake) GroupDel(name string) error {
	if i := f.gidx(name); i >= 0 {
		f.groups = append(f.groups[:i], f.groups[i+1:]...)
	}
	return nil
}

func (f *Fake) GroupAddMember(group, user string) error {
	i := f.gidx(group)
	if i < 0 {
		return fmt.Errorf("group %s: %w", group, ErrNotExist)
	}
	if f.uidx(user) < 0 {
		return fmt.Errorf("user %s: %w", user, ErrNotExist)
	}
	f.groups[i].Members = append(without(f.groups[i].Members, user), user)
	return nil
}

func (f *Fake) GroupDelMember(group, user string) error {
	if i := f.gidx(group); i >= 0 {
		f.groups[i].Members = without(f.groups[i].Members, user)
	}
	return nil
}

func without(xs []string, x string) []string {
	var out []string
	for _, y := range xs {
		if !strings.EqualFold(y, x) {
			out = append(out, y)
		}
	}
	return out
}

func (f *Fake) skey(n string) string {
	if f.os == "windows" {
		return strings.ToLower(n)
	}
	return n
}

// unitSync makes unit files written under /etc/systemd/system (FreeBSD:
// rc.d scripts under /usr/local/etc/rc.d) behave like services, the way
// systemd picks them up after daemon-reload.
func (f *Fake) unitSync(name string) {
	dir := "/etc/systemd/system/"
	switch {
	case f.os == "linux" && strings.Contains(name, "."):
	case f.os == "freebsd" && name != "" && !strings.ContainsAny(name, "./"):
		dir = "/usr/local/etc/rc.d/"
	default:
		return
	}
	_, known := f.svcs[name]
	has := Exists(f, dir+name)
	switch {
	case has && !known:
		f.svcs[name] = &Service{Exists: true, Startup: Disabled}
		f.unitMade[name] = true
	case !has && known && f.unitMade[name]:
		delete(f.svcs, name)
		delete(f.unitMade, name)
	}
}

func (f *Fake) Service(name string) (Service, error) {
	f.unitSync(name)
	if s, ok := f.svcs[f.skey(name)]; ok {
		return *s, nil
	}
	return Service{}, nil
}

func (f *Fake) ServiceSet(name, startup string, active *bool) error {
	f.unitSync(name)
	s, ok := f.svcs[f.skey(name)]
	if !ok {
		return fmt.Errorf("service %s: %w", name, ErrNotExist)
	}
	if startup != "" {
		s.Startup = startup
	}
	if active != nil {
		s.Active = *active
	}
	return nil
}

// AddService registers a service on the fake machine.
func (f *Fake) AddService(name, startup string, active bool) {
	f.svcs[f.skey(name)] = &Service{Exists: true, Startup: startup, Active: active}
}

// fakeWinInstallers: what the practice installers in installers/ register as on real Windows (display name,
// version), so the Windows fake looks them up the way host.Windows does: by part of the display name.
var fakeWinInstallers = map[string][2]string{
	"7z1900-x64":                     {"7-Zip 19.00 (x64 edition)", "19.00.00.0"},
	"npp.7.9.5.installer.x64":        {"Notepad++ (64-bit x64)", "7.9.5"},
	"firefox setup 102.15.0esr":      {"Mozilla Firefox ESR (x64 en-US)", "102.15.0"},
	"vlc-3.0.11-win64":               {"VLC media player", "3.0.11"},
	"putty-64bit-0.70-installer":     {"PuTTY release 0.70 (64-bit)", "0.70.0.0"},
	"libreoffice_7.6.7.2_win_x86-64": {"LibreOffice 7.6.7.2", "7.6.7.2"},
	"thunderbird setup 115.18.0":     {"Mozilla Thunderbird 115.18.0 (x64 en-US)", "115.18.0"},
}

// winMatches lists installed package keys the way host.Windows matches programs: display name contains name.
func (f *Fake) winMatches(name string) []string {
	var ks []string
	for k := range f.pkgs {
		if strings.Contains(k, strings.ToLower(name)) {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

func (f *Fake) Package(name string) (bool, string, error) {
	if v, ok := f.pkgs[strings.ToLower(name)]; ok || f.os != "windows" {
		return ok, v, nil
	}
	if ks := f.winMatches(name); len(ks) > 0 {
		return true, f.pkgs[ks[0]], nil
	}
	return false, "", nil
}

func (f *Fake) PkgInstall(names ...string) error {
	for _, n := range names {
		c, known := f.Catalog[n]
		if !known && f.os == "linux" && !strings.HasPrefix(n, "bf-") {
			// Unknown packages still install on the fake; they just bring nothing.
		}
		if w, ok := fakeWinInstallers[strings.ToLower(n)]; ok && f.os == "windows" {
			f.pkgs[strings.ToLower(w[0])] = w[1] // registered under its display name, like the real installer
		} else {
			f.pkgs[strings.ToLower(n)] = "1.0"
		}
		for _, s := range c.Services {
			if _, ok := f.svcs[f.skey(s)]; !ok {
				f.AddService(s, Auto, true)
			}
		}
		for p, d := range c.Files {
			if !Exists(f, p) {
				// remember directories the package brings, so removal is clean
				for dir := parent(f.key(p)); dir != "" && dir != "/" && !Exists(f, dir); dir = parent(dir) {
					f.pkgDirs[n] = append(f.pkgDirs[n], dir)
				}
				f.WriteFile(p, []byte(d), 0o644)
			}
		}
	}
	return nil
}

func (f *Fake) PkgRemove(names ...string) error {
	for _, n := range names {
		delete(f.pkgs, strings.ToLower(n))
		if f.os == "windows" { // host.Windows removes every program whose display name contains n
			for _, k := range f.winMatches(n) {
				delete(f.pkgs, k)
			}
		}
		for _, s := range f.Catalog[n].Services {
			delete(f.svcs, f.skey(s))
		}
		for p := range f.Catalog[n].Files {
			f.Remove(p)
		}
		sort.Slice(f.pkgDirs[n], func(i, j int) bool { return len(f.pkgDirs[n][i]) > len(f.pkgDirs[n][j]) })
		for _, d := range f.pkgDirs[n] {
			if names, err := f.List(d); err == nil && len(names) == 0 {
				delete(f.files, d)
			}
		}
		delete(f.pkgDirs, n)
	}
	return nil
}

func (f *Fake) PolicyGet(domain, key string) (string, error) {
	v, ok := f.policy[domain+"\x00"+strings.ToLower(key)]
	switch {
	case !ok && domain == "kld":
		return "0", nil
	case !ok && domain == "flags" && Exists(f, key):
		return "", nil
	case !ok:
		return "", fmt.Errorf("%s %s: %w", domain, key, ErrNotExist)
	}
	return v, nil
}

func (f *Fake) PolicySet(domain, key, value string) error {
	switch domain {
	case "kld": // "0" = not loaded, the state of every module the fake has not heard of
		if value == "0" {
			value = ""
		}
	case "gpobump": // a version bump: nothing to remember
		return nil
	case "flags": // chflags semantics: "schg,uarch" adds flags, "noschg" clears one
		value = fakeChflags(f.policy[domain+"\x00"+strings.ToLower(key)], value)
	}
	if value == "" && (domain == "kld" || domain == "flags") {
		delete(f.policy, domain+"\x00"+strings.ToLower(key))
		return nil
	}
	if value == "" && (strings.HasPrefix(domain, "dconf:") || domain == "wmi" || domain == "bits" || domain == "share" || domain == "acl" || domain == "task" || domain == "listen" ||
		domain == "xattr" || domain == "fwrule" || domain == "dcsync" || domain == "adattr" || domain == "fcap") {
		delete(f.policy, domain+"\x00"+strings.ToLower(key))
		return nil
	}
	f.policy[domain+"\x00"+strings.ToLower(key)] = value
	return nil
}

func fakeChflags(cur, change string) string {
	set := map[string]bool{}
	for _, x := range strings.Split(cur, ",") {
		if x != "" {
			set[x] = true
		}
	}
	for _, x := range strings.Split(change, ",") {
		x = strings.TrimSpace(x)
		switch {
		case x == "":
		case strings.HasPrefix(x, "no") && x != "nodump":
			delete(set, strings.TrimPrefix(x, "no"))
		default:
			set[x] = true
		}
	}
	var out []string
	for x := range set {
		out = append(out, x)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func rkey(key, name string) string { return strings.ToLower(key) + "\x00" + strings.ToLower(name) }

func (f *Fake) RegGet(key, name string) (string, bool, error) {
	v, ok := f.reg[rkey(key, name)]
	return v, ok, nil
}
func (f *Fake) RegSet(key, name, typ, value string) error {
	f.reg[rkey(key, name)] = value
	return nil
}
func (f *Fake) RegDel(key, name string) error {
	if name != "" {
		delete(f.reg, rkey(key, name))
		return nil
	}
	p := strings.ToLower(key)
	for k := range f.reg {
		kk := k[:strings.Index(k, "\x00")]
		if kk == p || strings.HasPrefix(kk, p+`\`) {
			delete(f.reg, k)
		}
	}
	return nil
}

func (f *Fake) Run(name string, args ...string) (string, int, error) {
	if fn, ok := f.Cmds[name]; ok {
		out, code := fn(f, args)
		return out, code, nil
	}
	return "", 127, fmt.Errorf("fake host: command %q not available", name)
}

// Snapshot renders the whole machine state canonically, for before/after
// comparison in the lifecycle harness.
func (f *Fake) Snapshot() string {
	var b strings.Builder
	var ks []string
	for k := range f.files {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		n := f.files[k]
		if n.dir {
			fmt.Fprintf(&b, "D %s %o %s:%s\n", k, n.mode, n.owner, n.group)
		} else {
			fmt.Fprintf(&b, "F %s %o %s:%s %q\n", k, n.mode, n.owner, n.group, n.data)
		}
	}
	us := append([]User(nil), f.users...)
	sort.Slice(us, func(i, j int) bool { return us[i].Name < us[j].Name })
	for _, u := range us {
		fmt.Fprintf(&b, "U %+v pw=%q\n", u, f.pass[strings.ToLower(u.Name)])
	}
	gs, _ := f.Groups()
	sort.Slice(gs, func(i, j int) bool { return gs[i].Name < gs[j].Name })
	for _, g := range gs {
		sort.Strings(g.Members)
		fmt.Fprintf(&b, "G %s %v\n", g.Name, g.Members)
	}
	dump := func(tag string, m map[string]string) {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			fmt.Fprintf(&b, "%s %q=%q\n", tag, k, m[k])
		}
	}
	for k := range f.unitMade {
		f.unitSync(k)
	}
	var ss []string
	for k, s := range f.svcs {
		ss = append(ss, fmt.Sprintf("S %s %+v", k, *s))
	}
	sort.Strings(ss)
	b.WriteString(strings.Join(ss, "\n") + "\n")
	dump("P", f.pkgs)
	dump("Y", f.policy)
	dump("R", f.reg)
	return b.String()
}

func newFake(os string, d Distro) *Fake {
	return &Fake{os: os, distro: d, files: map[string]*fnode{}, svcs: map[string]*Service{},
		pkgs: map[string]string{}, policy: map[string]string{}, reg: map[string]string{},
		pass: map[string]string{}, pkgDirs: map[string][]string{}, unitMade: map[string]bool{}, Catalog: map[string]FakePkg{}, Cmds: map[string]func(*Fake, []string) (string, int){}}
}

// SetHash writes a raw shadow hash (used to restore a password on revert).
func (f *Fake) SetHash(user, hash string) error {
	if i := f.uidx(user); i >= 0 {
		f.users[i].Hash = hash
	}
	return nil
}

// SetPkgVersion sets the version of an installed package (tests simulate an upgrade with it).
func (f *Fake) SetPkgVersion(name, ver string) { f.pkgs[strings.ToLower(name)] = ver }
