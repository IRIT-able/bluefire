// Package checks is the Bluefire check catalog. Each file registers the types
// of one category in its init function.
package checks

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

type (
	P     = check.Params
	Facts = check.Facts
	Ctx   = check.Ctx
	Desc  = check.Desc
)

var (
	linux   = []string{"linux"}
	windows = []string{"windows"}
	both    = []string{"linux", "windows"}
	freebsd = []string{"freebsd"}
	unix    = []string{"linux", "freebsd"}            // Linux and FreeBSD
	allOS   = []string{"linux", "windows", "freebsd"} // every target
)

// unixLike reports whether the host is Linux or FreeBSD.
func unixLike(h host.Host) bool { return host.Unix(h) }

// alsoBSD returns the fixtures with a FreeBSD copy of every Linux one, for
// checks whose Linux fixtures hold on FreeBSD unchanged.
func alsoBSD(fxs ...check.Fixture) []check.Fixture {
	out := append([]check.Fixture(nil), fxs...)
	for _, fx := range fxs {
		if fx.OS == "linux" {
			fx.OS = "freebsd"
			out = append(out, fx)
		}
	}
	return out
}

const absent = "\x00absent"

// ---- stash-backed file backup ----

// saveFile records a file's content and mode (or its absence) once.
func saveFile(c *Ctx, tag, path string) {
	if _, done := c.Stash[tag]; done {
		return
	}
	b, err := c.Host.ReadFile(path)
	if err != nil {
		c.Stash[tag] = absent
		return
	}
	fi, _ := c.Host.Stat(path)
	c.Stash[tag] = string(b)
	c.Stash[tag+".mode"] = strconv.FormatUint(uint64(fi.Mode), 8)
}

// restoreFile puts a saved file back exactly (or removes it if it did not exist).
func restoreFile(c *Ctx, tag, path string) error {
	orig, ok := c.Stash[tag]
	if !ok {
		return nil
	}
	if orig == absent {
		return c.Host.Remove(path)
	}
	mode, _ := strconv.ParseUint(c.Stash[tag+".mode"], 8, 32)
	if mode == 0 {
		mode = 0o644
	}
	return c.Host.WriteFile(path, []byte(orig), uint32(mode))
}

func writeKeep(h host.Host, path, content string, defMode uint32) error {
	if fi, err := h.Stat(path); err == nil {
		defMode = fi.Mode
	}
	return h.WriteFile(path, []byte(content), defMode)
}

// ---- key/value config files ----

type confStyle struct {
	sep       string // separator written between key and value
	firstWins bool   // sshd: first occurrence wins; most others: last wins
	foldKey   bool   // keys are case-insensitive
	stopAt    string // stop reading at a line starting with this (sshd "Match")
}

var (
	styleSSH    = confStyle{sep: " ", firstWins: true, foldKey: true, stopAt: "match "}
	styleSpace  = confStyle{sep: "\t"}
	styleEquals = confStyle{sep: "="}
	styleSysctl = confStyle{sep: " = "}
)

func splitKV(line string) (k, v string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' {
		return "", "", false
	}
	i := strings.IndexAny(t, " \t=")
	if i < 0 {
		return t, "", true
	}
	k = t[:i]
	v = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(t[i:]), "="))
	if j := strings.Index(v, " #"); j >= 0 {
		v = strings.TrimSpace(v[:j])
	}
	return k, strings.Trim(v, `"`), true
}

func (s confStyle) same(a, b string) bool {
	if s.foldKey {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// confGet returns the effective value of key in content.
func (s confStyle) get(content, key string) (val string, found bool) {
	for _, line := range strings.Split(content, "\n") {
		if s.stopAt != "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), s.stopAt) {
			break
		}
		k, v, ok := splitKV(line)
		if !ok || !s.same(k, key) {
			continue
		}
		val, found = v, true
		if s.firstWins {
			return
		}
	}
	return
}

// set makes key=value the effective setting: active lines for key are
// rewritten; if there are none the line is added (at the top when the first
// occurrence wins, at the end otherwise).
func (s confStyle) set(content, key, value string) string {
	lines := strings.Split(content, "\n")
	newLine := key + s.sep + value
	done := false
	var out []string
	for _, line := range lines {
		k, _, ok := splitKV(line)
		if ok && s.same(k, key) {
			if !done {
				out = append(out, newLine)
				done = true
			}
			continue
		}
		out = append(out, line)
	}
	if !done {
		if s.firstWins {
			out = append([]string{newLine}, out...)
		} else {
			if n := len(out); n > 0 && out[n-1] == "" {
				out = append(out[:n-1], newLine, "")
			} else {
				out = append(out, newLine, "")
			}
		}
	}
	return strings.Join(out, "\n")
}

// unset removes every active line for key.
func (s confStyle) unset(content, key string) string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if k, _, ok := splitKV(line); ok && s.same(k, key) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// kv is a way of reading and writing one key in a config file's text.
type kv interface {
	get(content, key string) (string, bool)
	set(content, key, value string) string
	unset(content, key string) string
	sepText() string
}

func (s confStyle) sepText() string { return s.sep }

// iniStyle addresses a key inside one [section] of an INI-like file
// (smb.conf, my.cnf, lightdm.conf). Section and key names are case-insensitive
// and, as in smb.conf, may contain spaces.
type iniStyle struct{ section string }

func (s iniStyle) sepText() string { return " = " }

func iniKey(line string) (k, v string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' || t[0] == '[' {
		return "", "", false
	}
	i := strings.Index(t, "=")
	if i < 0 {
		return strings.ToLower(t), "", true
	}
	return strings.ToLower(strings.Join(strings.Fields(t[:i]), " ")), strings.TrimSpace(t[i+1:]), true
}

func iniSection(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "[") && strings.Contains(t, "]") {
		return strings.ToLower(strings.TrimSpace(t[1:strings.Index(t, "]")])), true
	}
	return "", false
}

func (s iniStyle) walk(content, key string, fn func(i int, val string)) (lines []string, secStart, secEnd int) {
	lines = strings.Split(content, "\n")
	cur, want := "", strings.ToLower(s.section)
	k := strings.ToLower(strings.Join(strings.Fields(key), " "))
	secStart, secEnd = -1, -1
	for i, l := range lines {
		if sec, ok := iniSection(l); ok {
			if cur == want && secStart >= 0 && secEnd < 0 {
				secEnd = i
			}
			cur = sec
			if cur == want && secStart < 0 {
				secStart = i
			}
			continue
		}
		if cur != want {
			continue
		}
		if lk, v, ok := iniKey(l); ok && lk == k {
			fn(i, v)
		}
	}
	if secStart >= 0 && secEnd < 0 {
		secEnd = len(lines)
		for secEnd > secStart+1 && strings.TrimSpace(lines[secEnd-1]) == "" {
			secEnd--
		}
	}
	return
}

func (s iniStyle) get(content, key string) (val string, found bool) {
	s.walk(content, key, func(_ int, v string) { val, found = v, true })
	return
}

func (s iniStyle) set(content, key, value string) string {
	var hits []int
	lines, start, end := s.walk(content, key, func(i int, _ string) { hits = append(hits, i) })
	newLine := key + " = " + value
	if len(hits) > 0 {
		lines[hits[len(hits)-1]] = newLine
		return strings.Join(lines, "\n")
	}
	if start < 0 {
		c := strings.TrimRight(content, "\n")
		if c != "" {
			c += "\n\n"
		}
		return c + "[" + s.section + "]\n" + newLine + "\n"
	}
	out := append(append(append([]string{}, lines[:end]...), newLine), lines[end:]...)
	return strings.Join(out, "\n")
}

func (s iniStyle) unset(content, key string) string {
	drop := map[int]bool{}
	lines, _, _ := s.walk(content, key, func(i int, _ string) { drop[i] = true })
	var out []string
	for i, l := range lines {
		if !drop[i] {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// plantConf sets key=value in path, remembering enough to revert precisely.
func plantConf(c *Ctx, s kv, path, key, value string) error {
	saveFile(c, "orig", path)
	cur := host.ReadString(c.Host, path)
	if v, ok := s.get(cur, key); ok {
		c.Stash["had"] = v
	}
	next := s.set(cur, key, value)
	c.Stash["planted"] = next
	return writeKeep(c.Host, path, next, 0o644)
}

// revertConf undoes plantConf. If nobody else touched the file the original is
// restored byte for byte; otherwise only our key is put back.
func revertConf(c *Ctx, s kv, path, key string) error {
	orig, ok := c.Stash["orig"]
	if !ok {
		return nil
	}
	cur := host.ReadString(c.Host, path)
	if cur == c.Stash["planted"] || orig == absent {
		return restoreFile(c, "orig", path)
	}
	if had, ok := c.Stash["had"]; ok {
		if v, present := s.get(cur, key); present && v == had {
			return nil // already back to the original value
		}
		cur = s.set(cur, key, had)
	} else {
		cur = s.unset(cur, key)
	}
	return writeKeep(c.Host, path, cur, 0o644)
}

// ---- expectation matching ----

var durRe = regexp.MustCompile(`^(\d+)([smhd]?)$`)

func numeric(s string) (float64, bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	if m := durRe.FindStringSubmatch(s); m != nil {
		n, _ := strconv.ParseFloat(m[1], 64)
		switch m[2] {
		case "m":
			n *= 60
		case "h":
			n *= 3600
		case "d":
			n *= 86400
		}
		return n, true
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// matches implements the small expectation language used by setting checks:
//
//	no            exact (case-insensitive)
//	yes|on        any of
//	<=4  >=14  <5  >0   numeric comparison (30s / 2m suffixes understood)
//	!=value       anything but
//	~regex        regular expression
//	!~regex       anything the regular expression does not match
func matches(expect, actual string) bool {
	e := strings.TrimSpace(expect)
	a := strings.TrimSpace(actual)
	if rhs, ok := strings.CutPrefix(e, "!~"); ok {
		re, err := regexp.Compile(strings.TrimSpace(rhs))
		return err == nil && !re.MatchString(a)
	}
	for _, op := range []string{"<=", ">=", "!=", "<", ">", "~"} {
		if !strings.HasPrefix(e, op) {
			continue
		}
		rhs := strings.TrimSpace(e[len(op):])
		switch op {
		case "!=":
			return !strings.EqualFold(a, rhs)
		case "~":
			re, err := regexp.Compile(rhs)
			return err == nil && re.MatchString(a)
		}
		x, ok1 := numeric(a)
		y, ok2 := numeric(rhs)
		if !ok1 || !ok2 {
			return false
		}
		switch op {
		case "<=":
			return x <= y
		case ">=":
			return x >= y
		case "<":
			return x < y
		default:
			return x > y
		}
	}
	for _, alt := range strings.Split(e, "|") {
		if strings.EqualFold(strings.TrimSpace(alt), a) {
			return true
		}
	}
	return false
}

// expectText renders an expectation for humans.
func expectText(e string) string {
	e = strings.TrimSpace(e)
	switch {
	case strings.HasPrefix(e, "<="):
		return "at most " + strings.TrimSpace(e[2:])
	case strings.HasPrefix(e, ">="):
		return "at least " + strings.TrimSpace(e[2:])
	case strings.HasPrefix(e, "!~"):
		return "a value not matching " + strings.TrimSpace(e[2:])
	case strings.HasPrefix(e, "!="):
		return "anything other than " + strings.TrimSpace(e[2:])
	case strings.HasPrefix(e, "~"):
		return "a value matching " + strings.TrimSpace(e[1:])
	}
	return strings.ReplaceAll(e, "|", " or ")
}

func expandHome(h host.Host, f *Facts, p string) string {
	if p == "~" {
		return host.HomeOf(h, f.You)
	}
	if strings.HasPrefix(p, "~") && !strings.ContainsAny(p, `/\`) {
		return host.HomeOf(h, p[1:])
	}
	if strings.HasPrefix(p, "~/") {
		return host.Join(h, host.HomeOf(h, f.You), strings.ReplaceAll(p[2:], "/", sepOf(h)))
	}
	if strings.HasPrefix(p, "~") {
		if i := strings.Index(p, "/"); i > 0 {
			return host.Join(h, host.HomeOf(h, p[1:i]), strings.ReplaceAll(p[i+1:], "/", sepOf(h)))
		}
	}
	return p
}

func sepOf(h host.Host) string {
	if h.OS() == "windows" {
		return `\`
	}
	return "/"
}

func ensureUser(c *Ctx, name string) error {
	if _, ok := host.FindUser(c.Host, name); ok {
		return nil
	}
	if err := c.Host.UserAdd(host.UserSpec{Name: name, UID: -1}); err != nil {
		return err
	}
	c.Stash["created_user"] = name
	return c.Host.SetPassword(name, "Bf!"+c.Rand.From("abcdefghjkmnpqrstuvwxyz23456789", 12), c.Rand.From("abcdefghijklmnop", 8))
}

func dropCreatedUser(c *Ctx) error {
	name := c.Stash["created_user"]
	if name == "" {
		return nil
	}
	if _, ok := host.FindUser(c.Host, name); ok {
		if err := c.Host.UserDel(name); err != nil {
			return err
		}
	}
	return nil
}

// hostErr reports a failure to read the account database, so that a check
// answers Unknown instead of mistaking "could not look" for "not there".
func hostErr(c *Ctx) (check.State, string, bool) {
	if _, err := c.Host.Users(); err != nil {
		return check.Unknown, "cannot read accounts: " + err.Error(), true
	}
	if _, err := c.Host.Groups(); err != nil {
		return check.Unknown, "cannot read groups: " + err.Error(), true
	}
	return 0, "", false
}

func ev(format string, a ...any) string { return fmt.Sprintf(format, a...) }

func str(name, help string, required bool) check.Param {
	return check.Param{Name: name, Kind: "string", Help: help, Required: required}
}
