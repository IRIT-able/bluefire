package checks

import (
	"errors"
	"testing"

	"bluefire/internal/check"
	"bluefire/internal/host"
	"bluefire/internal/rng"
)

var errBlind = errors.New("the system did not answer")

// blindHost is a machine that answers no question: a domain controller whose directory is still starting, a
// PowerShell that timed out.
type blindHost struct{ host.Host }

func (blindHost) Users() ([]host.User, error)                 { return nil, errBlind }
func (blindHost) Groups() ([]host.Group, error)               { return nil, errBlind }
func (blindHost) PasswordIs(string, string) (bool, error)     { return false, errBlind }
func (blindHost) Service(string) (host.Service, error)        { return host.Service{}, errBlind }
func (blindHost) Package(string) (bool, string, error)        { return false, "", errBlind }
func (blindHost) PolicyGet(string, string) (string, error)    { return "", errBlind }
func (blindHost) RegGet(string, string) (string, bool, error) { return "", false, errBlind }
func (blindHost) Run(string, ...string) (string, int, error)  { return "", -1, errBlind }

// TestUnreadableIsNotFixed: right after the plant a check fails; when the machine then stops answering, the check
// must say Unknown (the engine keeps the last state) and never award points for something it could not look at.
func TestUnreadableIsNotFixed(t *testing.T) {
	for _, ty := range check.Types() {
		for _, fx := range ty.Fixtures {
			for _, os := range ty.OS {
				if fx.OS != "" && fx.OS != os {
					continue
				}
				t.Run(ty.Name+"/"+fx.Name+"/"+os, func(t *testing.T) {
					h := fakeFor(os)
					facts := check.DefaultFacts(os)
					if fx.Facts != nil {
						f := *fx.Facts
						f.OS, f.BindAddr = os, "127.0.0.1"
						facts = &f
					}
					if fx.Setup != nil {
						if err := fx.Setup(h); err != nil {
							t.Fatal(err)
						}
					}
					m := ty.New(ty.WithDefaults(fx.Params), facts)
					c := &check.Ctx{Host: h, Stash: map[string]string{}, Rand: rng.New(1).Stream("unreadable/" + ty.Name)}
					if err := m.Inject(c); err != nil {
						t.Fatal(err)
					}
					was, _ := m.Check(c)
					blind := *c
					blind.Host = blindHost{h}
					if st, ev := m.Check(&blind); st != was && st != check.Unknown {
						t.Errorf("%v before, %v (%s) once nothing can be read", was, st, ev)
					}
				})
			}
		}
	}
}

// The file is deleted but its launcher cannot be read: half a fix, not a whole one.
func TestRenamedToolLauncherUnreadable(t *testing.T) {
	for _, via := range []string{"run_key", "task"} {
		h := fakeFor("windows")
		m := &renamedTool{name: "svchosts.exe", via: via}
		c := &check.Ctx{Host: h, Stash: map[string]string{}, Rand: rng.New(1).Stream("unreadable")}
		if err := m.Inject(c); err != nil {
			t.Fatal(err)
		}
		if err := h.Remove(m.path()); err != nil {
			t.Fatal(err)
		}
		c.Host = blindHost{h}
		if st, ev := m.Check(c); st != check.Unknown {
			t.Errorf("%s: %v (%s), want Unknown", via, st, ev)
		}
	}
}
