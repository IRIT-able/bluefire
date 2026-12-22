// Package check defines what a check module is and keeps the registry of
// check types. See docs/DESIGN.md §3 and docs/NEW_CHECK.md.
package check

import (
	"fmt"
	"sort"
	"strings"

	"bluefire/internal/host"
	"bluefire/internal/rng"
)

type State int

const (
	Unknown State = iota // the check could not be evaluated
	Pass                 // machine is in the good state
	Fail                 // machine is in the bad state
)

func (s State) String() string { return [...]string{"unknown", "pass", "fail"}[s] }

// Desc is everything the README, answer key, plan and validator need to know.
type Desc struct {
	Title   string   // answer-key / report line, e.g. "Unauthorized user mallory removed"
	Fix     string   // how a competitor fixes (or avoids) it
	Changes []string // what Inject does, for the dry-run plan
	Dedupe  string   // identity of the scored fact; two checks with one key never both score
	Also    []string // further identities the same competitor action would satisfy (a service's package)
	Task    string   // explicit README task ("Create a group called …"), if any
	Prose   string   // sentence woven into the README story, if any
	Inert   string   // set for planted malware stand-ins: why it is harmless
	// Forensics questions only. Answers holds the accepted plaintext answers
	// and is empty once the parameters have been sealed.
	Question string
	Answers  []string
}

// Keys returns every identity of the scored fact.
func (d Desc) Keys() []string {
	if d.Dedupe == "" {
		return d.Also
	}
	return append([]string{d.Dedupe}, d.Also...)
}

// Ctx is passed to Inject, Check and Revert.
type Ctx struct {
	Host  host.Host
	Stash map[string]string // per-check journal: written by Inject, read by Check/Revert
	Rand  *rng.Stream       // per-check deterministic stream (Inject only)
}

// Module is one concrete check. All four methods are mandatory.
type Module interface {
	Describe() Desc
	Inject(c *Ctx) error
	Check(c *Ctx) (State, string)
	Revert(c *Ctx) error
}

// AfterCleanup is implemented by modules whose evidence the build's final
// cleanup would destroy (it clears the event logs): the build calls it once
// more after the cleanup, with the unsealed parameters and the same stash.
type AfterCleanup interface {
	AfterCleanup(c *Ctx) error
}

// NeedsInstaller is implemented by modules whose Inject cannot work without a file in packages.msi_cache
// (others fall back to a stand-in). `bluefire validate --installers DIR` finds a missing one before a VM exists.
type NeedsInstaller interface {
	Installer() string // the name host.FindInstaller looks up
}

// Account is an authorized administrator listed in the README.
type Account struct {
	Name     string `json:"name" yaml:"name"`
	Password string `json:"password,omitempty" yaml:"password,omitempty"`
}

// Facts are the scenario-level statements modules may consult.
type Facts struct {
	OS               string    `json:"os"` // linux | windows | freebsd
	Distro           string    `json:"distro"`
	You              string    `json:"you"`
	Admins           []Account `json:"admins"`
	Users            []string  `json:"users"`
	CriticalServices []string  `json:"critical_services"`
	Required         []string  `json:"required"`
	AuthorizedTools  []string  `json:"authorized_tools"`
	Firewall         string    `json:"firewall"`
	RoutesTraffic    bool      `json:"routes_traffic"`
	BusinessDirs     []string  `json:"business_dirs"`
	BindAddr         string    `json:"bind_addr"`        // where inert listeners bind
	Domain           string    `json:"domain,omitempty"` // set: the machine is promoted to the domain controller of this AD domain
}

func (f *Facts) IsAuthorized(user string) bool {
	if strings.EqualFold(user, f.You) {
		return true
	}
	for _, a := range f.Admins {
		if strings.EqualFold(a.Name, user) {
			return true
		}
	}
	for _, u := range f.Users {
		if strings.EqualFold(u, user) {
			return true
		}
	}
	return false
}

func (f *Facts) IsAdmin(user string) bool {
	if strings.EqualFold(user, f.You) {
		return true
	}
	for _, a := range f.Admins {
		if strings.EqualFold(a.Name, user) {
			return true
		}
	}
	return false
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if strings.EqualFold(x, y) {
			return true
		}
	}
	return false
}

func (f *Facts) IsCritical(svc string) bool { return has(f.CriticalServices, svc) }
func (f *Facts) IsRequired(pkg string) bool {
	return has(f.Required, pkg) || has(f.AuthorizedTools, pkg)
}

// Param declares one parameter of a check type. The declaration drives the
// JSON Schema, the builder UI form and defaulting.
type Param struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // string | text | int | bool | list | enum
	Enum     []string `json:"enum,omitempty"`
	Required bool     `json:"required,omitempty"`
	Default  any      `json:"default,omitempty"`
	Help     string   `json:"help"`
}

// Params are a check's resolved parameters.
type Params map[string]any

func (p Params) Str(k string) string {
	switch v := p[k].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

func (p Params) Int(k string) int {
	switch v := p[k].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n := 0
		fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

func (p Params) Bool(k string) bool { b, _ := p[k].(bool); return b }

func (p Params) List(k string) []string {
	switch v := p[k].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, len(v))
		for i, x := range v {
			out[i] = fmt.Sprint(x)
		}
		return out
	}
	return nil
}

// Fixture is a sample use of a type that the lifecycle harness can run on any host.
type Fixture struct {
	Name   string
	OS     string // "" = every OS the type supports
	Params Params
	Facts  *Facts                  // nil = DefaultFacts(os)
	Setup  func(h host.Host) error // optional precondition (must be undone by Teardown on real hosts)
	Fix    func(h host.Host) error // what a competitor would do (scored types)
	Break  func(h host.Host) error // what a careless competitor would do (penalty types)
	// Restore undoes Break (optional). When set, the harness also verifies the
	// "penalty cleared" transition: Break → Fail → Restore → Pass.
	Restore func(h host.Host) error
	// FakeOnly marks fixtures whose Fix needs something a throwaway real host cannot offer.
	FakeOnly bool
	// KeepsFix marks fixtures where the competitor's fix is a lasting change that
	// Revert has no business undoing, so the before/after comparison is skipped.
	KeepsFix bool
}

// Type is a registered kind of check.
type Type struct {
	Name     string
	Category string
	Summary  string
	OS       []string // "linux", "windows", "freebsd"
	Penalty  bool     // true: a "don't break it" check (negative points)
	Params   []Param
	// Validate reports contradictions between the parameters and the scenario facts.
	Validate func(p Params, f *Facts) []string
	New      func(p Params, f *Facts) Module
	// Seal rewrites params so they hold no plaintext answers (forensics). Optional.
	Seal     func(p Params) Params
	Fixtures []Fixture
}

func (t *Type) Supports(os string) bool {
	for _, o := range t.OS {
		if o == os {
			return true
		}
	}
	return false
}

var registry = map[string]*Type{}

// Register adds a type. It panics on an incomplete type so that a module
// without fixtures cannot ship.
func Register(t *Type) {
	switch {
	case t.Name == "" || t.Category == "" || t.Summary == "":
		panic("check type needs Name, Category and Summary: " + t.Name)
	case t.New == nil:
		panic("check type " + t.Name + " has no constructor")
	case len(t.OS) == 0:
		panic("check type " + t.Name + " lists no OS")
	case len(t.Fixtures) == 0:
		panic("check type " + t.Name + " has no fixtures; the harness cannot test it")
	case registry[t.Name] != nil:
		panic("duplicate check type " + t.Name)
	}
	for _, fx := range t.Fixtures {
		if t.Penalty && fx.Break == nil {
			panic("penalty type " + t.Name + " fixture " + fx.Name + " needs Break")
		}
		if !t.Penalty && fx.Fix == nil {
			panic("scored type " + t.Name + " fixture " + fx.Name + " needs Fix")
		}
	}
	registry[t.Name] = t
}

func Lookup(name string) *Type { return registry[name] }

func Types() []*Type {
	var out []*Type
	for _, t := range registry {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// WithDefaults returns params with declared defaults filled in.
func (t *Type) WithDefaults(p Params) Params {
	out := Params{}
	for k, v := range p {
		out[k] = v
	}
	for _, d := range t.Params {
		if _, ok := out[d.Name]; !ok && d.Default != nil {
			out[d.Name] = d.Default
		}
	}
	return out
}

// Schema returns the JSON Schema fragment for this type's params.
func (t *Type) Schema() map[string]any {
	props := map[string]any{}
	var req []any
	for _, p := range t.Params {
		s := map[string]any{"description": p.Help}
		switch p.Kind {
		case "int":
			s["type"] = "integer"
		case "bool":
			s["type"] = "boolean"
		case "list":
			s["type"] = "array"
			s["items"] = map[string]any{"type": []any{"string", "integer"}}
		case "enum":
			s["type"] = "string"
			var e []any
			for _, x := range p.Enum {
				e = append(e, x)
			}
			s["enum"] = e
		default:
			s["type"] = []any{"string", "integer", "number", "boolean"}
		}
		if p.Default != nil {
			s["default"] = p.Default
		}
		props[p.Name] = s
		if p.Required {
			req = append(req, p.Name)
		}
	}
	out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(req) > 0 {
		out["required"] = req
	}
	return out
}

// DefaultFacts is the scenario the fixtures assume.
func DefaultFacts(os string) *Facts {
	f := &Facts{OS: os, You: "kestrel", Admins: []Account{{Name: "orla", Password: "Tide#Lantern42"}},
		Users: []string{"tobias", "mina"}, Firewall: "ufw", BindAddr: "127.0.0.1"}
	switch os {
	case "windows":
		f.Firewall = "windows"
	case "freebsd":
		f.Firewall = "pf"
	}
	return f
}
