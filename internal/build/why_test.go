package build

import (
	"strings"
	"testing"

	"bluefire/internal/host"
)

type whyHost struct {
	host.Host
	os   string
	args []string
}

func (w *whyHost) OS() string { return w.os }
func (w *whyHost) Run(name string, args ...string) (string, int, error) {
	w.args = append([]string{name}, args...)
	return "line one\nline two\n", 1, nil
}

func TestServiceWhy(t *testing.T) {
	for _, os := range []string{"linux", "freebsd"} {
		w := &whyHost{os: os}
		got := serviceWhy(w, "web-server@1")
		if got != "    line one\n    line two" {
			t.Errorf("%s: %q", os, got)
		}
		if n := len(w.args); n != 5 || w.args[4] != "web-server@1" || strings.Contains(w.args[2], "web-server") {
			t.Errorf("%s: the name must reach the shell as an argument: %q", os, w.args)
		}
	}
	for _, c := range [][2]string{{"windows", "Spooler"}, {"linux", ""}, {"linux", "-x"}, {"freebsd", "a b"}} {
		w := &whyHost{os: c[0]}
		if got := serviceWhy(w, c[1]); got != "" || w.args != nil {
			t.Errorf("%v: ran %q, said %q", c, w.args, got)
		}
	}
}
