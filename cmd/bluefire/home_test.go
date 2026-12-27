package main

import (
	"os"
	"testing"
)

// A build started by the guest agent has no HOME: its commands get root's. One that is set stays, and Windows is left alone.
func TestSetHome(t *testing.T) {
	for _, c := range []struct{ goos, home, want string }{
		{"linux", "", "/root"}, {"freebsd", "", "/root"}, {"linux", "/home/x", "/home/x"}, {"windows", "", ""},
	} {
		t.Setenv("HOME", c.home)
		setHome(c.goos)
		if got := os.Getenv("HOME"); got != c.want {
			t.Errorf("%s with HOME=%q: got %q, want %q", c.goos, c.home, got, c.want)
		}
	}
}
