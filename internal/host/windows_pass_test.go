//go:build windows

package host

import (
	"testing"
	"time"
)

// Within a scoring pass each distinct query runs once; outside one (builds, selftest) never cached.
func TestPassCachesQueries(t *testing.T) {
	w := &Windows{}
	q := `[guid]::NewGuid().ToString()`
	a, _ := w.ps(q)
	b, _ := w.ps(q)
	if a == "" || a == b {
		t.Fatalf("outside a pass every query must run: %q %q", a, b)
	}
	w.BeginPass()
	c, _ := w.ps(q)
	if d, _ := w.ps(q); c != d {
		t.Fatalf("inside a pass a query must run once: %q %q", c, d)
	}
	w.BeginPass()
	if e, _ := w.ps(q); e == c {
		t.Fatal("a new pass must query again")
	}
	w.EndPass()
	if f, _ := w.ps(q); f == c {
		t.Fatal("after EndPass every query must run again")
	} else if g, _ := w.ps(q); f == g {
		t.Fatal("after EndPass nothing may be cached")
	}

	// The queries most checks share (read-only): the second call in a pass is free.
	for _, f := range []struct {
		name string
		call func() error
	}{
		{"Users", func() error { _, err := w.Users(); return err }},
		{"Groups", func() error { _, err := w.Groups(); return err }},
	} {
		t0 := time.Now()
		if err := f.call(); err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		first := time.Since(t0)
		t0 = time.Now()
		f.call()
		t.Logf("%s: first %v, cached %v", f.name, first.Round(time.Millisecond), time.Since(t0).Round(time.Millisecond))
	}
}
