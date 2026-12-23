//go:build freebsd

package host

import (
	"os"
	"path/filepath"
	"testing"
)

// Needs root and a securelevel that lets root clear schg. It works on a file of
// its own in a temporary folder.
func TestChangesFilesWithTheImmutableFlag(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	b := &FreeBSD{}
	p := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(p, []byte("old"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := b.PolicySet("flags", p, "schg"); err != nil {
		t.Skip("schg cannot be set here: ", err)
	}
	t.Cleanup(func() { b.PolicySet("flags", p, "noschg") })
	flagged := func(step string) {
		t.Helper()
		if v, err := b.PolicyGet("flags", p); err != nil || v != "schg" && v != "schg,uarch" {
			t.Fatalf("%s: flags %q, %v; want schg kept", step, v, err)
		}
	}
	flagged("set")
	if os.WriteFile(p, []byte("x"), 0o555) == nil {
		t.Fatal("a plain write went through: the flag does nothing here")
	}
	if err := b.WriteFile(p, []byte("new"), 0o4555); err != nil {
		t.Fatal(err)
	}
	flagged("write")
	if d, _ := os.ReadFile(p); string(d) != "new" {
		t.Fatalf("content %q", d)
	}
	if err := b.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.Chown(p, "root", "wheel"); err != nil {
		t.Fatal(err)
	}
	flagged("chmod and chown")
	if fi, err := b.Stat(p); err != nil || fi.Mode != 0o755 {
		t.Fatalf("mode %o, %v", fi.Mode, err)
	}
	if err := b.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("still there: %v", err)
	}
}
