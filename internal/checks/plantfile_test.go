package checks

import (
	"strings"
	"testing"

	"bluefire/internal/host"
)

// FreeBSD creates an empty /var/mail/<user> with each new account: planting mail there must work, but a mailbox with
// mail in it, or any other existing file, is still left alone.
func TestPlantFileEmptyMailbox(t *testing.T) {
	h := host.NewFakeFreeBSD()
	c := &Ctx{Host: h, Stash: map[string]string{}}
	h.WriteFile("/var/mail/pat", nil, 0o600)
	if err := plantFile(c, "ev", "/var/mail/pat", []byte("From x\n"), 0o644, ""); err != nil {
		t.Fatalf("empty mailbox refused: %v", err)
	}
	if b, _ := h.ReadFile("/var/mail/pat"); string(b) != "From x\n" {
		t.Fatalf("mail not planted: %q", b)
	}
	if err := plantFile(c, "ev2", "/var/mail/pat", []byte("y"), 0o644, ""); err == nil {
		t.Fatal("overwrote a mailbox with mail in it")
	}
	h.WriteFile("/etc/empty.conf", nil, 0o644)
	if err := plantFile(c, "ev3", "/etc/empty.conf", []byte("y"), 0o644, ""); err == nil {
		t.Fatal("overwrote an empty file outside /var/mail")
	}
}

// A new account's untouched copy of a skeleton file may be replaced and comes back on Revert; an edited one, or the
// same text outside a home folder, is left alone.
func TestPlantFileStockHomeFile(t *testing.T) {
	for _, tc := range []struct {
		h          host.Host
		skel, name string
	}{{host.NewFakeFreeBSD(), "/usr/share/skel/dot.mailrc", ".mailrc"}, {host.NewFakeLinux("debian", "12"), "/etc/skel/.bashrc", ".bashrc"},
		{host.NewFakeLinux("mint", "21.3"), "/etc/skel/.config/exampleapp/servers.conf", ".config/exampleapp/servers.conf"}} {
		h, c := tc.h, &Ctx{Host: tc.h, Stash: map[string]string{}}
		us, _ := h.Users()
		home := ""
		for _, u := range us {
			if strings.HasPrefix(u.Home, "/home/") {
				home = u.Home
			}
		}
		if home == "" {
			t.Fatal("the fake machine has no user in /home")
		}
		p := home + "/" + tc.name
		h.WriteFile(tc.skel, []byte("set ask\n"), 0o644)
		h.WriteFile(p, []byte("set ask\n"), 0o644)
		h.WriteFile("/etc/"+tc.name, []byte("set ask\n"), 0o644)
		if err := plantFile(c, "x", "/etc/"+tc.name, []byte("y"), 0o644, ""); err == nil {
			t.Error("overwrote a file outside a home folder")
		}
		if err := plantFile(c, "ev", p, []byte("planted\n"), 0o644, ""); err != nil {
			t.Fatalf("stock file refused: %v", err)
		}
		if err := plantFile(&Ctx{Host: h, Stash: map[string]string{}}, "ev", p, []byte("again"), 0o644, ""); err == nil {
			t.Error("overwrote an edited file")
		}
		if err := unplantFile(c, "ev"); err != nil || host.ReadString(h, p) != "set ask\n" {
			t.Errorf("not restored: %v %q", err, host.ReadString(h, p))
		}
	}
}

// A package's sample file with exactly the wanted content may be "planted"; one that differs may not. Revert keeps it.
func TestPlantFileSameContent(t *testing.T) {
	h := host.NewFakeLinux("debian", "12")
	c := &Ctx{Host: h, Stash: map[string]string{}}
	const p, body = "/etc/exampled/clients/sample", "password = example\n"
	h.WriteFile(p, []byte(body), 0o644)
	if err := plantFile(c, "x", p, []byte("password = other\n"), 0o600, ""); err == nil {
		t.Error("overwrote a file with other content")
	}
	if err := plantFile(c, "x", p, []byte(body), 0o600, ""); err != nil {
		t.Fatalf("identical file refused: %v", err)
	}
	if err := unplantFile(c, "x"); err != nil || host.ReadString(h, p) != body {
		t.Errorf("revert lost the package's file: %v %q", err, host.ReadString(h, p))
	}
}
