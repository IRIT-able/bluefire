package checks

import (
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
