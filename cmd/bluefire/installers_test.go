package main

import (
	"os"
	"path/filepath"
	"testing"
)

// validate --installers exits 3 when the build would fail for want of an installer, 0 when it is there,
// and the plain command never looks.
func TestValidateInstallers(t *testing.T) {
	const scen = "../../scenarios/windows11-school-hard.yaml"
	dir := t.TempDir()
	if rc := cmdValidate([]string{scen}); rc != 0 {
		t.Fatalf("plain validate: %d", rc)
	}
	if rc := cmdValidate([]string{scen, "--installers", dir}); rc != 3 {
		t.Fatalf("empty installers dir: %d, want 3", rc)
	}
	os.WriteFile(filepath.Join(dir, "LibreOffice_7.6.7.2_Win_x86-64.msi"), nil, 0o644)
	if rc := cmdValidate([]string{scen, "--installers", dir}); rc != 0 {
		t.Fatalf("installer present: %d, want 0", rc)
	}
	if rc := cmdValidate([]string{"../../scenarios/debian12-hard.yaml", "--installers", t.TempDir()}); rc != 0 {
		t.Fatalf("a scenario that needs none: %d, want 0", rc)
	}
}
