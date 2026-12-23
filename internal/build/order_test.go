package build

import (
	"strings"
	"testing"

	"bluefire/internal/scenario"
)

func TestOrderPlantsAptSourcesAfterEveryInstall(t *testing.T) {
	var cs []scenario.CheckDef
	for _, x := range []string{"forensics.question", "apt.security_repo", "service.required", "apt.rogue_source", "package.prohibited"} {
		cs = append(cs, scenario.CheckDef{ID: x, Type: x})
	}
	var got []string
	for _, c := range order(cs) {
		got = append(got, c.Type)
	}
	want := "service.required package.prohibited apt.security_repo apt.rogue_source forensics.question"
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}
