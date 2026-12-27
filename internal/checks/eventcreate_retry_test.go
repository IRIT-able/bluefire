package checks

import (
	"testing"
	"time"

	"bluefire/internal/host"
)

type deniedHost struct {
	host.Host
	fails, runs int
}

func (d *deniedHost) Run(string, ...string) (string, int, error) {
	if d.runs++; d.runs <= d.fails {
		return "ERROR: Access is denied.", 1, nil
	}
	return "SUCCESS", 0, nil
}

func TestEventcreateIsTriedAgain(t *testing.T) {
	defer func(d time.Duration) { eventRetryWait = d }(eventRetryWait)
	eventRetryWait = 0
	for _, c := range []struct {
		fails, runs int
		ok          bool
	}{{0, 1, true}, {3, 4, true}, {9, 5, false}} {
		h := &deniedHost{fails: c.fails}
		err := (&evtForensic{message: "m", level: "warning", source: "App", id: 7}).writeEvent(&Ctx{Host: h})
		if (err == nil) != c.ok || h.runs != c.runs {
			t.Errorf("%d failures: %d runs, %v", c.fails, h.runs, err)
		}
	}
}
