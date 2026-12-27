package checks

import (
	"strconv"
	"strings"
	"time"

	"bluefire/internal/check"
)

// Windows forensics whose evidence is not a plain file: an NTFS alternate data
// stream, or an entry in the Application event log.

// adsForensic plants an innocent cover file whose alternate data stream holds
// the message; the question names the file but not the stream.
type adsForensic struct {
	*forensic
	stream, secret string
}

func (m *adsForensic) Describe() Desc {
	d := m.forensic.Describe()
	d.Changes = append(d.Changes, "write the message to the alternate data stream "+m.evPath+":"+m.stream)
	return d
}
func (m *adsForensic) Inject(c *Ctx) error {
	if err := m.forensic.Inject(c); err != nil {
		return err
	}
	if m.secret == "" { // sealed: nothing to plant (preview only)
		return nil
	}
	p := expandHome(c.Host, m.f, m.evPath)
	return c.Host.WriteFile(p+":"+m.stream, []byte(m.secret+"\r\n"), 0o644)
}

func (m *adsForensic) Revert(c *Ctx) error {
	if p := c.Stash["ev.path"]; p != "" {
		if err := c.Host.Remove(p + ":" + m.stream); err != nil {
			return err
		}
	}
	return m.forensic.Revert(c)
}

// evtForensic writes one entry to the Application event log; the question
// says where to look, the answer is in the entry's text.
type evtForensic struct {
	*forensic
	source, level, message string
	id                     int
}

func (m *evtForensic) Describe() Desc {
	d := m.forensic.Describe()
	d.Changes = append(d.Changes, "write a "+strings.ToLower(m.level)+" event "+strconv.Itoa(m.id)+" from source "+m.source+" to the Application log")
	return d
}
func (m *evtForensic) Inject(c *Ctx) error {
	if err := m.forensic.Inject(c); err != nil {
		return err
	}
	return m.writeEvent(c)
}

// AfterCleanup writes the event again: the build's last step clears the
// event logs so they do not give the answers away, and the evidence with them.
func (m *evtForensic) AfterCleanup(c *Ctx) error { return m.writeEvent(c) }

var eventRetryWait = 5 * time.Second

func (m *evtForensic) writeEvent(c *Ctx) error {
	if m.message == "" {
		return nil
	}
	// "Access is denied" comes and goes on a busy machine, for the same event on the same image: a few more tries before the build ends.
	for try := 1; ; try++ {
		out, code, err := c.Host.Run("eventcreate.exe", "/L", "APPLICATION", "/T", strings.ToUpper(m.level), "/SO", m.source,
			"/ID", strconv.Itoa(m.id), "/D", m.message)
		if err == nil && code == 0 {
			return nil
		}
		if try == 5 {
			return ev2("eventcreate failed %d times (exit %d): %s", try, code, strings.TrimSpace(out))
		}
		time.Sleep(eventRetryWait)
	}
}

// An event cannot be taken back out of a log; Revert removes the question only.

func init() {
	num := check.Param{Name: "number", Kind: "int", Help: "Question number (assigned automatically in file order when omitted)."}
	check.Register(&check.Type{
		Name: "forensics.ads", Category: "Forensics", OS: windows,
		Summary: "Plants an ordinary-looking file whose NTFS alternate data stream holds a message, and asks what the hidden message says.",
		Params: []check.Param{num, str("secret", "The hidden message (use a ${var} so it follows the seed).", true),
			str("path", "The cover file, e.g. ~user/Documents/notes.txt.", true),
			{Name: "stream", Kind: "string", Default: "notes", Help: "Name of the alternate data stream."},
			{Name: "cover", Kind: "text", Default: "Nothing to see here.\r\n", Help: "Visible content of the cover file."}},
		Validate: func(p P, f *Facts) []string {
			if s := p.Str("stream"); s == "" || strings.ContainsAny(s, `:\/"`) {
				return []string{"stream must be a plain name without : \\ / or quotes"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			q := "The file " + p.Str("path") + " hides a message somewhere other than its visible content. What does the hidden message say?"
			cover := p.Str("cover")
			m := &forensic{n: max(p.Int("number"), 1), question: q, hashes: hashList(p), f: f, evPath: p.Str("path"),
				evData: func(*Ctx) []byte { return []byte(cover) },
				fix:    "The message is in an NTFS alternate data stream: `Get-Item <file> -Stream *` lists it, `Get-Content <file> -Stream " + p.Str("stream") + "` reads it (or `dir /r`)."}
			if s := p.Str("secret"); s != "" {
				m.answers = []string{s}
			}
			return &adsForensic{forensic: m, stream: p.Str("stream"), secret: p.Str("secret")}
		},
		Seal: func(p P) P {
			q := "The file " + p.Str("path") + " hides a message somewhere other than its visible content. What does the hidden message say?"
			return sealAnswers(q, []string{p.Str("secret")}, p, "secret")
		},
		Fixtures: []check.Fixture{{Name: "read", Params: P{"number": 3, "secret": "the key is under the mat", "path": `C:\Users\Public\Documents\readme.txt`},
			Fix: answerFile(3, "The key is under the mat")}},
	})
	check.Register(&check.Type{
		Name: "forensics.eventlog", Category: "Forensics", OS: windows,
		Summary: "Writes one entry to the Application event log and asks a question answered by its text (use ${vars} so it follows the seed).",
		Params: []check.Param{num, {Name: "question", Kind: "text", Required: true, Help: "Question text; say which log, source or event ID to look at."},
			{Name: "answers", Kind: "list", Required: true, Help: "Accepted answers."},
			str("message", "Text of the event; it must contain the answer.", true),
			{Name: "source", Kind: "string", Default: "Application Error Reporting", Help: "Event source name."},
			{Name: "id", Kind: "int", Default: 411, Help: "Event ID (1-1000)."},
			{Name: "level", Kind: "enum", Enum: []string{"information", "warning", "error"}, Default: "warning", Help: "Event level."}},
		Validate: func(p P, f *Facts) []string {
			var errs []string
			if id := p.Int("id"); id < 1 || id > 1000 {
				errs = append(errs, "id must be between 1 and 1000 (eventcreate's range)")
			}
			if len(p.List("answers")) == 0 {
				errs = append(errs, "the question needs at least one accepted answer")
			}
			return errs
		},
		New: func(p P, f *Facts) check.Module {
			m := &forensic{n: max(p.Int("number"), 1), question: p.Str("question"), answers: p.List("answers"), hashes: hashList(p), f: f,
				fix: "Event Viewer → Windows Logs → Application (or `Get-WinEvent -LogName Application | Where-Object Id -eq " + strconv.Itoa(p.Int("id")) + "`)."}
			return &evtForensic{forensic: m, source: p.Str("source"), level: p.Str("level"), message: p.Str("message"), id: p.Int("id")}
		},
		Seal: func(p P) P { return sealAnswers(p.Str("question"), p.List("answers"), p, "message") },
		Fixtures: []check.Fixture{{Name: "event", Params: P{"number": 4, "question": "Which account did the relay agent log on as?", "answers": []any{"svc_relay"},
			"message": "Relay agent logged on as svc_relay"}, Fix: answerFile(4, "svc_relay")}},
	})
}
