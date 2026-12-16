package checks

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Markers let a scenario write evidence or a planted line in an encoded form
// while keeping the readable text (and the answer) in the YAML:
//
//	{{b64:text}}       base64 of the UTF-8 text
//	{{psenc:text}}     base64 of the UTF-16LE text (PowerShell -EncodedCommand)
//	{{hex:text}}       lowercase hex of the UTF-8 text
//	{{rot13:text}}     ROT13
//	{{url:text}}       every byte percent-encoded (%41%42…)
//	{{epoch:RFC3339}}  Unix time in seconds
//	{{filetime:RFC3339}} Windows FILETIME (100 ns ticks since 1601-01-01 UTC)
//	{{cpassword:text}} a Group Policy Preferences cpassword (AES-256 with the published key)
var markerRe = regexp.MustCompile(`(?s)\{\{(b64|psenc|hex|rot13|url|epoch|filetime|cpassword):(.*?)\}\}`)

func renderMarkers(s string) string {
	return markerRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := markerRe.FindStringSubmatch(m)
		out, err := renderMarker(sub[1], sub[2])
		if err != nil {
			return m
		}
		return out
	})
}

// markerErrors reports markers that cannot be rendered (a bad timestamp).
func markerErrors(s string) []string {
	var out []string
	for _, sub := range markerRe.FindAllStringSubmatch(s, -1) {
		if _, err := renderMarker(sub[1], sub[2]); err != nil {
			out = append(out, fmt.Sprintf("marker {{%s:…}}: %v", sub[1], err))
		}
	}
	return out
}

func renderMarker(kind, text string) (string, error) {
	switch kind {
	case "b64":
		return base64.StdEncoding.EncodeToString([]byte(text)), nil
	case "psenc":
		return base64.StdEncoding.EncodeToString(utf16le(text)), nil
	case "hex":
		return hex.EncodeToString([]byte(text)), nil
	case "rot13":
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, text), nil
	case "url":
		var b strings.Builder
		for _, c := range []byte(text) {
			fmt.Fprintf(&b, "%%%02X", c)
		}
		return b.String(), nil
	case "epoch", "filetime":
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
		if err != nil {
			return "", fmt.Errorf("want an RFC 3339 time such as 2026-03-02T03:14:00Z")
		}
		if kind == "epoch" {
			return strconv.FormatInt(t.Unix(), 10), nil
		}
		return strconv.FormatInt((t.Unix()+11644473600)*10000000+int64(t.Nanosecond()/100), 10), nil
	case "cpassword":
		return gppEncrypt(text), nil
	}
	return "", fmt.Errorf("unknown marker")
}

// gppKey is the AES key Microsoft published for Group Policy Preferences
// passwords (MS-GPPREF 2.2.1.1.4), which is why a cpassword is no secret.
var gppKey = []byte{0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
	0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b}

func gppEncrypt(plain string) string {
	data := utf16le(plain)
	pad := aes.BlockSize - len(data)%aes.BlockSize
	data = append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
	blk, _ := aes.NewCipher(gppKey)
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(blk, make([]byte, aes.BlockSize)).CryptBlocks(out, data)
	return strings.TrimRight(base64.StdEncoding.EncodeToString(out), "=")
}

// gppDecrypt reverses gppEncrypt (tests and the answer key).
func gppDecrypt(c string) (string, error) {
	if m := len(c) % 4; m != 0 {
		c += strings.Repeat("=", 4-m)
	}
	raw, err := base64.StdEncoding.DecodeString(c)
	if err != nil || len(raw)%aes.BlockSize != 0 || len(raw) == 0 {
		return "", fmt.Errorf("not a cpassword")
	}
	blk, _ := aes.NewCipher(gppKey)
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(blk, make([]byte, aes.BlockSize)).CryptBlocks(out, raw)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize {
		return "", fmt.Errorf("bad padding")
	}
	out = out[:len(out)-pad]
	u := make([]uint16, len(out)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(out[2*i:])
	}
	return string(utf16.Decode(u)), nil
}

// sqliteHistory writes a small browser history database: Chrome/Edge's
// History (table urls, times in µs since 1601) when the file is named
// History, otherwise Firefox's places.sqlite (table moz_places, µs since
// 1970). content has one visit per line: "url | title | RFC3339 time".
// Everything fits in two 4 KiB pages; sqlite3, DB Browser and `strings` read it.
func sqliteHistory(path, content string) ([]byte, error) {
	chrome := strings.EqualFold(base(strings.ReplaceAll(path, `\`, "/")), "History")
	table, sql := "moz_places", "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER)"
	if chrome {
		table, sql = "urls", "CREATE TABLE urls(id INTEGER PRIMARY KEY,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL)"
	}
	var rows [][]byte
	id := int64(0)
	for _, l := range strings.Split(content, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		parts := strings.Split(l, "|")
		if len(parts) != 3 {
			return nil, fmt.Errorf("history line %q: want \"url | title | time\"", l)
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(parts[2]))
		if err != nil {
			return nil, fmt.Errorf("history line %q: time must be RFC 3339", l)
		}
		us := t.UnixMicro()
		if chrome {
			us += 11644473600 * 1000000
		}
		id++
		rows = append(rows, sqlCell(id, nil, strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), int64(1), us))
	}
	const ps = 4096
	master := sqlCell(1, "table", table, table, int64(2), sql)
	p1, err := sqlLeaf(ps, 100, [][]byte{master})
	if err != nil {
		return nil, err
	}
	p2, err := sqlLeaf(ps, 0, rows)
	if err != nil {
		return nil, err
	}
	h := p1[:100]
	copy(h, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(h[16:], ps)
	h[18], h[19], h[20], h[21], h[22], h[23] = 1, 1, 0, 64, 32, 32
	binary.BigEndian.PutUint32(h[24:], 1) // change counter
	binary.BigEndian.PutUint32(h[28:], 2) // pages
	binary.BigEndian.PutUint32(h[40:], 1) // schema cookie
	binary.BigEndian.PutUint32(h[44:], 4) // schema format
	binary.BigEndian.PutUint32(h[56:], 1) // UTF-8
	binary.BigEndian.PutUint32(h[92:], 1)
	binary.BigEndian.PutUint32(h[96:], 3045001)
	return append(p1, p2...), nil
}

// sqlCell encodes one table b-tree leaf cell: payload size, rowid, record.
// A nil value is NULL (the INTEGER PRIMARY KEY column, stored as the rowid).
func sqlCell(rowid int64, vals ...any) []byte {
	var types, body []byte
	for _, v := range vals {
		switch x := v.(type) {
		case nil:
			types = append(types, sqlVarint(0)...)
		case string:
			types = append(types, sqlVarint(uint64(13+2*len(x)))...)
			body = append(body, x...)
		case int64:
			if x >= -128 && x <= 127 {
				types = append(types, 1)
				body = append(body, byte(int8(x)))
			} else {
				types = append(types, 6)
				body = binary.BigEndian.AppendUint64(body, uint64(x))
			}
		}
	}
	rec := append(sqlVarint(uint64(len(types)+1)), types...)
	rec = append(rec, body...)
	cell := append(sqlVarint(uint64(len(rec))), sqlVarint(uint64(rowid))...)
	return append(cell, rec...)
}

func sqlLeaf(size, off int, cells [][]byte) ([]byte, error) {
	page := make([]byte, size)
	top := size
	ptr := off + 8
	for i, c := range cells {
		if len(c) > size-35-10 {
			return nil, fmt.Errorf("history entry too long")
		}
		top -= len(c)
		if top < ptr+2*len(cells) {
			return nil, fmt.Errorf("history too long for one page (keep it under ~3.5 KB)")
		}
		copy(page[top:], c)
		binary.BigEndian.PutUint16(page[ptr+2*i:], uint16(top))
	}
	page[off] = 0x0d
	binary.BigEndian.PutUint16(page[off+3:], uint16(len(cells)))
	binary.BigEndian.PutUint16(page[off+5:], uint16(top))
	return page, nil
}

func sqlVarint(v uint64) []byte {
	if v <= 0x7f {
		return []byte{byte(v)}
	}
	var tmp []byte
	for v > 0 {
		tmp = append(tmp, byte(v&0x7f))
		v >>= 7
	}
	out := make([]byte, len(tmp))
	for i := range tmp {
		b := tmp[len(tmp)-1-i]
		if i < len(tmp)-1 {
			b |= 0x80
		}
		out[i] = b
	}
	return out
}
