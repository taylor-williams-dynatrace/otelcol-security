package feeds

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strings"
	"time"
)

// csvRow gives name-based access to a CSV record.
type csvRow struct {
	idx    map[string]int
	record []string
}

func (r csvRow) get(name string) string {
	i, ok := r.idx[name]
	if !ok || i >= len(r.record) {
		return ""
	}
	return strings.TrimSpace(r.record[i])
}

// parseCSVExport parses the abuse.ch CSV export layout: '#' comment lines,
// where the last comment line before the data holds the column header
// (e.g. "# id,dateadded,url,..."), followed by optionally quoted rows.
// If no header comment is found, defaultHeader is used. requiredCol must be
// present in the resolved header.
func parseCSVExport(body []byte, defaultHeader []string, requiredCol string, fn func(csvRow)) error {
	var header []string
	var data bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			if cols := headerFromComment(trimmed, requiredCol); cols != nil {
				header = cols
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		data.WriteString(line)
		data.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if header == nil {
		header = defaultHeader
	}
	idx := make(map[string]int, len(header))
	for i, h := range header {
		idx[normalizeCol(h)] = i
	}
	if _, ok := idx[requiredCol]; !ok {
		return errors.New("CSV header is missing column " + requiredCol)
	}

	r := csv.NewReader(&data)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true // MalwareBazaar uses `", "` separators
	r.ReuseRecord = true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// Skip malformed lines rather than discarding the whole feed.
			continue
		}
		fn(csvRow{idx: idx, record: rec})
	}
}

func headerFromComment(line, requiredCol string) []string {
	s := strings.TrimSpace(strings.TrimLeft(line, "#"))
	if !strings.Contains(s, ",") {
		return nil
	}
	r := csv.NewReader(strings.NewReader(s))
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	cols, err := r.Read()
	if err != nil {
		return nil
	}
	for _, c := range cols {
		if normalizeCol(c) == requiredCol {
			return cols
		}
	}
	return nil
}

func normalizeCol(s string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(s), `"`))
}

// exportGeneratedAt reads the "# Last updated: 2026-12-10 18:28:16 UTC" (or
// "(UTC)") line from an abuse.ch export's comment header.
func exportGeneratedAt(body []byte) time.Time {
	const marker = "Last updated:"
	for n := 0; len(body) > 0 && n < 30; n++ {
		line := body
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			body = nil
		}
		s := strings.TrimSpace(string(line))
		if !strings.HasPrefix(s, "#") {
			break // past the header
		}
		if i := strings.Index(s, marker); i >= 0 {
			v := strings.NewReplacer("(UTC)", "", "UTC", "", "#", "").Replace(s[i+len(marker):])
			if t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(v)); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

// parseAbuseTime parses the timestamp formats used across abuse.ch feeds.
func parseAbuseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func splitTags(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || s == "None" || s == "n/a" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func notNA(s string) string {
	switch strings.TrimSpace(s) {
	case "", "n/a", "None", "null":
		return ""
	}
	return s
}
