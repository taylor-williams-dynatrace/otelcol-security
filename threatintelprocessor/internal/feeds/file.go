package feeds

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

// FileConfig configures a local plain-text indicator list: one IOC per line
// (hash, IP, ip:port, URL or domain; type auto-detected), '#' comments and
// blank lines ignored. An optional second whitespace-separated column is used
// as the malware family. Useful for air-gapped demos, internal intel and tests.
type FileConfig struct {
	Name       string
	Path       string
	Interval   time.Duration
	Confidence int
}

type File struct {
	cfg     FileConfig
	modTime time.Time
	size    int64
}

func NewFile(cfg FileConfig) *File { return &File{cfg: cfg} }

func (f *File) Name() string            { return "file:" + f.cfg.Name }
func (f *File) Interval() time.Duration { return f.cfg.Interval }

func (f *File) Fetch(_ context.Context) ([]ioc.Indicator, error) {
	st, err := os.Stat(f.cfg.Path)
	if err != nil {
		return nil, err
	}
	if !f.modTime.IsZero() && st.ModTime().Equal(f.modTime) && st.Size() == f.size {
		return nil, ErrNotModified
	}
	fh, err := os.Open(f.cfg.Path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()

	var out []ioc.Indicator
	sc := bufio.NewScanner(fh)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		t, ok := ioc.Detect(fields[0])
		if !ok {
			continue
		}
		ind := ioc.Indicator{
			Type:       t,
			Value:      fields[0],
			Provider:   "file:" + f.cfg.Name,
			ID:         fmt.Sprintf("%s:%d", f.cfg.Name, line),
			Confidence: f.cfg.Confidence,
		}
		if len(fields) > 1 {
			ind.Malware = strings.Join(fields[1:], " ")
		}
		out = append(out, ind)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	f.modTime, f.size = st.ModTime(), st.Size()
	return out, nil
}
