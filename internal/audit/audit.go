// Package audit writes a tamper-evident, hash-chained JSONL audit log.
//
// Each line is {"seq":N,"ts":...,"prev":H(N-1),"event":{...},"hash":H(N)}
// where H(N) = SHA-256 over the canonical JSON of seq, ts, prev and event.
// Editing, deleting, reordering or inserting any line breaks the chain from
// that point on, which Verify detects. Truncating the tail is only
// detectable if the last hash is anchored elsewhere (see threat model).
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Genesis is the prev hash of the first entry.
var Genesis = strings.Repeat("0", 64)

type body struct {
	Seq   uint64          `json:"seq"`
	TS    string          `json:"ts"`
	Prev  string          `json:"prev"`
	Event json.RawMessage `json:"event"`
}

type entry struct {
	body
	Hash string `json:"hash"`
}

// Logger appends chained entries. It is safe for concurrent use.
type Logger struct {
	mu   sync.Mutex
	w    io.Writer
	f    *os.File
	seq  uint64
	prev string
	now  func() time.Time
}

// New returns a Logger writing to w, starting a fresh chain.
func New(w io.Writer) *Logger {
	return &Logger{w: w, prev: Genesis, now: time.Now}
}

// OpenFile opens (or creates) a log file and continues its chain, so a
// restarted proxy keeps one verifiable history. An existing log that does
// not verify is refused rather than silently extended.
func OpenFile(path string) (*Logger, error) {
	res, err := VerifyFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil && !res.OK {
		return nil, fmt.Errorf("audit: existing log %s fails verification at line %d: %s", path, res.BadLine, res.Problem)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Logger{w: f, f: f, prev: Genesis, now: time.Now}
	if res.Entries > 0 {
		l.seq, l.prev = res.Entries, res.Head
	}
	return l, nil
}

// SetClock overrides the timestamp source (tests, reproducible demos).
func (l *Logger) SetClock(now func() time.Time) { l.now = now }

// Head returns the current chain head hash (anchor it externally to make
// tail truncation detectable).
func (l *Logger) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prev
}

// Log appends one event (any JSON-marshalable value).
func (l *Logger) Log(event any) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	b := body{Seq: l.seq, TS: l.now().UTC().Format(time.RFC3339Nano), Prev: l.prev, Event: raw}
	h, err := hashBody(b)
	if err != nil {
		return err
	}
	line, err := json.Marshal(entry{body: b, Hash: h})
	if err != nil {
		return err
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return err
	}
	l.prev = h
	return nil
}

// Close closes the underlying file if the Logger owns one.
func (l *Logger) Close() error {
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

func hashBody(b body) (string, error) {
	c, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// Result describes a verification run.
type Result struct {
	OK      bool   `json:"ok"`
	Entries uint64 `json:"entries"`
	Head    string `json:"head"`
	BadLine int    `json:"bad_line,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// VerifyFile verifies a log file.
func VerifyFile(path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	return Verify(f)
}

// Verify checks every line's hash and its link to the previous line.
func Verify(r io.Reader) (Result, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	prev := Genesis
	var n uint64
	line := 0
	for sc.Scan() {
		line++
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		var e entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return Result{Entries: n, Head: prev, BadLine: line, Problem: "not valid JSON"}, nil
		}
		if e.Seq != n+1 {
			return Result{Entries: n, Head: prev, BadLine: line, Problem: fmt.Sprintf("sequence gap: got %d want %d", e.Seq, n+1)}, nil
		}
		if e.Prev != prev {
			return Result{Entries: n, Head: prev, BadLine: line, Problem: "prev hash does not link to previous entry"}, nil
		}
		h, err := hashBody(e.body)
		if err != nil {
			return Result{}, err
		}
		if h != e.Hash {
			return Result{Entries: n, Head: prev, BadLine: line, Problem: "entry hash mismatch (content modified)"}, nil
		}
		prev = h
		n++
	}
	if err := sc.Err(); err != nil {
		return Result{}, err
	}
	return Result{OK: true, Entries: n, Head: prev}, nil
}
