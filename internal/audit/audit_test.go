package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	l := New(&buf)
	l.SetClock(func() time.Time { return time.Unix(0, 0) })
	for i := 0; i < n; i++ {
		if err := l.Log(map[string]any{"i": i, "decision": "deny"}); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestVerifyOK(t *testing.T) {
	res, err := Verify(bytes.NewReader(write(t, 5)))
	if err != nil || !res.OK || res.Entries != 5 || len(res.Head) != 64 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestEmptyLog(t *testing.T) {
	res, _ := Verify(strings.NewReader(""))
	if !res.OK || res.Head != Genesis {
		t.Fatalf("%+v", res)
	}
}

func TestTamperDetected(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(write(t, 4))), "\n")
	cases := map[string][]string{
		"modified": {lines[0], strings.Replace(lines[1], `"deny"`, `"allow"`, 1), lines[2], lines[3]},
		"deleted":  {lines[0], lines[2], lines[3]},
		"swapped":  {lines[0], lines[2], lines[1], lines[3]},
		"garbage":  {lines[0], "{not json", lines[2]},
		"relinked": {lines[0], strings.Replace(lines[1], `"seq":2`, `"seq":3`, 1)},
	}
	for name, ls := range cases {
		res, err := Verify(strings.NewReader(strings.Join(ls, "\n")))
		if err != nil || res.OK || res.BadLine != 2 && res.BadLine != 3 {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

func TestOpenFileContinuesChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	for i := 0; i < 2; i++ {
		l, err := OpenFile(p)
		if err != nil {
			t.Fatal(err)
		}
		_ = l.Log("x")
		_ = l.Log("y")
		_ = l.Close()
	}
	res, err := VerifyFile(p)
	if err != nil || !res.OK || res.Entries != 4 {
		t.Fatalf("%+v %v", res, err)
	}
	// a tampered existing log must not be extended
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, bytes.Replace(b, []byte(`"x"`), []byte(`"z"`), 1), 0o600)
	if _, err := OpenFile(p); err == nil {
		t.Fatal("expected refusal to extend tampered log")
	}
	if _, err := VerifyFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected not-exist error")
	}
}
