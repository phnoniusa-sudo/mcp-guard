package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var sseName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// ErrEventTooLarge is returned when a single SSE event exceeds the limit.
var ErrEventTooLarge = errors.New("sse event exceeds size limit")

// filterSSE parses a Server-Sent Events stream and re-emits it event by
// event, so every JSON-RPC message in the stream goes through policy. It
// does NOT copy bytes blindly:
//
//   - each event's data is passed to handle, which returns the (possibly
//     rewritten) data or nil to drop the event;
//   - event names and ids are re-validated; free-form comments are replaced by
//     a fixed keepalive comment so they cannot smuggle content;
//   - events without data (id/retry only) are forwarded so resumption keeps
//     working;
//   - an event larger than maxEvent aborts the stream with ErrEventTooLarge.
//
// flush is called after each emitted event.
func filterSSE(dst io.Writer, flush func(), src io.Reader, maxEvent int, handle func(data []byte) []byte) error {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), maxEvent)
	var (
		id, event, retry string
		data             []string
		hasData, hasMeta bool
		size             int
		comment          bool
	)
	reset := func() {
		id, event, retry, data, hasData, hasMeta, size, comment = "", "", "", nil, false, false, 0, false
	}
	emit := func() error {
		defer reset()
		if hasData {
			if event != "" && !sseName.MatchString(event) {
				return nil // drop events with odd names
			}
			out := handle([]byte(strings.Join(data, "\n")))
			if out == nil {
				return nil
			}
			var b strings.Builder
			if id != "" {
				fmt.Fprintf(&b, "id: %s\n", id)
			}
			if event != "" {
				fmt.Fprintf(&b, "event: %s\n", event)
			}
			for _, l := range strings.Split(string(out), "\n") {
				fmt.Fprintf(&b, "data: %s\n", l)
			}
			b.WriteString("\n")
			if _, err := io.WriteString(dst, b.String()); err != nil {
				return err
			}
			flush()
			return nil
		}
		if hasMeta || comment {
			var b strings.Builder
			if id != "" {
				fmt.Fprintf(&b, "id: %s\n", id)
			}
			if retry != "" {
				fmt.Fprintf(&b, "retry: %s\n", retry)
			}
			if comment && !hasMeta {
				b.WriteString(": keepalive\n")
			}
			b.WriteString("\n")
			if _, err := io.WriteString(dst, b.String()); err != nil {
				return err
			}
			flush()
		}
		return nil
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if err := emit(); err != nil {
				return err
			}
			continue
		}
		size += len(line) + 1
		if size > maxEvent {
			return ErrEventTooLarge
		}
		if strings.HasPrefix(line, ":") {
			comment = true
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			data, hasData = append(data, value), true
		case "event":
			event = value
		case "id":
			if len(value) <= 128 && !strings.ContainsAny(value, "\x00") {
				id, hasMeta = value, true
			}
		case "retry":
			if isDigits(value) && len(value) <= 9 {
				retry, hasMeta = value, true
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return ErrEventTooLarge
		}
		return err
	}
	return nil // a trailing partial event (no blank line) is discarded
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
