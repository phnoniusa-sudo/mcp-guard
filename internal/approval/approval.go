// Package approval implements the human-approval hook for high-risk tools.
package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Request is what an approver sees.
type Request struct {
	Agent  string         `json:"agent"`
	Tool   string         `json:"tool"`
	Args   map[string]any `json:"arguments"`
	Reason string         `json:"reason"`
}

// Approver decides whether a high-risk call may proceed.
type Approver interface {
	Approve(ctx context.Context, r Request) (approved bool, note string)
}

// Deny is the safe default: with no human in the loop, high-risk calls
// are blocked.
type Deny struct{}

// Approve always refuses.
func (Deny) Approve(context.Context, Request) (bool, string) {
	return false, "no human approver configured (approval.mode=deny)"
}

// Command runs an external program (a chat-ops bot, a ticket check, a TTY
// prompt) with the request as JSON on stdin. Exit code 0 approves; the
// first line of stdout is recorded as the approver's note. Timeouts and
// errors fail closed.
type Command struct {
	Argv    []string
	Timeout time.Duration
}

// Approve runs the approver command.
func (c Command) Approve(ctx context.Context, r Request) (bool, string) {
	if len(c.Argv) == 0 {
		return false, "approver command not configured"
	}
	t := c.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	in, _ := json.Marshal(r)
	cmd := exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...)
	cmd.Stdin = bytes.NewReader(in)
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	note := strings.TrimSpace(strings.SplitN(out.String(), "\n", 2)[0])
	if ctx.Err() != nil {
		return false, "approver timed out (fail closed)"
	}
	if err != nil {
		if note == "" {
			note = fmt.Sprintf("approver refused (%v)", err)
		}
		return false, note
	}
	if note == "" {
		note = "approved"
	}
	return true, note
}
