package approval

import (
	"context"
	"testing"
	"time"
)

func TestDeny(t *testing.T) {
	if ok, note := (Deny{}).Approve(context.Background(), Request{}); ok || note == "" {
		t.Fatal("deny approver must refuse with a note")
	}
}

func TestCommand(t *testing.T) {
	ctx := context.Background()
	if ok, note := (Command{Argv: []string{"sh", "-c", "cat >/dev/null; echo yes"}}).Approve(ctx, Request{Tool: "x"}); !ok || note != "yes" {
		t.Fatalf("approve: %v %q", ok, note)
	}
	if ok, _ := (Command{Argv: []string{"sh", "-c", "exit 1"}}).Approve(ctx, Request{}); ok {
		t.Fatal("non-zero exit must refuse")
	}
	if ok, note := (Command{Argv: []string{"sh", "-c", "exec sleep 2"}, Timeout: 50 * time.Millisecond}).Approve(ctx, Request{}); ok || note != "approver timed out (fail closed)" {
		t.Fatalf("timeout must fail closed: %q", note)
	}
	if ok, _ := (Command{}).Approve(ctx, Request{}); ok {
		t.Fatal("empty command must refuse")
	}
	if ok, _ := (Command{Argv: []string{"/nonexistent/approver"}}).Approve(ctx, Request{}); ok {
		t.Fatal("missing binary must refuse")
	}
}
