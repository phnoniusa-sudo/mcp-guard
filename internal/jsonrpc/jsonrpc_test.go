package jsonrpc

import (
	"encoding/json"
	"testing"
)

func TestKinds(t *testing.T) {
	var req, resp, note Message
	_ = json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"method":"x"}`), &req)
	_ = json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`), &resp)
	_ = json.Unmarshal([]byte(`{"jsonrpc":"2.0","method":"n"}`), &note)
	if !req.IsRequest() || req.IsResponse() || !resp.IsResponse() || note.IsRequest() {
		t.Fatal("classification wrong")
	}
	e := ErrorResponse(nil, CodePolicyDenied, "no", nil)
	if string(e.ID) != "null" || e.Error.Code != -32001 {
		t.Fatalf("%+v", e)
	}
}
