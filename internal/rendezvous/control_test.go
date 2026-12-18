package rendezvous

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestInviteCode(t *testing.T) {
	for range 256 {
		code := NewInviteCode()
		if len(code) != 22 || InviteCode(" \t"+strings.ToLower(code)+"\n") != code {
			t.Fatal("generated invitation failed normalization")
		}
	}
	for _, bad := range []string{"", "NB-", "NB-ABCD-EFGH-JKLM-NPQR-extra", "NB-ABCD-EFGH-JKLM-NP01", "NB-ABCD-EFGH-JKLM-NP\nR"} {
		if InviteCode(bad) != "" {
			t.Fatal("malformed invitation was accepted")
		}
	}
}

func TestJoinFrame(t *testing.T) {
	const pass = "example-password"
	req := Request{Join: &Message{Name: "test", Token: DeriveToken("test-pin", pass)}}
	var frame bytes.Buffer
	if err := Write(&frame, req); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{pass, `"net":`, `"seq":`, `"hmac":`, `"t":`} {
		if bytes.Contains(frame.Bytes(), []byte(old)) {
			t.Fatal("unexpected credential or legacy field")
		}
	}
	var out Request
	if err := Read(&frame, &out, 16384); err != nil || !reflect.DeepEqual(out, req) {
		t.Fatal("invalid frame", err)
	}
	if req.Join.Token == DeriveToken("different-pin", pass) {
		t.Fatal("same credential across servers")
	}
}
func TestInvalidFrame(t *testing.T) {
	for _, data := range [][]byte{{0, 0, 0, 0}, {0, 0, 0, 8, '{', '}'}, {0xff, 0xff, 0xff, 0xff}, {0, 0, 0, 1, 'x'}} {
		if err := Read(bytes.NewReader(data), new(Request), 16384); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
}
