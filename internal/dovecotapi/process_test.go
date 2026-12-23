package dovecotapi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

// The answer shape is the one measured against nuntius-dovecot 2.4.5
// (pklnx/nuntius#40): every column a string.
func processRow(name string, pid int) string {
	return fmt.Sprintf(`{"name":%q,"pid":"%d","available_count":"63","total_count":"64","idle_start":"0","last_status_update":"1797320577","last_kill_sent":"0"}`, name, pid)
}

func TestProcessStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	body := "[" + processRow("imap-login", 41) + "," + processRow("anvil", 6) + "]"
	f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",` + body + `,"` + tag + `"]]`) })
	c := client(t, f, Edge)
	got, err := c.ProcessStatus(ctx, []string{"imap-login", "pop3-login", "anvil"})
	if err != nil || len(got) != 2 || got[0] != (Process{"imap-login", 41}) || got[1] != (Process{"anvil", 6}) {
		t.Fatalf("process status: %+v %v", got, err)
	}
	if req := string(<-f.requests); !strings.Contains(req, `[["processStatus",{"service":["imap-login","pop3-login","anvil"]},"k`) {
		t.Fatalf("request: %s", req)
	}
	for name, services := range map[string][]string{"none": {}, "space": {"imap login"}, "many": {"a", "b", "c", "d", "e"}} {
		if _, err := c.ProcessStatus(ctx, services); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s sent: %v", name, err)
		}
	}
	many := make([]string, MaxProcessRows+1)
	for i := range many {
		many[i] = processRow("imap-login", i+2)
	}
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"other-service": {"[" + processRow("auth", 19) + "]", ErrProtocol},
		"extra-column":  {`[{"name":"anvil","pid":"6","guid":"x"}]`, ErrProtocol},
		"zero-pid":      {"[" + processRow("anvil", 0) + "]", ErrProtocol},
		"number-pid":    {`[{"name":"anvil","pid":6}]`, ErrProtocol},
		"not-a-list":    {`{}`, ErrProtocol},
		"too-many-rows": {"[" + strings.Join(many, ",") + "]", ErrTooLarge},
	} {
		f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",` + tc.body + `,"` + tag + `"]]`) })
		if _, err := client(t, f, Edge).ProcessStatus(ctx, []string{"imap-login", "anvil"}); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// The allowlist's refusal is a CommandError the agent reads as persistent.
	f = newFake(t, 0o660, func(tag string) []byte { return ok(`[["error",{"type":"unAuthorized","exitCode":77},"` + tag + `"]]`) })
	var ce *CommandError
	if _, err := client(t, f, Edge).ProcessStatus(ctx, []string{"anvil"}); !errors.As(err, &ce) || ce.Type != "unAuthorized" {
		t.Fatalf("refusal: %v", err)
	}
}
