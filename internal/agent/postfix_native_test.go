package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestPostfixNative is one pass of the Postfix writer as a new agent process
// on the volume a real nuntius-postfix watches (scripts/agent-postfix-test.sh,
// which checks the reloads). NUNTIUS_POSTFIX_TLS is the content of the fixture
// file tls.pem; without it the compiled list is used. NUNTIUS_POSTFIX_EXIT
// ends the process at that step, by its own exit, never by a signal.
func TestPostfixNative(t *testing.T) {
	g, e := strconv.ParseInt(os.Getenv("NUNTIUS_POSTFIX_G"), 10, 64)
	if e != nil {
		t.Skip("run by scripts/agent-postfix-test.sh")
	}
	f := &postfixFixture{t: t, jdir: "/state/journal", dir: "/var/lib/nuntius/postfix", g: g, files: map[string]string{}, logs: &logBuffer{}}
	if e := os.Mkdir(f.jdir, 0o700); e != nil && !errors.Is(e, os.ErrExist) {
		t.Fatal(e)
	}
	tls := os.Getenv("NUNTIUS_POSTFIX_TLS")
	if tls != "" {
		f.names, f.files["tls.pem"] = []string{"tls.pem"}, tls
	}
	f.reopen()
	if tls == "" {
		f.a.postfixFiles = postfixFiles
	}
	exit := os.Getenv("NUNTIUS_POSTFIX_EXIT")
	f.onStep = func(step string) error {
		if step == exit {
			fmt.Println("EXIT at", step)
			os.Exit(7)
		}
		return nil
	}
	must(t, f.pass())
	if os.Getenv("NUNTIUS_POSTFIX_FAILS") == "" {
		f.requireComplete("native pass")
	}
	fmt.Print(f.logs.b.String())
	s := f.a.journal.State()
	raw, e := json.Marshal(s.Volumes[Postfix])
	must(t, e)
	value, e := os.ReadFile(filepath.Join(f.dir, "generation"))
	must(t, e)
	fmt.Printf("RECORD value=%s progress=%s\n", value[:len(value)-1], raw)
}
