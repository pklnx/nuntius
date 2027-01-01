package main

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
)

// linkLine is the one line with the one-time link.
var linkLine = regexp.MustCompile(`(?m)^https://([a-z.]+)/setup#([A-Za-z0-9_-]{43})$`)

// link runs an admin command that prints a link, wants the other lines to be
// want, and returns the page's name. The secret is only in this output: no
// other output of the test may have it, which checkOutputs looks for.
func (c *cliDB) link(t *testing.T, want string, args ...string) (page string) {
	t.Helper()
	code, out, errOut, msg := c.run(t, "", nil, args...)
	m := linkLine.FindAllStringSubmatch(out, -1)
	if code != 0 || errOut != "" || len(m) != 1 {
		t.Fatalf("%v: exit %d, %d links, stderr %q, error %q", args, code, len(m), errOut, msg)
	}
	c.mu.Lock()
	c.outputs = c.outputs[:len(c.outputs)-1]
	c.mu.Unlock()
	c.addSecret(m[0][2])
	rest := regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d UTC`).ReplaceAllString(linkLine.ReplaceAllString(out, "LINK"), "TIME")
	if rest != want {
		t.Errorf("%v prints\n%s\nwant\n%s", args, rest, want)
	}
	return m[0][1]
}

func TestAdminCommands(t *testing.T) {
	c := newCLIDB(t)
	c.fail(t, exitFailed, "set it with web set --admin-name", "", "admin", "add", "anna")
	c.ok(t, "NAME  PASSWORD  PASSKEYS  LINK\n", "", "admin", "list")
	c.ok(t, "page for administrators: admin.example.test\npage for users: no name\n", "", "web", "set", "--admin-name", "Admin.Example.TEST")
	c.ok(t, "page for administrators: admin.example.test\npage for users: account.example.test\n", "", "web", "set", "--user-name", "account.example.test")

	const about = "This link sets up the login. It works once and until TIME. Who has it becomes anna, so give it to nobody else:\nLINK\n"
	if page := c.link(t, "administrator anna added\n"+about, "admin", "add", "Anna"); page != "admin.example.test" {
		t.Errorf("the link leads to %s", page)
	}
	c.fail(t, exitExists, "the administrator anna already exists", "", "admin", "add", "anna")
	c.link(t, "administrator anna reset: the password, the passkeys and the sessions are gone\n"+about, "admin", "reset", "anna")
	c.fail(t, exitFailed, "administrator ben: not found", "", "admin", "reset", "ben")
	c.fail(t, exitFailed, "administrator ben: not found", "", "admin", "remove", "ben")

	code, out, _, _ := c.run(t, "", nil, "admin", "list")
	if code != 0 || !regexp.MustCompile(`^NAME  PASSWORD  PASSKEYS  LINK\nanna  false     0         open until \S+ \S+ UTC\n$`).MatchString(out) {
		t.Errorf("list: exit %d\n%s", code, out)
	}
	c.exec(t, "UPDATE admin_links SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'")
	c.ok(t, "NAME  PASSWORD  PASSKEYS  LINK\nanna  false     0         expired\n", "", "admin", "list")
	c.exec(t, "DELETE FROM admin_links")
	c.ok(t, "NAME  PASSWORD  PASSKEYS  LINK\nanna  false     0         none\n", "", "admin", "list")

	// Another name for the administrators says first what ends.
	c.fail(t, exitFailed, "every passkey of the administrators ends (0)", "", "web", "set", "--admin-name", "new.example.test")
	c.ok(t, "page for administrators: new.example.test\npage for users: account.example.test\nThese administrators need admin reset to log in again: anna\n", "", "web", "set", "--admin-name", "new.example.test", "--yes")
	if page := c.link(t, "administrator anna reset: the password, the passkeys and the sessions are gone\n"+about, "admin", "reset", "anna"); page != "new.example.test" {
		t.Errorf("the link leads to %s", page)
	}
	c.ok(t, "administrator anna removed\n", "", "admin", "remove", "anna")
}

// Wrong names are usage errors, before anything asks the database.
func TestAdminNames(t *testing.T) {
	c := newCLIDB(t)
	c.ok(t, "page for administrators: admin.example.test\npage for users: no name\n", "", "web", "set", "--admin-name", "admin.example.test")
	longest := strings.Repeat("a", store.MaxAdminName)
	if _, err := parseAdmin(longest); err != nil || store.MaxAdminName != 58 {
		t.Errorf("a name of %d characters: %v", store.MaxAdminName, err)
	}
	for _, verb := range []string{"add", "reset", "remove"} {
		c.fail(t, exitUsage, "longer than 58 characters", "", "admin", verb, longest+"a")
		for _, name := range []string{"", ".anna", "anna-", "an na", "anna@example.test", "anna:x", "ännä", "anna\n", "\u212a"} {
			c.fail(t, exitUsage, "invalid administrator name", "", "admin", verb, name)
		}
		c.fail(t, exitUsage, "", "", "admin", verb)
	}
	c.fail(t, exitUsage, "needs at least one of --admin-name, --user-name", "", "web", "set")
	c.fail(t, exitUsage, "invalid domain", "", "web", "set", "--admin-name", "admin")
	c.fail(t, exitUsage, "invalid domain", "", "web", "set", "--user-name", "")
	c.fail(t, exitUsage, "both", "", "web", "set", "--admin-name", "a.example.test", "--user-name", "A.example.test")
	c.fail(t, exitFailed, "both pages would have the name admin.example.test", "", "web", "set", "--user-name", "admin.example.test")
	// The schema takes the longest name and its actor.
	c.link(t, "administrator "+longest+" added\nThis link sets up the login. It works once and until TIME. Who has it becomes "+longest+", so give it to nobody else:\nLINK\n", "admin", "add", longest)
	st, err := c.st.WithActor(store.AdminActor(longest))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveAdmin(context.Background(), longest); err != nil {
		t.Error(err)
	}
}

// brokenOutput is a terminal that is gone.
type brokenOutput struct{ got strings.Builder }

func (b *brokenOutput) Write(p []byte) (int, error) {
	b.got.Write(p)
	return 0, errors.New("broken: " + string(p))
}

// A link that nobody got is an error that names the way out and not the secret.
func TestLostAdminLink(t *testing.T) {
	c := newCLIDB(t)
	c.ok(t, "page for administrators: admin.example.test\npage for users: no name\n", "", "web", "set", "--admin-name", "admin.example.test")
	for _, verb := range []string{"add", "reset"} {
		var out brokenOutput
		var errOut syncBuffer
		root := newRootCmd(options{})
		root.SetArgs([]string{"admin", verb, "anna"})
		root.SetOut(&out)
		root.SetErr(&errOut)
		code, msg := exitStatus(root.ExecuteContext(context.Background()))
		m := linkLine.FindStringSubmatch(out.got.String())
		if code != exitFailed || !strings.Contains(msg, "admin reset") || m == nil {
			t.Fatalf("admin %s: exit %d, %q", verb, code, msg)
		}
		if strings.Contains(msg+errOut.String(), m[2]) {
			t.Errorf("admin %s: the error has the secret of the link", verb)
		}
	}
}
