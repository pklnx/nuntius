package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/operate"
	"github.com/pklnx/nuntius/internal/store"
)

// unlisted are the commands below root that do something themselves and have no
// line in places, and the lines without such a command.
func unlisted(root *cobra.Command, places map[string]operate.Place) (commands, lines []string) {
	left := maps.Clone(places)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if _, group := c.Annotations[groupOnly]; !group {
			name := strings.TrimPrefix(c.CommandPath(), root.Name()+" ")
			if p := places[name]; p != operate.Page && p != operate.OnlyServer {
				commands = append(commands, name)
			}
			delete(left, name)
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
	for name := range left {
		lines = append(lines, name)
	}
	return commands, lines
}

// Every command says whether a page may have it (pklnx/nuntius#218).
func TestEveryCommandHasItsPlace(t *testing.T) {
	root := newRootCmd(options{})
	if commands, lines := unlisted(root, operate.Commands); commands != nil || lines != nil {
		t.Errorf("internal/operate/commands.go: commands without a line %q, lines without a command %q", commands, lines)
	}
	// Only these may have a page. Every other command, also a new one, stays on the
	// server until somebody decides otherwise here too.
	pages := []string{"alias", "alias-domain", "ban", "dkim", "domain", "group", "mailbox", "quarantine", "send-as", "sending-limit", "status", "trusted-sender"}
	onlyServer := []string{"quarantine export", "quarantine retention"}
	for name, p := range operate.Commands {
		first, _, _ := strings.Cut(name, " ")
		if p != operate.OnlyServer && (!slices.Contains(pages, first) || slices.Contains(onlyServer, name)) {
			t.Errorf("%s must stay only on the server", name)
		}
	}

	// The check sees a new command, also one that has subcommands of its own.
	root = newRootCmd(options{})
	parent := &cobra.Command{Use: "new", RunE: func(*cobra.Command, []string) error { return nil }}
	parent.AddCommand(&cobra.Command{Use: "one", RunE: parent.RunE})
	root.AddCommand(parent)
	setUsageErrors(root)
	if commands, _ := unlisted(root, operate.Commands); strings.Join(commands, ",") != "new,new one" {
		t.Errorf("new commands without a line: %q", commands)
	}
}

// mailbox set when a read after the change fails: the change stands, and the operator
// hears what is not known.
func TestMailboxSetAfterTheChange(t *testing.T) {
	c := newCLIDB(t)
	seedCLI(t, c)
	const updated = "mailbox ann@example.org updated\n"
	c.ok(t, "mailbox ann@example.org added on store store-a\n", hashSSHA512, "mailbox", "add", "ann@example.org", "--quota", "1", "--password-hash-stdin")
	c.exec(t, "ALTER TABLE agent_release RENAME TO away")
	code, out, stderr, msg := c.run(t, "", nil, "mailbox", "set", "ann@example.org", "--state", "disabled")
	if code != exitOK || out != updated || !strings.HasPrefix(stderr, "warning: cannot tell whether every server gets this change: ") {
		t.Errorf("without the releases: exit %d (%s), stdout %q, stderr %q", code, msg, out, stderr)
	}
	c.exec(t, "ALTER TABLE mail_settings RENAME COLUMN edge_hour TO away")
	code, out, _, msg = c.run(t, "", nil, "mailbox", "set", "ann@example.org", "--limit-hour", "7", "--limit-day", "8")
	if code != exitFailed || out != updated || !strings.Contains(msg, "edge_hour") {
		t.Errorf("without the limits: exit %d (%s), stdout %q", code, msg, out)
	}
	var state string
	var hour int
	if err := c.conn.QueryRow(t.Context(), "SELECT state, limit_hour FROM mailboxes").Scan(&state, &hour); err != nil || state != "disabled" || hour != 7 {
		t.Errorf("stored: %s, %d, %v", state, hour, err)
	}
}

// mailWarnings is the texts of the warnings about sv.
func mailWarnings(sv store.ServerMailStatus, now time.Time) (out []string) {
	for _, w := range operate.MailWarnings(sv, now) {
		out = append(out, sv.Server+": "+warningText(sv, w))
	}
	return out
}

// Every kind of warning has a text: warningText prints a kind without one as it is.
func TestEveryWarningHasAText(t *testing.T) {
	now := time.Now()
	sv := store.ServerMailStatus{Server: "one", Status: &store.MailStatus{Queue: &store.MailQueue{}, Checks: &store.FilterChecks{ValkeyDown: &now}}}
	for _, k := range operate.WarningKinds {
		if text := warningText(sv, operate.Warning{Kind: k}); text == string(k) {
			t.Errorf("no text for %s", k)
		}
	}
}
