package main

import (
	"maps"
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
	// What prints or takes a secret of the installation, or changes its database as
	// a whole, never gets a page.
	for name, p := range operate.Commands {
		first, _, _ := strings.Cut(name, " ")
		switch first {
		case "migrate", "secrets", "server", "tls", "srs", "agent":
			if p != operate.OnlyServer {
				t.Errorf("%s must stay only on the server", name)
			}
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
