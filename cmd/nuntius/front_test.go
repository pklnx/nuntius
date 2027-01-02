package main

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/acmeresponder"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testfixtures/acmefixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestFrontRefusesAddresses(t *testing.T) {
	const good4, good6 = "192.0.2.10", "2001:db8::10"
	for name, args := range map[string][]string{
		"no addresses":           {},
		"no published address":   {"--listen", good4},
		"no listen address":      {"--published", good4},
		"listen on every IPv4":   {"--listen", "0.0.0.0", "--published", good4},
		"listen on every IPv6":   {"--listen", good4 + ",::", "--published", good4},
		"published on all IPv4":  {"--listen", good4, "--published", "0.0.0.0," + good6},
		"published on all IPv6":  {"--listen", good4, "--published", good4 + ",::"},
		"published on mapped":    {"--listen", good4, "--published", good4 + ",::ffff:0.0.0.0"},
		"a port in the address":  {"--listen", good4 + ":80", "--published", good4},
		"a port flag":            {"--listen", good4, "--published", good4, "--port", "80"},
		"a relative directory":   {"--listen", good4, "--published", good4, "--dir", "x"},
		"a positional argument":  {"--listen", good4, "--published", good4, "x"},
		"two addresses a family": {"--listen", good4 + ",192.0.2.11", "--published", good4},
	} {
		o := options{frontOptions: acmeresponder.Options{Listen: func(context.Context, string) (net.Listener, error) {
			t.Errorf("%s: listens", name)
			return nil, errors.New("no")
		}}}
		_, _, err := execute(t.Context(), o, append([]string{"front"}, args...)...)
		if code, _ := exitStatus(err); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
}

// The command as the Compose service runs it: healthy without a challenge and
// with nothing open; then exactly its addresses on 443.
func TestFrontCommand(t *testing.T) {
	dir, status := t.TempDir(), statusDir(t)
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the volume's mode
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	var opened testwait.Signal
	looks := make(chan time.Time)
	o := options{frontOptions: acmeresponder.Options{Looks: looks, Listen: func(ctx context.Context, a string) (net.Listener, error) {
		mu.Lock()
		asked = append(asked, a)
		mu.Unlock()
		defer opened.Notify()
		return new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	}}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := execute(ctx, o, "front", "--listen", "172.29.3.20,fd7c:3b9e:5a21:3::20", "--published", "192.0.2.10,2001:db8::10", "--dir", dir, "--status-dir", status)
		done <- err
	}()
	look := func() {
		select {
		case looks <- time.Time{}:
		case err := <-done:
			t.Fatalf("the responder ended: %v", err)
		case <-time.After(testwait.Limit(t)):
			t.Fatal("no look")
		}
	}
	look()
	health := func() int {
		_, _, err := execute(t.Context(), options{}, "healthcheck", "--acme-status-dir", status)
		code, _ := exitStatus(err)
		return code
	}
	if code := health(); code != exitOK || len(asked) != 0 {
		t.Fatalf("without a challenge: health exit %d, listens on %v", code, asked)
	}
	c, err := acmefixture.Challenge([]string{"mail.example.org"}, 1, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	b, err := publictls.EncodeChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	d, err := privatefile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := errors.Join(d.Write(publictls.ChallengeFile, b, 0o400), d.Write(gatebundle.GenerationFile, []byte("1\n"), 0o444)); err != nil {
		t.Fatal(err)
	}
	look()
	want := []string{"172.29.3.20:443", "[fd7c:3b9e:5a21:3::20]:443"}
	testwait.Until(t, &opened, strings.Join(want, " "), func() bool { mu.Lock(); defer mu.Unlock(); return slices.Equal(asked, want) })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("the responder does not end")
	}
	if code := health(); code != exitFailed {
		t.Fatalf("health of a stopped responder: exit %d, want %d", code, exitFailed)
	}
}

// Only the profile front opens the port without a challenge.
func TestFrontProfiles(t *testing.T) {
	for profiles, open := range map[string]bool{
		"": false, "acme": false, "control,edge,acme,store,filter,groupware": false, "frontier,acme": false, "*": false,
		"front": true, "edge,acme,front": true, "edge, front ,store": true,
	} {
		dir, status := t.TempDir(), statusDir(t)
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the volume's mode
			t.Fatal(err)
		}
		asked := make(chan string, 2)
		looks := make(chan time.Time)
		o := options{frontOptions: acmeresponder.Options{Looks: looks, Listen: func(ctx context.Context, a string) (net.Listener, error) {
			asked <- a
			return new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
		}}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, _, err := execute(ctx, o, "front", "--profiles", profiles, "--listen", "172.29.3.20", "--published", "192.0.2.10", "--dir", dir, "--status-dir", status)
			done <- err
		}()
		select {
		case looks <- time.Time{}: // the first look is done
		case err := <-done:
			t.Fatalf("%q: it ended: %v", profiles, err)
		case <-time.After(testwait.Limit(t)):
			t.Fatalf("%q: no look", profiles)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("%q: %v", profiles, err)
		}
		if got := len(asked) == 1; got != open {
			t.Errorf("profiles %q: open=%v, want %v", profiles, got, open)
		}
	}
}

// statusDir is short: a Unix socket's path is bounded.
func statusDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "acme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}
