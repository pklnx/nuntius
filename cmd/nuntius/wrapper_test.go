package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

// callEnd ends each docker call in the shim's log; the shim writes every
// argument on a line of its own, so argument boundaries are kept.
const callEnd = "--end-of-call--"

// Image names the fake docker prints for `compose ... config --images
// postgres nuntius`: Compose lists the services' own images and those of
// the services they depend on (#57, B1, B3).
const (
	testImage = "registry.example.org/pklnx/nuntius:dev"
	testDep   = "registry.example.org/pklnx/nuntius-dep:dev"
	// testPinned is an upstream image pinned by digest, which the wrapper
	// pulls by that digest when it is missing.
	testPinned = "registry.example.org/library/postgres:18@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// fakeDocker sets what the fake docker does: images are the lines it
// prints on `compose ... config` (default: testImage, testDep and
// testPinned), `image ...` exits 1 when an argument is one of missing,
// pullExit is its exit status on `pull`, execExit on `compose ... exec`,
// withDockerfile puts a Dockerfile next to the wrapper, as in a source
// checkout, and noDaemon fails every call that needs a Docker daemon with a
// connection error. execOut is what `compose ... exec` prints on stderr,
// and trace runs the wrapper as `PS4='+ ' sh -x nuntius`, as test 7's
// counter-case does.
type fakeDocker struct {
	withDockerfile     bool
	noDaemon           bool
	trace              bool
	images, missing    []string
	pullExit, execExit string
	execOut            string
	// tty runs the wrapper under script(1) (util-linux), on a pseudo-terminal:
	// ttyBoth with stdin and stdout on it, ttyStdin with stdout piped to
	// cat, ttyStdout with stdin piped from true.
	tty ttyMode
}

// ttyMode says which of the wrapper's stdin and stdout are a terminal.
type ttyMode int

const (
	ttyNone ttyMode = iota
	ttyBoth
	ttyStdin
	ttyStdout
)

// shellQuote quotes s as one word for sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// underScript returns the command that runs the wrapper with args under
// script(1) in mode: `script -qec <command> /dev/null` gives the command a
// pseudo-terminal as stdin and stdout (/dev/null is the typescript file
// script writes, not a redirection). Without script the test skips
// locally and fails in CI, like the database tests.
func underScript(t *testing.T, ctx context.Context, mode ttyMode, wrapper string, args []string) *exec.Cmd {
	t.Helper()
	if _, err := exec.LookPath("script"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no script (util-linux) in CI: the wrapper TTY tests must run there")
		}
		t.Skip("no script (util-linux)")
	}
	words := []string{"sh", shellQuote(wrapper)}
	for _, a := range args {
		words = append(words, shellQuote(a))
	}
	line := strings.Join(words, " ")
	switch mode {
	case ttyStdin:
		line += " | cat"
	case ttyStdout:
		line = "true | " + line
	}
	return exec.CommandContext(ctx, "script", "-qec", line, "/dev/null") //nolint:gosec // the repository's own script
}

// imageList returns the images the fake prints.
func (f fakeDocker) imageList() []string {
	if f.images == nil {
		return []string{testImage, testDep, testPinned}
	}
	return f.images
}

// runWrapper runs a copy of the repository's ./nuntius in a directory of its own,
// with a docker that only logs its arguments and answers as fake says.
// It returns the wrapper's exit code, its output and the docker calls, each as
// its list of arguments.
func runWrapper(t *testing.T, fake fakeDocker, args ...string) (int, string, [][]string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		// CI must run these tests, never skip them.
		if os.Getenv("CI") != "" {
			t.Fatal("no sh in CI: the wrapper tests must run there")
		}
		t.Skip("no sh")
	}
	src, err := os.ReadFile("../../nuntius")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrapper := filepath.Join(dir, "nuntius")
	if err := os.WriteFile(wrapper, src, 0o700); err != nil { //nolint:gosec // an executable copy of the script
		t.Fatal(err)
	}
	if fake.withDockerfile {
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "docker.log")
	missing := "''"
	if len(fake.missing) > 0 {
		missing = "'" + strings.Join(fake.missing, "'|'") + "'"
	}
	noDaemon := ""
	if fake.noDaemon {
		// As with a real docker: every call that needs the daemon fails
		// with a connection error; `compose config` needs none.
		noDaemon = "case \"$1 $4\" in 'compose config') ;; *)\n" +
			"\techo 'failed to connect to the docker API at unix:///var/run/docker.sock' >&2; exit 1 ;; esac\n"
	}
	shim := "#!/bin/sh\nprintf '%s\\n' \"$@\" '" + callEnd + "' >> '" + log + "'\n" + noDaemon +
		"if [ \"$1\" = image ]; then\n" +
		"\tfor a; do case $a in " + missing + ") exit 1 ;; esac; done\n" +
		"\texit 0\nfi\n" +
		"if [ \"$1\" = pull ] && [ " + orZero(fake.pullExit) + " != 0 ]; then\n" +
		"\techo 'Error response from daemon: manifest unknown' >&2; exit " + orZero(fake.pullExit) + "\nfi\n" +
		"case \"$1 $4\" in\n" +
		"'compose config') printf '%s\\n' '" + strings.Join(fake.imageList(), "' '") + "' ;;\n" +
		"'compose exec') [ -n \"$FAKE_EXEC_OUT\" ] && printf '%s\\n' \"$FAKE_EXEC_OUT\" >&2; exit " + orZero(fake.execExit) + " ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(shim), 0o700); err != nil { //nolint:gosec // an executable test script
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	cmd := exec.CommandContext(ctx, wrapper, args...) //nolint:gosec // a copy of the repository's own script
	if fake.trace {
		cmd = exec.CommandContext(ctx, "sh", append([]string{"-x", wrapper}, args...)...) //nolint:gosec // a copy of the repository's own script
	}
	if fake.tty != ttyNone {
		cmd = underScript(t, ctx, fake.tty, wrapper, args)
	}
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"PS4=+ ", "FAKE_EXEC_OUT="+fake.execOut)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	data, _ := os.ReadFile(log)
	var calls [][]string
	var call []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSuffix(line, "\n")
		if line == callEnd {
			calls = append(calls, call)
			call = nil
			continue
		}
		call = append(call, line)
	}
	return code, out.String(), calls
}

// show formats docker calls for a failure message, one call per line,
// each argument quoted.
func show(calls [][]string) string {
	var b strings.Builder
	for _, c := range calls {
		fmt.Fprintf(&b, "%q\n", c)
	}
	return b.String()
}

// orZero returns s, or "0" when s is empty.
func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// daemonCheck is the wrapper's first docker call: is the Docker daemon
// reachable.
var daemonCheck = []string{"version", "--format", "{{.Server.Version}}"}

// inspect and pull are the docker calls that check whether an image is
// in the local store and pull an image pinned by digest.
func inspect(image string) []string { return []string{"image", "inspect", "--", image} }
func pull(image string) []string    { return []string{"pull", "-q", "--", image} }

// imageCheck are the docker calls the wrapper makes first: the daemon check,
// the images of the Compose services postgres and nuntius and the services
// they depend on, then the given calls of the image loop.
func imageCheck(loop ...[]string) [][]string {
	return append([][]string{daemonCheck, {"compose", "--progress", "quiet", "config", "--images", "postgres", "nuntius"}}, loop...)
}

// allPresent are the loop's calls when the default images are all in the
// local store: one inspect each, no pull.
var allPresent = [][]string{inspect(testImage), inspect(testDep), inspect(testPinned)}

// wrapperCalls are all docker calls of `./nuntius args...` after the given
// calls of the image loop: PostgreSQL and nuntius started without building
// (#56) and without pulling (#57, B2, B3), and the command run in the running
// nuntius container.
func wrapperCalls(loop [][]string, args ...string) [][]string {
	return append(imageCheck(loop...),
		[]string{"compose", "--progress", "quiet", "up", "-d", "--wait", "--no-build", "--pull", "never", "postgres"},
		[]string{"compose", "--progress", "quiet", "up", "-d", "--no-build", "--pull", "never", "nuntius"},
		append([]string{"compose", "--progress", "quiet", "exec", "-T", "nuntius", "nuntius"}, args...),
	)
}

// ./nuntius migrate checks every image, starts PostgreSQL and nuntius, then
// runs the command in the nuntius container: exactly these docker calls,
// with every argument passed on as one argument, also one with a space.
func TestWrapperRunsCommand(t *testing.T) {
	code, out, calls := runWrapper(t, fakeDocker{}, "migrate", "status", "a b")
	want := wrapperCalls(allPresent, "migrate", "status", "a b")
	if code != 0 || !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant:\n%s", code, out, show(calls), show(want))
	}
}

// The wrapper exits with the command's exit status.
func TestWrapperExitStatus(t *testing.T) {
	if code, out, calls := runWrapper(t, fakeDocker{execExit: "3"}, "migrate"); code != 3 {
		t.Errorf("exit %d, want 3\n%s\ndocker calls:\n%s", code, out, show(calls))
	}
}

// The wrapper has no build path, also next to a Dockerfile (a source checkout,
// as in CI): the same calls, none of which builds. Images are built only by
// `make images` or CI's checked bake step (#56, .claude/rules/docker.md).
func TestWrapperNeverBuilds(t *testing.T) {
	code, out, calls := runWrapper(t, fakeDocker{withDockerfile: true}, "migrate")
	want := wrapperCalls(allPresent, "migrate")
	if code != 0 || !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant:\n%s", code, out, show(calls), show(want))
	}
}

// When an image is missing, here that of a service nuntius depends on (the
// second line of `config --images`), the wrapper starts nothing, exits
// non-zero, and names the image and `make images`, which builds it.
func TestWrapperMissingImage(t *testing.T) {
	code, out, calls := runWrapper(t, fakeDocker{withDockerfile: true, missing: []string{testDep}}, "migrate")
	want := imageCheck(inspect(testImage), inspect(testDep))
	if code == 0 || !strings.Contains(out, "make images") || !strings.Contains(out, testDep) ||
		!strings.Contains(out, "(Compose service postgres or nuntius, or a service they depend on)") ||
		!slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant a non-zero exit, a message with %q and %q, and only:\n%s",
			code, out, show(calls), "make images", testDep, show(want))
	}
}

// A missing upstream image pinned by digest is pulled by that digest
// (content-addressed) before anything starts, since both ups are
// --pull never (#57, B3).
func TestWrapperPullsPinnedImage(t *testing.T) {
	fake := fakeDocker{missing: []string{testPinned}}
	code, out, calls := runWrapper(t, fake, "migrate")
	want := wrapperCalls(append(slices.Clone(allPresent), pull(testPinned)), "migrate")
	if code != 0 || !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant:\n%s", code, out, show(calls), show(want))
	}
}

// If that pull fails, the wrapper starts nothing, exits non-zero, and shows
// docker's error and the image; it does not name `make images`.
func TestWrapperPinnedPullFails(t *testing.T) {
	fake := fakeDocker{missing: []string{testPinned}, pullExit: "1"}
	code, out, calls := runWrapper(t, fake, "migrate")
	want := imageCheck(append(slices.Clone(allPresent), pull(testPinned))...)
	if code == 0 || !strings.Contains(out, "manifest unknown") || !strings.Contains(out, testPinned) ||
		strings.Contains(out, "make images") || !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant a non-zero exit, docker's error, %q, no %q, and only:\n%s",
			code, out, show(calls), testPinned, "make images", show(want))
	}
}

// Without a reachable Docker daemon, the wrapper stops with docker's own error
// and does not claim that an image is missing.
func TestWrapperNoDaemon(t *testing.T) {
	code, out, calls := runWrapper(t, fakeDocker{noDaemon: true}, "migrate")
	want := [][]string{daemonCheck}
	if code == 0 || strings.Contains(out, "make images") || !strings.Contains(out, "failed to connect") ||
		!slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("exit %d\n%s\ndocker calls:\n%swant a non-zero exit, docker's error, no %q, and only:\n%s",
			code, out, show(calls), "make images", show(want))
	}
}

// Test 7's counter-case (#69) runs `PS4='+ ' sh -x ./nuntius migrate status`
// and gives its exit status and output to scripts/nuntius-failure-cause.sh,
// which accepts a failure only at the wrapper's exec, found by its traced exec
// line. Here the real wrapper, traced, with a fake docker: the exec's answers
// to a crash-looping nuntius are accepted, every other failure is not.
func TestWrapperFailureCause(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		name string
		fake fakeDocker
		ok   bool
	}{
		{"exec found nuntius restarting", fakeDocker{execExit: "1",
			execOut: "Error response from daemon: Container " + id + " is restarting, wait until the container is running"}, true},
		{"exec met the exit of nuntius's run", fakeDocker{execExit: "128",
			execOut: "OCI runtime exec failed: exec failed: cannot exec in a stopped container"}, true},
		{"migrate killed with nuntius's run", fakeDocker{execExit: "137"}, true},
		{"migrate's own login failed", fakeDocker{execExit: "1",
			execOut: `error: connect to database: failed SASL auth: FATAL: password authentication failed for user "nuntius" (SQLSTATE 28P01)`}, true},
		{"migrate failed for another reason", fakeDocker{execExit: "1",
			execOut: "error: connect to database: dial tcp 172.29.1.11:5432: connect: connection refused"}, false},
		{"nuntius crashed", fakeDocker{execExit: "2",
			execOut: "panic: runtime error: invalid memory address or nil pointer dereference\n\ngoroutine 1 [running]:"}, false},
		{"the wrapper succeeded", fakeDocker{}, false},
		{"no daemon", fakeDocker{noDaemon: true}, false},
		{"image missing", fakeDocker{missing: []string{testDep}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.fake.trace = true
			code, out, _ := runWrapper(t, c.fake, "migrate", "status")
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "../../scripts/nuntius-failure-cause.sh", strconv.Itoa(code), out)
			verdict, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if got := err == nil; got != c.ok {
				t.Errorf("accepted %v, want %v: %s\nkm exited %d:\n%s", got, c.ok, verdict, code, out)
			}
		})
	}
}

// The two exec lines of the wrapper (#95 revision 2, N2): with a TTY, and the
// non-terminal one, which must stay byte-identical, since
// scripts/nuntius-failure-cause.sh matches its trace.
const (
	wrapperExecTTY   = `exec docker compose --progress quiet exec nuntius nuntius "$@"`
	wrapperExecNoTTY = `exec docker compose --progress quiet exec -T nuntius nuntius "$@"`
)

// Test 13: the wrapper has exactly the two literal exec lines, and the
// non-terminal one is its last line, as nuntius-failure-cause.sh expects.
func TestWrapperExecLines(t *testing.T) {
	src, err := os.ReadFile("../../nuntius")
	if err != nil {
		t.Fatal(err)
	}
	var execs []string
	for line := range strings.Lines(string(src)) {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "exec ") {
			execs = append(execs, l)
		}
	}
	if !slices.Equal(execs, []string{wrapperExecTTY, wrapperExecNoTTY}) {
		t.Errorf("the wrapper's exec lines:\n%s\nwant:\n%s\n%s", strings.Join(execs, "\n"), wrapperExecTTY, wrapperExecNoTTY)
	}
	if !strings.HasSuffix(string(src), "\n"+wrapperExecNoTTY+"\n") {
		t.Errorf("the wrapper's last line is not, unindented, %s", wrapperExecNoTTY)
	}
}

// Test 13: the wrapper gives nuntius a TTY (exec without -T) only when its own
// stdin and stdout are both terminals (CD11): under script(1), for the
// no-echo password prompt. With stdout or stdin piped, and with neither a
// terminal (CI, test 7), the exec keeps -T.
func TestWrapperTTY(t *testing.T) {
	args := []string{"mailbox", "add", "alice@example.org", "--quota", "1GiB"}
	for _, c := range []struct {
		name string
		mode ttyMode
		tty  bool
	}{
		{"stdin and stdout a terminal", ttyBoth, true},
		{"stdout piped", ttyStdin, false},
		{"stdin piped", ttyStdout, false},
		{"no terminal", ttyNone, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, calls := runWrapper(t, fakeDocker{tty: c.mode}, args...)
			want := wrapperCalls(allPresent, args...)
			if c.tty {
				want[len(want)-1] = append([]string{"compose", "--progress", "quiet", "exec", "nuntius", "nuntius"}, args...)
			}
			if code != 0 || !slices.EqualFunc(calls, want, slices.Equal) {
				t.Errorf("exit %d\n%s\ndocker calls:\n%swant:\n%s", code, out, show(calls), show(want))
			}
		})
	}
}
