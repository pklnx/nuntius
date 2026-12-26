package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// edgeAdmission is nuntius-edge's crypto admission: 2 workers and 8 queued
// verifications (internal/edge/admission.go); a login beyond it is refused
// at once as temporary (queue_full).
const edgeAdmission = 10

// floodPeer stands in for nuntius-edge under a login flood: it holds up to
// edgeAdmission verifications until released, refuses every further one at
// once as temporary, and answers LMTP lookups at once.
type floodPeer struct {
	sig     testwait.Signal
	release chan struct{}
	mu      sync.Mutex
	held    int
	refused int
	lookups int
	// abandoned counts held verifications whose client gave up before the
	// release (the Lua client's 15 s request timeout).
	abandoned int
}

func (p *floodPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User     string `json:"user"`
		Protocol string `json:"protocol"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	response := map[string]any{"version": 1, "verdict": "tempfail", "user": "", "generation": "1"}
	p.mu.Lock()
	switch {
	case body.Protocol == "lmtp":
		p.lookups++
		response["verdict"], response["user"] = "ok", strings.ToLower(body.User)
		response["proxy"] = map[string]any{"host": "s1.store.nuntius.internal", "hostip": "172.30.1.2", "port": 20002, "master": "nuntius-master", "pass": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
		p.mu.Unlock()
	case p.held < edgeAdmission:
		p.held++
		p.mu.Unlock()
		p.sig.Notify()
		select {
		case <-p.release:
		case <-r.Context().Done():
			p.mu.Lock()
			p.abandoned++
			p.mu.Unlock()
		}
	default:
		p.refused++
		p.mu.Unlock()
	}
	p.sig.Notify()
	raw, _ := json.Marshal(response)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (p *floodPeer) state() (held, refused, lookups, abandoned int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.held, p.refused, p.lookups, p.abandoned
}

// startProductionDovecot runs nuntius-dovecot with the production
// dovecot.conf and nuntius.lua under the production runtime (pklnx/nuntius#49),
// edge-dovecot's Compose limits (384 MiB, pids 200) and nuntius-edge's auth
// socket volume authVol.
func startProductionDovecot(t *testing.T, authVol string) *dovecotProbe {
	t.Helper()
	return startEdgeDovecot(t, edgeDovecot{authVol: authVol})
}

// relayPeer puts a socket in the host directory dir (where the test's
// in-process peer listens on peer.sock) behind auth.sock in a fresh volume
// with nuntius-edge's owner and group (65532:2526 0750): the production
// runtime's start check requires them, and only the auth workers (group
// 2526) reach the socket.
func relayPeer(t *testing.T, dir string) string {
	t.Helper()
	vol := authVolume(t)
	image := dovecotImage(t)
	probe := build(t, ".")
	name := fixtureName("relay")
	must(t, "run", "-d", "--pull", "never", "--name", name, "--network", "none", "--user", "65532:65532", "--group-add", "2526", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--no-healthcheck", "--memory", "64m", "--pids-limit", "64",
		"-v", vol+":/run/nuntius-edge-auth", "-v", dir+":/host", "-v", probe+":/probe:ro", "--entrypoint", "/probe", image,
		"-mode", "relay", "-listen", "/run/nuntius-edge-auth/auth.sock", "-target", "/host/peer.sock")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, "logs", name)
			t.Log(out)
		}
		_, _ = docker(t, "rm", "-f", name)
	})
	waitLog(t, name, "relay ready")
	return vol
}

// TestDovecotLoginFlood is review finding B1 of pklnx/nuntius#46 through the
// production dovecot.conf: password verifications and LMTP lookups share
// Dovecot's auth workers. While a login flood above nuntius-edge's admission
// holds every admitted verification, the excess still reaches the edge and
// is refused at once as temporary, and an LMTP lookup is answered: it does
// not wait behind the held verifications. With too few auth workers the
// excess never reaches the edge and the lookup queues inside Dovecot.
func TestDovecotLoginFlood(t *testing.T) {
	dovecotImage(t)
	ipc := t.TempDir()
	if err := os.Chmod(ipc, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(ipc, "peer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	// The relay (uid 65532) connects; Dovecot's side is the relay's socket.
	if err = os.Chmod(filepath.Join(ipc, "peer.sock"), 0o666); err != nil { // #nosec G302 -- a test peer socket reached only through the relay container
		t.Fatal(err)
	}
	peer := &floodPeer{release: make(chan struct{})}
	srv := &http.Server{Handler: peer, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	release := sync.OnceFunc(func() { close(peer.release) })
	t.Cleanup(release)
	p := startProductionDovecot(t, relayPeer(t, ipc))
	t.Cleanup(func() {
		if t.Failed() {
			held, refused, lookups, abandoned := peer.state()
			t.Logf("edge saw held %d, refused %d, lookups %d, abandoned %d", held, refused, lookups, abandoned)
		}
	})

	// One lookup first, as in TestDovecotWorkload: Dovecot's auth process
	// learns the auth workers' process limit from its first worker, and a
	// burst before that opens more worker connections than the limit, whose
	// requests the master aborts as temporary failures without reaching the
	// edge (edge-service.md, "Workload"; pklnx/nuntius#37).
	if f := fields(p.auth("lookup", "lmtp", "rcpt@example.test", "", 0)); f["port"] != "20002" {
		t.Fatalf("warm-up lookup: %v", f)
	}

	// 20 concurrent logins, each from its own address (Dovecot's auth
	// penalty is per address): 10 are held, 10 are refused. One probe
	// process runs them all (-mode sasl-flood), as goroutines: 20 probe
	// processes with their threads would spend edge Dovecot's pids limit
	// that its auth workers need (measured on CI: fork() failed). The probe,
	// not doveadm: each doveadm run as vmail parses the configuration into
	// the 8 MiB /tmp of the production runtime (the config socket is
	// root's).
	const flood = 20
	type result struct {
		code int
		out  string
	}
	results := make(chan result, flood)
	t.Cleanup(func() {
		for t.Failed() {
			select {
			case r := <-results:
				t.Logf("flood login: exit %d: %s", r.code, r.out)
			default:
				return
			}
		}
	})
	var answered atomic.Int32
	logins := exec.Command("docker", "exec", "-u", "61143:61143", p.name, "/probe", "-mode", "sasl-flood", "-count", strconv.Itoa(flood), "-protocol", "imap", // #nosec G204 -- fixed fixture arguments
		"-phase", "tempfail", "-rip", "10.79.0", "-user", "flood@example.test", "-password-b64", base64.StdEncoding.EncodeToString([]byte("flood-password")))
	logins.Stderr = os.Stderr
	pipe, err := logins.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = logins.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if logins.ProcessState == nil {
			_ = logins.Process.Kill() // the docker exec client this test started
			_ = logins.Wait()
		}
	})
	go func() {
		scan := bufio.NewScanner(pipe)
		for scan.Scan() {
			code := 1
			if f := strings.Fields(scan.Text()); len(f) > 2 && f[0] == "login" && f[2] == "ok" {
				code = 0
			}
			results <- result{code, scan.Text()}
			answered.Add(1)
			peer.sig.Notify()
		}
	}()
	testwait.Until(t, &peer.sig, fmt.Sprintf("%d logins held at the edge and the other %d answered (too few Dovecot auth workers queue the excess inside Dovecot)", edgeAdmission, flood-edgeAdmission), func() bool {
		held, _, _, abandoned := peer.state()
		if abandoned != 0 {
			t.Fatal("held verifications reached the Lua client's request timeout before the other logins were answered: they waited in Dovecot's auth-worker queue")
		}
		return held == edgeAdmission && answered.Load() == flood-edgeAdmission
	})
	// The other logins have returned, as temporary failures, while the
	// admitted ones are still held.
	limit := time.After(testwait.Limit(t))
	var excess []string
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("excess logins: %q", excess)
		}
	})
	for range flood - edgeAdmission {
		select {
		case r := <-results:
			if r.code != 0 {
				t.Fatalf("an excess login during the flood: exit %d, want a temporary failure: %s", r.code, r.out)
			}
			excess = append(excess, r.out)
		case <-limit:
			t.Fatal("excess logins not answered while the admitted ones are held")
		}
	}
	// The LMTP lookup is answered while every admitted verification is held.
	out := p.auth("lookup", "lmtp", "rcpt@example.test", "", 0)
	if f := fields(out); f["port"] != "20002" {
		t.Fatalf("LMTP lookup during the flood: %s", out)
	}
	held, refused, lookups, abandoned := peer.state()
	// Every excess login reached the edge and was refused there; one lost on
	// the way (a client-side error) fails here, with the logins' output.
	if held != edgeAdmission || refused != flood-edgeAdmission || lookups != 2 || abandoned != 0 {
		t.Fatalf("edge saw held %d, refused %d, lookups %d, abandoned %d", held, refused, lookups, abandoned)
	}
	release()
	for range edgeAdmission {
		select {
		case r := <-results:
			if r.code != 0 {
				t.Fatalf("a held login after release: exit %d, want a temporary failure: %s", r.code, r.out)
			}
		case <-limit:
			t.Fatal("held logins not answered after release")
		}
	}
	if err := logins.Wait(); err != nil {
		t.Fatalf("the flood probe: %v", err)
	}
	// nuntius-edge-dovecot's memory with every auth worker started, against
	// its 384 MiB Compose limit.
	mem := map[string]string{}
	for _, line := range strings.Fields(must(t, "exec", p.name, "/probe", "-mode", "cgroup")) {
		k, v, _ := strings.Cut(line, "=")
		mem[k] = v
	}
	peak, err1 := strconv.ParseInt(mem["memory.peak"], 10, 64)
	maximum, err2 := strconv.ParseInt(mem["memory.max"], 10, 64)
	if err1 != nil || err2 != nil || maximum != 384<<20 || peak <= 0 || peak > maximum*9/10 {
		t.Fatalf("edge Dovecot memory: %v", mem)
	}
	t.Logf("edge Dovecot memory with %d logins in flight: peak %.1f MiB of %d MiB; pids peak %s of %s", flood, float64(peak)/(1<<20), maximum>>20, mem["pids.peak"], mem["pids.max"])
	pidsPeak, err1 := strconv.Atoi(mem["pids.peak"])
	pidsMax, err2 := strconv.Atoi(mem["pids.max"])
	switch {
	case err2 != nil || pidsMax != 200:
		t.Errorf("edge Dovecot pids.max %q, want 200", mem["pids.max"])
	case err1 != nil:
		t.Log("pids.peak unavailable (Linux before 6.1): the pids bound is not checked")
	case pidsPeak > pidsMax*9/10:
		t.Errorf("edge Dovecot pids peak %d of %d (at most 90 %%)", pidsPeak, pidsMax)
	}
}
