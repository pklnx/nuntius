package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// addressPeer stands in for nuntius-edge: it refuses every login for now and
// passes on the client addresses it was told.
type addressPeer chan []string

func (p addressPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	p <- r.Header.Values("Nuntius-Client")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "verdict": "tempfail", "user": "", "generation": "1"})
}

// TestEdgeDovecotClientAddress: the shipped Lua tells nuntius-edge the address
// of the client's own connection, on 993 and 995, and nothing that the client
// says about itself changes it (IMAP ID, POP3 XCLIENT). That stays so if somebody
// adds the clients to login_trusted_networks, with which Dovecot believes them.
func TestEdgeDovecotClientAddress(t *testing.T) {
	dovecotImage(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "peer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Join(dir, "peer.sock"), 0o666); err != nil { // #nosec G302 -- a test peer socket reached only through the relay container
		t.Fatal(err)
	}
	peer := make(addressPeer, 8)
	srv := &http.Server{Handler: peer, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	auth := relayPeer(t, dir)
	network := fixtureName("net")
	must(t, "network", "create", "--internal", "--subnet", "172.30.1.0/24", network)
	t.Cleanup(func() { _, _ = docker(t, "network", "rm", network) })
	agent, pki := newVolume(t, "agent"), newTestPKI(t)
	initVolume(t, agent, "65532:61143", "0750", map[string]fixtureFile{
		"ca.pem":     {pki.ca, "0640", "65532:61143"},
		"client.crt": {pki.clientCert, "0640", "65532:61143"},
		"client.key": {pki.clientKey, "0640", "65532:61143"},
		"server.pem": {publictlsfixture.BundleAt(t, publictlsfixture.Key(t), []string{"mail.example.test"}, 0, time.Now()), "0640", "65532:61143"},
		"nuntius.conf": {[]byte("ssl_client_ca_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/client.crt\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.key\n" +
			"ssl_server_cert_file = /var/lib/nuntius/edge-dovecot/server.pem\nssl_server_key_file = /var/lib/nuntius/edge-dovecot/server.pem\n"), "0640", "65532:61143"},
	})
	production := productionFile(t, "dovecot.conf")
	for _, c := range []struct{ name, ip, more string }{
		{"production", "172.30.1.21", ""},
		{"trusted clients", "172.30.1.22", "\nlogin_trusted_networks = 172.30.1.0/24\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			startEdgeDovecot(t, edgeDovecot{config: append(slices.Clone(production), c.more...), authVol: auth, agentVol: agent, network: network, ip: c.ip})
			// The address this process reaches the container from.
			u, err := net.Dial("udp", c.ip+":9")
			if err != nil {
				t.Fatal(err)
			}
			own := u.LocalAddr().(*net.UDPAddr).IP.String()
			_ = u.Close()
			for port, lines := range map[string][]string{
				":993": {`i ID ("x-originating-ip" "203.0.113.9" "x-originating-port" "4711")`, `a LOGIN one@example.test "synthetic"`},
				":995": {"XCLIENT ADDR=203.0.113.9 PORT=4711", "USER one@example.test", "PASS synthetic"},
			} {
				answers := dialogue(t, c.ip+port, true, lines...)
				select {
				case got := <-peer:
					if !slices.Equal(got, []string{own}) {
						t.Errorf("port %s: nuntius-edge was told %q, want %s; answers %q", port, got, own, answers)
					}
				default:
					t.Errorf("port %s: no login reached nuntius-edge: %q", port, answers)
				}
			}
		})
	}
}
