package agent

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// tlsActiveUntil is a public certificate that is good for 90 days, until end.
func tlsActiveUntil(t testing.TB, version int, end time.Time) *publictls.Active {
	t.Helper()
	made := end.Add(-90 * 24 * time.Hour)
	bundle := publictlsfixture.BundleWithLeaf(t, publictlsfixture.Key(t), tlsTestNames, 0, made, func(c *x509.Certificate) { c.NotAfter = end })
	m, e := publictls.ParseBundle(bundle, tlsTestNames, made)
	must(t, e)
	return publictls.NewActive(m, version)
}

// An expired certificate, which only a restored database still names, does not
// replace one that is good. Its T is accepted, so that a newer answer comes in.
func TestPublicTLSExpiredNeverReplaces(t *testing.T) {
	f := newTLSFixture(t)
	good, old := tlsActiveUntil(t, 2, f.now.Add(10*24*time.Hour)), tlsActiveUntil(t, 1, f.now.Add(-time.Hour))
	f.answer = f.certificate(5, good)
	f.pass()
	const line = "control names a certificate that has expired"
	f.answer = f.certificate(9, old)
	for range 3 {
		f.pass()
		if f.held() != 2 || f.report.State != publictls.StateCertificate || f.report.TLSSequence != 9 || f.logs.count(line) != 1 {
			t.Fatalf("held %d, reported %+v, %d lines", f.held(), f.report, f.logs.count(line))
		}
	}
	must(t, f.reopen())
	f.pass()
	if f.held() != 2 {
		t.Fatal("the same answer after a restart replaces the good certificate")
	}
	// Both have expired: control's is used, and the edge says so.
	f.now = f.now.Add(11 * 24 * time.Hour)
	must(t, f.reopen())
	f.pass()
	if f.held() != 1 || f.logs.count("the certificate has expired by this server's clock") != 1 {
		t.Fatalf("held %d with both expired", f.held())
	}
	// The first certificate of an edge is taken as it is: no TLS is worse.
	f = newTLSFixture(t)
	f.answer = f.certificate(5, old)
	f.pass()
	if f.held() != 1 {
		t.Fatal("an edge without a certificate refuses an expired one")
	}
	// A clock far behind takes nothing away either.
	f = newTLSFixture(t)
	f.now = f.now.Add(-365 * 24 * time.Hour)
	f.answer = f.certificate(5, good)
	f.pass()
	if f.held() != 2 || f.logs.count("not valid yet by this server's clock") != 1 {
		t.Fatalf("held %d with a clock that is behind", f.held())
	}
}

// The record remembers a bounded number of certificates by their fingerprints
// only, and a file from before the list is read.
func TestPublicTLSReplaced(t *testing.T) {
	f := newTLSFixture(t)
	var all []*publictls.Active
	for i := range maxReplaced + 3 {
		all = append(all, tlsActiveUntil(t, i+1, f.now.Add(time.Duration(i+1)*24*time.Hour)))
		f.answer = f.certificate(int64(i+2), all[i])
		f.pass()
		must(t, f.reopen())
	}
	r := f.a.tls.record
	if len(r.Replaced) != maxReplaced || r.Replaced[0].Version != len(all)-1 {
		t.Fatalf("replaced: %+v", r.Replaced)
	}
	b, e := json.Marshal(r.Replaced)
	must(t, e)
	if bytes.Contains(b, []byte("KEY")) || len(b) > 1500 {
		t.Fatalf("%d bytes of replaced certificates", len(b))
	}
	for i, a := range all {
		leaf, e := firstCertificate([]byte(a.Chain))
		must(t, e)
		got := r.version(leaf.Raw)
		if known := i >= len(all)-1-maxReplaced; known != (got != nil) || known && *got != int64(i+1) {
			t.Fatalf("version %d is reported as %v", i+1, got)
		}
	}
	path := filepath.Join(f.jdir, publicTLSFile)
	r.Replaced = nil
	b, e = json.Marshal(r)
	must(t, e)
	if bytes.Contains(b, []byte("replaced")) {
		t.Fatal("an empty list is written")
	}
	must(t, os.WriteFile(path, b, 0o600))
	must(t, f.reopen())
	r.Replaced = []replacedCertificate{{Version: 0, SHA256: strings.Repeat("a", 64)}}
	b, e = json.Marshal(r)
	must(t, e)
	must(t, os.WriteFile(path, b, 0o600))
	if e := f.reopen(); !errors.Is(e, ErrRecovery) {
		t.Fatalf("a bad list is accepted: %v", e)
	}
}

// A file without content leaves the volume and changes the generation, once. A
// crash at every step is completed, and generation stays the last write.
func TestPostfixOptionalFile(t *testing.T) {
	present := func(f *postfixFixture) bool {
		_, e := os.Lstat(f.path("tls.pem"))
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			t.Fatal(e)
		}
		return e == nil
	}
	for _, crash := range []string{"", "reserved", "file-written", "file-removed", "generation-written"} {
		t.Run("crash="+crash, func(t *testing.T) {
			f := newPostfixFixture(t, "tls.pem")
			f.files["tls.pem"] = ""
			must(t, f.pass())
			value := f.value()
			if present(f) || value == 0 {
				t.Fatalf("no content: present %t, generation %d", present(f), value)
			}
			for _, content := range []string{"key one, chain one", "key two, chain two", "", "key three"} {
				f.files["tls.pem"] = content
				if crash != "" {
					crashed := false
					f.onStep = func(step string) error {
						if step == crash {
							crashed = true
							return errCrash
						}
						return nil
					}
					if e := f.pass(); crashed != errors.Is(e, errCrash) {
						t.Fatal(e)
					}
					if done := f.value() != value; crashed && done != (crash == "generation-written") {
						t.Fatalf("%q: generation %d after a crash at %s", content, f.value(), crash)
					}
					f.onStep = nil
					f.reopen()
				}
				must(t, f.pass())
				if f.value() <= value || present(f) != (content != "") {
					t.Fatalf("%q: generation %d after %d, present %t", content, f.value(), value, present(f))
				}
				if content != "" {
					raw, e := os.ReadFile(f.path("tls.pem"))
					if must(t, e); string(raw) != content {
						t.Fatalf("holds %q", raw)
					}
				}
				value = f.value()
				must(t, f.pass())
				if f.value() != value {
					t.Fatal("an unchanged volume is written again")
				}
			}
			if f.warnings() != 0 {
				t.Fatal(f.logs.b.String())
			}
		})
	}
}

// Control hears of a certificate in Postfix only after the complete write: while
// tls.pem is new and `generation` is not, Postfix still has the one before.
func TestPublicVersionPostfixUnderWay(t *testing.T) {
	f := newPostfixFixture(t)
	f.a.postfixFiles = postfixFiles
	one, two := tlsActiveUntil(t, 1, time.Now().Add(80*24*time.Hour)), tlsActiveUntil(t, 2, time.Now().Add(85*24*time.Hour))
	write := func(c *publictls.Active) error {
		f.a.tls.record.replace(c)
		cand := &candidate{manifest: agentprotocol.Manifest{Generation: f.g}, routes: []byte("{}"), public: c}
		must(t, f.a.buildPostfixSet(cand))
		return f.a.postfixStep(cand)
	}
	version := func(want int64) {
		t.Helper()
		got, _ := f.a.publicVersions()
		if (got == nil) != (want == 0) || got != nil && *got != want {
			t.Fatalf("version %v, want %d", got, want)
		}
	}
	must(t, f.pass()) // no certificate yet
	version(0)
	must(t, write(one))
	version(1)
	f.onStep = func(step string) error {
		if step == "file-written" {
			return errCrash
		}
		return nil
	}
	if e := write(two); !errors.Is(e, errCrash) {
		t.Fatal(e)
	}
	version(0)
	f.onStep = nil
	must(t, write(two))
	version(2)
}

// The upgrade: an edge without a certificate keeps its Postfix digest, so
// nothing is reloaded.
func TestPostfixWithoutCertificate(t *testing.T) {
	a := &Agent{postfixFiles: postfixFiles}
	c := &candidate{routes: []byte("{}")}
	must(t, a.buildPostfixSet(c))
	if len(c.postfixSet) != 0 || postfixSetDigest(c.postfixSet) != postfixSetDigest(nil) {
		t.Fatalf("no certificate: %v", c.postfixSet)
	}
	c.public = tlsActive(t, 1)
	must(t, a.buildPostfixSet(c))
	if len(c.postfixSet) != 1 || c.postfixSet[0].name != "tls.pem" || string(c.postfixSet[0].data) != c.public.Key+c.public.Chain {
		t.Fatal("tls.pem is not the key and then the chain")
	}
}

// public gives an edge set the certificate that the edge holds.
func (f *applyFixture) public(pki edgePKI, m dovecotset.Material, c *publictls.Active) dovecotset.Material {
	f.t.Helper()
	m.ServerPEM, f.needs = nil, pki.needs(f.t, f.now)
	if c != nil {
		m.ServerPEM = (&candidate{public: c}).serverPEM()
		leaf, e := firstCertificate(m.ServerPEM)
		must(f.t, e)
		f.needs.server = leaf
	}
	return m
}

// publicFixture is an edge that loaded certificate 1, with a session from before
// and one from after the last reload, and whose internal leaf stays the same.
// The certificate ends in ten days. The renewal waits.
func publicFixture(t *testing.T) (f *applyFixture, pki edgePKI, renewed dovecotset.Material) {
	t.Helper()
	f, pki = classifierFixture(t)
	f.dc.Open("old@example.test", "192.0.2.1")
	f.now = f.now.Add(2 * reloadSpacing)
	end := f.now.Add(10 * 24 * time.Hour)
	must(t, f.run(f.public(pki, f.loadedEdge, tlsActiveUntil(t, 1, end)), f.loadedTrust))
	f.requireObserved("the first certificate")
	f.dc.Open("now@example.test", "192.0.2.2")
	f.now = f.now.Add(2 * reloadSpacing)
	renewed = f.public(pki, f.loadedEdge, tlsActiveUntil(t, 2, end.Add(60*24*time.Hour)))
	must(t, f.run(renewed, f.loadedTrust))
	if s := f.status(); s.Code != DovecotDeferred || !s.Healthy || len(f.dc.Users()) != 2 || f.dc.reloads != 1 || f.dc.stops != 0 {
		t.Fatalf("fixture: %+v, sessions %v, reloads %d", s, f.dc.Users(), f.dc.reloads)
	}
	f.now = end // the caller sets the clock back from the end
	return f, pki, renewed
}

func (f *applyFixture) loadedServer() []byte { return f.loadedOnVolume().ServerPEM }

// Counter-proof rows: no 72-hour rule fails "at 72 h"; one that starts earlier
// fails "before"; one that ends every session fails on now@example.test; one
// that is not over once the certificate is loaded fails "afterwards".
func TestPublicCertificate72Hours(t *testing.T) {
	f, pki, renewed := publicFixture(t)
	end := f.now
	f.now = end.Add(-needExpiry - time.Second)
	must(t, f.run(renewed, f.loadedTrust))
	if f.status().Code != DovecotDeferred || len(f.dc.Users()) != 2 {
		t.Fatalf("before the 72 hours: %+v %v", f.status(), f.dc.Users())
	}
	f.now = end.Add(-needExpiry)
	must(t, f.run(renewed, f.loadedTrust))
	r := f.requireObserved("at 72 h")
	if got := f.dc.Users(); !slices.Equal(got, []string{"now@example.test 192.0.2.2"}) || f.dc.reloads != 2 || f.dc.stops != 0 || r.CloseAt != 0 {
		t.Fatalf("at 72 h: sessions %v, reloads %d, stops %d", got, f.dc.reloads, f.dc.stops)
	}
	if !bytes.Equal(f.loadedServer(), renewed.ServerPEM) || f.logs.count(needPublic) != 1 {
		t.Fatal("the renewal is not loaded, or the need is not logged once")
	}
	// Afterwards: a session of the replaced generation stays, whatever happens.
	for range 50 {
		f.now = f.now.Add(3 * time.Hour)
		f.needs.list = pki.needs(t, f.now).list
		must(t, f.run(renewed, f.loadedTrust))
	}
	if len(f.dc.Users()) != 1 || f.dc.reloads != 2 || f.dc.stops != 0 {
		t.Fatalf("afterwards: sessions %v, reloads %d, stops %d", f.dc.Users(), f.dc.reloads, f.dc.stops)
	}
}

// Without a later certificate, or with one that is no better now, no session
// ends: neither before nor after the loaded one expired. One that has ended
// too was good while the agent was off.
func TestPublicCertificateNothingBetter(t *testing.T) {
	for name, wanted := range map[string]func(t *testing.T, end time.Time) *publictls.Active{
		"none":            func(*testing.T, time.Time) *publictls.Active { return nil },
		"an earlier one":  func(t *testing.T, end time.Time) *publictls.Active { return tlsActiveUntil(t, 3, end.Add(-time.Hour)) },
		"one just as old": func(t *testing.T, end time.Time) *publictls.Active { return tlsActiveUntil(t, 3, end) },
		"one not yet good": func(t *testing.T, end time.Time) *publictls.Active {
			return tlsActiveUntil(t, 3, end.Add(400*24*time.Hour))
		},
		"one that has ended": func(t *testing.T, end time.Time) *publictls.Active {
			return tlsActiveUntil(t, 3, end.Add(24*time.Hour))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki, _ := publicFixture(t)
			end := f.now
			m := f.public(pki, f.loadedEdge, wanted(t, end))
			looks := []time.Duration{-needExpiry, -time.Hour, time.Hour, 5 * 24 * time.Hour}
			if name == "one that has ended" {
				looks = looks[3:] // before its end it is better
			}
			for _, at := range looks {
				f.now = end.Add(at)
				f.needs.list = pki.needs(t, f.now).list
				must(t, f.run(m, f.loadedTrust))
				if len(f.dc.Users()) != 2 || f.dc.reloads != 1 || f.dc.stops != 0 {
					t.Fatalf("%v from the end: sessions %v, reloads %d, stops %d", at, f.dc.Users(), f.dc.reloads, f.dc.stops)
				}
			}
		})
	}
}

// When the old sessions cannot be told or ended, every session ends once: the
// maintainer's "if needed all sessions on that server". Never a second time, as
// long as the reason lasts.
func TestPublicCertificateForcedClose(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for name, spoil := range map[string]func(*fakeDovecot){
		"who too large": func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrTooLarge },
		"who refused":   func(d *fakeDovecot) { d.whoErr = refused },
		"kick refused":  func(d *fakeDovecot) { d.kickErr = refused },
		"anvil restart": (*fakeDovecot).RestartAnvil,
	} {
		t.Run(name, func(t *testing.T) {
			f, pki, renewed := publicFixture(t)
			f.now = f.now.Add(-needExpiry)
			spoil(f.dc)
			must(t, f.run(renewed, f.loadedTrust))
			f.requireObserved(name)
			if f.dc.stops != 1 || !bytes.Equal(f.loadedServer(), renewed.ServerPEM) {
				t.Fatalf("stops %d, %+v", f.dc.stops, f.status())
			}
			for i := range 60 {
				f.dc.OpenOld(fmt.Sprintf("u%d@example.test", i), "192.0.2.3")
				f.now = f.now.Add(2 * time.Hour)
				f.needs.list = pki.needs(t, f.now).list
				if i == 30 {
					f.reopen()
				}
				must(t, f.run(renewed, f.loadedTrust))
			}
			if f.dc.stops != 1 {
				t.Fatalf("%d forced closes for one certificate", f.dc.stops)
			}
		})
	}
}

// A refused kick is remembered. Without an old session there is nothing to kick,
// so a plain reload is enough and the current sessions stay.
func TestPublicCertificateKickRefusedNoOld(t *testing.T) {
	for _, old := range []bool{false, true} {
		f, _, renewed := publicFixture(t)
		p := f.a.memory(EdgeDovecot)
		p.persistent, p.persistentKind, p.persistentS = "proxyKick refused", kindKick, f.dc.start
		if !old {
			f.dc.mu.Lock()
			f.dc.sessions = f.dc.sessions[1:]
			f.dc.mu.Unlock()
		}
		f.now = f.now.Add(-needExpiry)
		must(t, f.run(renewed, f.loadedTrust))
		f.requireObserved("kick refused before")
		if want := map[bool]int{false: 0, true: 1}[old]; f.dc.stops != want || f.dc.reloads != 2-want || len(f.dc.Users()) != 1-want {
			t.Fatalf("old=%t: stops %d, reloads %d, sessions %v", old, f.dc.stops, f.dc.reloads, f.dc.Users())
		}
	}
}

// The need is over once the certificate is loaded: when anvil restarts right after
// that reload, nobody knows whether an old session is left, and none is ended for
// it. Any other need closes all sessions then.
func TestPublicCertificateNoCloseAfterLoad(t *testing.T) {
	f, pki, renewed := publicFixture(t)
	f.now = f.now.Add(-needExpiry)
	f.once("reload", f.dc.RestartAnvil)
	must(t, f.run(renewed, f.loadedTrust))
	f.requireObserved("the renewal")
	if f.dc.reloads != 2 || !bytes.Equal(f.loadedServer(), renewed.ServerPEM) {
		t.Fatalf("reloads %d, %+v", f.dc.reloads, f.status())
	}
	f.requireStops(pki, renewed, 0)
}

// A close that had no effect is not made up for once a later kick and reload have
// loaded the certificate.
func TestPublicCertificateLostCloseNotRepeated(t *testing.T) {
	f, pki, renewed := publicFixture(t)
	f.now = f.now.Add(-needExpiry)
	f.dc.whoErr, f.dc.stopLost = dovecotapi.ErrTooLarge, true
	must(t, f.run(renewed, f.loadedTrust))
	if f.dc.stops != 1 || bytes.Equal(f.loadedServer(), renewed.ServerPEM) {
		t.Fatalf("fixture: stops %d, %+v", f.dc.stops, f.status())
	}
	f.dc.whoErr, f.dc.stopLost = nil, false
	f.now = f.now.Add(2 * closeSpacing)
	must(t, f.run(renewed, f.loadedTrust))
	f.requireObserved("the renewal by kick and reload")
	if !bytes.Equal(f.loadedServer(), renewed.ServerPEM) {
		t.Fatalf("not loaded: %+v", f.status())
	}
	f.requireStops(pki, renewed, 1)
}

// requireStops: no more than n forced closes, now and in the next 60 hours.
func (f *applyFixture) requireStops(pki edgePKI, m dovecotset.Material, n int) {
	f.t.Helper()
	for range 30 {
		if f.dc.stops != n {
			f.t.Fatalf("%d forced closes, want %d", f.dc.stops, n)
		}
		f.now = f.now.Add(2 * time.Hour)
		f.needs.list = pki.needs(f.t, f.now).list
		must(f.t, f.run(m, f.loadedTrust))
	}
	if f.dc.stops != n {
		f.t.Fatalf("%d forced closes, want %d", f.dc.stops, n)
	}
}

// The same for the first certificate: a refused kick from before must not end the
// sessions with a restart. Counter-proof: without needFirst in onlyLoads the
// container stops.
func TestPublicCertificateFirstKickRefusedNoOld(t *testing.T) {
	f, pki, _ := publicFixture(t)
	end := f.now
	f.now = end.Add(-8 * 24 * time.Hour)
	f.needs.list = pki.needs(t, f.now).list
	f.dc.CloseAll()
	must(t, f.run(f.public(pki, f.loadedEdge, nil), f.loadedTrust))
	f.requireObserved("dropped")
	p := f.a.memory(EdgeDovecot)
	p.persistent, p.persistentKind, p.persistentS = "proxyKick refused", kindKick, f.dc.start
	f.dc.Open("now@example.test", "192.0.2.2")
	f.now = f.now.Add(2 * reloadSpacing)
	must(t, f.run(f.public(pki, f.loadedEdge, tlsActiveUntil(t, 2, end.Add(60*24*time.Hour))), f.loadedTrust))
	f.requireObserved("the first certificate")
	if f.dc.stops != 0 || f.dc.reloads != 3 || len(f.dc.Users()) != 1 || len(f.loadedServer()) == 0 {
		t.Fatalf("stops %d, reloads %d, sessions %v", f.dc.stops, f.dc.reloads, f.dc.Users())
	}
}

// A crash at every durable step of a renewal, normal or in the 72 hours: what
// the pointer names is always one whole pair, the old or the new, and the
// renewal is finished afterwards.
func TestPublicCertificateCrash(t *testing.T) {
	for _, need := range []bool{false, true} {
		for _, step := range []string{"pruned", "set-written", PhaseSetWritten, "pointer-renamed", PhasePointerWritten, "kicked", PhaseReloadSent, PhaseObserved} {
			if step == "kicked" && !need {
				continue
			}
			t.Run(step+" need="+strconv.FormatBool(need), func(t *testing.T) {
				f, _, renewed := publicFixture(t)
				before := f.loadedServer()
				f.now = f.now.Add(-needExpiry)
				if !need {
					f.now = f.now.Add(-time.Hour)
					f.dc.CloseAll()
				}
				f.crashAt = step
				if e := f.run(renewed, f.loadedTrust); !errors.Is(e, errCrash) {
					t.Fatalf("no crash: %v", e)
				}
				ptr, e := dovecotset.ParsePointer(dovecotset.Edge, f.pointer())
				must(t, e)
				vol, e := dovecotset.Open(f.cfg.Volumes[f.v], dovecotset.Edge)
				must(t, e)
				m, e := vol.ReadSet(ptr.Set)
				_ = vol.Close()
				must(t, e)
				if !bytes.Equal(m.ServerPEM, before) && !bytes.Equal(m.ServerPEM, renewed.ServerPEM) {
					t.Fatal("the pointer names neither the old nor the new certificate")
				}
				f.reopen()
				must(t, f.run(renewed, f.loadedTrust))
				f.requireObserved("resumed")
				if !bytes.Equal(f.loadedServer(), renewed.ServerPEM) || f.dc.reloads > 2 || f.dc.stops != 0 {
					t.Fatalf("resumed: reloads %d, stops %d", f.dc.reloads, f.dc.stops)
				}
			})
		}
	}
}

// Dovecot refuses the set with the new certificate: the pointer goes back byte
// for byte, also from a set without a certificate, and sessions stay.
func TestPublicCertificateRefusedByDovecot(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.Open("a@example.test", "192.0.2.1")
	before := f.pointer()
	f.dc.refuse = true
	f.now = f.now.Add(2 * reloadSpacing)
	must(t, f.run(f.public(pki, f.loadedEdge, tlsActiveUntil(t, 1, f.now.Add(1000*time.Hour))), f.loadedTrust))
	if !bytes.Equal(f.pointer(), before) || f.status().Code != DovecotApplyFailed || len(f.dc.Users()) != 1 {
		t.Fatalf("refused: %+v, sessions %v", f.status(), f.dc.Users())
	}
}

// A renewal that waits for sessions does not make the server unhealthy, and G
// goes on. It does once the loaded certificate has 72 hours left; an internal
// set that waits does at once, as before.
func TestPublicCertificateWaitingHealth(t *testing.T) {
	w := upWorld(t)
	end := w.now.Add(10 * 24 * time.Hour)
	w.public((&candidate{public: tlsActiveUntil(t, 1, end)}).serverPEM())
	w.now = w.now.Add(reloadSpacing)
	w.pass0(nil)
	first := w.row("edge-dovecot", "dovecot")
	w.dc[EdgeDovecot].OpenOld("a@example.test", "192.0.2.1")
	w.now = w.now.Add(reloadSpacing)
	w.public((&candidate{public: tlsActiveUntil(t, 2, end.Add(1000*time.Hour))}).serverPEM())
	for range 3 {
		w.now = w.now.Add(reportInterval)
		w.pass0(nil)
		if c := w.row("edge-dovecot", "dovecot"); !c.Healthy || *c.Applied != w.g || c.SHA256 != first.SHA256 {
			t.Fatalf("a waiting renewal is reported %+v", c)
		}
	}
	if s := w.a.DovecotStatus(EdgeDovecot); s.Code != DovecotDeferred || w.logs.count(causePublicWaits) != 1 {
		t.Fatalf("fixture: %+v, %d lines", s, w.logs.count(causePublicWaits))
	}
	// The kick cannot be tried while the API is away.
	w.dc[EdgeDovecot].whoErr = dovecotapi.ErrUnavailable
	w.now = end.Add(-needExpiry)
	w.pass0(ErrNotReady)
	if c := w.row("edge-dovecot", "dovecot"); c.Healthy {
		t.Fatalf("a renewal that waits in the last 72 hours is reported %+v", c)
	}
	w.dc[EdgeDovecot].whoErr = nil
	w.pass0(nil)
	if c := w.row("edge-dovecot", "dovecot"); !c.Healthy || c.SHA256 == first.SHA256 || len(w.dc[EdgeDovecot].Users()) != 0 {
		t.Fatalf("loaded: %+v", c)
	}
}

// Which waiting certificate is a fault. The test above cannot tell: there the API
// is away in the last 72 hours, which is a fault of its own.
func TestPublicCertificateWaitingCause(t *testing.T) {
	w := upWorld(t)
	end := w.now.Add(10 * 24 * time.Hour)
	loaded := (&candidate{public: tlsActiveUntil(t, 1, end)}).serverPEM()
	renewed := (&candidate{public: tlsActiveUntil(t, 2, end.Add(1000*time.Hour))}).serverPEM()
	for _, c := range []struct {
		what         string
		want, loaded []byte
		left         time.Duration
		cause        string
	}{
		{"nothing waits, although the loaded one has ended", loaded, loaded, -time.Hour, ""},
		{"more than 72 hours left", renewed, loaded, needExpiry + time.Second, ""},
		{"72 hours left", renewed, loaded, needExpiry, causePublicWaits},
		{"ended", renewed, loaded, -time.Hour, causePublicWaits},
		{"none loaded", renewed, nil, needExpiry + time.Hour, causePublicWaits},
		{"taken away", nil, loaded, time.Hour, ""},
	} {
		w.now = end.Add(-c.left)
		if got := w.a.publicWaits(EdgeDovecot, c.want, c.loaded); got != c.cause {
			t.Errorf("%s: cause %q, want %q", c.what, got, c.cause)
		}
	}
}

// publicCandidate is a publication's candidate of an edge that holds public.
func publicCandidate(t *testing.T, now time.Time, public *publictls.Active) *candidate {
	t.Helper()
	pki := newEdgePKI(t, now)
	leaf := issueTest(t, "edge-dovecot", pki.client, now)
	return &candidate{edgeLeaf: leaf.cert, edgeKey: leaf.key, public: public, routes: []byte("{}"),
		trust: []heldTrust{{Name: "service", Anchor: pki.service.cert.Raw}, {Name: "store-client", Anchor: pki.client.cert.Raw, List: pki.list(t, now)}}}
}

// The 72-hour rule judges the leaf of the certificate that the edge holds. The
// other tests of the rule set the need input by hand; this one shows that a real
// candidate carries it.
func TestPublicCertificateInNeedInput(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	public := tlsActiveUntil(t, 1, now.Add(30*24*time.Hour))
	c := publicCandidate(t, now, public)
	must(t, c.buildEdgeSet(now))
	if string(c.edgeSet.ServerPEM) != public.Key+public.Chain {
		t.Fatal("server.pem is not the key, then the chain")
	}
	if s := c.edgeNeeds.server; s == nil || sum(s.Raw) != public.Fingerprint {
		t.Fatal("the need input does not name the leaf of the public certificate")
	}
	c = publicCandidate(t, now, nil)
	must(t, c.buildEdgeSet(now))
	if c.edgeNeeds.server != nil || len(c.edgeSet.ServerPEM) != 0 {
		t.Fatal("a public certificate from nowhere")
	}
}

// The largest certificate that control delivers fits into every file of the edge:
// a smaller limit in one of them would refuse the whole publication.
func TestPublicCertificateLargest(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var public *publictls.Active
	for padding := 23500; public == nil && padding > 20000; padding -= 100 {
		m, e := publictls.ParseBundle(publictlsfixture.BundleWithLeaf(t, publictlsfixture.Key(t), tlsTestNames, padding, now, nil), tlsTestNames, now)
		if e != nil {
			continue
		}
		if a := publictls.NewActive(m, 1); a.Check() == nil {
			public = a
		}
	}
	if public == nil || len(public.Chain) < publictls.MaxChain-512 {
		t.Fatal("fixture: no certificate near the limit")
	}
	c := publicCandidate(t, now, public)
	must(t, c.buildEdgeSet(now))
	f := newApplyFixture(t, EdgeDovecot)
	f.now = now
	f.first(*c.edgeSet, c.edgeTrust)
	if got := f.loadedServer(); string(got) != public.Key+public.Chain {
		t.Fatalf("server.pem reads back with %d bytes", len(got))
	}
	must(t, (&Agent{postfixFiles: postfixFiles}).buildPostfixSet(c))
	raw, e := json.Marshal(tlsRecord{Version: 1, DeploymentID: strings.Repeat("ab", 16), ServerID: 1, Sequence: 1, State: publictls.StateCertificate, Certificate: public, CertificateSequence: 1})
	must(t, e)
	if len(c.postfixSet) != 1 || len(raw) > maxPublicTLSFile {
		t.Fatalf("%d Postfix files, a record of %d bytes", len(c.postfixSet), len(raw))
	}
}

// The first certificate, or the first after one was dropped: without one nobody
// can log in on the TLS ports, so it does not wait for old sessions, and only
// those end. Counter-proof: without needFirst the first pass here is Deferred.
func TestPublicCertificateFirst(t *testing.T) {
	f, pki, _ := publicFixture(t)
	end := f.now
	f.now = end.Add(-8 * 24 * time.Hour)
	f.needs.list = pki.needs(t, f.now).list
	// Dropped; nothing is waiting, so no session ends for it.
	must(t, f.run(f.public(pki, f.loadedEdge, nil), f.loadedTrust))
	if f.status().Code != DovecotDeferred || len(f.dc.Users()) != 2 {
		t.Fatalf("dropped: %+v %v", f.status(), f.dc.Users())
	}
	f.dc.CloseAll()
	must(t, f.run(f.public(pki, f.loadedEdge, nil), f.loadedTrust))
	f.requireObserved("dropped")
	if len(f.loadedServer()) != 0 {
		t.Fatal("the certificate is still loaded")
	}
	f.now = f.now.Add(2 * reloadSpacing)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	f.dc.Open("new@example.test", "192.0.2.3")
	// One that is not good yet ends nothing.
	early := f.public(pki, f.loadedEdge, tlsActiveUntil(t, 3, f.now.Add(400*24*time.Hour)))
	must(t, f.run(early, f.loadedTrust))
	if f.status().Code != DovecotDeferred || len(f.dc.Users()) != 2 {
		t.Fatalf("not good yet: %+v %v", f.status(), f.dc.Users())
	}
	must(t, f.run(f.public(pki, f.loadedEdge, tlsActiveUntil(t, 2, end.Add(60*24*time.Hour))), f.loadedTrust))
	r := f.requireObserved("the first certificate")
	if got := f.dc.Users(); !slices.Equal(got, []string{"new@example.test 192.0.2.3"}) || f.dc.reloads != 3 || f.dc.stops != 0 || r.CloseAt != 0 {
		t.Fatalf("sessions %v, reloads %d, stops %d", got, f.dc.reloads, f.dc.stops)
	}
	if len(f.loadedServer()) == 0 || f.logs.count(needFirst) != 2 { // the fixture loads a first one too
		t.Fatalf("the first certificate is not loaded (%d bytes), or the need is not logged once each time (%d)", len(f.loadedServer()), f.logs.count(needFirst))
	}
}
