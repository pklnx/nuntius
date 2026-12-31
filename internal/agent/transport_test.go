package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestAgentFetchBoundsRedirectsAndCancellation(t *testing.T) {
	for _, mode := range []string{"valid", "length", "digest", "encoding", "redirect", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newJoinFixture(t, "valid")
			must(t, f.a.transport.bootstrap(context.Background()))
			body := []byte("bounded role bytes")
			ready := make(chan struct{})
			cancelled := make(chan struct{})
			respond := func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/agent/v1/bundles/edge" {
					return false
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://untrusted.example.test/credential")
					w.WriteHeader(302)
					return true
				}
				if mode == "encoding" {
					w.Header().Set("Content-Encoding", "gzip")
				}
				length := len(body)
				if mode == "length" {
					length++
				}
				w.Header().Set("Content-Length", strconv.Itoa(length))
				if mode == "cancel" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					close(ready)
					<-r.Context().Done()
					close(cancelled)
					return true
				}
				_, _ = w.Write(body)
				return true
			}
			f.respond.Store(&respond)
			desc := agentprotocol.Bundle{Kind: "edge", Bytes: len(body), SHA256: sum(body)}
			if mode == "digest" {
				desc.SHA256 = sum([]byte("different"))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- f.a.transport.fetch(ctx, desc, 1, f.a.staging) }()
			if mode == "cancel" {
				select {
				case <-ready:
					cancel()
				case <-time.After(testwait.Limit(t)):
					t.Fatal("slow response did not start")
				}
			}
			var e error
			select {
			case e = <-result:
			case <-time.After(testwait.Limit(t)):
				t.Fatal("bounded fetch did not return")
			}
			if mode == "valid" {
				must(t, e)
				raw, e := readStage(f.a.staging, "edge")
				must(t, e)
				if !bytes.Equal(raw, body) {
					t.Fatal("streamed body changed")
				}
			} else if e == nil {
				t.Fatal("invalid transport response accepted")
			}
			if mode == "cancel" {
				select {
				case <-cancelled:
				case <-time.After(testwait.Limit(t)):
					t.Fatal("cancellation did not release server")
				}
			}
		})
	}
}

func TestAgentRecoveryReconnectBoundsTLS(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	before, _ := json.Marshal(f.a.journal.State().Trust)
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	dial := f.a.transport.dial
	var calls atomic.Int32
	bounded := make(chan bool, 1)
	hello := make(chan struct{})
	closed := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.a.transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if calls.Add(1) != 2 {
			return dial(ctx, network, address)
		}
		deadline, ok := ctx.Deadline()
		bounded <- ok && time.Until(deadline) <= 5*time.Second
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		go func() {
			defer close(closed)
			defer func() { _ = server.Close() }()
			buf := make([]byte, 4096)
			if n, _ := server.Read(buf); n > 0 {
				close(hello)
			}
			_, _ = io.Copy(io.Discard, server)
		}()
		return client, nil
	}
	result := make(chan error, 1)
	go func() { result <- f.a.transport.recoverLists(ctx, f.a.journal) }()
	select {
	case ok := <-bounded:
		if !ok {
			cancel()
			t.Fatal("recovery TLS reconnect has no bounded deadline")
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("recovery reconnect not reached")
	}
	select {
	case <-hello:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("stalled TLS peer received no ClientHello")
	}
	select {
	case e := <-result:
		if e == nil {
			t.Fatal("stalled recovery TLS accepted")
		}
	case <-time.After(testwait.Limit(t)):
		cancel()
		t.Fatal("recovery TLS deadline did not terminate handshake")
	}
	select {
	case <-closed:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("recovery TLS deadline leaked connection")
	}
	after, _ := json.Marshal(f.a.journal.State().Trust)
	if !bytes.Equal(before, after) {
		t.Fatal("incomplete recovery advanced trust")
	}
	f.a.transport.dial = dial
	must(t, f.a.transport.recoverLists(context.Background(), f.a.journal))
}
