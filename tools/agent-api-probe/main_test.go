package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/testwait"
)

// A negative native assertion must use the actual HTTP status, and a response
// from a wrong peer must not turn the fixture into an unbounded reader.
func TestWireResponseStatusAndBound(t *testing.T) {
	for _, oversize := range []bool{false, true} {
		name := "refusal"
		if oversize {
			name = "oversize"
		}
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/fixture" {
					t.Error("wrong fixture request")
				}
				if oversize {
					_, _ = io.WriteString(w, strings.Repeat("x", agentprotocol.MaxRoleResponse+1))
					return
				}
				w.Header().Set("ETag", `"fixed"`)
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"forbidden"}`)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			client, err := connect(ctx, server.Listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.c.Close() }()
			code, headers, body, err := client.request(ctx, "GET", "/fixture", nil, nil)
			if oversize {
				if err == nil {
					t.Fatal("oversize response accepted")
				}
			} else if err != nil || code != 403 || headers.Get("ETag") != `"fixed"` || string(body) != `{"error":"forbidden"}` {
				t.Fatalf("status/header/body not preserved: HTTP%d error=%v", code, err)
			}
		})
	}
}
