package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestReadStatusWireBounds(t *testing.T) {
	for _, kind := range []string{"valid", "oversize", "http", "schema", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s") // Unix paths are bounded; use the descriptor spelling below.
			if e := os.Chmod(filepath.Dir(path), 0700); e != nil {
				t.Fatal(e)
			}
			dir, e := os.Open(filepath.Dir(path))
			if e != nil {
				t.Fatal(e)
			}
			defer dir.Close()
			path = "/proc/self/fd/" + strconv.Itoa(int(dir.Fd())) + "/s"
			ln, e := net.Listen("unix", path)
			if e != nil {
				t.Fatal(e)
			}
			srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "oversize":
					_, _ = w.Write([]byte(strings.Repeat("x", gate.MaxStatusBytes+1)))
				case "http":
					w.WriteHeader(503)
				case "schema":
					_, _ = w.Write([]byte(`{"schema":2}`))
				case "malformed":
					_, _ = w.Write([]byte("{"))
				default:
					_ = json.NewEncoder(w).Encode(gate.Status{Schema: 1, Role: gate.RoleEdge})
				}
			})}
			done := make(chan struct{})
			go func() { _ = srv.Serve(ln); close(done) }()
			defer func() {
				_ = srv.Close()
				select {
				case <-done:
				case <-time.After(testwait.Limit(t)):
					t.Error("server did not stop")
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			s, e := readStatus(ctx, path)
			if kind == "valid" {
				if e != nil || s.Role != gate.RoleEdge {
					t.Fatalf("valid: %+v %v", s, e)
				}
			} else if e == nil {
				t.Fatal("invalid status accepted")
			}
		})
	}
}
