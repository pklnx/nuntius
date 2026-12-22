package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
)

func readStatus(ctx context.Context, path string) (gate.Status, error) {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, e := http.NewRequestWithContext(ctx, "GET", "http://local/status", nil)
	if e != nil {
		return gate.Status{}, e
	}
	r, e := c.Do(req)
	if e != nil {
		return gate.Status{}, errors.New("status transport refused")
	}
	defer r.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(r.Body, gate.MaxStatusBytes+1))
	if e != nil || len(raw) > gate.MaxStatusBytes || r.StatusCode != 200 {
		return gate.Status{}, errors.New("status response refused")
	}
	var s gate.Status
	if json.Unmarshal(raw, &s) != nil || s.Schema != 1 {
		return s, errors.New("status schema refused")
	}
	return s, nil
}
func statusProbe(ctx context.Context, s settings) error {
	path := s.address
	if os.Geteuid() != 65532 {
		return errors.New("status consumer uid differs")
	}
	for _, p := range []string{filepath.Dir(path), path} {
		fi, e := os.Lstat(p)
		if e != nil {
			return errors.New("status mount absent")
		}
		want := os.FileMode(0700)
		if p == path {
			want = 0600
			if fi.Mode()&os.ModeSocket == 0 {
				return errors.New("status is not a socket")
			}
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 65532 || fi.Mode().Perm() != want {
			return errors.New("status ownership or mode differs")
		}
	}
	if e := os.WriteFile(filepath.Join(filepath.Dir(path), "consumer-write-probe"), nil, 0600); e == nil {
		return errors.New("status consumer mount is writable")
	} else if !errors.Is(e, syscall.EROFS) {
		return errors.New("status consumer did not prove read-only filesystem")
	}
	got, e := readStatus(ctx, path)
	if e != nil {
		return e
	}
	if string(got.Role) != s.network {
		return errors.New("wrong gate status role")
	}
	if s.phase == "applied" && (!got.Ready || got.AppliedGeneration == nil) {
		return errors.New("gate target is not applied")
	}
	if s.phase == "waiting" && (got.Ready || got.AppliedGeneration != nil) {
		return errors.New("waiting gate reported applied")
	}
	if s.phase == "load" {
		start := time.Now()
		count := 0
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for range 3 {
			var d net.Dialer
			c, e := d.DialContext(ctx, "unix", path)
			if e != nil {
				return e
			}
			held = append(held, c)
		}
		for attempts := 0; attempts < 256 && count < 128; attempts++ {
			if _, e := readStatus(ctx, path); e == nil {
				count++
			}
		}
		if count != 128 {
			return errors.New("status load did not complete bounded polls")
		}

		fmt.Printf("status workload role=%s completed=%d raw_stalls=3 max_connections=4 elapsed_ms=%d\n", s.network, count, time.Since(start).Milliseconds())
	}
	fmt.Printf("status role=%s ready=%t applied=%v refusal=%s\n", got.Role, got.Ready, got.AppliedGeneration != nil, got.RefusalCode)
	return nil
}

// statusDenied proves an actual permission failure from the unintended uid.
func statusDenied(ctx context.Context, s settings) error {
	if os.Geteuid() != 65534 {
		return errors.New("denied probe uid differs")
	}
	var d net.Dialer
	c, e := d.DialContext(ctx, "unix", s.address)
	if e == nil {
		_ = c.Close()
		return errors.New("unintended uid connected to status")
	}
	if !errors.Is(e, syscall.EACCES) {
		return errors.New("status denial was not permissions")
	}
	fmt.Println("status unintended uid65534 refused with EACCES")
	return nil
}
