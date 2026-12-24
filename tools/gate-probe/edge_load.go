package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// A test-only, bounded echo target exercises keyless egress without Dovecot's
// unrelated per-user and per-store limits. Each request is at most1MiB and
// uses a shared immutable payload; no corpus or keys enter the gate.
func echoBackend(ctx context.Context, s settings) error {
	var lc net.ListenConfig
	ln, e := lc.Listen(ctx, "tcp", s.address)
	if e != nil {
		return e
	}
	defer ln.Close()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	fmt.Println("READY synthetic mesh echo backend")
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, e := ln.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		wg.Go(func() {
			defer c.Close()
			stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stopClose()
			_ = echoFrames(ctx, c)
		})
	}
}
func rawTransfer(c net.Conn, payload []byte) error {
	size := len(payload)
	if size < 1 || size > 1<<20 {
		return fmt.Errorf("payload exceeds1MiB")
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(size))
	if _, e := c.Write(h[:]); e != nil {
		return e
	}
	errc := make(chan error, 1)
	go func() { _, e := c.Write(payload); errc <- e }()
	n, e := io.CopyN(io.Discard, c, int64(len(payload)))
	we := <-errc
	if e != nil {
		return e
	}
	if we != nil {
		return we
	}
	if n != int64(len(payload)) {
		return fmt.Errorf("short echo")
	}
	return nil
}
func rawLoad(ctx context.Context, s settings) error {
	if s.count < 1 || s.count > 512 {
		return fmt.Errorf("invalid raw session count")
	}
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	payload := bytes.Repeat([]byte("x"), 65537)
	for i := 0; i < s.count; i++ {
		d := net.Dialer{Timeout: 3 * time.Second}
		c, e := d.DialContext(ctx, "tcp", s.address)
		if e != nil {
			return e
		}
		conns = append(conns, c)
		stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stopClose()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if e = rawTransfer(c, payload); e != nil {
			return fmt.Errorf("raw session %d: %w", i, e)
		}
		_ = c.SetDeadline(time.Time{})
	}
	// In the stalled case every session sends 1 MiB to a backend that does not
	// read, and does not read what the backend sends without end: both
	// directions of its connection fill up in the gate (pklnx/nuntius#143).
	large := bytes.Repeat([]byte("x"), 1<<20)
	transfers := min(4, len(conns))
	if s.phase == "stalled" {
		transfers = len(conns)
	}
	var wg sync.WaitGroup
	errs := make(chan error, transfers)
	for i := range transfers {
		c := conns[i]
		wg.Go(func() {
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			if s.phase != "stalled" {
				if e := rawTransfer(c, large); e != nil {
					errs <- e
				}
				return
			}
			var h [4]byte
			binary.BigEndian.PutUint32(h[:], stallFrame)
			if _, e := c.Write(h[:]); e != nil {
				errs <- e
				return
			}
			go func() { _, _ = c.Write(large) }()
			var first [1]byte
			if _, e := io.ReadFull(c, first[:]); e != nil {
				errs <- e
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		return e
	}
	// The configured edge cap is independent of the real store's cap.
	d := net.Dialer{Timeout: 3 * time.Second}
	extra, e := d.DialContext(ctx, "tcp", s.address)
	if e == nil {
		defer extra.Close()
		_ = extra.SetDeadline(time.Now().Add(3 * time.Second))
		if e = rawTransfer(extra, []byte("over-cap")); e == nil {
			return fmt.Errorf("edge served a session above its cap")
		}
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() {
			return fmt.Errorf("over-cap session timed out instead of closing: %w", e)
		}
	}
	fmt.Printf("READY sessions=%d every_direction_bytes=65537 large_transfers=%d mode=%s backend=synthetic-mesh-echo\n", len(conns), transfers, s.phase)
	<-ctx.Done()
	return nil
}

// stallFrame in place of a length: the backend reads nothing more and sends
// until the connection ends.
const stallFrame = 0

func echoFrames(ctx context.Context, c net.Conn) error {
	var header [4]byte
	buf := make([]byte, 4096)
	for {
		if _, e := io.ReadFull(c, header[:]); e != nil {
			return e
		}
		n := binary.BigEndian.Uint32(header[:])
		if n == stallFrame {
			for {
				if _, e := c.Write(buf); e != nil {
					return e
				}
			}
		}
		if n > 1<<20 {
			return fmt.Errorf("frame exceeds1MiB")
		}
		if _, e := io.CopyBuffer(c, io.LimitReader(c, int64(n)), buf); e != nil {
			return e
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}
