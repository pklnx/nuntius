package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// Bounds of one banner probe.
const (
	bannerTimeout = 5 * time.Second
	maxBanner     = 512
)

// errBanner says only that there was no greeting, never what was there.
var errBanner = errors.New("no 220 banner")

// banner asks whether a mail service greets on its private address: Postfix
// with SMTP on port 25, a Dovecot with LMTP on port 24. Without a configured
// address it never does.
func (a *Agent) banner(ctx context.Context, v Volume) error {
	if a.opt.Banner != nil {
		return a.opt.Banner(ctx, v)
	}
	addr, port := a.cfg.PostfixSMTP, uint16(25)
	if v != Postfix {
		addr, port = a.cfg.DovecotIMAP[v], 24
	}
	if !addr.IsValid() {
		return errBanner
	}
	return probeBanner(ctx, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, port).String())
	})
}

// probeBanner reads the greeting line before it writes anything, then says
// QUIT. A line that is not "220 …" or longer than the bound is no greeting.
func probeBanner(ctx context.Context, dial func(context.Context) (net.Conn, error)) error {
	ctx, cancel := context.WithTimeout(ctx, bannerTimeout)
	defer cancel()
	conn, e := dial(ctx)
	if e != nil {
		return errBanner
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	line, e := bufio.NewReaderSize(io.LimitReader(conn, maxBanner), maxBanner).ReadSlice('\n')
	if e != nil || !bytes.HasPrefix(line, []byte("220 ")) {
		return errBanner
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))
	return nil
}
