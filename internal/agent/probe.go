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
	maxBanner     = 1024
)

// errBanner says only that there was no greeting, never what was there.
var errBanner = errors.New("no banner")

// protocol is what one banner probe expects and how it says goodbye.
type protocol struct {
	port         uint16
	banner, quit string
}

var (
	smtpBanner = protocol{25, "220 ", "QUIT\r\n"}
	imapBanner = protocol{143, "* OK ", "k LOGOUT\r\n"}
)

// banner asks whether a mail service greets on its private address: Postfix
// with SMTP, a Dovecot with IMAP. LMTP needs no banner probe of its own: the
// marker is read there (greeting), so a report takes one of edge Dovecot's few
// LMTP slots, not two. Without a configured address it never does.
func (a *Agent) banner(ctx context.Context, v Volume) error {
	if a.opt.Banner != nil {
		return a.opt.Banner(ctx, v)
	}
	addr, proto := a.cfg.PostfixSMTP, smtpBanner
	if v != Postfix {
		addr, proto = a.cfg.DovecotIMAP[v], imapBanner
	}
	if !addr.IsValid() {
		return errBanner
	}
	return probeBanner(ctx, proto, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, proto.port).String())
	})
}

// probeBanner reads the greeting line before it writes anything, then says
// goodbye. Another line than the protocol's or one longer than the bound is no
// greeting, nor is imap-login's while the auth process does not answer.
func probeBanner(ctx context.Context, proto protocol, dial func(context.Context) (net.Conn, error)) error {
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
	if e != nil || !bytes.HasPrefix(line, []byte(proto.banner)) ||
		bytes.HasPrefix(line, []byte("* OK Waiting for authentication process")) {
		return errBanner
	}
	_, _ = conn.Write([]byte(proto.quit))
	return nil
}
