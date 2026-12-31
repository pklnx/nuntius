package gate

import (
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
)

// The filter gate's way to control for the copies of refused mail (pklnx/nuntius#167):
// rspamd speaks plain HTTP to a listener on the private network, and the gate sends it
// over mTLS to the control gate, and to nothing else. It is the edge gate's way to the
// filter (encrypt.go) with one fixed gate at its end. A fault in its certificate closes
// only this listener: mail is checked and refused as before, without a copy.

// QuarantineFileName is the filter gate's client certificate for the control gate in its
// material directory. The agent writes it before "generation".
const QuarantineFileName = "quarantine.pem"

// maxQuarantineFile bounds it as gatebundle bounds a bundle.
const maxQuarantineFile = 64 << 10

// quarantineSpec is the filter gate's listener for rspamd's copies.
var quarantineSpec = Spec{Name: "quarantine", Port: PortQuarantine, on: onPrivate, Mode: Encrypt}

// wayOut is the role's listener that encrypts, and the purpose of its certificate; false
// for a role without one.
func wayOut(r Role) (Spec, pki.Purpose, bool) {
	switch r {
	case RoleEdge:
		return filterSpec, pki.PurposeEdge, true
	case RoleFilter:
		return quarantineSpec, pki.PurposeFilter, true
	}
	return Spec{}, "", false
}

// wayClosedText is what a closed way means, for the log.
func (g *Gate) wayClosedText() string {
	if g.cfg.Role == RoleFilter {
		return "refused mail leaves no copy: the way to control is closed; everything else goes on"
	}
	return "mail waits: the way to the filter is closed; everything else goes on"
}

// wayKey names the other end of the way in the log.
func (g *Gate) wayKey() string {
	if g.cfg.Role == RoleFilter {
		return "control"
	}
	return "filter"
}

// fromRspamd tells whether grp takes c. The listener for copies takes only rspamd: what
// comes in there reaches control under the certificate of this filter, and the other
// containers of the private network have nothing to hand over.
func (g *Gate) fromRspamd(grp *group, c net.Conn) bool {
	if grp.class() != classCopies {
		return true
	}
	from, ok := c.RemoteAddr().(*net.TCPAddr)
	return ok && from.AddrPort().Addr().Unmap() == g.cfg.Target
}

// loadQuarantine is the way to the control gate; nil while there is no certificate.
func (g *Gate) loadQuarantine(now time.Time) *filterPart {
	raw, err := readBounded(filepath.Join(g.cfg.Dir, QuarantineFileName), maxQuarantineFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var b *Bundle
	if err == nil {
		b, err = g.opt.DecodeClient(raw)
	}
	control := []FilterGate{{Name: pki.ControlGateName, Remote: netip.AddrPortFrom(g.cfg.Control, PortQuarantine)}}
	var f *filterPart
	if err == nil {
		f, err = g.wayWith(control, b, now)
	}
	if err != nil {
		return &filterPart{end: "the quarantine", fault: QuarantineFileName + " is refused: " + err.Error()}
	}
	f.end = "the quarantine"
	return f
}

// dialControl connects p to the control gate; nil when it closed p.
func (g *Gate) dialControl(p *proxied, peer string) *tls.Conn {
	way := g.mat.Load().filter
	if !way.usable(g.clock.Now()) {
		p.close()
		return nil
	}
	to := way.gates[0]
	tc, err := g.dialFilter(g.ctx, way, to)
	if err == nil {
		if err = g.setFilter(p, to, tc); err != nil {
			_ = tc.NetConn().Close()
		}
	}
	if err != nil {
		g.rate.warn(p.grp.spec.Name, "control gate not reached", "peer", peer, "remote", to.Remote.String(), "err", err.Error())
		p.close()
		return nil
	}
	return tc
}

// connect is the other end of an Encrypt connection; nil when it closed p.
func (g *Gate) connect(p *proxied, peer string) net.Conn {
	var tc *tls.Conn
	if g.cfg.Role == RoleFilter {
		tc = g.dialControl(p, peer)
	} else {
		tc = g.findFilter(p, peer)
	}
	if tc == nil {
		return nil
	}
	return tc
}
