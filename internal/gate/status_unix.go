package gate

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/privatefile"
)

// statusListener accounts for raw accepted connections before any HTTP parsing.
type statusListener struct {
	net.Listener
	slots chan struct{}
}

func newStatusListener(ln net.Listener) *statusListener {
	return &statusListener{Listener: ln, slots: make(chan struct{}, 4)}
}

type statusConn struct {
	net.Conn
	until   time.Time
	release func()
	once    sync.Once
}

func (c *statusConn) Close() error                       { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (c *statusConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.bound(t)) }
func (c *statusConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.bound(t)) }
func (c *statusConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.bound(t)) }
func (c *statusConn) bound(t time.Time) time.Time {
	if t.IsZero() || t.After(c.until) {
		return c.until
	}
	return t
}
func (l *statusListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			s := &statusConn{Conn: c, until: time.Now().Add(2 * time.Second), release: func() { <-l.slots }}
			if err := s.SetDeadline(s.until); err != nil {
				_ = s.Close()
				continue
			}
			return s, nil
		default:
			_ = c.Close()
		}
	}
}

func (g *Gate) startStatus() (func(), error) {
	if g.cfg.StatusDir == "" {
		return func() {}, nil
	} // explicit library/test opt-out
	stop, err := ListenStatus(g.cfg.StatusDir, g.StatusHandler(), &g.wg)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	return stop, nil
}

// ListenStatus serves h on the socket status.sock (0600) in dir, a private
// directory of this process (0700) that holds nothing else. The server's
// goroutine ends after stop and is counted in wg.
func ListenStatus(dir string, h http.Handler, wg *sync.WaitGroup) (stop func(), err error) {
	d, err := privatefile.Open(dir)
	if err != nil {
		return nil, errors.New("status directory refused")
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.Close()
		}
	}()
	if d.CheckNames([]string{"status.sock"}) != nil {
		return nil, errors.New("status directory refused")
	}
	if d.Lock() != nil {
		return nil, errors.New("status directory busy")
	}
	var st unix.Stat_t
	err = unix.Fstatat(d.FD(), "status.sock", &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || int(st.Uid) != os.Geteuid() || st.Mode&0o7777 != 0o600 {
			return nil, errors.New("status socket refused")
		}
		if unix.Unlinkat(d.FD(), "status.sock", 0) != nil {
			return nil, errors.New("status socket refused")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, errors.New("status socket refused")
	}
	// Linux /proc anchors bind/chmod/unlink to the verified directory descriptor,
	// including if an ancestor pathname is renamed during startup.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/status.sock", d.FD()), Net: "unix"})
	if err != nil {
		return nil, errors.New("status bind refused")
	}
	if unix.Fchmodat(d.FD(), "status.sock", 0o600, 0) != nil {
		_ = ln.Close()
		return nil, errors.New("status permissions refused")
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	l := newStatusListener(ln)
	wg.Add(1)
	go func() { defer wg.Done(); _ = srv.Serve(l) }()
	ok = true
	return func() { _ = srv.Close(); _ = ln.Close(); _ = d.Close() }, nil
}
