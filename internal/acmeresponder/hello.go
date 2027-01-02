package acmeresponder

import (
	"crypto/tls"
	"errors"
	"net"
)

// maxHello is the most that is read of a connection before it is decided where it
// goes. A browser's first message has about 2 KiB.
const maxHello = 64 << 10

// hello is what decides where a connection goes.
type hello struct {
	name      string
	protocols []string
}

var (
	errHelloRead     = errors.New("the first message is read")
	errHelloTooLarge = errors.New("the first message is too large")
)

// readHello reads conn's first TLS message with crypto/tls and gives back all
// bytes read, which can be a few more than the message. It sends nothing.
func readHello(conn net.Conn) (h hello, first []byte, err error) {
	rec, done := &recorder{Conn: conn}, false
	err = tls.Server(rec, &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(i *tls.ClientHelloInfo) (*tls.Config, error) {
		h, done = hello{name: i.ServerName, protocols: i.SupportedProtos}, true
		return nil, errHelloRead // ends the handshake before anything is chosen
	}}).Handshake()
	if !done {
		return hello{}, nil, err
	}
	return h, rec.got, nil
}

// recorder keeps what is read and drops what crypto/tls wants to send: alerts.
type recorder struct {
	net.Conn
	got []byte
}

func (c *recorder) Read(p []byte) (int, error) {
	room := maxHello - len(c.got)
	if room == 0 {
		return 0, errHelloTooLarge
	}
	n, err := c.Conn.Read(p[:min(len(p), room)])
	c.got = append(c.got, p[:n]...)
	return n, err
}

func (c *recorder) Write(p []byte) (int, error) { return len(p), nil }

// replay gives the bytes that were already read once more, and then the rest.
type replay struct {
	net.Conn
	first []byte
}

func (c *replay) Read(p []byte) (int, error) {
	if len(c.first) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.first)
	c.first = c.first[n:]
	return n, nil
}
