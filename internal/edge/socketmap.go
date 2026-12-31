package edge

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

const (
	maxMapRequest     = 4096
	maxMapResponse    = 64 << 10
	maxMapConnections = 128
	mapTemp           = "TEMP unavailable"
)

func readNetstring(r *bufio.Reader) ([]byte, error) {
	length := 0
	for digits := 0; ; digits++ {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == ':' && digits > 0 {
			break
		}
		if b < '0' || b > '9' || digits >= 4 || (digits > 0 && length == 0) {
			return nil, errors.New("invalid map frame")
		}
		length = length*10 + int(b-'0')
		if length > maxMapRequest {
			return nil, errors.New("map frame too large")
		}
	}
	data := make([]byte, length+1)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if data[length] != ',' {
		return nil, errors.New("invalid map frame")
	}
	return data[:length], nil
}

// storeReady is the store deadline gate of every map: before the first load
// and from the store deadline on, every map answers TEMP (also domains and
// sender_logins, whose library lookups stay usable past it).
func storeReady(l *edgereplica.Loader) bool { return l.Health().StoreReady }

// mapReply answers one request. The lookups decide about every address: one that
// nothing here can have, such as a quoted name with a space, is NOTFOUND. Postfix
// also asks `aliases_user` for the sender of a mail when it writes a failure notice.
// `forward_sender` is the sender of forwarded mail.
func (s *service) mapReply(data []byte) string {
	name, key, ok := strings.Cut(string(data), " ")
	if !ok || key == "" {
		return mapTemp
	}
	l := s.loader.Load()
	if l == nil || !storeReady(l) {
		return mapTemp
	}
	var r edgereplica.Result
	value := "1"
	switch name {
	case "domains":
		r = l.Domain(key)
	case "mailboxes":
		r = l.Resolve(key)
	case "aliases":
		r = l.Aliases(key)
		value = strings.Join(r.Recipients, ",")
	case "aliases_forward":
		r = l.ForwardAliases(key)
		value = strings.Join(r.Recipients, ",")
	case "aliases_user":
		r, _ = l.UserAliases(key)
		value = strings.Join(r.Recipients, ",")
	case "forward_sender":
		value, r.Status = l.ForwardSender(key)
	case "way_out":
		value, r.Status = wayOut(l, key)
	case "sender_logins":
		value, r.Status = s.senderLogins(l, key)
	case "smtp_session":
		if strings.ContainsAny(key, " \t\r\n\x00") {
			return mapTemp // no login has such a name
		}
		value, r.Status = s.smtpSession(l, key)
	default:
		return mapTemp
	}
	// Checked again after the lookup: a deadline crossed during it tempfails too.
	if !storeReady(l) {
		return mapTemp
	}
	switch r.Status {
	case edgereplica.Absent:
		return "NOTFOUND"
	case edgereplica.Found:
		if value != "" && len(value)+3 <= maxMapResponse {
			return "OK " + value
		}
	}
	return mapTemp
}

// wayOut is Postfix's transport for the mail of this sender to other servers. Absent
// means that it waits (default_transport in main.cf). Postfix also asks for "@domain".
func wayOut(l *edgereplica.Loader, sender string) (string, edgereplica.Status) {
	if sender == "<>" { // Postfix's failure notices
		status := l.AnySending()
		if status == edgereplica.Absent {
			return "discard:no notice while sending is off", edgereplica.Found
		}
		return "smtp:", status
	}
	// Forwarded mail, also with a return address that `srs rotate` has made invalid. The
	// second pass has asked for the domain of the alias.
	if _, form, _ := l.ReturnAddress(sender); form {
		return "smtp:", l.AnySending()
	}
	return "smtp:", l.Sending(sender[strings.LastIndexByte(sender, '@')+1:])
}

func (s *service) mapConnection(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReaderSize(c, maxMapRequest+8)
	for {
		if c.SetReadDeadline(time.Now().Add(ioTimeout)) != nil {
			return
		}
		data, err := readNetstring(r)
		if err != nil {
			return
		}
		reply := s.mapReply(data)
		if c.SetWriteDeadline(time.Now().Add(ioTimeout)) != nil {
			return
		}
		if _, err := io.WriteString(c, strconv.Itoa(len(reply))+":"+reply+","); err != nil {
			return
		}
	}
}

func (s *service) serveMaps(ctx context.Context, listener net.Listener) error {
	return serveConnections(ctx, listener, s.mapConnection)
}

// serveConnections runs handle for every connection of one of Postfix's
// sockets until ctx ends, which closes them all.
func serveConnections(ctx context.Context, listener net.Listener, handle func(net.Conn)) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	connections := map[net.Conn]bool{}
	stop := context.AfterFunc(ctx, func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for c := range connections {
			_ = c.Close()
		}
	})
	defer stop()
	defer wg.Wait()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for c := range connections {
			_ = c.Close()
		}
	}()
	for {
		c, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("a listener for Postfix is unavailable: %w", err)
		}
		mu.Lock()
		connections[c] = true
		if ctx.Err() != nil {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { mu.Lock(); delete(connections, c); mu.Unlock() }()
			handle(c)
		}()
	}
}
