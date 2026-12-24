package edge

import (
	"sync"
	"time"
)

// Dovecot on the store limits the sessions of one user
// (mail_max_userip_connections), but it counts a session only a moment after it
// has checked the number: logins at the same moment all pass (measured on
// pklnx/nuntius#123). So a login takes a place here before the edge lets it
// through. The place comes back by itself after placeTime, when the login is
// over and the store counts its session: nothing has to tell us that a session
// ended, crashed or never came to be. Together a user gets at most the store's
// limit plus these places, less one.
const (
	// placeTime is Dovecot's login_proxy_timeout: a login that has not reached
	// its store by then has failed.
	placeTime  = 30 * time.Second
	imapPlaces = 20
	pop3Places = 5
)

type loginPlaces struct {
	mu    sync.Mutex
	taken map[string][]time.Time // by protocol and canonical user
	swept time.Time
}

// take reserves a place for a login whose password is right. Without a free one
// the login fails for now, never as a wrong password.
func (p *loginPlaces) take(protocol, user string, now time.Time) bool {
	limit := map[string]int{"imap": imapPlaces, "pop3": pop3Places}[protocol]
	if limit == 0 {
		return true // SMTP sessions are limited by Postfix
	}
	over := func(t time.Time) bool { return now.Sub(t) >= placeTime }
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.taken == nil {
		p.taken = map[string][]time.Time{}
	}
	// Users who do not come back leave nothing behind.
	if over(p.swept) {
		for key, times := range p.taken {
			if over(times[len(times)-1]) {
				delete(p.taken, key)
			}
		}
		p.swept = now
	}
	key := protocol + " " + user
	times := p.taken[key]
	for len(times) > 0 && over(times[0]) {
		times = times[1:]
	}
	if len(times) >= limit {
		return false
	}
	p.taken[key] = append(times, now)
	return true
}
