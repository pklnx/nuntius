package edge

import (
	"cmp"
	"sync"
	"time"
)

// The limits that a mail can reach.
const (
	limitHour = "hour"
	limitDay  = "day"
	limitEdge = "edge"
)

const (
	minutesOfHour = 60
	minutesOfDay  = 24 * minutesOfHour
)

// sending counts the recipients of the mails that the login ports took, only in
// memory: a restart starts from zero, and each edge counts for itself. Minutes
// are those since the start of the process, so the time of day does not matter.
// Forwarded mail and notices to return addresses have counters of their own, so a flood
// from outside takes nothing from the users: there a "mailbox" is the alias, or the first
// sender.
type sending struct {
	mu        sync.Mutex
	mailboxes map[string]*sender
	edge      sender
	cleaned   int // the last minute in which old numbers were dropped
}

// sender is what one mailbox, or the whole edge, has sent. A minute has one
// entry at most, the oldest is the first.
type sender struct {
	sent  []minuteSent
	quiet int // no further warning before this minute
}

type minuteSent struct{ minute, recipients int }

// last is the number of recipients in the last minutes: what was sent in minute
// 0 does not count any more in minute 60 of an hour.
func (s *sender) last(minutes, now int) (n int) {
	for _, m := range s.sent {
		if now-m.minute < minutes {
			n += m.recipients
		}
	}
	return n
}

func (s *sender) add(n, now int) {
	if i := len(s.sent) - 1; i >= 0 && s.sent[i].minute == now {
		s.sent[i].recipients += n
		return
	}
	s.sent = append(s.sent, minuteSent{now, n})
}

func (s *sender) drop(minutes, now int) {
	old := 0
	for old < len(s.sent) && now-s.sent[old].minute >= minutes {
		old++
	}
	s.sent = append(s.sent[:0], s.sent[old:]...)
}

// take counts a mail to n recipients. If the mail would go above a limit, it
// counts nothing and names that limit; warn is true once an hour for each mailbox,
// and once for the edge. elapsed is the time since the start of the process.
func (s *sending) take(elapsed time.Duration, mailbox string, n, hour, day, edge int) (reached string, warn bool) {
	return s.count(elapsed, mailbox, n, hour, day, edge, true)
}

// full is take for a mail to one recipient that it does not count.
func (s *sending) full(elapsed time.Duration, mailbox string, hour, day, edge int) (reached string, warn bool) {
	return s.count(elapsed, mailbox, 1, hour, day, edge, false)
}

func (s *sending) count(elapsed time.Duration, mailbox string, n, hour, day, edge int, add bool) (reached string, warn bool) {
	now := int(elapsed / time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	if now != s.cleaned {
		s.clean(now)
	}
	m := cmp.Or(s.mailboxes[mailbox], &sender{})
	who := m
	switch {
	// The day first: after it, waiting for an hour does not help.
	case m.last(minutesOfDay, now)+n > day:
		reached = limitDay
	case m.last(minutesOfHour, now)+n > hour:
		reached = limitHour
	case s.edge.last(minutesOfHour, now)+n > edge:
		reached, who = limitEdge, &s.edge
	default:
		if add {
			m.add(n, now)
			s.edge.add(n, now)
			s.mailboxes[mailbox] = m
		}
		return "", false
	}
	if now < who.quiet {
		return reached, false
	}
	who.quiet = now + minutesOfHour
	return reached, true
}

// clean drops what no limit counts any more, and mailboxes with nothing left.
func (s *sending) clean(now int) {
	s.cleaned = now
	s.edge.drop(minutesOfHour, now)
	for mailbox, m := range s.mailboxes {
		if m.drop(minutesOfDay, now); len(m.sent) == 0 {
			delete(s.mailboxes, mailbox)
		}
	}
}
