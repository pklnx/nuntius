package edge

import (
	"strings"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// Mail from outside to an alias with targets at other servers, and the notices that come
// back to return addresses (edge-service.md, "Forwarding"; internal/edgereplica/forward.go).

// The limits. A target outside counts as one recipient.
const (
	forwardHour = 200 // of one alias
	forwardDay  = 1000
	forwardEdge = 2000 // of all aliases, in an hour
	noticeHour  = 20   // to one first sender
	noticeEdge  = 200  // to all, in an hour

	// aliasNames is how often one mail can name an alias on port 25, in any spelling:
	// a few with +word are normal. The other server sends the rest in a mail of its own.
	aliasNames = 2
)

// secondPassPort is the port of the listener for the second pass (master.cf). It takes a
// recipient only after policyYes, never after policyGoOn.
const (
	secondPassPort = "10025"
	policyYes      = "OK"
)

const (
	policyNoAddress   = "550 5.1.1 no such address"
	policyNoTarget    = "550 5.1.1 this alias does not lead there"
	policyNotNow      = "450 4.7.1 mail to this address cannot be forwarded now"
	policyOnlyNotices = "550 5.7.1 this address takes only failure notices"
	policyNoticesFull = "450 4.7.1 too many failure notices, try again later"
	policyAlone       = "450 4.7.1 send the mail to a return address on its own"
	policyAgain       = "450 4.7.1 send the mail again later"
)

// limited is a counter with its limits.
type limited struct {
	sending
	hour, day, all int
}

func newLimited(hour, day, all int) limited {
	return limited{sending{mailboxes: map[string]*sender{}}, hour, day, all}
}

// receivedAnswer is Postfix's action for a recipient on port 25. A mail to a return address
// has this one recipient, as every real notice: any other one, before or after it, waits
// and comes again in a mail of its own.
func (s *service) receivedAnswer(q policyQuestion, mail *policyMail) string {
	l := s.loader.Load()
	if l == nil || !storeReady(l) {
		return policyUnavailable
	}
	_, form, status := l.ReturnAddress(q.recipient)
	form = form && status == edgereplica.Found && q.sender == ""
	if mail.alone || form && mail.taken > 0 {
		return policyAlone
	}
	answer := s.forwardAnswer(q, mail)
	if answer != "" && answer != policyGoOn {
		return answer
	}
	// Postfix refuses every other one after this (reject_unlisted_recipient).
	known := form || l.Resolve(q.recipient).Status == edgereplica.Found || l.ForwardAliases(q.recipient).Status == edgereplica.Found
	if !storeReady(l) { // as for the maps
		return policyUnavailable
	}
	if known {
		mail.taken++
		mail.alone = form
	}
	return policyGoOn
}

// receivedData is the same question before the text. A mail with more recipients goes on only
// if this connection knows them all: it can be newer than the mail. Most such mails have no
// return address, so the answer does not speak of one.
func receivedData(q policyQuestion, mail *policyMail) string {
	if q.recipients == 1 || q.instance == mail.instance && q.recipients == mail.taken {
		return policyGoOn
	}
	return policyAgain
}

// forwardAnswer is Postfix's action for a recipient of forwarded mail, in its first or
// second pass, or for a return address. It is empty for every other recipient.
//
// The second pass counts, so mail that the filter refuses uses up nothing: nobody can
// block an alias by naming it on port 25. There the answer is 450 only if there is no
// room at all; targets for which there is none wait in the queue.
func (s *service) forwardAnswer(q policyQuestion, mail *policyMail) string {
	l := s.loader.Load()
	if l == nil || !storeReady(l) {
		return policyUnavailable
	}
	answer := s.forwardLookup(l, q, mail)
	if !storeReady(l) { // as for the maps
		return policyUnavailable
	}
	return answer
}

func (s *service) forwardLookup(l *edgereplica.Loader, q policyQuestion, mail *policyMail) string {
	f, second := l.ForwardTarget(q.recipient)
	if q.port != secondPassPort && second {
		return policyNoAddress
	}
	if q.port == secondPassPort {
		switch {
		case !second || q.login != "":
			return policyNoAddress
		case f.Status == edgereplica.Temporary:
			return policyUnavailable
		case f.Status != edgereplica.Found:
			return policyNoTarget
		case !f.Ready:
			return policyNotNow
		}
		return s.secondPass(f, mail)
	}
	if first, form, status := l.ReturnAddress(q.recipient); form {
		switch {
		case q.login != "" || q.sender != "":
			return policyOnlyNotices
		case status == edgereplica.Temporary:
			return policyUnavailable
		case status != edgereplica.Found:
			return policyGoOn // reject_unlisted_recipient refuses it, and it does not count
		}
		// Capitals make no new sender: a return address is good in any spelling.
		reached, warn := s.notices.take(s.elapsed(), strings.ToLower(first), 1, s.notices.hour, s.notices.day, s.notices.all)
		if warn {
			s.log.Warn("limit for notices to return addresses reached", "limit", reached)
		}
		if reached != "" {
			return policyNoticesFull
		}
		return policyGoOn
	}
	if q.login != "" {
		return ""
	}
	switch f := l.ForwardAlias(q.recipient); {
	case f.Status == edgereplica.Temporary:
		return policyUnavailable
	case f.Status != edgereplica.Found:
		return ""
	case !f.Ready:
		return policyNotNow
	case mail.named[f.Alias] >= aliasNames:
		return policyNotNow
	default:
		reached, warn := s.forwards.full(s.elapsed(), f.Alias, s.forwards.hour, s.forwards.day, s.forwards.all)
		s.warnForward(f.Alias, reached, warn)
		if reached != "" {
			return policyNotNow
		}
		mail.name(f.Alias)
		return policyGoOn
	}
}

// secondPass counts one target. A target that the mail already has through another
// spelling of the alias does not count: Postfix sends it there once.
func (s *service) secondPass(f edgereplica.Forward, mail *policyMail) string {
	target := f.Alias + "\x00" + f.Target
	if mail.named[target] > 0 {
		return policyYes
	}
	reached, warn := s.forwards.take(s.elapsed(), f.Alias, 1, s.forwards.hour, s.forwards.day, s.forwards.all)
	s.warnForward(f.Alias, reached, warn)
	if reached != "" {
		return policyNotNow
	}
	mail.name(target)
	mail.mailName = f.MailName
	return policyYes
}

// secondPassData marks the mail once with our mail name: the filter refuses to forward such
// a mail again. If this connection is newer than the mail, the mail has to come again.
func (s *service) secondPassData(q policyQuestion, mail *policyMail) string {
	if q.instance != mail.instance || mail.mailName == "" {
		return policyUnavailable
	}
	return "PREPEND X-Nuntius-Forwarded: " + mail.mailName
}

func (s *service) warnForward(alias, reached string, warn bool) {
	if warn {
		s.log.Warn("limit for forwarded mail reached", "alias", alias, "limit", reached)
	}
}
