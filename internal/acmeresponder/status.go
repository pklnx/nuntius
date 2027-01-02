package acmeresponder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
)

// StatusSchema is the schema number of Status.
const StatusSchema = 1

// Why no challenge is answered. RefusalWaiting is the normal state: there is none.
const (
	RefusalWaiting = "waiting"
	// RefusalChallenge: the volume or what it holds is refused.
	RefusalChallenge = "challenge_refused"
	// RefusalExpired: the challenge is past its deadline by this host's clock,
	// or was open for MaxOpen.
	RefusalExpired = "expired"
	// RefusalNotListening: the port should be open and cannot be bound.
	RefusalNotListening = "not_listening"
	RefusalStopped      = "stopped"
)

// Status is schema 1, exactly these fields. It names the challenge that the
// responder holds by its public facts and never carries a key.
type Status struct {
	Schema int `json:"schema"`
	// Listening says that the port is open and answers the held challenge. With
	// the profile front the port is open without one too; this is then false.
	Listening bool `json:"listening"`
	// Epoch and ChallengeID are those of the held challenge (publictls
	// Challenge.Epoch and ID), 0 and "" without one. An expired challenge is
	// still named.
	Epoch       int64    `json:"order_epoch"`
	ChallengeID string   `json:"challenge_id"`
	ExpiresAt   string   `json:"expires_at"`
	RefusalCode string   `json:"refusal_code"`
	Counters    Counters `json:"counters"`
}

// Counters count connections since the start of the process. They replace log
// lines, which anyone on the Internet could cause.
type Counters struct {
	// Answered connections got a challenge certificate and finished the handshake.
	Answered uint64 `json:"answered"`
	// Passed connections went on to the next hop.
	Passed uint64 `json:"passed"`
	// Refused is every other connection.
	Refused uint64 `json:"refused"`
}

// CheckHealth asks the status socket in dir. The responder is healthy when it
// answers, also with the port closed, except when it cannot open a port that
// should be open.
func CheckHealth(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(dir, "status.sock"))
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://responder/status", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("health check: the ACME responder's status socket gives no answer")
	}
	defer func() { _ = resp.Body.Close() }()
	var s Status
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, gate.MaxStatusBytes)).Decode(&s) != nil || s.Schema != StatusSchema {
		return fmt.Errorf("health check: the ACME responder's status is refused (%s)", resp.Status)
	}
	if s.RefusalCode == RefusalNotListening {
		return errors.New("health check: the front cannot open port 443")
	}
	return nil
}
