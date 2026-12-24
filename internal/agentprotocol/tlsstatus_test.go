package agentprotocol

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestValidateTLSStatus(t *testing.T) {
	id := strings.Repeat("a", 64)
	epoch, version := int64(3), int64(2)
	good := TLSStatusRequest{Version: 1, TLSSequence: 7, ContentID: &id, State: "certificate", Challenge: TLSChallengeNone, PostfixVersion: &version, DovecotVersion: &version}
	with := func(change func(*TLSStatusRequest)) TLSStatusRequest { r := good; change(&r); return r }
	challenged := func(r *TLSStatusRequest) {
		r.Challenge, r.ChallengeEpoch, r.ChallengeID = TLSChallengeReady, &epoch, &id
	}
	for name, r := range map[string]TLSStatusRequest{
		"certificate":             good,
		"nothing loaded":          with(func(r *TLSStatusRequest) { r.PostfixVersion, r.DovecotVersion = nil, nil }),
		"challenge":               with(challenged),
		"none, no profile":        with(func(r *TLSStatusRequest) { r.State, r.TLSSequence = "none", 0 }),
		"none, still holding":     with(func(r *TLSStatusRequest) { r.State, r.Conflict = "none", TLSCertificateKept }),
		"not assigned, holding":   with(func(r *TLSStatusRequest) { r.State, r.Conflict = "not_assigned", TLSCertificateKept }),
		"dropped":                 with(func(r *TLSStatusRequest) { r.State, r.PostfixVersion, r.DovecotVersion = "dropped", nil, nil }),
		"dropped before, holding": with(func(r *TLSStatusRequest) { r.State, r.Conflict = "dropped", TLSCertificateKept }),
		"unknown, goes on":        with(func(r *TLSStatusRequest) { r.State = TLSUnknown }),
		"unknown, rollback":       with(func(r *TLSStatusRequest) { r.State, r.Conflict = TLSUnknown, TLSRollback }),
		"nothing accepted so far": {Version: 1, State: TLSUnknown, Challenge: TLSChallengeNone},
	} {
		if err := ValidateTLSStatus(r); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var got TLSStatusRequest
		if err := Decode(b, &got); err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%s does not survive the wire: %v", name, err)
		}
	}
	short, zero, huge := "abc", int64(0), int64(math.MaxInt32+1)
	for name, r := range map[string]TLSStatusRequest{
		"version":                     with(func(r *TLSStatusRequest) { r.Version = 2 }),
		"negative T":                  with(func(r *TLSStatusRequest) { r.TLSSequence = -1 }),
		"content ID":                  with(func(r *TLSStatusRequest) { r.ContentID = &short }),
		"T without content":           with(func(r *TLSStatusRequest) { r.State, r.ContentID = TLSUnknown, nil }),
		"certificate without content": with(func(r *TLSStatusRequest) { r.TLSSequence, r.ContentID = 0, nil }),
		"certificate at T 0":          with(func(r *TLSStatusRequest) { r.TLSSequence = 0 }),
		"dropped at T 0":              with(func(r *TLSStatusRequest) { r.State, r.TLSSequence = "dropped", 0 }),
		"state":                       with(func(r *TLSStatusRequest) { r.State = "raw text" }),
		"conflict":                    with(func(r *TLSStatusRequest) { r.Conflict = "raw text" }),
		"rollback, yet accepted":      with(func(r *TLSStatusRequest) { r.Conflict = TLSRollback }),
		"rollback behind nothing":     {Version: 1, State: TLSUnknown, Conflict: TLSRollback, Challenge: TLSChallengeNone},
		"kept, yet delivered":         with(func(r *TLSStatusRequest) { r.Conflict = TLSCertificateKept }),
		"challenge state":             with(func(r *TLSStatusRequest) { challenged(r); r.Challenge = "raw text" }),
		"challenge without epoch":     with(func(r *TLSStatusRequest) { challenged(r); r.ChallengeEpoch = nil }),
		"challenge without ID":        with(func(r *TLSStatusRequest) { challenged(r); r.ChallengeID = nil }),
		"no challenge with epoch":     with(func(r *TLSStatusRequest) { r.ChallengeEpoch = &epoch }),
		"no challenge with ID":        with(func(r *TLSStatusRequest) { r.ChallengeID = &id }),
		"challenge epoch 0":           with(func(r *TLSStatusRequest) { challenged(r); r.ChallengeEpoch = &zero }),
		"challenge ID":                with(func(r *TLSStatusRequest) { challenged(r); r.ChallengeID = &short }),
		"dropped with a challenge":    with(func(r *TLSStatusRequest) { challenged(r); r.State = "dropped" }),
		"postfix version 0":           with(func(r *TLSStatusRequest) { r.PostfixVersion = &zero }),
		"dovecot version 0":           with(func(r *TLSStatusRequest) { r.DovecotVersion = &zero }),
		"version too large":           with(func(r *TLSStatusRequest) { r.PostfixVersion = &huge }),
	} {
		if err := ValidateTLSStatus(r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}
