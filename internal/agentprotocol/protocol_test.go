package agentprotocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestClosedRequestAndCompatibility(t *testing.T) {
	valid := `{"version":1,"purpose":"agent","role":"agent","csr_der_b64":"AQ=="}`
	var r CertificateRequest
	if err := Decode([]byte(valid), &r); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(valid, `"version":1`, `"Version":1`, 1),
		strings.Replace(valid, `"version":1,`, "", 1),
		strings.Replace(valid, `"version":1`, `"version":null`, 1),
		strings.Replace(valid, `"version":1`, `"version":1.0`, 1),
		strings.Replace(valid, `"version":1`, `"version":1e0`, 1),
		strings.Replace(valid, `"version":1`, `"version":9223372036854775808`, 1),
		strings.Replace(valid, `"version":1`, `"version":"1"`, 1),
		strings.Replace(valid, `"purpose":"agent"`, `"purpose":null`, 1),
		strings.Replace(valid, `"purpose":"agent"`, `"purpose":"`+string([]byte{255})+`"`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"server_id":1`, 1),
		valid + `{}`, strings.Repeat(" ", MaxRequest) + valid,
	}
	for i, b := range bad {
		if err := Decode([]byte(b), &r); err == nil {
			t.Errorf("accepted malformed request %d", i)
		}
	}
	for _, release := range []string{"dev", "0.3.0"} {
		if !Supports(release, release, "1") {
			t.Fatal("current fixture rejected")
		}
		for _, old := range []string{"", "0.1.0", "0.2.0", "0.3.0-rc1", "anything"} {
			if Supports(release, old, "1") {
				t.Fatalf("unsupported release %q", old)
			}
		}
		if Supports(release, release, "01") {
			t.Fatal("noncanonical schema")
		}
	}
	for _, release := range []string{"random-development", "0.2.0", "0.4.0"} {
		if len(Compatible(release)) != 0 {
			t.Fatalf("a program of release %s starts", release)
		}
	}
}

// What a server names as its release is shown on a terminal and stored: only a
// plain name passes.
func TestCleanRelease(t *testing.T) {
	for _, tc := range []struct {
		values []string
		want   string
	}{
		{[]string{"0.2.0"}, "0.2.0"}, {[]string{"0.3.0-rc1"}, "0.3.0-rc1"}, {[]string{strings.Repeat("a", 32)}, strings.Repeat("a", 32)},
		{nil, "unknown"}, {[]string{""}, "unknown"}, {[]string{strings.Repeat("a", 33)}, "unknown"}, {[]string{"0.2.0", "0.2.0"}, "unknown"},
		{[]string{"0.2.0\x1b[2J"}, "unknown"}, {[]string{"0.2.0\n"}, "unknown"}, {[]string{"0.2.0 "}, "unknown"}, {[]string{"Dev"}, "unknown"}, {[]string{"0,2"}, "unknown"}, {[]string{"\u00e4"}, "unknown"},
	} {
		if got := CleanRelease(tc.values); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.values, got, tc.want)
		}
	}
}

// Only a server with the role filter has the bundle with the DKIM keys.
func TestFilterKind(t *testing.T) {
	for roles, want := range map[string]string{
		"control,edge,store,filter": "agent,edge,edge-dovecot,edge-gate,store,filter", "filter": "agent,filter", "control,edge,store": "agent,edge,edge-dovecot,edge-gate,store", "store": "agent,store",
	} {
		if got := strings.Join(Kinds(strings.Split(roles, ",")), ","); got != want {
			t.Errorf("%s: bundles %s, want %s", roles, got, want)
		}
	}
}
func TestCanonicalLimits(t *testing.T) {
	for _, s := range []string{"1", "9223372036854775807"} {
		if _, err := Generation(s); err != nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"0", "-1", "+1", "01", "1.0", "1e0", "9223372036854775808", " 1"} {
		if _, err := Generation(s); err == nil {
			t.Fatalf("generation %q accepted", s)
		}
	}
	for _, n := range []int{1, 4096} {
		if _, err := CSR(base64.StdEncoding.EncodeToString(make([]byte, n))); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"", "AQ\n==", "AR==", base64.StdEncoding.EncodeToString(make([]byte, 4097))} {
		if _, err := CSR(s); err == nil {
			t.Fatal("invalid CSR encoding accepted")
		}
	}
	if _, err := Digest(strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("z", 64)} {
		if _, err := Digest(s); err == nil {
			t.Fatal("invalid digest accepted")
		}
	}
}
func TestStatusComponents(t *testing.T) {
	g := int64(1)
	sha := strings.Repeat("a", 64)
	valid := StatusRequest{Version: 1, Generation: 1, RoleDigest: RoleDigest{"edge", sha}, Components: []Component{{Name: "postfix", Written: 1, Applied: nil, Counter: MaxCounter, SHA256: sha, Healthy: true}}, Healthy: true, ErrorCode: ""}
	if err := ValidateStatus(valid); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*StatusRequest){
		func(r *StatusRequest) { r.Components[0].Applied = &g },
		func(r *StatusRequest) { r.Components[0].Name = "agent" },
		func(r *StatusRequest) { r.Components[0].Counter = MaxCounter + 1 },
		func(r *StatusRequest) { r.Components[0].Counter = 0 },
		func(r *StatusRequest) { r.Components[0].Written = 2 },
		func(r *StatusRequest) { r.Components[0].Healthy = false },
		func(r *StatusRequest) { r.Components = append(r.Components, r.Components[0]) },
		func(r *StatusRequest) { r.Components = nil },
		func(r *StatusRequest) { r.ErrorCode = "anything" },
		func(r *StatusRequest) { r.ErrorCode = "not_ready" },
		func(r *StatusRequest) { r.RoleDigest.Kind = "control" },
		func(r *StatusRequest) { r.RoleDigest.SHA256 = "bad" },
	}
	raw, _ := json.Marshal(valid)
	for i, mutate := range mutations {
		var r StatusRequest
		if err := Decode(raw, &r); err != nil {
			t.Fatal(err)
		}
		mutate(&r)
		if ValidateStatus(r) == nil {
			t.Errorf("status mutation %d accepted", i)
		}
	}
	filter := StatusRequest{Version: 1, Generation: 1, RoleDigest: RoleDigest{KindFilter, sha}, Components: []Component{{Name: "filter-gate", Written: 1, Applied: &g, Counter: 1, SHA256: sha, Healthy: true}}, Healthy: true}
	if err := ValidateStatus(filter); err != nil {
		t.Error("the filter's report:", err)
	}
	filter.Components[0].Name = "dovecot"
	if ValidateStatus(filter) == nil {
		t.Error("the filter reports a Dovecot")
	}
	filter.Components[0].Name = "filter-gate"
	for _, kind := range []string{"store", "edge", KindEdgeGate} {
		filter.RoleDigest.Kind = kind
		if ValidateStatus(filter) == nil {
			t.Errorf("the filter gate is reported as %s", kind)
		}
	}
	valid.RoleDigest.Kind = "agent"
	valid.Components[0].Name = "agent"
	valid.Components[0].Applied = &g
	if ValidateStatus(valid) != nil {
		t.Fatal("agent applied report refused")
	}
	valid.Components[0].Applied = nil
	if ValidateStatus(valid) == nil {
		t.Fatal("agent accepted null applied")
	}
}

func TestMailStatusNumbers(t *testing.T) {
	good := func() MailStatusRequest {
		return MailStatusRequest{Version: 1, DataAge: new(int64(5)), FilterOpen: true, Queue: &MailQueue{Age: 1, Here: MailGroup{1, 9}, Outside: MailGroup{2, 0}, Untried: MailGroup{}, NoConnection: 2, Servers: 1},
			Signatures: &Signatures{Age: 1, Number: 28196, Made: 9}, Checks: &FilterChecks{Age: 1, Spam: 3, ValkeyDown: new(int64(4)), Lists: []BlockList{{"spamhaus", ListOK}, {"surbl", ListRefused}, {"mailspike", ListSilent}}}}
	}
	for name, c := range map[string]struct {
		change func(*MailStatusRequest)
		ok     bool
	}{
		"good":                      {func(*MailStatusRequest) {}, true},
		"no figures":                {func(r *MailStatusRequest) { r.Queue, r.DataAge = nil, nil }, true},
		"nothing waits":             {func(r *MailStatusRequest) { r.Queue = &MailQueue{} }, true},
		"another version":           {func(r *MailStatusRequest) { r.Version = 2 }, false},
		"data of the future":        {func(r *MailStatusRequest) { *r.DataAge = -1 }, false},
		"count of the future":       {func(r *MailStatusRequest) { r.Queue.Age = -1 }, false},
		"older than ten years":      {func(r *MailStatusRequest) { r.Queue.Here.Oldest = MaxMailAge + 1 }, false},
		"fewer than none":           {func(r *MailStatusRequest) { r.Queue.Untried.Mails = -1 }, false},
		"too many":                  {func(r *MailStatusRequest) { r.Queue.Here.Mails = maxMails + 1 }, false},
		"an age without mail":       {func(r *MailStatusRequest) { r.Queue.Untried.Oldest = 1 }, false},
		"more than there are":       {func(r *MailStatusRequest) { r.Queue.NoConnection = 3 }, false},
		"no connection to nobody":   {func(r *MailStatusRequest) { r.Queue.Servers = 0 }, false},
		"a server beside one other": {func(r *MailStatusRequest) { r.Queue.NoConnection = 0 }, true},
		"no figures of the filter":  {func(r *MailStatusRequest) { r.Signatures, r.Checks = nil, nil }, true},
		"no block list":             {func(r *MailStatusRequest) { r.Checks.Lists = []BlockList{} }, true},
		"signatures without a name": {func(r *MailStatusRequest) { r.Signatures.Number, r.Signatures.Made = 0, 0 }, true},
		"an age without signatures": {func(r *MailStatusRequest) { r.Signatures.Number = 0 }, false},
		"signatures below 0":        {func(r *MailStatusRequest) { r.Signatures.Number = -1 }, false},
		"signatures of the future":  {func(r *MailStatusRequest) { r.Signatures.Made = -1 }, false},
		"an answer of the future":   {func(r *MailStatusRequest) { r.Signatures.Age = -1 }, false},
		"checks of the future":      {func(r *MailStatusRequest) { r.Checks.Age = -1 }, false},
		"learned below 0":           {func(r *MailStatusRequest) { r.Checks.Spam = -1 }, false},
		"too many learned":          {func(r *MailStatusRequest) { r.Checks.Normal = maxMails + 1 }, false},
		"Valkey of the future":      {func(r *MailStatusRequest) { *r.Checks.ValkeyDown = -1 }, false},
		"no word about lists":       {func(r *MailStatusRequest) { r.Checks.Lists = nil }, false},
		"a list twice":              {func(r *MailStatusRequest) { r.Checks.Lists[1].Name = "spamhaus" }, false},
		"another state":             {func(r *MailStatusRequest) { r.Checks.Lists[1].State = "x" }, false},
		"an address as a list":      {func(r *MailStatusRequest) { r.Checks.Lists[1].Name = "ann@example.test" }, false},
		"too many lists": {func(r *MailStatusRequest) {
			for i := range maxLists {
				r.Checks.Lists = append(r.Checks.Lists, BlockList{fmt.Sprintf("x%d", i), ListOK})
			}
		}, false},
	} {
		r := good()
		c.change(&r)
		if err := ValidateMailStatus(r); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
