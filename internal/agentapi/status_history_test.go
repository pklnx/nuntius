package agentapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/pklnx/nuntius/internal/agentprotocol"
)

func TestStatusCannotForgetComponentHighWater(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	r, body := c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "")
	status(t, r, 200, body)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	g := int64(1)
	component := func(name string) agentprotocol.Component {
		return agentprotocol.Component{Name: name, Written: g, Applied: &g, Counter: 10, SHA256: digest, Healthy: true}
	}
	report := agentprotocol.StatusRequest{Version: 1, Generation: g,
		RoleDigest: agentprotocol.RoleDigest{Kind: "agent", SHA256: digest},
		Components: []agentprotocol.Component{component("agent"), component("tls")}, Healthy: true}
	send := func(want int) {
		t.Helper()
		raw, err := json.Marshal(report)
		must(t, err)
		r, b := c.request("POST", "/agent/v1/status", string(raw), "")
		status(t, r, want, b)
	}
	send(200)
	counts := f.counts(t)
	// An incomplete report must neither erase history nor partially update the
	// role-level health row before refusing the missing component.
	report.Components = []agentprotocol.Component{component("tls")}
	report.Healthy, report.ErrorCode = false, "not_ready"
	send(409)
	var healthy bool
	var n int
	must(t, f.sql.QueryRow(context.Background(), `SELECT healthy FROM agent_status WHERE server_id=$1 AND role='agent'`, f.sid).Scan(&healthy))
	must(t, f.sql.QueryRow(context.Background(), `SELECT count(*) FROM agent_component_status WHERE server_id=$1 AND role='agent'`, f.sid).Scan(&n))
	if !healthy || n != 2 {
		t.Fatal("refused report changed stored health or component history")
	}
	report.Components = []agentprotocol.Component{component("agent"), component("tls")}
	report.Components[0].Counter = 1
	send(409)
	// Reporting an unavailable component remains possible without forgetting
	// its last written/applied generation, counter or digest.
	report.Components[0] = component("agent")
	report.Components[0].Healthy = false
	send(200)
	must(t, f.sql.QueryRow(context.Background(), `SELECT healthy FROM agent_component_status WHERE server_id=$1 AND role='agent' AND component='agent'`, f.sid).Scan(&healthy))
	if healthy {
		t.Fatal("explicit unhealthy component retained stale healthy state")
	}
	if f.counts(t) != counts {
		t.Fatal("status history dirtied source or audit")
	}
}
