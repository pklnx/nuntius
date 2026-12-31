package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/privatefile"
)

func TestAgentUsersStreaming(t *testing.T) {
	for _, count := range []int{0, 1, 20000} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			path := t.TempDir()
			must(t, os.Chmod(path, 0700))
			dir, e := privatefile.Open(path)
			must(t, e)
			defer func() { _ = dir.Close() }()
			a := &Agent{staging: dir}
			users := make([]desiredstate.User, count)
			expected := sha256.New()
			size := 0
			for i := range users {
				users[i] = desiredstate.User{ID: int64(i + 1), Address: fmt.Sprintf("%064d@%s.test", i, strings.Repeat("a", 59)+"."+strings.Repeat("b", 59)+"."+strings.Repeat("c", 59)), Quota: int64(i) * 1024}
				n, e := fmt.Fprintf(expected, "%s::61143:61143::::userdb_quota_storage_size=%d\n", users[i].Address, users[i].Quota)
				must(t, e)
				size += n
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			must(t, a.stageUsers(users))
			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc
			if allocated > 512<<10 {
				t.Fatal("users rendering retained full projection", allocated)
			}
			file, e := os.Open(filepath.Join(path, "store-users"))
			must(t, e)
			defer func() { _ = file.Close() }()
			actual := sha256.New()
			n, e := io.Copy(actual, file)
			must(t, e)
			if n != int64(size) || !bytes.Equal(actual.Sum(nil), expected.Sum(nil)) {
				t.Fatal("stream changed fixed users interface")
			}
			t.Logf("users=%d output_bytes=%d allocated=%d", count, n, allocated)
		})
	}
}

func TestAgentValidatedStorePayload(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	pub, e := f.p.Current(f.ctx)
	must(t, e)
	raw, e := pub.Bundle("store", f.a.id.state.ServerID, f.kr, f.clock.Now())
	must(t, e)
	var env desiredstate.StoreEnvelope
	var expected desiredstate.StorePayload
	must(t, json.Unmarshal(raw, &env))
	must(t, json.Unmarshal(env.Payload, &expected))
	payload, e := desiredstate.DecodeStore(raw, f.a.id.state.DeploymentID, f.a.id.state.ServerID, f.a.id.state.StoreID, f.a.journal.State().HighestGeneration, f.clock.Now())
	must(t, e)
	if !reflect.DeepEqual(payload, expected) {
		t.Fatal("validated store payload changed")
	}
	bad := bytes.Replace(raw, []byte(`"users":`), []byte(`"unknown":`), 1)
	rejected, e := desiredstate.DecodeStore(bad, f.a.id.state.DeploymentID, f.a.id.state.ServerID, f.a.id.state.StoreID, f.a.journal.State().HighestGeneration, f.clock.Now())
	if e == nil || !reflect.DeepEqual(rejected, desiredstate.StorePayload{}) {
		t.Fatal("invalid projection exposed store payload")
	}
	clear(raw)
	if !reflect.DeepEqual(payload, expected) {
		t.Fatal("decoded store aliases wire input")
	}
}
