package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Since pklnx/nuntius#38 production Dovecot is nuntius-dovecot: the compose job
// verifies the loaded artifact first and then gives every Dovecot user its
// verified ID (the password interoperability, the edge Dovecot matrix and
// soak, the Postfix SASL checks and every step that starts Compose), so
// nothing runs a vendor image or goes by tag.
func TestDovecotCIInventory(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct{ Image, Arch []string }
			}
			Env   map[string]string
			Steps []struct {
				ID, Run string
				Env     map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	build := wf.Jobs["docker-build"]
	if !slices.Equal(build.Strategy.Matrix.Image, []string{"nuntius", "postfix", "unbound", "olefy", "sogo", "dovecot"}) ||
		!slices.Equal(build.Strategy.Matrix.Arch, []string{"amd64", "arm64"}) {
		t.Fatal("CI must build all six images on both native architectures")
	}
	if !strings.Contains(build.Env["BAKE_SET"], "(matrix.image == 'sogo' || matrix.image == 'dovecot') && 'min' || 'max'") {
		t.Fatal("native source builds must use mode=min")
	}
	const verified = "${{ steps.dovecot.outputs.image }}"
	load, verify, bundle := -1, -1, -1
	users := map[string]int{}
	for i, step := range wf.Jobs["compose"].Steps {
		if strings.Contains(step.Run, "for name in nuntius postfix unbound olefy sogo dovecot; do") &&
			strings.Contains(step.Run, `docker load -i "$RUNNER_TEMP/images/image-$name-${{ matrix.arch }}/image.tar"`) {
			load = i
		}
		if step.ID == "dovecot" && step.Run == `BAKE_METADATA=$(cat "$RUNNER_TEMP/images/image-dovecot-${{ matrix.arch }}/metadata.json") GOENV=off GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins -verify-built` {
			verify = i
		}
		if strings.Contains(step.Run, "sh scripts/release-bundle.sh 99.0.0") &&
			strings.Contains(step.Run, "for n in nuntius nuntius-postfix nuntius-unbound nuntius-olefy nuntius-sogo nuntius-dovecot; do") {
			bundle = i
		}
		for _, script := range []string{"scripts/edge-password-test.sh", "scripts/edge-postfix-test.sh", "scripts/edge-test.sh", "scripts/dovecot-reload-test.sh", "scripts/dovecot-primitives-test.sh", "scripts/dovecot-apply-test.sh"} {
			if strings.Contains(step.Run, script) {
				if step.Env["NUNTIUS_DOVECOT_TEST_IMAGE"] != verified {
					t.Errorf("%s runs without the verified nuntius-dovecot ID", script)
				}
				users[script] = i
			}
		}
		// Every step that hands Compose the verified own images (it has
		// NUNTIUS_SOGO_IMAGE) hands it nuntius-dovecot's too.
		if _, ok := step.Env["NUNTIUS_SOGO_IMAGE"]; ok && step.Env["NUNTIUS_DOVECOT_IMAGE"] != verified {
			t.Errorf("compose step %d starts Compose without NUNTIUS_DOVECOT_IMAGE = %s", i, verified)
		}
	}
	if load < 0 || verify <= load || bundle <= verify || len(users) != 6 {
		t.Fatalf("load, verify, then the Dovecot users: load=%d verify=%d bundle=%d users=%v", load, verify, bundle, users)
	}
	for script, i := range users {
		if i <= verify {
			t.Errorf("%s runs before nuntius-dovecot is verified", script)
		}
	}
}

// Check resolved build policy, including wrong modes, rather than merely the
// workflow expression. The other four images retain their existing max cache.
func TestReleaseNativeCacheModes(t *testing.T) {
	for _, target := range []string{"nuntius", "postfix", "unbound", "olefy", "sogo", "dovecot"} {
		for _, arch := range []string{"amd64", "arm64"} {
			for _, mode := range []string{"min", "max"} {
				t.Run(target+"/"+arch+"/"+mode, func(t *testing.T) {
					scope := "release-" + target + "-" + arch
					var findings []string
					checkReleaseTarget(func(f string, args ...any) { findings = append(findings, fmt.Sprintf(f, args...)) }, target,
						bakeTarget{Tags: []string{imageRepo(target) + ":0.2.0"}, CacheTo: []map[string]string{{"type": "gha", "mode": mode, "scope": scope}}},
						targetPolicy{cacheScope: scope, release: &releaseBuild{version: "0.2.0"}})
					wantMin := target == "sogo" || target == "dovecot"
					if (len(findings) == 0) != ((mode == "min") == wantMin) {
						t.Fatalf("cache mode policy: %v", findings)
					}
				})
			}
		}
	}
}
