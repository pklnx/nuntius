package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Since pklnx/nuntius#38 production Dovecot is nuntius-dovecot: each compose job
// that uses it (compose.yml) verifies the loaded artifact first and then gives every Dovecot user its
// verified ID (the password interoperability, the edge Dovecot matrix and
// soak, the Postfix SASL checks and every step that starts Compose), so
// nothing runs a vendor image or goes by tag.
func TestDovecotCIInventory(t *testing.T) {
	build := readCIWorkflow(t, "ci.yml").Jobs["docker-build"]
	if !slices.Equal(build.Strategy.Matrix.Image, []string{"nuntius", "postfix", "unbound", "olefy", "sogo", "dovecot"}) ||
		!slices.Equal(build.Strategy.Matrix.Arch, []string{"amd64", "arm64"}) {
		t.Fatal("CI must build all six images on both native architectures")
	}
	if !strings.Contains(build.Env["BAKE_SET"], "(matrix.image == 'sogo' || matrix.image == 'dovecot') && 'min' || 'max'") {
		t.Fatal("native source builds must use mode=min")
	}
	const verified = "${{ steps.dovecot.outputs.image }}"
	users, bundles := map[string]bool{}, 0
	for name, job := range readCIWorkflow(t, "compose.yml").Jobs {
		load, verify := -1, -1
		uses := func(i int, what string) {
			if load < 0 || verify <= load || i <= verify {
				t.Errorf("job %s: %s at step %d, want it after the load (%d) and the verification (%d) of nuntius-dovecot", name, what, i, load, verify)
			}
		}
		for i, step := range job.Steps {
			if loadedImages(step.Run)["dovecot"] {
				load = i
			}
			if step.ID == "dovecot" && step.Run == verifyStep("dovecot") {
				verify = i
			}
			if strings.Contains(step.Run, "sh scripts/release-bundle.sh 99.0.0") &&
				strings.Contains(step.Run, "for n in nuntius nuntius-postfix nuntius-unbound nuntius-olefy nuntius-sogo nuntius-dovecot; do") {
				bundles++
				uses(i, "the release bundle")
			}
			for _, script := range []string{"scripts/edge-password-test.sh", "scripts/edge-postfix-test.sh", "scripts/edge-test.sh", "scripts/dovecot-reload-test.sh", "scripts/dovecot-primitives-test.sh", "scripts/dovecot-apply-test.sh"} {
				if strings.Contains(step.Run, script) {
					if step.Env["NUNTIUS_DOVECOT_TEST_IMAGE"] != verified {
						t.Errorf("%s runs without the verified nuntius-dovecot ID", script)
					}
					users[script] = true
					uses(i, script)
				}
			}
			// Every step that hands Compose the verified own images (it has
			// NUNTIUS_SOGO_IMAGE) hands it nuntius-dovecot's too.
			if _, ok := step.Env["NUNTIUS_SOGO_IMAGE"]; ok && step.Env["NUNTIUS_DOVECOT_IMAGE"] != verified {
				t.Errorf("job %s step %d starts Compose without NUNTIUS_DOVECOT_IMAGE = %s", name, i, verified)
			}
		}
	}
	if bundles != 1 || len(users) != 6 {
		t.Fatalf("the Dovecot users: bundles=%d users=%v", bundles, users)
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
