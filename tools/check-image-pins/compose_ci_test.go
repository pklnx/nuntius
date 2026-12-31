package main

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// ciWorkflow is what the tests of CI's own layout read from a workflow. If,
// Needs and ContinueOnError stay untyped, so any form of them counts.
type ciWorkflow struct {
	Jobs map[string]ciJob
}

type ciJob struct {
	Name, Uses      string
	If, Needs       any
	ContinueOnError any `yaml:"continue-on-error"`
	With            map[string]string
	Strategy        struct {
		Matrix struct{ Image, Arch []string }
	}
	Env   map[string]string
	Steps []ciStep
}

type ciStep struct {
	ID, Name, Run   string
	If              any
	ContinueOnError any `yaml:"continue-on-error"`
	Env             map[string]string
}

func readCIWorkflow(t *testing.T, name string) ciWorkflow {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../.github/workflows", name)) //nolint:gosec // the repository's own workflow
	if err != nil {
		t.Fatal(err)
	}
	var wf ciWorkflow
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// verifyStep is the run line that verifies a loaded image in compose.yml.
func verifyStep(image string) string {
	return `BAKE_METADATA=$(cat "$RUNNER_TEMP/images/image-` + image + `-${{ inputs.arch }}/metadata.json") GOENV=off GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins -verify-built`
}

var loadLoop = regexp.MustCompile(`(?m)^for name in ([a-z ]+); do$`)

// loadedImages are the images compose.yml's load step loads.
func loadedImages(run string) map[string]bool {
	out := map[string]bool{}
	m := loadLoop.FindStringSubmatch(run)
	if m == nil || !strings.Contains(run, `docker load -i "$RUNNER_TEMP/images/image-$name-${{ inputs.arch }}/image.tar"`) {
		return out
	}
	for _, n := range strings.Fields(m[1]) {
		out[n] = true
	}
	return out
}

var stepImage = regexp.MustCompile(`^\$\{\{ steps\.([a-z]+)\.outputs\.image \}\}$`)

// TestComposeJobs: every compose test runs, once, in one of compose.yml's
// jobs, and nothing there can be skipped or fail without failing the call.
// GitHub gives a call `success` when a job in it was skipped, so the checks
// in ci.yml could not see it.
func TestComposeJobs(t *testing.T) {
	// The tests and the job each runs in, in the order they need: from
	// compose-test.sh to the bundle each step uses what the one before left.
	want := map[string][]string{
		"reload": {"bash scripts/dovecot-reload-test.sh"},
		"edge": {
			"sh scripts/edge-postfix-test.sh", "sh scripts/edge-test.sh",
			"bash scripts/edge-throughput-test.sh", "bash scripts/edge-workload-test.sh",
		},
		"native": {
			"sh scripts/edge-password-test.sh", "bash scripts/dovecot-primitives-test.sh", "bash scripts/dovecot-apply-test.sh",
			"bash scripts/agent-postfix-test.sh", "bash scripts/acme-test.sh", "bash scripts/resolver-test.sh",
			"bash scripts/egress-firewall-test.sh", "bash scripts/protection-contracts-test.sh",
		},
		"template": {
			"bash scripts/compose-test.sh", "./nuntius migrate", "bash scripts/nuntius-cli-test.sh",
			"sh scripts/nuntius-failure-cause.sh", "docker compose down --volumes",
			"sh scripts/release-bundle.sh 99.0.0", `bash "$GITHUB_WORKSPACE/scripts/filter-way-test.sh" nuntius-bundle`, `bash "$GITHUB_WORKSPACE/scripts/store-only-test.sh" nuntius-bundle`, "docker compose -p nuntius-bundle down --volumes",
		},
		"two-stores": {"bash scripts/two-stores-test.sh"},
		"tls":        {"bash scripts/tls-acceptance-test.sh", "bash scripts/quarantine-test.sh"},
		"filter":     {filterParts[0]},
		"filter-memory": {
			filterParts[1], "bash scripts/signatures-test.sh",
		},
	}
	// Steps that also run after a failure; no other step has a condition.
	conditions := map[string]string{
		"Stop and remove the template":      "always()",
		"Stop and remove the bundle":        "always()",
		"Protection compatibility evidence": "always() && (steps.protection_contracts.outcome == 'success' || steps.protection_contracts.outcome == 'failure')",
	}
	wf := readCIWorkflow(t, "compose.yml")
	if got, names := slices.Sorted(maps.Keys(wf.Jobs)), slices.Sorted(maps.Keys(want)); !slices.Equal(got, names) {
		t.Fatalf("jobs %v, want %v", got, names)
	}
	for name, job := range wf.Jobs {
		if job.If != nil || job.Needs != nil || job.ContinueOnError != nil {
			t.Errorf("job %s has an if, needs or continue-on-error: it could be skipped, or fail unseen", name)
		}
		at := 0
		loaded, verified := map[string]bool{}, map[string]bool{}
		for i, step := range job.Steps {
			if step.ContinueOnError != nil {
				t.Errorf("job %s step %d has continue-on-error", name, i)
			}
			if cond, ok := conditions[step.Name]; (ok || step.If != nil) && step.If != cond {
				t.Errorf("job %s step %d (%s): if is %v, want %q", name, i, step.Name, step.If, cond)
			}
			maps.Copy(loaded, loadedImages(step.Run))
			if loaded[step.ID] && step.Run == verifyStep(step.ID) {
				verified[step.ID] = true
			}
			// Every image a step gets is one this job loaded and verified.
			for k, v := range step.Env {
				if !strings.HasSuffix(k, "_IMAGE") {
					continue
				}
				if m := stepImage.FindStringSubmatch(v); m == nil || !verified[m[1]] {
					t.Errorf("job %s step %d (%s): %s is %q, want an image this job verified before", name, i, step.Name, k, v)
				}
			}
			if at < len(want[name]) && strings.Contains(step.Run, want[name][at]) {
				at++
			}
		}
		if at < len(want[name]) {
			t.Errorf("job %s does not run %q (in this order: %q)", name, want[name][at], want[name])
		}
	}
}

// The two halves of the filter's test, each in a job of its own.
var filterParts = []string{
	"bash scripts/filter-test.sh rule clamd olefy mails other sender spam forward size load gates names",
	"bash scripts/filter-test.sh learn quarantine lists",
}

// TestFilterParts: every part of filter-test.sh runs in one of the two jobs.
func TestFilterParts(t *testing.T) {
	script, err := os.ReadFile("../../scripts/filter-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`(?m)^all="([a-z ]+)"$`).FindSubmatch(script)
	if all == nil {
		t.Fatal("filter-test.sh has no list of its parts")
	}
	want := strings.Fields(string(all[1]))
	var got []string
	for _, command := range filterParts {
		got = append(got, strings.Fields(command)[2:]...)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the jobs run %q, the script has %q", got, want)
	}
}

// TestComposeChecks: the required checks `compose` and `compose (arm64)`
// always run, wait for their own architecture's call of compose.yml, and
// pass on `success` only. It runs the step itself for every result.
func TestComposeChecks(t *testing.T) {
	wf := readCIWorkflow(t, "ci.yml")
	for _, c := range []struct{ id, name, arch string }{
		{"compose", "compose", "amd64"},
		{"compose-arm64", "compose (arm64)", "arm64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			callID := "compose-tests-" + c.arch
			call := wf.Jobs[callID]
			if call.Uses != "./.github/workflows/compose.yml" || call.With["arch"] != c.arch ||
				call.Needs != "docker-build" || call.If != nil || call.ContinueOnError != nil {
				t.Errorf("%s does not call compose.yml for %s after docker-build: %+v", callID, c.arch, call)
			}
			check := wf.Jobs[c.id]
			if check.Name != c.name || check.Needs != callID || check.If != "always()" || check.ContinueOnError != nil || len(check.Steps) != 1 {
				t.Fatalf("job %s is not the check %q of %s with if: always() and one step: %+v", c.id, c.name, callID, check)
			}
			step := check.Steps[0]
			if step.If != nil || step.ContinueOnError != nil || step.Env["RESULT"] != "${{ needs."+callID+".result }}" {
				t.Fatalf("the step does not read the result of %s: %+v", callID, step)
			}
			for result, pass := range map[string]bool{
				"success": true,
				"failure": false, "cancelled": false, "skipped": false,
				"":        false, // a missing need or result
				"Success": false, "success failure": false,
			} {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				// GitHub's default shell for a run step without `shell`.
				cmd := exec.CommandContext(ctx, "bash", "-e", "-c", step.Run) //nolint:gosec // the repository's own workflow step
				cmd.Env = append(os.Environ(), "RESULT="+result)
				out, err := cmd.CombinedOutput()
				cancel()
				if (err == nil) != pass {
					t.Errorf("result %q: %v, want pass %t: %s", result, err, pass, out)
				}
			}
		})
	}
}

// TestTestJobTmpfs: the job `test` puts the tests' files on its tmpfs and
// Go's build files on the disk. sudo drops the environment, so both variables
// must be named on the command line; and the test binaries must not see
// GOTMPDIR, which t.TempDir prefers to TMPDIR. Without that every test's files
// would go to the disk, and only the time would show it.
func TestTestJobTmpfs(t *testing.T) {
	steps := readCIWorkflow(t, "ci.yml").Jobs["test"].Steps
	mount := slices.IndexFunc(steps, func(s ciStep) bool {
		return strings.Contains(s.Run, "sudo mount -t tmpfs -o size=2g,mode=1777,nosuid,nodev tmpfs /tmp/ram\n") &&
			strings.Contains(s.Run, `mkdir "$RUNNER_TEMP/go-tmp"`)
	})
	test := slices.IndexFunc(steps, func(s ciStep) bool { return strings.Contains(s.Run, " go test ") })
	if mount < 0 || test <= mount {
		t.Fatalf("the tmpfs is mounted in step %d, the tests run in step %d", mount, test)
	}
	s := steps[test]
	if s.Env["TMPDIR"] != "/tmp/ram" || s.Env["GOTMPDIR"] != "${{ runner.temp }}/go-tmp" {
		t.Errorf("TMPDIR is %q, GOTMPDIR is %q", s.Env["TMPDIR"], s.Env["GOTMPDIR"])
	}
	for _, want := range []string{`"TMPDIR=$TMPDIR"`, `"GOTMPDIR=$GOTMPDIR"`, `go test -exec "env -u GOTMPDIR" -race`} {
		if !strings.Contains(s.Run, want) {
			t.Errorf("the test step lacks %s: %s", want, s.Run)
		}
	}
}
