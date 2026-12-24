package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

func TestMain(m *testing.M) {
	if os.Getenv("RESOURCE_OUTPUT_HELPER") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fixture(t *testing.T, arch string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", arch+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRequiredNativeOutput(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		good := fixture(t, arch)
		if err := run(strings.NewReader(good), &bytes.Buffer{}); err != nil {
			t.Fatalf("%s retained/source fixture: %v", arch, err)
		}
		apiOnly := good[:strings.Index(good, "BenchmarkPublicTLSOverlap")] + "PASS\n"
		withoutResources := regexp.MustCompile(`(?m)^.*native_api cgroup_.*\n`).ReplaceAllString(good, "")
		peaks := regexp.MustCompile(`cgroup_peak_bytes=[0-9]+`)
		cases := map[string]string{
			"omitted-tls":         apiOnly,
			"skipped-tls":         apiOnly + "--- SKIP: BenchmarkPublicTLSOverlap/edges-64\nPASS\n",
			"skipped-after-work":  good + "--- SKIP: BenchmarkPublicTLSOverlap\nPASS\n",
			"omitted-api":         good[strings.Index(good, "BenchmarkPublicTLSOverlap"):],
			"only-pass":           "PASS\n",
			"truncated":           good[:len(good)/2],
			"truncated-last-line": strings.TrimSuffix(good, "\n"),
			"missing-pass":        strings.TrimSuffix(good, "PASS\n"),
			"wrong-cli-count":     strings.Replace(good, "actual_cli_hash_export_import=3", "actual_cli_hash_export_import=2", 1),
			"wrong-edge-count":    strings.ReplaceAll(good, "assigned_edges=64", "assigned_edges=63"),
			"wrong-version":       strings.Replace(good, "active=1 T=2", "active=2 T=2", 1),
			"wrong-sequence":      strings.Replace(good, "active=1 T=2", "active=1 T=3", 1),
			"wrong-operators":     strings.ReplaceAll(good, "operators=20 held_readers", "operators=19 held_readers"),
			"retained-lane":       strings.ReplaceAll(good, "retired_lanes=0 actual_cli", "retired_lanes=1 actual_cli"),
			"missing-tls-state":   strings.Replace(good, tlsResult, "", 1),
			"missing-marker":      strings.Replace(good, completions[1], "", 1),
			"missing-resource":    withoutResources,
			"zero-peak":           peaks.ReplaceAllString(good, "cgroup_peak_bytes=0"),
			"over-budget":         peaks.ReplaceAllString(good, "cgroup_peak_bytes=268435456"),
			"old-soft-budget":     strings.ReplaceAll(good, "go_memory_limit=134217728", "go_memory_limit=201326592"),
			"oom":                 strings.ReplaceAll(good, "oom=0", "oom=1"),
			"duplicate":           good + good,
		}
		// Remove just the final cgroup line, preserving the final completion and PASS.
		lines := strings.Split(good, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.Contains(lines[i], "native_api cgroup_peak_bytes=") {
				lines[i] = ""
				break
			}
		}
		cases["missing-final-resource"] = strings.Join(lines, "\n")
		// The transport is architecture-independent: do not depend on benchmark
		// CPU suffixes, spacing, timings or source line numbers.
		positive := strings.ReplaceAll(strings.ReplaceAll(good, "edges-64-2", "edges-64-8"), "resource_test.go:437:", "resource_test.go:999:")
		if err := run(strings.NewReader(positive), &bytes.Buffer{}); err != nil {
			t.Fatal("benchmark spelling/line-number variation", err)
		}
		for name, raw := range cases {
			t.Run(arch+"/"+name, func(t *testing.T) {
				if err := run(strings.NewReader(raw), &bytes.Buffer{}); err == nil {
					t.Fatal("incomplete native work accepted")
				}
			})
		}
	}
}

func TestNativeOutputBound(t *testing.T) {
	good := fixture(t, "amd64")
	for _, extra := range []int{0, 1} {
		input := strings.Repeat("\n", maxOutput-len(good)+extra) + good
		var out bytes.Buffer
		err := run(strings.NewReader(input), &out)
		if (err != nil) != (extra == 1) || out.Len() != maxOutput {
			t.Fatalf("extra=%d err=%v retained=%d", extra, err, out.Len())
		}
	}
}

// Exercise the real shell pipeline/cleanup and real checker against retained
// output. Only build/Docker lifecycle are stubs; this is not native evidence.
func TestHarnessRequiresOutputEvidence(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	good := fixture(t, "amd64")
	apiOnly := good[:strings.Index(good, "BenchmarkPublicTLSOverlap")] + "PASS\n"
	for _, tc := range []struct {
		name, output, runner string
		wantOK               bool
		ref, want            string
	}{
		{"complete", good, "0", true, "refs/pull/1/merge", ""},
		{"omitted-tls", apiOnly, "0", false, "", ""},
		{"skipped-tls", apiOnly + "--- SKIP: BenchmarkPublicTLSOverlap\nPASS\n", "0", false, "", ""},
		{"truncated", good[:len(good)/2], "0", false, "", ""},
		{"wrong-version", strings.Replace(good, "active=1 T=2", "active=2 T=2", 1), "0", false, "", ""},
		{"missing-resource", regexp.MustCompile(`(?m)^.*native_api cgroup_.*\n`).ReplaceAllString(good, ""), "0", false, "", ""},
		{"oversized", strings.Repeat("\n", maxOutput) + good, "0", false, "", ""},
		{"runner-failed", good, "137", false, "", ""},
		{"main-also-reports", good, "0", true, "refs/heads/main", "size=maximum"},
		{"main-gate-fails", good, "137", false, "refs/heads/main", ""},
		{"main-report-fails", good, "maximum", true, "refs/heads/main", "::warning::REPORT agent-api-resource-test.sh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tmp := filepath.Join(dir, "tmp")
			if err := os.Mkdir(tmp, 0700); err != nil {
				t.Fatal(err)
			}
			write := func(name, text string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("fixture", tc.output, 0600)
			write("go", `#!/bin/bash
out=
while [ "$#" -gt 0 ]; do
 if [ "$1" = -o ]; then shift; out=$1; fi
 last=$1
 shift
done
if [ -z "$out" ]; then exit 0; fi
if [ "$last" = ./tools/check-agent-api-resource ]; then
 printf '#!/bin/sh\nRESOURCE_OUTPUT_HELPER=1 exec "%s"\n' "$RESOURCE_TEST_EXE" > "$out"
else
 printf '#!/bin/sh\nexit 0\n' > "$out"
fi
chmod 700 "$out"
`, 0700)
			write("docker", `#!/bin/sh
case "$1" in
 run) cat "$RESOURCE_TEST_FIXTURE"; case "$RESOURCE_TEST_RUNNER" in maximum) [ "$NUNTIUS_RESOURCE_SIZE" = target ];; *) exit "$RESOURCE_TEST_RUNNER";; esac;;
 inspect) case "$3" in *HostConfig*) echo '268435456 268435456 2000000000 128';; *) echo '0 false 0';; esac;;
 rm) printf 'cleanup\n' >> "$RESOURCE_TEST_CLEANUP";;
 *) exit 2;;
esac
`, 0700)
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "../../scripts/agent-api-resource-test.sh")
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TMPDIR="+tmp, "RESOURCE_TEST_EXE="+exe, "RESOURCE_TEST_FIXTURE="+filepath.Join(dir, "fixture"), "RESOURCE_TEST_CLEANUP="+filepath.Join(dir, "cleanup"), "RESOURCE_TEST_RUNNER="+tc.runner, "AGENT_API_IMAGE=synthetic", "AGENT_API_NETWORK=synthetic", "AGENT_API_PROJECT=synthetic", "TEST_DATABASE_URL=synthetic", "CONTROL_GOMEMLIMIT=128MiB", "NUNTIUS_RESOURCE_SIZE=", "GITHUB_REF="+tc.ref)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantOK {
				t.Fatalf("harness err=%v\n%s", err, out)
			}
			if !tc.wantOK && !bytes.Contains(out, []byte("FAIL agent API resource:")) {
				t.Fatalf("unexpected failure: %s", out)
			}
			if !bytes.Contains(out, []byte(tc.want)) || (tc.ref != "refs/heads/main" && bytes.Contains(out, []byte("size=maximum"))) {
				t.Fatalf("want %q on %q: %s", tc.want, tc.ref, out)
			}
			if len(out) > maxOutput+1024 {
				t.Fatal("harness output exceeded retained bound")
			}
			entries, err := os.ReadDir(tmp)
			if err != nil || len(entries) != 0 {
				t.Fatal("harness temporary files not cleaned", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "cleanup")); err != nil {
				t.Fatal(fmt.Errorf("container cleanup not called: %w", err))
			}
		})
	}
}
