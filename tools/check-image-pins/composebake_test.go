package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serviceBuild is the build line of the nuntius service, the first one in
// the repository's docker-compose.yml.
const serviceBuild = "    build: .\n"

// pinnedDockerfile passes rules 1 to 3.
var pinnedDockerfile = "# syntax=docker/dockerfile:1.0.0@sha256:" + strings.Repeat("a", 64) + "\nFROM scratch\n"

// composeTree is a root with the repository's own docker-compose.yml and
// docker-bake.hcl, the nuntius service's build replaced by build, and a
// pinned Dockerfile wherever a target names one.
func composeTree(t *testing.T, build string) string {
	t.Helper()
	root := t.TempDir()
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	write := func(name, text string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	compose := read("docker-compose.yml")
	service := strings.Index(compose, "\n  nuntius:\n")
	if service < 0 {
		t.Fatal("docker-compose.yml has no nuntius service")
	}
	at := strings.Index(compose[service:], serviceBuild)
	if at < 0 || strings.Contains(compose[service+1:service+at], "\n\n") {
		t.Fatalf("the nuntius service has no line %q", serviceBuild)
	}
	at += service
	write("docker-compose.yml", compose[:at]+build+compose[at+len(serviceBuild):])
	write("docker-bake.hcl", read("docker-bake.hcl"))
	write("Dockerfile", pinnedDockerfile)
	for _, n := range []string{"postfix", "unbound", "olefy", "sogo", "dovecot"} {
		write("images/"+n+"/Dockerfile", pinnedDockerfile)
	}
	return root
}

// longBuild is a build mapping with further lines.
func longBuild(lines string) string {
	return "    build:\n      context: .\n" + lines
}

// TestComposeCannotChangeReleaseTarget: the Compose service nuntius and the
// release target nuntius share their name, and bake merges them. A Compose
// edit that would change the release image fails in every mode
// (pklnx/nuntius#84).
func TestComposeCannotChangeReleaseTarget(t *testing.T) {
	if !haveBuildx(t) {
		t.Skip("docker buildx is not available")
	}
	t.Setenv("PLATFORM", "linux/amd64")
	stage := longBuild("      target: ${STAGE:-}\n")
	const changes = `target "nuntius": a Compose file changes `
	cases := []struct {
		name, build string
		stage       string // STAGE in the caller's environment
		dotenv      string // the root's .env
		// The finding in repository, local and build mode; empty: none.
		repo, local, step string
	}{
		{name: "unchanged", build: serviceBuild},
		{name: "args", build: longBuild("      args:\n        EXTRA: x\n"), repo: changes + "args.EXTRA;", local: changes + "args.EXTRA;", step: changes + "args.EXTRA;"},
		{name: "target", build: longBuild("      target: build\n"), repo: changes + "target;", local: changes + "target;", step: changes + "target;"},
		{name: "labels", build: longBuild("      labels:\n        extra: x\n"), repo: changes + "labels.extra;", local: changes + "labels.extra;", step: changes + "labels.extra;"},
		// Compose's value wins over the bake file's.
		{name: "version", build: longBuild("      args:\n        VERSION: x\n"), repo: changes + "args.VERSION;", local: changes + "args.VERSION;", step: changes + "args.VERSION;"},
		// The caller's environment reaches the build step only.
		{name: "variable unset", build: stage},
		{name: "variable set", build: stage, stage: "build", step: changes + "target;"},
		{name: "variable in .env", build: stage, dotenv: "STAGE=build\n", repo: changes + "target;", local: changes + "target;", step: changes + "target;"},
		// PLATFORM is set at the sentinels and in the build step's job.
		{name: "bake variable", build: longBuild("      target: ${PLATFORM:+build}\n"),
			repo: "with the bake variables at sentinel values: " + changes + "target;", step: changes + "target;"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := composeTree(t, c.build)
			if c.dotenv != "" {
				if err := os.WriteFile(filepath.Join(root, ".env"), []byte(c.dotenv), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.stage != "" {
				t.Setenv("STAGE", c.stage)
			}
			for _, m := range []struct {
				mode, want string
				args       []string
			}{
				{"repository", c.repo, []string{root}},
				{"local", c.local, []string{"-bake-local", "-root", root, "-dry-run"}},
				{"build", c.step, []string{"-build", "nuntius", "-build-set", "nuntius.cache-from=type=gha,scope=nuntius-amd64", root}},
			} {
				var out, errOut bytes.Buffer
				code := run(m.args, &out, &errOut)
				if m.want != "" {
					// Right after the position: a finding of the plain
					// resolution must not come from the sentinel run alone.
					m.want = ":0: " + m.want
				}
				if m.want == "" && code != 0 {
					t.Errorf("%s mode: exit %d, want 0:\n%s%s", m.mode, code, out.String(), errOut.String())
				}
				if m.want != "" && (code != 1 || strings.Count(out.String(), m.want) != 1) {
					t.Errorf("%s mode: exit %d, want 1 with %q once:\n%s%s", m.mode, code, m.want, out.String(), errOut.String())
				}
			}
		})
	}
}

// TestComposeOnlyTargets: a service whose name no bake target has merges
// into none, so its build may differ, but it cannot be built.
func TestComposeOnlyTargets(t *testing.T) {
	if !haveBuildx(t) {
		t.Skip("docker buildx is not available")
	}
	t.Setenv("PLATFORM", "linux/amd64")
	root := composeTree(t, serviceBuild+"  extra:\n    image: ${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/nuntius:dev\n    build:\n      context: .\n      args:\n        EXTRA: x\n  rest:\n    image: ${NUNTIUS_REGISTRY:-ghcr.io/pklnx}/nuntius:dev\n")
	var out, errOut bytes.Buffer
	run([]string{root}, &out, &errOut)
	if strings.Contains(out.String(), "a Compose file changes") || strings.Contains(out.String(), "without the Compose files") {
		t.Errorf("repository mode reports a target only Compose defines:\n%s%s", out.String(), errOut.String())
	}
	for _, args := range [][]string{
		{"-build", "extra", root},
		{"-bake-local", "-root", root, "-dry-run", "extra"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(args, &out, &errOut); code != 1 || !strings.Contains(out.String(), "cannot resolve extra without the Compose files (a target must be defined in the bake files") {
			t.Errorf("%v: exit %d, want 1 with the reason:\n%s%s", args, code, out.String(), errOut.String())
		}
	}
}

// TestBakeFilesUnresolvableAlone: bake files that resolve only together
// with a Compose file are a finding, not a pass.
func TestBakeFilesUnresolvableAlone(t *testing.T) {
	if !haveBuildx(t) {
		t.Skip("docker buildx is not available")
	}
	t.Setenv("PLATFORM", "linux/amd64")
	root := composeTree(t, serviceBuild)
	hcl := "target \"a\" {\n  inherits = [\"nuntius\"]\n}\n"
	if err := os.WriteFile(filepath.Join(root, "docker-bake.hcl"), []byte(hcl), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{root}, {"-build", "a", root}, {"-bake-local", "-root", root, "-dry-run", "a"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 1 || !strings.Contains(out.String(), "without the Compose files") {
			t.Errorf("%v: exit %d, want 1 with 'without the Compose files':\n%s%s", args, code, out.String(), errOut.String())
		}
	}
}
